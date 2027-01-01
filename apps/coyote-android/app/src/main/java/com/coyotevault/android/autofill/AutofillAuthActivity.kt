// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Non-exported `FragmentActivity` handling Android Autofill authentication (`BiometricPrompt` or
// Master Password fallback with Distress PIN support), live candidate search, 30s expiring TOTP
// clipboard copy, single-dataset decryption (`1` Velocity Guard slot per tap), and authenticated
// locked-vault credential saving, locking `CoyoteMobileVault` when unlocked by this activity or on
// Velocity Guard / Distress triggers while preserving an already-unlocked `MainActivity` session.

package com.coyotevault.android.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.Presentations
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.coyotevault.android.security.AndroidKeystoreStore
import com.coyotevault.android.security.SensitiveClipboard
import com.coyotevault.android.sync.SafBlindPoolTransport
import com.coyotevault.android.ui.CoyoteVaultRuntime
import uniffi.coyote_mobile.CoyoteMobileVault
import uniffi.coyote_mobile.MobileAutofillCandidate
import uniffi.coyote_mobile.MobileAutofillCredential
import uniffi.coyote_mobile.MobileProfileSummary
import uniffi.coyote_mobile.MobileVaultException
import java.util.concurrent.atomic.AtomicLong

class AutofillAuthActivity : FragmentActivity() {
    private lateinit var vault: CoyoteMobileVault
    private var fillTicket: AutofillPendingTicket? = null
    private var saveTicket: AutofillPendingSaveTicket? = null
    private var unlockedByThisActivity: Boolean = false

    private var isBusy by mutableStateOf(false)
    private var requiresMasterPassword by mutableStateOf(false)
    private var biometricAvailable by mutableStateOf(false)
    private var errorMessage by mutableStateOf<String?>(null)
    private var candidates by mutableStateOf<List<MobileAutofillCandidate>>(emptyList())
    private var unlockedForPicker by mutableStateOf(false)
    private var passwordInput by mutableStateOf("")
    private var passwordVisible by mutableStateOf(false)
    private var pendingStepUpItemId by mutableStateOf<String?>(null)
    private var searchQuery by mutableStateOf("")
    private var profiles by mutableStateOf<List<MobileProfileSummary>>(emptyList())
    private var syncStatusText by mutableStateOf<String?>(null)
    private var ignoreDirectCandidate by mutableStateOf(false)

    private var searchJob: Job? = null
    private val searchSequence = AtomicLong(0L)
    private var activeFillTicketId: String? = null
    private var activeSaveTicketId: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        super.onCreate(savedInstanceState)
        unlockedByThisActivity =
            savedInstanceState?.getBoolean(STATE_UNLOCKED_BY_THIS_ACTIVITY, false) ?: false
        AndroidKeystoreStore.attachForegroundActivity(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            PasskeyUnlockHandoffLease.revokeAndLock()
        }
        vault = CoyoteVaultRuntime.get(applicationContext)

        val saveTicketId = intent?.getStringExtra(AutofillPendingTicketStore.EXTRA_SAVE_TICKET_ID)
        val fillTicketId = intent?.getStringExtra(AutofillPendingTicketStore.EXTRA_TICKET_ID)
        activeSaveTicketId = saveTicketId
        activeFillTicketId = fillTicketId

        val consumedSave = if (!saveTicketId.isNullOrBlank()) {
            AutofillPendingTicketStore.peekSave(saveTicketId)
        } else {
            null
        }
        val consumedFill = if (consumedSave == null) {
            AutofillPendingTicketStore.peekFill(fillTicketId)
        } else {
            null
        }

        val activeOrigin = consumedSave?.origin ?: consumedFill?.origin
        if (activeOrigin == null ||
            (consumedFill != null && !verifyOptionalAssistStructureMatches(activeOrigin))
        ) {
            cancelAndLock()
            return
        }
        fillTicket = consumedFill
        saveTicket = consumedSave

        val st = runCatching { vault.status() }.getOrNull()
        if (st == null || !st.vaultExists) {
            cancelAndLock()
            return
        }
        if (savedInstanceState == null) {
            unlockedByThisActivity = false
        }
        biometricAvailable = st.biometricEnrolled && !st.lockedByHarvestGuard
        requiresMasterPassword = st.lockedByHarvestGuard || !st.biometricEnrolled
        profiles = runCatching { vault.listProfiles() }.getOrDefault(emptyList())

        val isSaveFlow = consumedSave != null

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text(
                            text = if (isSaveFlow) "Save Login to Coyote Vault" else "Coyote AutoFill",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = activeOrigin,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        if (consumedSave != null && consumedSave.username.isNotBlank()) {
                            Text(
                                text = "Account: ${consumedSave.username}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (!isSaveFlow && profiles.isNotEmpty()) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                if (profiles.size > 1) {
                                    profiles.forEach { entry ->
                                        OutlinedButton(
                                            enabled = !isBusy,
                                            onClick = {
                                                searchJob?.cancel()
                                                searchJob = null
                                                searchSequence.incrementAndGet()
                                                lifecycleScope.launch {
                                                    isBusy = true
                                                    val switchRes = withContext(Dispatchers.IO) {
                                                        runCatching {
                                                            val updated = vault.switchProfile(entry.profileId)
                                                            updated to vault.listProfiles()
                                                        }
                                                    }
                                                    isBusy = false
                                                    switchRes.onSuccess { (updated, refreshed) ->
                                                        profiles = refreshed
                                                        biometricAvailable = updated.biometricEnrolled && !updated.lockedByHarvestGuard
                                                        requiresMasterPassword = updated.lockedByHarvestGuard || !updated.biometricEnrolled
                                                        unlockedForPicker = false
                                                        unlockedByThisActivity = false
                                                        pendingStepUpItemId = null
                                                        ignoreDirectCandidate = true
                                                        searchQuery = ""
                                                        passwordInput = ""
                                                        candidates = emptyList()
                                                        errorMessage = null
                                                        syncStatusText = "Switched to ${entry.displayName}."
                                                    }.onFailure { err ->
                                                        errorMessage = err.message ?: "Failed to switch vault profile."
                                                    }
                                                }
                                            },
                                        ) {
                                            Text(if (entry.isActive) "• ${entry.displayName}" else entry.displayName)
                                        }
                                    }
                                }
                                if (unlockedForPicker && consumedFill != null) {
                                    TextButton(
                                        enabled = !isBusy,
                                        onClick = {
                                            val activeId = profiles.firstOrNull { it.isActive }?.profileId
                                            lifecycleScope.launch {
                                                isBusy = true
                                                val result = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        val transport = SafBlindPoolTransport.loadSavedTransport(applicationContext, activeId)
                                                            ?: throw MobileVaultException.InvalidInput("Select a Synced Data Folder first.")
                                                        vault.autofillQuickSync(transport, 16u)
                                                    }
                                                }
                                                isBusy = false
                                                result.onSuccess { report ->
                                                    val currentActiveId = profiles.firstOrNull { it.isActive }?.profileId
                                                    if (currentActiveId == activeId && unlockedForPicker) {
                                                        syncStatusText = "Synced ${report.pulledObjects} update(s)."
                                                        scheduleCandidateSearch(consumedFill.origin, searchQuery)
                                                    }
                                                }.onFailure { err ->
                                                    val currentActiveId = profiles.firstOrNull { it.isActive }?.profileId
                                                    if (currentActiveId == activeId) {
                                                        errorMessage = err.message ?: "Quick sync failed."
                                                    }
                                                }
                                            }
                                        },
                                    ) {
                                        Text("Sync Latest Changes")
                                    }
                                }
                            }
                        }
                        syncStatusText?.let { statusText ->
                            Text(
                                text = statusText,
                                style = MaterialTheme.typography.labelSmall,
                            )
                        }
                        errorMessage?.let { msg ->
                            Text(
                                text = msg,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }

                        if (!isSaveFlow && unlockedForPicker && consumedFill != null && pendingStepUpItemId == null) {
                            OutlinedTextField(
                                value = searchQuery,
                                onValueChange = { next ->
                                    searchQuery = next
                                    scheduleCandidateSearch(consumedFill.origin, next)
                                },
                                label = { Text("Search matching logins") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )

                            if (candidates.isEmpty()) {
                                Text(
                                    text = if (searchQuery.isBlank()) {
                                        "No matching logins found for this origin."
                                    } else {
                                        "No matching logins for \"$searchQuery\"."
                                    },
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                            } else {
                                LazyColumn(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(max = 320.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    items(candidates, key = { it.itemId }) { item ->
                                        Card(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clickable(enabled = !isBusy) {
                                                    fulfillSingleItemAndLock(
                                                        consumedFill,
                                                        item.itemId,
                                                    )
                                                }
                                        ) {
                                            Column(modifier = Modifier.padding(14.dp)) {
                                                Text(item.title, fontWeight = FontWeight.SemiBold)
                                                if (item.username.isNotEmpty()) {
                                                    Text(
                                                        item.username,
                                                        style = MaterialTheme.typography.bodySmall,
                                                    )
                                                }
                                                if (item.hasTotp) {
                                                    Text(
                                                        "2FA auto-copies for 30s on fill",
                                                        style = MaterialTheme.typography.labelSmall,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            OutlinedTextField(
                                value = passwordInput,
                                onValueChange = { passwordInput = it },
                                label = {
                                    Text(
                                        if (pendingStepUpItemId != null) {
                                            "Master Password (Step-Up Verification)"
                                        } else {
                                            "Master Password"
                                        }
                                    )
                                },
                                singleLine = true,
                                visualTransformation = if (passwordVisible) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    autoCorrectEnabled = false,
                                ),
                                trailingIcon = {
                                    TextButton(onClick = { passwordVisible = !passwordVisible }) {
                                        Text(if (passwordVisible) "Hide" else "Show")
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(
                                onClick = {
                                    val submitted = passwordInput
                                    passwordInput = ""
                                    passwordVisible = false
                                    val stepUpId = pendingStepUpItemId
                                    if (stepUpId != null && consumedFill != null) {
                                        authorizeStepUpWithPassword(consumedFill, stepUpId, submitted)
                                    } else {
                                        authenticateWithPassword(submitted)
                                    }
                                },
                                enabled = !isBusy && passwordInput.isNotEmpty(),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                val buttonText = when {
                                    isBusy && pendingStepUpItemId != null -> "Verifying..."
                                    isBusy && isSaveFlow -> "Saving..."
                                    isBusy -> "Unlocking..."
                                    pendingStepUpItemId != null -> "Verify & Fill Credential"
                                    isSaveFlow -> "Unlock & Save Credential"
                                    else -> "Unlock with Master Password"
                                }
                                Text(buttonText)
                            }
                            if (biometricAvailable && !requiresMasterPassword) {
                                OutlinedButton(
                                    onClick = {
                                        val stepUpId = pendingStepUpItemId
                                        if (stepUpId != null && consumedFill != null) {
                                            authorizeStepUpWithBiometrics(consumedFill, stepUpId)
                                        } else {
                                            authenticateWithBiometrics()
                                        }
                                    },
                                    enabled = !isBusy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        when {
                                            pendingStepUpItemId != null -> "Verify with Biometrics"
                                            isSaveFlow -> "Save with Biometrics"
                                            else -> "Unlock with Biometrics"
                                        }
                                    )
                                }
                            }
                        }

                        Spacer(Modifier.height(4.dp))
                        Row(
                            horizontalArrangement = Arrangement.End,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            OutlinedButton(onClick = { cancelAndLock() }) {
                                Text("Cancel")
                            }
                        }
                    }
                }
            }
        }

        if (consumedSave != null) {
            if (st.unlocked) {
                lifecycleScope.launch {
                    completeSaveTicketAndLock(consumedSave)
                }
            } else if (savedInstanceState == null && biometricAvailable && !requiresMasterPassword) {
                authenticateWithBiometrics()
            }
        } else if (consumedFill != null) {
            if (st.unlocked && consumedFill.candidateItemId != null) {
                fulfillSingleItemAndLock(consumedFill, consumedFill.candidateItemId)
            } else if (st.unlocked) {
                lifecycleScope.launch {
                    proceedAfterUnlock()
                }
            } else if (savedInstanceState == null && biometricAvailable && !requiresMasterPassword) {
                authenticateWithBiometrics()
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_UNLOCKED_BY_THIS_ACTIVITY, unlockedByThisActivity)
    }

    override fun onStart() {
        super.onStart()
        AndroidKeystoreStore.attachForegroundActivity(this)
    }

    override fun onResume() {
        super.onResume()
        AndroidKeystoreStore.attachForegroundActivity(this)
    }

    override fun onStop() {
        AndroidKeystoreStore.detachForegroundActivity(this)
        if (!isChangingConfigurations) {
            if (!isFinishing) {
                cancelAndLock()
            } else {
                releaseActiveTickets()
                lockIfOwnedOrHarvested(forceLock = false)
            }
        }
        super.onStop()
    }

    override fun onDestroy() {
        searchJob?.cancel()
        AndroidKeystoreStore.detachForegroundActivity(this)
        if (!isChangingConfigurations) {
            releaseActiveTickets()
            lockIfOwnedOrHarvested(forceLock = false)
        }
        super.onDestroy()
    }

    private fun releaseActiveTickets() {
        AutofillPendingTicketStore.consumeFill(activeFillTicketId)
        AutofillPendingTicketStore.consumeSave(activeSaveTicketId)?.scrub()
        saveTicket?.scrub()
        fillTicket = null
        saveTicket = null
    }

    private fun lockIfOwnedOrHarvested(forceLock: Boolean = false) {
        if ((forceLock || unlockedByThisActivity) && ::vault.isInitialized) {
            runCatching { vault.lock() }
            unlockedByThisActivity = false
        }
    }

    private fun scheduleCandidateSearch(origin: String, rawQuery: String) {
        searchJob?.cancel()
        val seq = searchSequence.incrementAndGet()
        searchJob = lifecycleScope.launch {
            delay(120L)
            val normalized = rawQuery.trim().ifEmpty { null }
            val filtered = runCatching {
                withContext(Dispatchers.IO) {
                    vault.autofillCandidatesForOrigin(origin, normalized)
                }
            }.getOrNull() ?: return@launch
            if (seq == searchSequence.get()) {
                candidates = filtered
            }
        }
    }

    private fun verifyOptionalAssistStructureMatches(expectedOrigin: String): Boolean {
        val structure: AssistStructure? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(
                AutofillManager.EXTRA_ASSIST_STRUCTURE,
                AssistStructure::class.java,
            )
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        }
        if (structure == null) return true
        val reparsed = CoyoteAutofillStructureParser.parseAndResolve(this, structure)
            ?: return false
        return reparsed.origin == expectedOrigin
    }

    private fun authenticateWithBiometrics() {
        val promptLabel = if (saveTicket != null) {
            "Save credential to Coyote"
        } else {
            "Autofill with Coyote"
        }
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            try {
                withContext(Dispatchers.IO) {
                    vault.unlockWithBiometricFast(promptLabel)
                }
                unlockedByThisActivity = true
                proceedAfterUnlock()
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@AutofillAuthActivity)
                lockIfOwnedOrHarvested(forceLock = true)
                requiresMasterPassword = true
                biometricAvailable = false
                errorMessage =
                    "Rapid secret reads tripped Velocity Guard. Enter your Master Password."
            } catch (_: Throwable) {
                errorMessage = "Biometric verification canceled or unavailable. Enter Master Password."
            } finally {
                isBusy = false
            }
        }
    }

    private fun authenticateWithPassword(submittedPassword: String) {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            try {
                withContext(Dispatchers.IO) {
                    vault.unlockWithPassword(submittedPassword)
                }
                unlockedByThisActivity = true
                proceedAfterUnlock()
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@AutofillAuthActivity)
                lockIfOwnedOrHarvested(forceLock = true)
                requiresMasterPassword = true
                biometricAvailable = false
                errorMessage =
                    "Rapid secret reads tripped Velocity Guard. Enter your Master Password."
            } catch (_: Throwable) {
                // Ensure cold-lock on Distress / authentication failure without refreshing
                // `biometricAvailable` so Distress PIN execution never alters button visibility.
                lockIfOwnedOrHarvested(forceLock = true)
                errorMessage = "Authentication failed. Verify your credentials."
            } finally {
                isBusy = false
            }
        }
    }

    private suspend fun proceedAfterUnlock() {
        val activeSave = saveTicket
        if (activeSave != null) {
            completeSaveTicketAndLock(activeSave)
            return
        }
        val activeFill = fillTicket ?: run {
            cancelAndLock()
            return
        }
        val targetItem = if (ignoreDirectCandidate) null else activeFill.candidateItemId
        if (targetItem != null) {
            fulfillSingleItemInternal(activeFill, targetItem)
            return
        }
        val matched = try {
            val normalizedQuery = searchQuery.trim().ifEmpty { null }
            withContext(Dispatchers.IO) {
                vault.autofillCandidatesForOrigin(activeFill.origin, normalizedQuery)
            }
        } catch (_: Throwable) {
            cancelAndLock()
            return
        }
        if (matched.size == 1) {
            fulfillSingleItemInternal(activeFill, matched.first().itemId)
        } else {
            candidates = matched
            unlockedForPicker = true
        }
    }

    private suspend fun completeSaveTicketAndLock(activeSave: AutofillPendingSaveTicket) {
        isBusy = true
        try {
            val pendingPassword = activeSave.takePassword()
            if (pendingPassword.isNullOrBlank()) {
                setResult(Activity.RESULT_CANCELED)
                finish()
                return
            }
            withContext(Dispatchers.IO) {
                vault.saveLogin(
                    itemId = null,
                    title = activeSave.displayTitle,
                    username = activeSave.username,
                    password = pendingPassword,
                    url = activeSave.origin,
                    totpUri = null,
                    preserveExistingTotp = false,
                    notes = null,
                    favorite = false,
                    tags = emptyList(),
                )
            }
            setResult(Activity.RESULT_OK)
            finish()
        } catch (_: MobileVaultException.HarvestLocked) {
            SensitiveClipboard.clearNow(this@AutofillAuthActivity)
            lockIfOwnedOrHarvested(forceLock = true)
            setResult(Activity.RESULT_CANCELED)
            finish()
        } catch (_: Throwable) {
            setResult(Activity.RESULT_CANCELED)
            finish()
        } finally {
            activeSave.scrub()
            releaseActiveTickets()
            isBusy = false
            lockIfOwnedOrHarvested(forceLock = false)
        }
    }

    private fun fulfillSingleItemAndLock(
        activeTicket: AutofillPendingTicket,
        itemId: String,
    ) {
        lifecycleScope.launch {
            fulfillSingleItemInternal(activeTicket, itemId)
        }
    }

    private suspend fun fulfillSingleItemInternal(
        activeTicket: AutofillPendingTicket,
        itemId: String,
    ) {
        isBusy = true
        var keepSessionOpen = false
        var triggerStepUpBiometric = false
        try {
            val credential: MobileAutofillCredential = withContext(Dispatchers.IO) {
                vault.autofillFillCredential(activeTicket.origin, itemId)
            }
            val presentation = RemoteViews(
                packageName,
                android.R.layout.simple_list_item_1,
            ).apply {
                setTextViewText(
                    android.R.id.text1,
                    "${credential.title} (${credential.username})",
                )
            }
            val datasetBuilder = Dataset.Builder()
            var populated = false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val presentations = Presentations.Builder()
                    .setMenuPresentation(presentation)
                    .build()
                activeTicket.usernameId?.let { uid ->
                    datasetBuilder.setField(
                        uid,
                        Field.Builder()
                            .setValue(AutofillValue.forText(credential.username))
                            .setPresentations(presentations)
                            .build(),
                    )
                    populated = true
                }
                activeTicket.passwordId?.let { pid ->
                    datasetBuilder.setField(
                        pid,
                        Field.Builder()
                            .setValue(AutofillValue.forText(credential.password))
                            .setPresentations(presentations)
                            .build(),
                    )
                    populated = true
                }
            } else {
                activeTicket.usernameId?.let { uid ->
                    @Suppress("DEPRECATION")
                    datasetBuilder.setValue(
                        uid,
                        AutofillValue.forText(credential.username),
                        presentation,
                    )
                    populated = true
                }
                activeTicket.passwordId?.let { pid ->
                    @Suppress("DEPRECATION")
                    datasetBuilder.setValue(
                        pid,
                        AutofillValue.forText(credential.password),
                        presentation,
                    )
                    populated = true
                }
            }
            if (!populated) {
                setResult(Activity.RESULT_CANCELED)
            } else {
                credential.totpCode?.takeIf { it.isNotBlank() }?.let { totp ->
                    withContext(Dispatchers.Main) {
                        SensitiveClipboard.copySecret(
                            this@AutofillAuthActivity,
                            "Verification Code",
                            totp,
                        )
                    }
                }
                val replyIntent = Intent().apply {
                    putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, datasetBuilder.build())
                }
                setResult(Activity.RESULT_OK, replyIntent)
            }
            pendingStepUpItemId = null
            unlockedForPicker = false
            releaseActiveTickets()
            finish()
        } catch (_: MobileVaultException.StepUpRequired) {
            keepSessionOpen = true
            pendingStepUpItemId = itemId
            errorMessage = "Step-Up verification is required to fill this protected login."
            triggerStepUpBiometric = biometricAvailable && !requiresMasterPassword
        } catch (_: MobileVaultException.HarvestLocked) {
            SensitiveClipboard.clearNow(this@AutofillAuthActivity)
            lockIfOwnedOrHarvested(forceLock = true)
            pendingStepUpItemId = null
            candidates = emptyList()
            unlockedForPicker = false
            requiresMasterPassword = true
            biometricAvailable = false
            errorMessage =
                "Velocity Guard locked the session. Unlock with your Master Password to continue."
        } catch (_: Throwable) {
            pendingStepUpItemId = null
            unlockedForPicker = false
            releaseActiveTickets()
            setResult(Activity.RESULT_CANCELED)
            finish()
        } finally {
            isBusy = false
            if (!keepSessionOpen) {
                lockIfOwnedOrHarvested(forceLock = false)
            }
        }
        if (triggerStepUpBiometric) {
            authorizeStepUpWithBiometrics(activeTicket, itemId)
        }
    }

    private fun authorizeStepUpWithBiometrics(
        activeTicket: AutofillPendingTicket,
        itemId: String,
    ) {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            var retryFill = false
            try {
                withContext(Dispatchers.IO) {
                    vault.authorizeItemStepUpWithBiometric(itemId)
                }
                pendingStepUpItemId = null
                retryFill = true
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@AutofillAuthActivity)
                lockIfOwnedOrHarvested(forceLock = true)
                pendingStepUpItemId = null
                unlockedForPicker = false
                requiresMasterPassword = true
                biometricAvailable = false
                errorMessage =
                    "Velocity Guard locked the session. Unlock with your Master Password to continue."
            } catch (_: Throwable) {
                errorMessage =
                    "Biometric verification canceled. Enter your Master Password to fill this protected login."
            } finally {
                isBusy = false
            }
            if (retryFill) {
                fulfillSingleItemInternal(activeTicket, itemId)
            }
        }
    }

    private fun authorizeStepUpWithPassword(
        activeTicket: AutofillPendingTicket,
        itemId: String,
        submittedPassword: String,
    ) {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            var retryFill = false
            try {
                withContext(Dispatchers.IO) {
                    vault.authorizeItemStepUpWithPassword(itemId, submittedPassword)
                }
                pendingStepUpItemId = null
                retryFill = true
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@AutofillAuthActivity)
                lockIfOwnedOrHarvested(forceLock = true)
                pendingStepUpItemId = null
                unlockedForPicker = false
                requiresMasterPassword = true
                biometricAvailable = false
                errorMessage =
                    "Velocity Guard locked the session. Unlock with your Master Password to continue."
            } catch (_: Throwable) {
                errorMessage = "Step-Up verification failed. Verify your Master Password."
            } finally {
                isBusy = false
            }
            if (retryFill) {
                fulfillSingleItemInternal(activeTicket, itemId)
            }
        }
    }

    private fun cancelAndLock() {
        searchJob?.cancel()
        unlockedForPicker = false
        releaseActiveTickets()
        lockIfOwnedOrHarvested(forceLock = false)
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    companion object {
        private const val STATE_UNLOCKED_BY_THIS_ACTIVITY =
            "com.coyotevault.android.autofill.STATE_UNLOCKED_BY_THIS_ACTIVITY"
    }
}
