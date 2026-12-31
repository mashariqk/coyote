// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Non-exported `FragmentActivity` handling Android Autofill authentication (`BiometricPrompt` or
// Master Password fallback with Distress PIN support), live candidate search, 30s expiring TOTP
// clipboard copy, single-dataset decryption (`1` Velocity Guard slot per tap), and authenticated
// locked-vault credential saving, locking `CoyoteMobileVault` in `finally`/`onDestroy`.

package security.coyote.vault.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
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
import security.coyote.vault.security.AndroidKeystoreStore
import security.coyote.vault.security.SensitiveClipboard
import security.coyote.vault.ui.CoyoteVaultRuntime
import uniffi.coyote_mobile.CoyoteMobileVault
import uniffi.coyote_mobile.MobileAutofillCandidate
import uniffi.coyote_mobile.MobileAutofillCredential
import uniffi.coyote_mobile.MobileVaultException
import java.util.concurrent.atomic.AtomicLong

class AutofillAuthActivity : FragmentActivity() {
    private lateinit var vault: CoyoteMobileVault
    private var fillTicket: AutofillPendingTicket? = null
    private var saveTicket: AutofillPendingSaveTicket? = null

    private var isBusy by mutableStateOf(false)
    private var requiresMasterPassword by mutableStateOf(false)
    private var biometricAvailable by mutableStateOf(false)
    private var errorMessage by mutableStateOf<String?>(null)
    private var candidates by mutableStateOf<List<MobileAutofillCandidate>>(emptyList())
    private var unlockedForPicker by mutableStateOf(false)
    private var passwordInput by mutableStateOf("")
    private var passwordVisible by mutableStateOf(false)
    private var searchQuery by mutableStateOf("")

    private var searchJob: Job? = null
    private val searchSequence = AtomicLong(0L)

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        super.onCreate(savedInstanceState)
        AndroidKeystoreStore.attachForegroundActivity(this)
        vault = CoyoteVaultRuntime.get(applicationContext)

        val saveTicketId = intent?.getStringExtra(AutofillPendingTicketStore.EXTRA_SAVE_TICKET_ID)
        val fillTicketId = intent?.getStringExtra(AutofillPendingTicketStore.EXTRA_TICKET_ID)

        val consumedSave = if (!saveTicketId.isNullOrBlank()) {
            AutofillPendingTicketStore.consumeSave(saveTicketId)
        } else {
            null
        }
        val consumedFill = if (consumedSave == null) {
            AutofillPendingTicketStore.consumeFill(fillTicketId)
        } else {
            null
        }

        val activeOrigin = consumedSave?.origin ?: consumedFill?.origin
        if (activeOrigin == null ||
            (consumedFill != null && !verifyOptionalAssistStructureMatches(activeOrigin))
        ) {
            consumedSave?.scrub()
            cancelAndLock()
            return
        }
        fillTicket = consumedFill
        saveTicket = consumedSave

        val st = runCatching { vault.status() }.getOrNull()
        if (st == null || !st.vaultExists) {
            consumedSave?.scrub()
            cancelAndLock()
            return
        }
        biometricAvailable = st.biometricEnrolled && !st.lockedByHarvestGuard
        requiresMasterPassword = st.lockedByHarvestGuard || !st.biometricEnrolled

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
                        errorMessage?.let { msg ->
                            Text(
                                text = msg,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }

                        if (!isSaveFlow && unlockedForPicker && consumedFill != null) {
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
                                label = { Text("Master Password") },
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
                                    authenticateWithPassword(submitted)
                                },
                                enabled = !isBusy && passwordInput.isNotEmpty(),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                val buttonText = when {
                                    isBusy && isSaveFlow -> "Saving..."
                                    isBusy -> "Unlocking..."
                                    isSaveFlow -> "Unlock & Save Credential"
                                    else -> "Unlock with Master Password"
                                }
                                Text(buttonText)
                            }
                            if (biometricAvailable && !requiresMasterPassword) {
                                OutlinedButton(
                                    onClick = { authenticateWithBiometrics() },
                                    enabled = !isBusy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        if (isSaveFlow) {
                                            "Save with Biometrics"
                                        } else {
                                            "Unlock with Biometrics"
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
            } else if (biometricAvailable && !requiresMasterPassword) {
                authenticateWithBiometrics()
            }
        } else if (consumedFill != null) {
            if (st.unlocked && consumedFill.candidateItemId != null) {
                fulfillSingleItemAndLock(consumedFill, consumedFill.candidateItemId)
            } else if (biometricAvailable && !requiresMasterPassword) {
                authenticateWithBiometrics()
            }
        }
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
        if (!isChangingConfigurations && unlockedForPicker) {
            cancelAndLock()
        }
        super.onStop()
    }

    override fun onDestroy() {
        searchJob?.cancel()
        saveTicket?.scrub()
        AndroidKeystoreStore.detachForegroundActivity(this)
        runCatching {
            if (::vault.isInitialized) {
                vault.lock()
            }
        }
        super.onDestroy()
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
                proceedAfterUnlock()
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@AutofillAuthActivity)
                runCatching { vault.lock() }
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
                proceedAfterUnlock()
            } catch (_: Throwable) {
                // Do NOT refresh `biometricAvailable` on failed password submission so Distress PIN
                // execution never alters the biometric button visibility as a coercion oracle!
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
        val targetItem = activeFill.candidateItemId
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
        } catch (_: Throwable) {
            setResult(Activity.RESULT_CANCELED)
            finish()
        } finally {
            activeSave.scrub()
            isBusy = false
            runCatching { vault.lock() }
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
            activeTicket.usernameId?.let { uid ->
                datasetBuilder.setValue(
                    uid,
                    AutofillValue.forText(credential.username),
                    presentation,
                )
                populated = true
            }
            activeTicket.passwordId?.let { pid ->
                datasetBuilder.setValue(
                    pid,
                    AutofillValue.forText(credential.password),
                    presentation,
                )
                populated = true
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
            finish()
        } catch (_: MobileVaultException.HarvestLocked) {
            SensitiveClipboard.clearNow(this@AutofillAuthActivity)
            runCatching { vault.lock() }
            candidates = emptyList()
            unlockedForPicker = false
            requiresMasterPassword = true
            biometricAvailable = false
            errorMessage =
                "Velocity Guard locked the session. Unlock with your Master Password to continue."
        } catch (_: Throwable) {
            setResult(Activity.RESULT_CANCELED)
            finish()
        } finally {
            isBusy = false
            runCatching { vault.lock() }
        }
    }

    private fun cancelAndLock() {
        searchJob?.cancel()
        saveTicket?.scrub()
        runCatching {
            if (::vault.isInitialized) {
                vault.lock()
            }
        }
        setResult(Activity.RESULT_CANCELED)
        finish()
    }
}
