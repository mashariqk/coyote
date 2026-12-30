// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Non-exported `FragmentActivity` handling Android Autofill authentication (`BiometricPrompt` or
// Master Password fallback) and single-dataset decryption (`1` Velocity Guard slot per tap),
// returning `EXTRA_AUTHENTICATION_RESULT` and locking `CoyoteMobileVault` in `finally`/`onDestroy`.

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import security.coyote.vault.security.AndroidKeystoreStore
import security.coyote.vault.security.SensitiveClipboard
import security.coyote.vault.ui.CoyoteVaultRuntime
import uniffi.coyote_mobile.CoyoteMobileVault
import uniffi.coyote_mobile.MobileAutofillCandidate
import uniffi.coyote_mobile.MobileAutofillCredential
import uniffi.coyote_mobile.MobileVaultException

class AutofillAuthActivity : FragmentActivity() {
    private lateinit var vault: CoyoteMobileVault
    private var ticket: AutofillPendingTicket? = null

    private var isBusy by mutableStateOf(false)
    private var requiresMasterPassword by mutableStateOf(false)
    private var biometricAvailable by mutableStateOf(false)
    private var errorMessage by mutableStateOf<String?>(null)
    private var candidates by mutableStateOf<List<MobileAutofillCandidate>>(emptyList())
    private var unlockedForPicker by mutableStateOf(false)
    private var passwordInput by mutableStateOf("")

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        super.onCreate(savedInstanceState)
        AndroidKeystoreStore.attachForegroundActivity(this)
        vault = CoyoteVaultRuntime.get(applicationContext)

        val ticketId = intent?.getStringExtra(AutofillPendingTicketStore.EXTRA_TICKET_ID)
        val consumed = AutofillPendingTicketStore.consume(ticketId)
        if (consumed == null || !verifyOptionalAssistStructureMatches(consumed.origin)) {
            cancelAndLock()
            return
        }
        ticket = consumed

        val st = runCatching { vault.status() }.getOrNull()
        if (st == null || !st.vaultExists) {
            cancelAndLock()
            return
        }
        biometricAvailable = st.biometricEnrolled && !st.lockedByHarvestGuard
        requiresMasterPassword = st.lockedByHarvestGuard || !st.biometricEnrolled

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
                            text = "Coyote AutoFill",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = consumed.origin,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        errorMessage?.let { msg ->
                            Text(
                                text = msg,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }

                        if (unlockedForPicker) {
                            if (candidates.isEmpty()) {
                                Text("No matching logins found for this origin.")
                            } else {
                                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    items(candidates, key = { it.itemId }) { item ->
                                        Card(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clickable(enabled = !isBusy) {
                                                    fulfillSingleItemAndLock(consumed, item.itemId)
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
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(
                                onClick = {
                                    val submitted = passwordInput
                                    passwordInput = ""
                                    authenticateWithPassword(consumed, submitted)
                                },
                                enabled = !isBusy && passwordInput.isNotEmpty(),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(if (isBusy) "Unlocking..." else "Unlock with Master Password")
                            }
                            if (biometricAvailable && !requiresMasterPassword) {
                                OutlinedButton(
                                    onClick = { authenticateWithBiometrics(consumed) },
                                    enabled = !isBusy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Unlock with Biometrics")
                                }
                            }
                        }

                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                            OutlinedButton(onClick = { cancelAndLock() }) {
                                Text("Cancel")
                            }
                        }
                    }
                }
            }
        }

        if (st.unlocked && consumed.candidateItemId != null) {
            fulfillSingleItemAndLock(consumed, consumed.candidateItemId)
        } else if (biometricAvailable && !requiresMasterPassword) {
            authenticateWithBiometrics(consumed)
        }
    }

    override fun onResume() {
        super.onResume()
        AndroidKeystoreStore.attachForegroundActivity(this)
    }

    override fun onPause() {
        AndroidKeystoreStore.detachForegroundActivity(this)
        super.onPause()
    }

    override fun onDestroy() {
        AndroidKeystoreStore.detachForegroundActivity(this)
        runCatching { vault.lock() }
        super.onDestroy()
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

    private fun authenticateWithBiometrics(activeTicket: AutofillPendingTicket) {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            try {
                withContext(Dispatchers.IO) {
                    vault.unlockWithBiometricFast("Autofill with Coyote")
                }
                proceedAfterUnlock(activeTicket)
            } catch (err: MobileVaultException.HarvestLocked) {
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

    private fun authenticateWithPassword(
        activeTicket: AutofillPendingTicket,
        submittedPassword: String,
    ) {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            try {
                withContext(Dispatchers.IO) {
                    vault.unlockWithPassword(submittedPassword)
                }
                proceedAfterUnlock(activeTicket)
            } catch (_: Throwable) {
                // Do NOT refresh `biometricAvailable` on failed password submission so Distress PIN
                // execution never alters the biometric button visibility as a coercion oracle!
                errorMessage = "Authentication failed. Verify your credentials."
            } finally {
                isBusy = false
            }
        }
    }

    private suspend fun proceedAfterUnlock(activeTicket: AutofillPendingTicket) {
        val targetItem = activeTicket.candidateItemId
        if (targetItem != null) {
            fulfillSingleItemInternal(activeTicket, targetItem)
            return
        }
        val matched = try {
            withContext(Dispatchers.IO) {
                vault.autofillCandidatesForOrigin(activeTicket.origin, null)
            }
        } catch (_: Throwable) {
            cancelAndLock()
            return
        }
        if (matched.isEmpty()) {
            runCatching { vault.lock() }
            candidates = emptyList()
            unlockedForPicker = true
        } else if (matched.size == 1) {
            fulfillSingleItemInternal(activeTicket, matched.first().itemId)
        } else {
            candidates = matched
            unlockedForPicker = true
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
                val replyIntent = Intent().apply {
                    putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, datasetBuilder.build())
                }
                setResult(Activity.RESULT_OK, replyIntent)
            }
            finish()
        } catch (_: MobileVaultException.HarvestLocked) {
            SensitiveClipboard.clearNow(this@AutofillAuthActivity)
            setResult(Activity.RESULT_CANCELED)
            finish()
        } catch (_: Throwable) {
            setResult(Activity.RESULT_CANCELED)
            finish()
        } finally {
            isBusy = false
            runCatching { vault.lock() }
        }
    }

    private fun cancelAndLock() {
        runCatching {
            if (::vault.isInitialized) {
                vault.lock()
            }
        }
        setResult(Activity.RESULT_CANCELED)
        finish()
    }
}
