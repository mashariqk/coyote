// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

package com.coyotevault.android.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.coyotevault.android.security.AndroidKeystoreStore
import com.coyotevault.android.security.SensitiveClipboard
import com.coyotevault.android.ui.CoyoteVaultRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import uniffi.coyote_mobile.CoyoteMobileVault
import uniffi.coyote_mobile.MobilePasskeyCandidate
import uniffi.coyote_mobile.MobileVaultException

/**
 * Non-exported Android 14+ Credential Manager activity executing Coyote Vault passkey creation
 * and assertion signing via the shared [CoyoteVaultRuntime] singleton.
 *
 * Security invariants:
 * - Re-verifies `callingAppInfo` against [CoyoteAutofillStructureParser.VERIFIED_BROWSER_SIGNERS]
 *   and `privilegedAllowlist` directly inside this activity (never trusts intent origin extras).
 * - Uses [CoyoteVaultRuntime] (`noBackupFilesDir/coyote-state`) and tracks
 *   `unlockedByThisActivity` so already-unlocked `MainActivity` sessions are never clobbered.
 * - Sets [WindowManager.LayoutParams.FLAG_SECURE] and requires explicit user consent / account
 *   selection before creating or asserting any passkey.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyAuthActivity : FragmentActivity() {
    private lateinit var vault: CoyoteMobileVault
    private var unlockedByThisActivity: Boolean = false
    private var activeAction: String? = null
    private var verifiedOrigin: String? = null
    private var createRequestJson: String? = null
    private var getRequestJson: String? = null
    private var getFallbackRpId: String = ""
    private var requestedItemId: String? = null
    private var unlockBeginRequest: BeginGetCredentialRequest? = null

    private var isBusy by mutableStateOf(false)
    private var unlockedForAction by mutableStateOf(false)
    private var biometricAvailable by mutableStateOf(false)
    private var requiresMasterPassword by mutableStateOf(false)
    private var passwordInput by mutableStateOf("")
    private var passwordVisible by mutableStateOf(false)
    private var errorMessage by mutableStateOf<String?>(null)
    private var candidates by mutableStateOf<List<MobilePasskeyCandidate>>(emptyList())
    private var createPreview by mutableStateOf<ParsedCreateRequest?>(null)
    private var getParsed by mutableStateOf<ParsedGetRequest?>(null)
    private var pendingStepUpItemId by mutableStateOf<String?>(null)
    private var pendingStepUpAssert: Pair<MobilePasskeyCandidate, ParsedGetRequest>? = null
    private var pendingStepUpCreate: ParsedCreateRequest? = null

    private data class ParsedCreateRequest(
        val rpId: String,
        val rpName: String,
        val userHandleB64Url: String,
        val userName: String,
        val userDisplayName: String,
        val challengeB64Url: String,
        val algorithm: String,
        val excludeCredentialIds: List<String>,
    )

    private data class ParsedGetRequest(
        val rpId: String,
        val challengeB64Url: String,
        val allowCredentialIds: List<String>,
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        super.onCreate(savedInstanceState)
        unlockedByThisActivity =
            savedInstanceState?.getBoolean(STATE_UNLOCKED_BY_THIS_ACTIVITY, false) ?: false
        AndroidKeystoreStore.attachForegroundActivity(this)
        vault = CoyoteVaultRuntime.get(applicationContext)

        val action = intent?.getStringExtra(EXTRA_ACTION)
        activeAction = action
        getFallbackRpId = intent?.getStringExtra(EXTRA_RP_ID).orEmpty()
        requestedItemId = intent?.getStringExtra(EXTRA_ITEM_ID)?.takeIf { it.isNotBlank() }
        val requestedOptionId = intent?.getStringExtra(EXTRA_OPTION_ID)?.takeIf { it.isNotBlank() }
        val requestedOptionJsonSha256 =
            intent?.getStringExtra(EXTRA_OPTION_REQUEST_SHA256)?.takeIf { it.isNotBlank() }
        val requestedOptionIndex = intent?.getIntExtra(EXTRA_OPTION_INDEX, -1) ?: -1

        when (action) {
            ACTION_UNLOCK -> {
                PasskeyUnlockHandoffLease.revokeAndLock()
                val beginReq = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
                if (beginReq == null) {
                    finishGetError("Passkey unlock request is invalid.")
                    return
                }
                val origin = CoyoteCredentialProviderService.resolveVerifiedBrowserOrigin(
                    this,
                    beginReq.callingAppInfo,
                )
                if (origin == null) {
                    finishGetSecurityError("Caller origin is not verified for passkey unlock.")
                    return
                }
                verifiedOrigin = origin
                unlockBeginRequest = beginReq
            }
            ACTION_CREATE -> {
                PasskeyUnlockHandoffLease.revokeAndLock()
                val req = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                val pkReq = req?.callingRequest as? CreatePublicKeyCredentialRequest
                if (req == null || pkReq == null) {
                    finishCreateError("Passkey creation request is invalid.")
                    return
                }
                val origin = CoyoteCredentialProviderService.resolveVerifiedBrowserOrigin(
                    this,
                    req.callingAppInfo,
                )
                if (origin == null) {
                    finishCreateSecurityError("Caller origin is not verified for passkey creation.")
                    return
                }
                val parsed = parseCreateRequest(pkReq.requestJson, origin)
                if (parsed == null) {
                    finishCreateError("Malformed passkey creation request or unsupported algorithm.")
                    return
                }
                verifiedOrigin = origin
                createRequestJson = pkReq.requestJson
                createPreview = parsed
            }
            ACTION_GET -> {
                val req = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
                val allOpts = req?.credentialOptions.orEmpty()
                val pkOpts = allOpts.filterIsInstance<GetPublicKeyCredentialOption>()
                val unfilteredIdCandidate = requestedOptionId?.toIntOrNull()
                    ?.let { allOpts.getOrNull(it) as? GetPublicKeyCredentialOption }
                val pkOpt = selectMatchingOption(
                    options = pkOpts,
                    requestJsonOf = { it.requestJson },
                    requestedJsonSha256 = requestedOptionJsonSha256,
                    requestedPkOptionIndex = requestedOptionIndex,
                    fallbackRpId = getFallbackRpId,
                    unfilteredOptionById = unfilteredIdCandidate,
                )
                if (req == null || pkOpt == null) {
                    PasskeyUnlockHandoffLease.revokeAndLock()
                    finishGetError("Passkey assertion request is invalid.")
                    return
                }
                val origin = CoyoteCredentialProviderService.resolveVerifiedBrowserOrigin(
                    this,
                    req.callingAppInfo,
                )
                if (origin == null) {
                    PasskeyUnlockHandoffLease.revokeAndLock()
                    finishGetSecurityError("Caller origin is not verified for passkey assertion.")
                    return
                }
                if (PasskeyUnlockHandoffLease.claimForGet(origin, requestedItemId)) {
                    unlockedByThisActivity = true
                }
                val parsed = parseGetRequest(pkOpt.requestJson, getFallbackRpId, origin)
                if (parsed == null) {
                    lockIfOwnedOrHarvested(forceLock = false)
                    finishGetError("Malformed passkey assertion request.")
                    return
                }
                verifiedOrigin = origin
                getRequestJson = pkOpt.requestJson
                getParsed = parsed
            }
            else -> {
                PasskeyUnlockHandoffLease.revokeAndLock()
                finishGetError("Unsupported passkey action.")
                return
            }
        }

        val status = runCatching { vault.status() }.getOrNull()
        if (status == null || !status.vaultExists) {
            finishErrorForAction(
                action,
                "Open Coyote Vault to create or pair a vault before using passkeys.",
            )
            return
        }
        biometricAvailable = status.biometricEnrolled && !status.lockedByHarvestGuard
        requiresMasterPassword = status.lockedByHarvestGuard || !status.biometricEnrolled
        if (status.lockedByHarvestGuard) {
            SensitiveClipboard.clearNow(this)
            errorMessage = "Rapid secret reads tripped Velocity Guard. Enter your Master Password."
        }
        if (status.unlocked && !status.lockedByHarvestGuard) {
            unlockedForAction = true
            if (action == ACTION_UNLOCK) {
                completeUnlockAction()
                return
            }
            if (action == ACTION_GET) {
                loadCandidates()
            }
        }

        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text(
                            text = when (action) {
                                ACTION_CREATE -> "Save Passkey in Coyote Vault"
                                ACTION_UNLOCK -> "Unlock Coyote Vault Passkeys"
                                else -> "Sign in with Coyote Passkey"
                            },
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = verifiedOrigin.orEmpty(),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        errorMessage?.let { msg ->
                            Text(
                                text = msg,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }

                        if (!unlockedForAction || pendingStepUpItemId != null) {
                            val stepUpTarget = pendingStepUpItemId
                            if (biometricAvailable && !requiresMasterPassword) {
                                Button(
                                    enabled = !isBusy,
                                    onClick = {
                                        if (stepUpTarget != null) {
                                            authorizeStepUpWithBiometrics(stepUpTarget)
                                        } else {
                                            authenticateWithBiometrics()
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        if (stepUpTarget != null) {
                                            "Verify Biometrics to Continue"
                                        } else {
                                            "Unlock with Biometrics"
                                        },
                                    )
                                }
                            }
                            OutlinedTextField(
                                value = passwordInput,
                                onValueChange = { passwordInput = it },
                                label = {
                                    Text(
                                        if (stepUpTarget != null) {
                                            "Master Password (Step-Up Verification)"
                                        } else {
                                            "Master Password"
                                        },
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
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(onClick = { passwordVisible = !passwordVisible }) {
                                    Text(if (passwordVisible) "Hide" else "Show")
                                }
                                Button(
                                    enabled = !isBusy && passwordInput.isNotBlank(),
                                    onClick = {
                                        val pw = passwordInput
                                        passwordInput = ""
                                        if (stepUpTarget != null) {
                                            authorizeStepUpWithPassword(stepUpTarget, pw)
                                        } else {
                                            authenticateWithPassword(pw)
                                        }
                                    },
                                ) {
                                    Text(if (stepUpTarget != null) "Verify & Continue" else "Unlock")
                                }
                            }
                        } else if (action == ACTION_CREATE) {
                            val req = createPreview
                            if (req != null) {
                                Text(
                                    text = "RP ID: ${req.rpId}\nAccount: ${req.userName.ifBlank { req.userDisplayName }}\nAlgorithm: ${req.algorithm.uppercase()}",
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                                Button(
                                    enabled = !isBusy,
                                    onClick = { executeCreatePasskey(req) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Create & Save Passkey")
                                }
                            }
                        } else {
                            val req = getParsed
                            if (candidates.isEmpty()) {
                                Text("No matching passkey found for ${req?.rpId.orEmpty()}.")
                            } else {
                                candidates.forEach { candidate ->
                                    Button(
                                        enabled = !isBusy && req != null,
                                        onClick = {
                                            if (req != null) {
                                                executeAssertPasskey(candidate, req)
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(
                                            "${candidate.title.ifBlank { candidate.rpId }} — ${candidate.userName.ifBlank { candidate.username.ifBlank { "Passkey" } }}",
                                        )
                                    }
                                }
                            }
                        }

                        OutlinedButton(
                            enabled = !isBusy,
                            onClick = { cancelByUser() },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Cancel")
                        }
                    }
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean(STATE_UNLOCKED_BY_THIS_ACTIVITY, unlockedByThisActivity)
        super.onSaveInstanceState(outState)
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
            passwordInput = ""
            if (!isFinishing) {
                cancelByUser()
            }
            lockIfOwnedOrHarvested(forceLock = false)
        }
        super.onStop()
    }

    override fun onDestroy() {
        AndroidKeystoreStore.detachForegroundActivity(this)
        if (!isChangingConfigurations) {
            passwordInput = ""
            lockIfOwnedOrHarvested(forceLock = false)
        }
        super.onDestroy()
    }

    private fun lockIfOwnedOrHarvested(forceLock: Boolean) {
        if ((forceLock || unlockedByThisActivity) && ::vault.isInitialized) {
            runCatching { vault.lock() }
            unlockedByThisActivity = false
        }
    }

    private fun authenticateWithBiometrics() {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            try {
                withContext(Dispatchers.IO) {
                    vault.unlockWithBiometricFast("Coyote Passkey")
                }
                unlockedByThisActivity = true
                unlockedForAction = true
                when (activeAction) {
                    ACTION_UNLOCK -> completeUnlockAction()
                    ACTION_GET -> loadCandidates()
                }
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@PasskeyAuthActivity)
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
                unlockedForAction = true
                when (activeAction) {
                    ACTION_UNLOCK -> completeUnlockAction()
                    ACTION_GET -> loadCandidates()
                }
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@PasskeyAuthActivity)
                lockIfOwnedOrHarvested(forceLock = true)
                requiresMasterPassword = true
                biometricAvailable = false
                errorMessage =
                    "Rapid secret reads tripped Velocity Guard. Enter your Master Password."
            } catch (_: Throwable) {
                // Keep `biometricAvailable` unchanged so Distress PIN execution never leaks state.
                lockIfOwnedOrHarvested(forceLock = true)
                errorMessage = "Authentication failed. Verify your credentials."
            } finally {
                isBusy = false
            }
        }
    }

    private fun completeUnlockAction() {
        val origin = verifiedOrigin ?: run {
            finishGetSecurityError("Caller origin is missing.")
            return
        }
        val beginReq = unlockBeginRequest ?: run {
            finishGetError("Credential unlock request is missing.")
            return
        }
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            val entriesResult = withContext(Dispatchers.IO) {
                runCatching {
                    CoyoteCredentialProviderService.buildPublicKeyCredentialEntries(
                        context = this@PasskeyAuthActivity,
                        origin = origin,
                        options = beginReq.beginGetCredentialOptions,
                        vault = vault,
                    )
                }
            }
            isBusy = false
            entriesResult.onSuccess { (entries, matchedItemIds) ->
                if (unlockedByThisActivity) {
                    if (entries.isNotEmpty() && matchedItemIds.isNotEmpty()) {
                        PasskeyUnlockHandoffLease.arm(vault, origin, matchedItemIds)
                        unlockedByThisActivity = false
                    } else {
                        lockIfOwnedOrHarvested(forceLock = true)
                    }
                }
                val out = Intent()
                PendingIntentHandler.setBeginGetCredentialResponse(
                    out,
                    BeginGetCredentialResponse(credentialEntries = entries),
                )
                setResult(Activity.RESULT_OK, out)
                finish()
            }.onFailure { err ->
                lockIfOwnedOrHarvested(forceLock = false)
                finishGetError(err.message ?: "Unable to enumerate matching passkeys.")
            }
        }
    }

    private fun loadCandidates() {
        val origin = verifiedOrigin ?: return
        val req = getParsed ?: return
        lifecycleScope.launch {
            isBusy = true
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    vault.passkeyCandidatesForRp(
                        origin,
                        req.rpId.ifBlank { null },
                        req.allowCredentialIds,
                    )
                }
            }
            isBusy = false
            result.onSuccess { list ->
                candidates = list
                val directId = requestedItemId
                if (directId != null) {
                    requestedItemId = null
                    val matched = list.firstOrNull { it.itemId == directId }
                    if (matched != null) {
                        executeAssertPasskey(matched, req)
                    }
                }
            }.onFailure { err ->
                errorMessage = err.message ?: "Unable to load matching passkeys."
            }
        }
    }

    private fun executeCreatePasskey(req: ParsedCreateRequest) {
        val origin = verifiedOrigin ?: return
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    vault.createPasskeyCredential(
                        requestOrigin = origin,
                        rpId = req.rpId,
                        rpName = req.rpName,
                        userHandleB64url = req.userHandleB64Url,
                        userName = req.userName,
                        userDisplayName = req.userDisplayName,
                        challengeB64url = req.challengeB64Url,
                        algorithm = req.algorithm,
                        excludeCredentialIds = req.excludeCredentialIds,
                    )
                }
            }
            isBusy = false
            res.onSuccess { created ->
                val regJson = JSONObject().apply {
                    put("id", created.credentialIdB64url)
                    put("rawId", created.credentialIdB64url)
                    put("type", "public-key")
                    put("authenticatorAttachment", "platform")
                    put(
                        "response",
                        JSONObject().apply {
                            put("clientDataJSON", created.clientDataJsonB64url)
                            put("attestationObject", created.attestationObjectB64url)
                            put("authenticatorData", created.authenticatorDataB64url)
                            put("publicKey", created.publicKeyCoseB64url)
                            put("publicKeyAlgorithm", if (created.algorithm == "eddsa") -8 else -7)
                        },
                    )
                    put("clientExtensionResults", JSONObject())
                }.toString()
                val out = Intent()
                PendingIntentHandler.setCreateCredentialResponse(
                    out,
                    CreatePublicKeyCredentialResponse(registrationResponseJson = regJson),
                )
                setResult(Activity.RESULT_OK, out)
                finish()
            }.onFailure { err ->
                when (err) {
                    is MobileVaultException.HarvestLocked -> {
                        SensitiveClipboard.clearNow(this@PasskeyAuthActivity)
                        lockIfOwnedOrHarvested(forceLock = true)
                        clearPendingStepUp()
                        unlockedForAction = false
                        requiresMasterPassword = true
                        biometricAvailable = false
                        errorMessage = err.message ?: "Velocity Guard locked this vault."
                    }
                    is MobileVaultException.StepUpRequired -> {
                        val matchId = resolveStepUpCreateCandidateId(origin, req)
                        if (matchId != null) {
                            pendingStepUpCreate = req
                            pendingStepUpAssert = null
                            pendingStepUpItemId = matchId
                            errorMessage =
                                "Step-Up verification is required to replace this protected passkey."
                            if (biometricAvailable && !requiresMasterPassword) {
                                authorizeStepUpWithBiometrics(matchId)
                            }
                        } else {
                            errorMessage =
                                "Step-Up verification is required to replace a protected passkey. Authorize it in Coyote Vault."
                        }
                    }
                    else -> {
                        errorMessage = err.message ?: "Passkey creation failed."
                    }
                }
            }
        }
    }

    private suspend fun resolveStepUpCreateCandidateId(
        origin: String,
        req: ParsedCreateRequest,
    ): String? = withContext(Dispatchers.IO) {
        runCatching {
            vault.findPasskeyItemIdForUserHandle(
                requestOrigin = origin,
                rpId = req.rpId,
                userHandleB64url = req.userHandleB64Url,
            )
        }.getOrNull()
    }

    private fun clearPendingStepUp() {
        pendingStepUpItemId = null
        pendingStepUpAssert = null
        pendingStepUpCreate = null
    }

    private fun authorizeStepUpWithBiometrics(itemId: String) {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            var shouldRetry = false
            try {
                withContext(Dispatchers.IO) {
                    vault.authorizeItemStepUpWithBiometric(itemId)
                }
                shouldRetry = true
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@PasskeyAuthActivity)
                lockIfOwnedOrHarvested(forceLock = true)
                clearPendingStepUp()
                unlockedForAction = false
                requiresMasterPassword = true
                biometricAvailable = false
                errorMessage =
                    "Rapid secret reads tripped Velocity Guard. Enter your Master Password."
            } catch (_: Throwable) {
                errorMessage = "Biometric verification canceled. Enter your Master Password to continue."
            } finally {
                isBusy = false
            }
            if (shouldRetry) {
                retryPendingStepUpOperation()
            }
        }
    }

    private fun authorizeStepUpWithPassword(itemId: String, submittedPassword: String) {
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            var shouldRetry = false
            try {
                withContext(Dispatchers.IO) {
                    vault.authorizeItemStepUpWithPassword(itemId, submittedPassword)
                }
                shouldRetry = true
            } catch (_: MobileVaultException.HarvestLocked) {
                SensitiveClipboard.clearNow(this@PasskeyAuthActivity)
                lockIfOwnedOrHarvested(forceLock = true)
                clearPendingStepUp()
                unlockedForAction = false
                requiresMasterPassword = true
                biometricAvailable = false
                errorMessage =
                    "Rapid secret reads tripped Velocity Guard. Enter your Master Password."
            } catch (_: Throwable) {
                errorMessage = "Step-Up verification failed. Verify your Master Password."
            } finally {
                isBusy = false
            }
            if (shouldRetry) {
                retryPendingStepUpOperation()
            }
        }
    }

    private fun retryPendingStepUpOperation() {
        val assertReq = pendingStepUpAssert
        val createReq = pendingStepUpCreate
        clearPendingStepUp()
        if (assertReq != null) {
            executeAssertPasskey(assertReq.first, assertReq.second)
        } else if (createReq != null) {
            executeCreatePasskey(createReq)
        }
    }

    private fun executeAssertPasskey(
        candidate: MobilePasskeyCandidate,
        req: ParsedGetRequest,
    ) {
        val origin = verifiedOrigin ?: return
        val effectiveRp = req.rpId.ifBlank { candidate.rpId }
        lifecycleScope.launch {
            isBusy = true
            errorMessage = null
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    vault.assertPasskeyCredential(
                        candidate.itemId,
                        origin,
                        effectiveRp,
                        req.challengeB64Url,
                    )
                }
            }
            isBusy = false
            res.onSuccess { assertion ->
                val authJson = JSONObject().apply {
                    put("id", assertion.credentialIdB64url)
                    put("rawId", assertion.credentialIdB64url)
                    put("type", "public-key")
                    put("authenticatorAttachment", "platform")
                    put(
                        "response",
                        JSONObject().apply {
                            put("clientDataJSON", assertion.clientDataJsonB64url)
                            put("authenticatorData", assertion.authenticatorDataB64url)
                            put("signature", assertion.signatureB64url)
                            put("userHandle", assertion.userHandleB64url)
                        },
                    )
                    put("clientExtensionResults", JSONObject())
                }.toString()
                val out = Intent()
                PendingIntentHandler.setGetCredentialResponse(
                    out,
                    GetCredentialResponse(PublicKeyCredential(authenticationResponseJson = authJson)),
                )
                setResult(Activity.RESULT_OK, out)
                finish()
            }.onFailure { err ->
                when (err) {
                    is MobileVaultException.HarvestLocked -> {
                        SensitiveClipboard.clearNow(this@PasskeyAuthActivity)
                        lockIfOwnedOrHarvested(forceLock = true)
                        clearPendingStepUp()
                        unlockedForAction = false
                        requiresMasterPassword = true
                        biometricAvailable = false
                        errorMessage = err.message ?: "Velocity Guard locked this vault."
                    }
                    is MobileVaultException.StepUpRequired -> {
                        pendingStepUpAssert = candidate to req
                        pendingStepUpCreate = null
                        pendingStepUpItemId = candidate.itemId
                        errorMessage =
                            "Step-Up verification is required for this protected passkey."
                        if (biometricAvailable && !requiresMasterPassword) {
                            authorizeStepUpWithBiometrics(candidate.itemId)
                        }
                    }
                    else -> {
                        errorMessage = err.message ?: "Passkey assertion failed."
                    }
                }
            }
        }
    }

    private fun cancelByUser() {
        lockIfOwnedOrHarvested(forceLock = false)
        val out = Intent()
        if (activeAction == ACTION_CREATE) {
            PendingIntentHandler.setCreateCredentialException(
                out,
                CreateCredentialCancellationException("Passkey creation cancelled."),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                out,
                GetCredentialCancellationException("Passkey sign-in cancelled."),
            )
        }
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    private fun finishCreateError(message: String) {
        val out = Intent()
        PendingIntentHandler.setCreateCredentialException(
            out,
            CreateCredentialUnknownException(message),
        )
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    private fun finishCreateSecurityError(message: String) {
        val out = Intent()
        PendingIntentHandler.setCreateCredentialException(
            out,
            CreatePublicKeyCredentialDomException(SecurityError(), message),
        )
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    private fun finishGetError(message: String) {
        val out = Intent()
        PendingIntentHandler.setGetCredentialException(
            out,
            GetCredentialUnknownException(message),
        )
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    private fun finishGetSecurityError(message: String) {
        val out = Intent()
        PendingIntentHandler.setGetCredentialException(
            out,
            GetPublicKeyCredentialDomException(SecurityError(), message),
        )
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    private fun finishErrorForAction(action: String?, message: String) {
        if (action == ACTION_CREATE) {
            finishCreateError(message)
        } else {
            finishGetError(message)
        }
    }

    private fun parseCreateRequest(rawJson: String, origin: String): ParsedCreateRequest? =
        runCatching {
            val parsed = JSONObject(rawJson)
            val rp = parsed.optJSONObject("rp")
            val user = parsed.optJSONObject("user")
            val fallbackHost = runCatching { android.net.Uri.parse(origin).host.orEmpty() }.getOrDefault("")
            val rpId = rp?.optString("id").orEmpty().ifBlank { fallbackHost }
            val rpName = rp?.optString("name").orEmpty().ifBlank { rpId }
            val userId = user?.optString("id").orEmpty()
            val userName = user?.optString("name").orEmpty()
            val userDisplay = user?.optString("displayName").orEmpty().ifBlank { userName }
            val challenge = parsed.optString("challenge")
            if (rpId.isBlank() || userId.isBlank() || challenge.isBlank()) return null
            val alg = selectAlgorithm(parsed.optJSONArray("pubKeyCredParams")) ?: return null
            val excludeIds =
                CoyoteCredentialProviderService.extractExcludeCredentialIdsFromRequestJson(rawJson)
                    ?: return null
            ParsedCreateRequest(
                rpId = rpId,
                rpName = rpName,
                userHandleB64Url = userId,
                userName = userName,
                userDisplayName = userDisplay,
                challengeB64Url = challenge,
                algorithm = alg,
                excludeCredentialIds = excludeIds,
            )
        }.getOrNull()

    private fun parseGetRequest(
        rawJson: String,
        fallbackRpId: String,
        origin: String,
    ): ParsedGetRequest? = runCatching {
        val parsed = JSONObject(rawJson)
        val fallbackHost = runCatching { android.net.Uri.parse(origin).host.orEmpty() }.getOrDefault("")
        val rpId = parsed.optString("rpId")
            .ifBlank { fallbackRpId }
            .ifBlank { fallbackHost }
        val challenge = parsed.optString("challenge")
        if (challenge.isBlank()) return null
        val allowIds =
            CoyoteCredentialProviderService.extractAllowCredentialIdsFromRequestJson(rawJson)
                ?: return null
        ParsedGetRequest(
            rpId = rpId,
            challengeB64Url = challenge,
            allowCredentialIds = allowIds,
        )
    }.getOrNull()

    private fun selectAlgorithm(params: JSONArray?): String? {
        if (params == null || params.length() == 0) return "es256"
        var hasEs256 = false
        var hasEdDsa = false
        for (i in 0 until params.length()) {
            val item = params.optJSONObject(i) ?: continue
            if (item.optString("type") == "public-key") {
                when (item.optInt("alg", 0)) {
                    -7 -> hasEs256 = true
                    -8 -> hasEdDsa = true
                }
            }
        }
        return when {
            hasEs256 -> "es256"
            hasEdDsa -> "eddsa"
            else -> null
        }
    }

    companion object {
        const val EXTRA_ACTION = "coyote_passkey_action"
        const val EXTRA_ORIGIN = "coyote_passkey_origin"
        const val EXTRA_RP_ID = "coyote_passkey_rp_id"
        const val EXTRA_ITEM_ID = "coyote_passkey_item_id"
        const val EXTRA_OPTION_ID = "coyote_passkey_option_id"
        const val EXTRA_OPTION_REQUEST_SHA256 = "coyote_passkey_option_req_sha256"
        const val EXTRA_OPTION_INDEX = "coyote_passkey_option_index"
        const val ACTION_CREATE = "create"
        const val ACTION_GET = "get"
        const val ACTION_UNLOCK = "unlock"
        private const val STATE_UNLOCKED_BY_THIS_ACTIVITY = "coyote_passkey_unlocked_by_this"

        internal fun <T> selectMatchingOption(
            options: List<T>,
            requestJsonOf: (T) -> String,
            requestedJsonSha256: String?,
            requestedPkOptionIndex: Int,
            fallbackRpId: String,
            unfilteredOptionById: T? = null,
            rpIdOf: (T) -> String? = {
                CoyoteCredentialProviderService.extractRpIdFromRequestJson(requestJsonOf(it))
            },
        ): T? {
            if (options.isEmpty()) return null
            if (!requestedJsonSha256.isNullOrBlank()) {
                options.firstOrNull {
                    CoyoteCredentialProviderService.sha256HexUtf8(requestJsonOf(it)) == requestedJsonSha256
                }?.let { return it }
            }
            if (requestedPkOptionIndex in options.indices) {
                return options[requestedPkOptionIndex]
            }
            if (fallbackRpId.isNotBlank()) {
                options.firstOrNull {
                    rpIdOf(it)?.equals(fallbackRpId, ignoreCase = true) == true
                }?.let { return it }
            }
            if (unfilteredOptionById != null && options.any { it === unfilteredOptionById || it == unfilteredOptionById }) {
                return unfilteredOptionById
            }
            val hadExplicitHints =
                !requestedJsonSha256.isNullOrBlank() ||
                    requestedPkOptionIndex >= 0 ||
                    fallbackRpId.isNotBlank() ||
                    unfilteredOptionById != null
            return if (options.size == 1 || !hadExplicitHints) options.firstOrNull() else null
        }
    }
}

/**
 * Origin- and item-scoped bounded 30-second handoff lease transferring session-lock ownership from
 * `ACTION_UNLOCK` (`AuthenticationAction`) strictly to the matching `ACTION_GET`
 * (`PublicKeyCredentialEntry`) for the exact same verified web origin and enumerated item set.
 *
 * Revoked and locked immediately if:
 * - Any other origin, `ACTION_CREATE`, `MainActivity`, `CoyoteAutofillService`, or
 *   `AutofillAuthActivity` runs before `ACTION_GET` claims it, or
 * - 30 seconds elapse (e.g., user dismissed the Credential Manager sheet without selecting an entry).
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal object PasskeyUnlockHandoffLease {
    private const val HANDOFF_TIMEOUT_MS = 30_000L
    private val mainHandler = Handler(Looper.getMainLooper())
    private val lockObj = Any()
    private var ownedByHandoff: Boolean = false
    private var leasedVault: CoyoteMobileVault? = null
    private var leasedOrigin: String? = null
    private var leasedItemIds: Set<String> = emptySet()
    private var pendingAutoLock: Runnable? = null

    fun isActive(): Boolean = synchronized(lockObj) { ownedByHandoff }

    fun arm(vault: CoyoteMobileVault, origin: String, itemIds: Set<String>) {
        synchronized(lockObj) {
            pendingAutoLock?.let { mainHandler.removeCallbacks(it) }
            ownedByHandoff = true
            leasedVault = vault
            leasedOrigin = origin
            leasedItemIds = itemIds.toSet()
            val task = Runnable { revokeAndLock() }
            pendingAutoLock = task
            mainHandler.postDelayed(task, HANDOFF_TIMEOUT_MS)
        }
    }

    fun revokeAndLock() {
        val toLock: CoyoteMobileVault? = synchronized(lockObj) {
            pendingAutoLock?.let { mainHandler.removeCallbacks(it) }
            pendingAutoLock = null
            val wasOwned = ownedByHandoff
            val v = leasedVault
            ownedByHandoff = false
            leasedVault = null
            leasedOrigin = null
            leasedItemIds = emptySet()
            if (wasOwned) v else null
        }
        if (toLock != null) {
            runCatching { toLock.lock() }
        }
    }

    fun claimForGet(origin: String, itemId: String?): Boolean {
        var mismatchedVault: CoyoteMobileVault? = null
        val claimed = synchronized(lockObj) {
            if (!ownedByHandoff) return@synchronized false
            pendingAutoLock?.let { mainHandler.removeCallbacks(it) }
            pendingAutoLock = null
            val matchesOrigin = leasedOrigin == origin
            val matchesItem = itemId != null && itemId in leasedItemIds
            val v = leasedVault
            ownedByHandoff = false
            leasedVault = null
            leasedOrigin = null
            leasedItemIds = emptySet()
            if (matchesOrigin && matchesItem) {
                true
            } else {
                mismatchedVault = v
                false
            }
        }
        if (mismatchedVault != null) {
            runCatching { mismatchedVault?.lock() }
        }
        return claimed
    }
}
