// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Thin Jetpack Compose entry activity, `CoyotePasswordField` IME-hardened secret input, SAF
// document-picker lifecycle guard, 3-flow pre-vault onboarding (`New Vault`, `Pair Folder`,
// `Emergency Recovery`), post-vault `Unlock` screen, and `CYQ1` Recovery Kit QR renderers.

package com.coyotevault.android.ui

import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.ManagedActivityResultLauncher
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.coyotevault.android.autofill.PasskeyUnlockHandoffLease
import com.coyotevault.android.security.AndroidKeystoreStore
import com.coyotevault.android.security.SensitiveClipboard
import com.coyotevault.android.sync.SafBlindPoolTransport
import uniffi.coyote_mobile.MobileRecoveryKitView
import uniffi.coyote_mobile.MobileVaultCreated

class MainActivity : FragmentActivity() {
    private val viewModel: CoyoteMobileViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        super.onCreate(savedInstanceState)
        AndroidKeystoreStore.attachForegroundActivity(this)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    val uiState by viewModel.state.collectAsState()
                    when {
                        uiState.createdKit != null -> RecoveryKitScreen(
                            created = uiState.createdKit!!,
                            onDone = viewModel::acknowledgeRecoveryKit,
                        )
                        uiState.status.unlocked -> UnlockedWorkspaceScreen(
                            uiState = uiState,
                            viewModel = viewModel,
                        )
                        else -> OnboardingAndUnlockScreen(
                            uiState = uiState,
                            viewModel = viewModel,
                        )
                    }

                    uiState.viewedRecoveryKit?.let { viewed ->
                        RecoveryKitViewDialog(
                            kit = viewed,
                            onDismiss = viewModel::dismissViewedRecoveryKit,
                        )
                    }
                }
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            PasskeyUnlockHandoffLease.revokeAndLock()
        }
        if (!viewModel.isExternalDocumentPickerActive()) {
            viewModel.refresh()
        }
        window.decorView.post {
            viewModel.clearExternalDocumentPickerGuard()
        }
    }

    override fun onStop() {
        AndroidKeystoreStore.detachForegroundActivity(this)
        if (!isChangingConfigurations && !viewModel.isExternalDocumentPickerActive()) {
            viewModel.lockNow()
        }
        super.onStop()
    }

    override fun onDestroy() {
        AndroidKeystoreStore.detachForegroundActivity(this)
        super.onDestroy()
    }
}

/**
 * Shared password/PIN input enforcing `KeyboardType.Password` + `autoCorrectEnabled = false`
 * (suppressing IME personalized dictionary learning) alongside an explicit Show/Hide toggle.
 */
@Composable
internal fun CoyotePasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    var revealed by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        enabled = enabled,
        singleLine = true,
        visualTransformation = if (revealed) {
            VisualTransformation.None
        } else {
            PasswordVisualTransformation()
        },
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Password,
            autoCorrectEnabled = false,
        ),
        trailingIcon = {
            TextButton(onClick = { revealed = !revealed }) {
                Text(if (revealed) "Hide" else "Show")
            }
        },
        modifier = modifier,
    )
}

/**
 * Wraps an `ActivityResultContract` launcher so opening an internal SAF/document picker suppresses
 * `MainActivity.onStop()` auto-lock until the picker returns or cancels.
 */
@Composable
internal fun <I, O> rememberVaultSafeLauncher(
    viewModel: CoyoteMobileViewModel,
    contract: ActivityResultContract<I, O>,
    onResult: (O) -> Unit,
): (I) -> Unit {
    val launcher: ManagedActivityResultLauncher<I, O> = rememberLauncherForActivityResult(
        contract = contract,
    ) { output ->
        viewModel.endExternalDocumentPicker()
        onResult(output)
    }
    return remember(viewModel, launcher) {
        { input: I ->
            viewModel.beginExternalDocumentPicker()
            try {
                launcher.launch(input)
            } catch (err: Throwable) {
                viewModel.endExternalDocumentPicker()
                throw err
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun OnboardingAndUnlockScreen(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    // Pre-vault tabs: 0 = New Vault, 1 = Pair Folder, 2 = Emergency Recovery
    var preVaultTab by remember { mutableIntStateOf(0) }
    var showUnlockRecoveryOptions by remember { mutableStateOf(false) }
    var showUnlockEmergencyDialog by remember { mutableStateOf(false) }
    var showLockedCoyoteDropDialog by remember { mutableStateOf(false) }
    var confirmShreddedReset by remember { mutableStateOf(false) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && !viewModel.isExternalDocumentPickerActive()) {
                showLockedCoyoteDropDialog = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    var masterPassword by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var deviceLabel by remember { mutableStateOf("Android Device") }
    var cyq1Code by remember { mutableStateOf("") }
    var enrollBiometric by remember { mutableStateOf(true) }

    var createFolderUri by remember { mutableStateOf<Uri?>(null) }
    var pairFolderUri by remember { mutableStateOf<Uri?>(null) }
    var recoveryFolderUri by remember { mutableStateOf<Uri?>(null) }

    val launchCreateFolderPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { uri ->
        if (uri != null) {
            createFolderUri = uri
        }
    }
    val launchPairFolderPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { uri ->
        if (uri != null) {
            pairFolderUri = uri
        }
    }
    val launchRecoveryFolderPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { uri ->
        if (uri != null) {
            recoveryFolderUri = uri
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text(
            text = "Coyote Vault",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = Color(0xFFFFD54F),
        )
        Text(
            text = "Zero-knowledge, post-quantum vault backed by Android Keystore hardware-sealed 512-bit device keys.",
            style = MaterialTheme.typography.bodyMedium,
        )

        uiState.bannerMessage?.let { msg ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = msg,
                    color = Color(0xFFFFD54F),
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }
        if (uiState.status.lockedByHarvestGuard) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Velocity Guard cold-locked this vault after rapid secret reads. Enter your Master Password to resume.",
                    color = Color(0xFFFFB74D),
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }
        uiState.errorMessage?.let { err ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        if (uiState.status.vaultExists) {
            if (uiState.profiles.size > 1) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    uiState.profiles.forEach { entry ->
                        FilterChip(
                            selected = entry.isActive,
                            onClick = {
                                if (!entry.isActive) {
                                    masterPassword = ""
                                    viewModel.switchProfile(entry.profileId)
                                }
                            },
                            label = { Text(entry.displayName) },
                        )
                    }
                }
            }
            CoyotePasswordField(
                value = masterPassword,
                onValueChange = { masterPassword = it },
                label = "Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = {
                    val pw = masterPassword
                    masterPassword = ""
                    viewModel.unlockWithPassword(pw)
                },
                enabled = !uiState.isBusy && masterPassword.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(if (uiState.isBusy) "Unlocking..." else "Unlock with Master Password")
            }
            if (uiState.status.biometricEnrolled && !uiState.status.lockedByHarvestGuard) {
                OutlinedButton(
                    onClick = viewModel::unlockWithBiometric,
                    enabled = !uiState.isBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Unlock with Biometrics")
                }
            }

            TextButton(
                onClick = { showUnlockRecoveryOptions = !showUnlockRecoveryOptions },
            ) {
                Text(
                    if (showUnlockRecoveryOptions) {
                        "Hide Recovery Options"
                    } else {
                        "Recovery Options"
                    }
                )
            }

            if (showUnlockRecoveryOptions) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "Recover via Trusted Contacts (ADR-036) or clear a post-Distress unopenable local cache without touching your synced Data Folder.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        OutlinedButton(
                            onClick = { showUnlockEmergencyDialog = true },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Trusted Contact Emergency Recovery...")
                        }
                        OutlinedButton(
                            onClick = { confirmShreddedReset = true },
                            enabled = !uiState.isBusy,
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Reset Shredded Local Cache")
                        }
                    }
                }
            }
        } else {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = preVaultTab == 0,
                    onClick = { preVaultTab = 0 },
                    label = { Text("New Vault") },
                )
                FilterChip(
                    selected = preVaultTab == 1,
                    onClick = { preVaultTab = 1 },
                    label = { Text("Pair Folder") },
                )
                FilterChip(
                    selected = preVaultTab == 2,
                    onClick = { preVaultTab = 2 },
                    label = { Text("Emergency Recovery") },
                )
            }

            when (preVaultTab) {
                0 -> {
                    OutlinedTextField(
                        value = deviceLabel,
                        onValueChange = { deviceLabel = it },
                        label = { Text("Device Label") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    CoyotePasswordField(
                        value = masterPassword,
                        onValueChange = { masterPassword = it },
                        label = "Choose Master Password",
                        modifier = Modifier.fillMaxWidth(),
                    )
                    CoyotePasswordField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it },
                        label = "Confirm Master Password",
                        modifier = Modifier.fillMaxWidth(),
                    )

                    val createFolderDisplay = createFolderUri?.let {
                        SafBlindPoolTransport.formatTreeUriLabel(it)
                    } ?: uiState.syncFolderLabel

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        OutlinedButton(
                            onClick = { launchCreateFolderPicker(null) },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(
                                createFolderDisplay?.let { "Synced Folder: $it" }
                                    ?: "Optional: Select Synced Data Folder..."
                            )
                        }
                        if (createFolderUri != null || uiState.hasSyncFolder) {
                            TextButton(
                                onClick = {
                                    createFolderUri = null
                                    viewModel.clearSavedSyncFolder()
                                }
                            ) {
                                Text("Clear")
                            }
                        }
                    }

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Switch(
                            checked = enrollBiometric,
                            onCheckedChange = { enrollBiometric = it },
                        )
                        Text(
                            text = "Enable Biometric AutoFill (< 20 MB split-secret slot)",
                            modifier = Modifier.padding(start = 10.dp),
                        )
                    }
                    Button(
                        onClick = {
                            val pw = masterPassword
                            val folder = createFolderUri
                            masterPassword = ""
                            confirmPassword = ""
                            viewModel.createVault(pw, deviceLabel, enrollBiometric, folder)
                        },
                        enabled = !uiState.isBusy &&
                            masterPassword.isNotEmpty() &&
                            masterPassword == confirmPassword,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (uiState.isBusy) {
                                "Sealing Device Key..."
                            } else {
                                "Create Encrypted Vault"
                            }
                        )
                    }
                }
                1 -> {
                    OutlinedButton(
                        onClick = { launchPairFolderPicker(null) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            pairFolderUri?.let {
                                "Data Folder: ${SafBlindPoolTransport.formatTreeUriLabel(it)}"
                            } ?: "Select Synced Vault Data Folder..."
                        )
                    }
                    OutlinedTextField(
                        value = cyq1Code,
                        onValueChange = { cyq1Code = it },
                        label = { Text("CYQ1 Recovery Kit Code") },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Ascii,
                            autoCorrectEnabled = false,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    CoyotePasswordField(
                        value = masterPassword,
                        onValueChange = { masterPassword = it },
                        label = "Current Master Password",
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Switch(
                            checked = enrollBiometric,
                            onCheckedChange = { enrollBiometric = it },
                        )
                        Text(
                            text = "Enable Biometric AutoFill",
                            modifier = Modifier.padding(start = 10.dp),
                        )
                    }
                    Button(
                        onClick = {
                            val uri = pairFolderUri ?: return@Button
                            val pw = masterPassword
                            val code = cyq1Code
                            masterPassword = ""
                            viewModel.connectVaultFolder(uri, code, pw, enrollBiometric)
                        },
                        enabled = !uiState.isBusy &&
                            pairFolderUri != null &&
                            cyq1Code.isNotBlank() &&
                            masterPassword.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (uiState.isBusy) "Pairing & Syncing..." else "Connect Synced Vault")
                    }
                }
                else -> {
                    EmergencyRecoveryWizardSection(
                        uiState = uiState,
                        viewModel = viewModel,
                        pickedFolderUri = recoveryFolderUri,
                        onPickFolder = { launchRecoveryFolderPicker(null) },
                    )
                }
            }
        }

        OutlinedButton(
            onClick = { showLockedCoyoteDropDialog = true },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Open Coyote Drop (CYDP1-)…")
        }
    }

    if (showLockedCoyoteDropDialog) {
        CoyoteDropOpenDialog(
            uiState = uiState,
            viewModel = viewModel,
            onDismiss = { showLockedCoyoteDropDialog = false },
        )
    }

    if (showUnlockEmergencyDialog) {
        AlertDialog(
            onDismissRequest = { showUnlockEmergencyDialog = false },
            title = { Text("Emergency Recovery") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    EmergencyRecoveryWizardSection(
                        uiState = uiState,
                        viewModel = viewModel,
                        pickedFolderUri = recoveryFolderUri,
                        onPickFolder = { launchRecoveryFolderPicker(null) },
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { showUnlockEmergencyDialog = false }) {
                    Text("Close")
                }
            },
        )
    }

    if (confirmShreddedReset) {
        AlertDialog(
            onDismissRequest = { confirmShreddedReset = false },
            title = { Text("Reset Shredded Local Cache?") },
            text = {
                Text(
                    "This removes the active local .vault cache ONLY when pre-auth header inspection proves its unlock headers were Distress-shredded or its local device key was destroyed. Intact vaults refuse unauthenticated reset."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmShreddedReset = false
                        viewModel.resetShreddedVault()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Text("Reset Shredded Cache")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmShreddedReset = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@Composable
internal fun EmergencyRecoveryWizardSection(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    pickedFolderUri: Uri?,
    onPickFolder: () -> Unit,
) {
    val context = LocalContext.current
    var requesterNote by remember { mutableStateOf("") }
    var locatorToken by remember { mutableStateOf("") }
    var shareReplyToken by remember { mutableStateOf("") }
    var newMasterPassword by remember { mutableStateOf("") }
    var confirmNewPassword by remember { mutableStateOf("") }
    var cutoverDeviceLabel by remember { mutableStateOf("Android Device") }
    var enrollBiometric by remember { mutableStateOf(true) }

    val ceremony = uiState.ceremonyStatus

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
            text = "Trusted Contact Emergency Recovery (ADR-036)",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
        )
        Text(
            text = "Recover your synced vault via M-of-N Trusted Contacts without knowing your previous Master Password or CYQ1 kit.",
            style = MaterialTheme.typography.bodySmall,
        )

        if (ceremony != null && ceremony.active) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Step 1 — Share Request & Verify 4-Word Safety Phrase", fontWeight = FontWeight.SemiBold)
                    ceremony.sasPhrase?.let { sas ->
                        Text(
                            text = "4-Word Safety Phrase: $sas",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFFFFD54F),
                        )
                    }
                    ceremony.requestToken?.let { req ->
                        OutlinedButton(
                            onClick = {
                                SensitiveClipboard.copyPublicText(context, "CYER1 Request", req)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Copy CYER1 Request Token")
                        }
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = if (ceremony.locatorApplied) {
                            "Step 2 — Select Data Folder & Apply CYEL1 Locator ✓"
                        } else {
                            "Step 2 — Select Data Folder & Apply CYEL1 Locator"
                        },
                        fontWeight = FontWeight.SemiBold,
                    )
                    val folderName = pickedFolderUri?.let {
                        SafBlindPoolTransport.formatTreeUriLabel(it)
                    } ?: uiState.syncFolderLabel
                    OutlinedButton(
                        onClick = onPickFolder,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (folderName != null) {
                                "Data Folder: $folderName (Change)"
                            } else {
                                "Select Synced Vault Data Folder..."
                            }
                        )
                    }
                    OutlinedTextField(
                        value = locatorToken,
                        onValueChange = { locatorToken = it },
                        label = {
                            Text(
                                if (ceremony.locatorApplied) {
                                    "Re-apply or update CYEL1-... Locator Token"
                                } else {
                                    "Paste CYEL1-... Locator Token"
                                }
                            )
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            val tok = locatorToken
                            locatorToken = ""
                            viewModel.applyTrustedContactLocator(pickedFolderUri, tok)
                        },
                        enabled = !uiState.isBusy &&
                            (pickedFolderUri != null || uiState.hasSyncFolder) &&
                            locatorToken.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (ceremony.locatorApplied) {
                                "Re-Locate Emergency Capsule"
                            } else {
                                "Locate Emergency Capsule"
                            }
                        )
                    }
                }
            }

            if (ceremony.locatorApplied) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "Step 3 — Send CYEC1 Tickets & Collect CYRS1 Replies (${ceremony.collectedGuardianIndices.size}/${ceremony.threshold})",
                            fontWeight = FontWeight.SemiBold,
                        )
                        uiState.ceremonyChallenges.forEach { ch ->
                            Row(
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "Contact #${ch.guardianIndex} (${ch.recipientFingerprint.take(8)})" +
                                        if (ch.replyReceived) " ✓" else "",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                TextButton(
                                    onClick = {
                                        SensitiveClipboard.copyPublicText(
                                            context,
                                            "CYEC1 Challenge #${ch.guardianIndex}",
                                            ch.challengeToken,
                                        )
                                    }
                                ) {
                                    Text("Copy CYEC1")
                                }
                            }
                        }
                        OutlinedTextField(
                            value = shareReplyToken,
                            onValueChange = { shareReplyToken = it },
                            label = { Text("Paste CYRS1-... Share Reply") },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedButton(
                            onClick = {
                                val tok = shareReplyToken
                                shareReplyToken = ""
                                viewModel.collectTrustedContactShare(tok)
                            },
                            enabled = !uiState.isBusy && shareReplyToken.isNotBlank(),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Collect Share Reply")
                        }
                    }
                }
            }

            if (ceremony.readyToComplete) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("Step 4 — Choose New Master Password & Cut Over", fontWeight = FontWeight.SemiBold)
                        val folderName = pickedFolderUri?.let {
                            SafBlindPoolTransport.formatTreeUriLabel(it)
                        } ?: uiState.syncFolderLabel
                        OutlinedButton(
                            onClick = onPickFolder,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                if (folderName != null) {
                                    "Data Folder: $folderName (Change)"
                                } else {
                                    "Select Synced Vault Data Folder..."
                                }
                            )
                        }
                        OutlinedTextField(
                            value = cutoverDeviceLabel,
                            onValueChange = { cutoverDeviceLabel = it },
                            label = { Text("Device Label") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        CoyotePasswordField(
                            value = newMasterPassword,
                            onValueChange = { newMasterPassword = it },
                            label = "New Master Password",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        CoyotePasswordField(
                            value = confirmNewPassword,
                            onValueChange = { confirmNewPassword = it },
                            label = "Confirm New Master Password",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Switch(
                                checked = enrollBiometric,
                                onCheckedChange = { enrollBiometric = it },
                            )
                            Text(
                                text = "Enable Biometric AutoFill",
                                modifier = Modifier.padding(start = 10.dp),
                            )
                        }
                        Button(
                            onClick = {
                                val pw = newMasterPassword
                                newMasterPassword = ""
                                confirmNewPassword = ""
                                viewModel.completeTrustedContactRecovery(
                                    treeUri = pickedFolderUri,
                                    newMasterPassword = pw,
                                    deviceLabel = cutoverDeviceLabel,
                                    enrollBiometric = enrollBiometric,
                                )
                            },
                            enabled = !uiState.isBusy &&
                                (pickedFolderUri != null || uiState.hasSyncFolder) &&
                                newMasterPassword.isNotEmpty() &&
                                newMasterPassword == confirmNewPassword,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Complete Vault Cutover")
                        }
                    }
                }
            }

            OutlinedButton(
                onClick = viewModel::cancelTrustedContactRecovery,
                enabled = !uiState.isBusy,
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = MaterialTheme.colorScheme.error,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Cancel Recovery Ceremony")
            }
        } else {
            OutlinedTextField(
                value = requesterNote,
                onValueChange = { if (it.length <= 80) requesterNote = it },
                label = { Text("Optional context note for contacts (<= 80 chars)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = {
                    val note = requesterNote
                    requesterNote = ""
                    viewModel.beginTrustedContactRecovery(note)
                },
                enabled = !uiState.isBusy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Start Emergency Recovery Ceremony")
            }
        }
    }
}

@Composable
internal fun Cyq1QrCanvas(
    qrSize: UInt,
    qrModules: List<Boolean>,
    modifier: Modifier = Modifier,
) {
    Canvas(
        modifier = modifier
            .size(220.dp)
            .background(Color.White)
            .padding(12.dp)
    ) {
        val n = qrSize.toInt()
        if (n > 0 && qrModules.size >= n * n) {
            val cell = size.minDimension / n.toFloat()
            for (r in 0 until n) {
                for (c in 0 until n) {
                    if (qrModules[r * n + c]) {
                        drawRect(
                            color = Color.Black,
                            topLeft = Offset(c * cell, r * cell),
                            size = Size(cell + 0.5f, cell + 0.5f),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun RecoveryKitScreen(
    created: MobileVaultCreated,
    onDone: () -> Unit,
) {
    val context = LocalContext.current
    var confirmed by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(22.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            text = "Save Your CYQ1 Recovery Kit",
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = "Store this immutable 37-byte recovery kit offline. It contains zero password-derived bytes and pairs new devices alongside your Master Password.",
            style = MaterialTheme.typography.bodySmall,
        )
        Cyq1QrCanvas(
            qrSize = created.recoveryQrSize,
            qrModules = created.recoveryQrModules,
        )
        Text(
            text = created.recoveryGroupedCode,
            fontFamily = FontFamily.Monospace,
        )
        Text(
            text = "Fingerprint: ${created.publicKeyFingerprint}",
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace,
        )
        OutlinedButton(
            onClick = {
                SensitiveClipboard.copySecret(
                    context,
                    "CYQ1 Recovery Code",
                    created.recoveryGroupedCode,
                )
            }
        ) {
            Text("Copy Recovery Code (clears in 30s)")
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = confirmed, onCheckedChange = { confirmed = it })
            Text("I stored my CYQ1 kit offline", modifier = Modifier.padding(start = 10.dp))
        }
        Button(onClick = onDone, enabled = confirmed, modifier = Modifier.fillMaxWidth()) {
            Text("Continue to Vault")
        }
    }
}

@Composable
internal fun RecoveryKitViewDialog(
    kit: MobileRecoveryKitView,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("CYQ1 Recovery Kit") },
        text = {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                Cyq1QrCanvas(
                    qrSize = kit.recoveryQrSize,
                    qrModules = kit.recoveryQrModules,
                )
                Text(kit.recoveryGroupedCode, fontFamily = FontFamily.Monospace)
                Text(
                    text = "Channel: ${kit.blindChannelId.take(16)}…",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                )
                OutlinedButton(
                    onClick = {
                        SensitiveClipboard.copySecret(
                            context,
                            "CYQ1 Recovery Code",
                            kit.recoveryGroupedCode,
                        )
                    }
                ) {
                    Text("Copy CYQ1 Code (clears in 30s)")
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Done")
            }
        },
    )
}
