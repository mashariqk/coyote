// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Thin Jetpack Compose UI shell for Coyote Vault on Android. Applies `FLAG_SECURE` against
// screenshots/Recents thumbnails, locks `CoyoteMobileVault` in `onStop()`, and delegates all vault
// logic to Rust (`crates/vault-uniffi`).

package security.coyote.vault.ui

import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.fragment.app.FragmentActivity
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import security.coyote.vault.security.AndroidKeystoreStore
import security.coyote.vault.security.SensitiveClipboard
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
            }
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

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) {
            viewModel.lockNow()
        }
    }

    override fun onDestroy() {
        AndroidKeystoreStore.detachForegroundActivity(this)
        super.onDestroy()
    }
}

@Composable
private fun OnboardingAndUnlockScreen(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    var tab by remember(uiState.status.vaultExists) {
        mutableIntStateOf(if (uiState.status.vaultExists) 0 else 1)
    }
    var masterPassword by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var deviceLabel by remember { mutableStateOf("Android Device") }
    var cyq1Code by remember { mutableStateOf("") }
    var enrollBiometric by remember { mutableStateOf(true) }
    var pickedTreeUri by remember { mutableStateOf<Uri?>(null) }

    val folderPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { uri -> pickedTreeUri = uri }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text("Coyote Vault", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text(
            "Zero-knowledge, local-first vault backed by Android Keystore hardware device keys.",
            style = MaterialTheme.typography.bodyMedium,
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (uiState.status.vaultExists) {
                OutlinedButton(onClick = { tab = 0 }) { Text("Unlock") }
            }
            OutlinedButton(onClick = { tab = 1 }) { Text("New Vault") }
            OutlinedButton(onClick = { tab = 2 }) { Text("Pair Folder") }
        }

        if (uiState.status.lockedByHarvestGuard) {
            Text(
                "Velocity Guard cold-locked this vault after rapid secret reads. Enter your Master Password to resume.",
                color = Color(0xFFFFB74D),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        uiState.errorMessage?.let { err ->
            Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }

        when (tab) {
            0 -> {
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    label = { Text("Master Password") },
                    visualTransformation = PasswordVisualTransformation(),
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
            }
            1 -> {
                OutlinedTextField(
                    value = deviceLabel,
                    onValueChange = { deviceLabel = it },
                    label = { Text("Device Label") },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    label = { Text("Choose Master Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = { confirmPassword = it },
                    label = { Text("Confirm Master Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = enrollBiometric, onCheckedChange = { enrollBiometric = it })
                    Text("Enable Biometric AutoFill", modifier = Modifier.padding(start = 10.dp))
                }
                Button(
                    onClick = {
                        val pw = masterPassword
                        masterPassword = ""
                        confirmPassword = ""
                        viewModel.createVault(pw, deviceLabel, enrollBiometric)
                    },
                    enabled = !uiState.isBusy && masterPassword.isNotEmpty() && masterPassword == confirmPassword,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Create Encrypted Vault")
                }
            }
            else -> {
                OutlinedButton(
                    onClick = { folderPicker.launch(null) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(pickedTreeUri?.lastPathSegment ?: "Select Synced Vault Data Folder...")
                }
                OutlinedTextField(
                    value = cyq1Code,
                    onValueChange = { cyq1Code = it },
                    label = { Text("CYQ1 Recovery Kit Code") },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    label = { Text("Current Master Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val uri = pickedTreeUri ?: return@Button
                        val pw = masterPassword
                        masterPassword = ""
                        viewModel.connectVaultFolder(uri, cyq1Code, pw, enrollBiometric)
                    },
                    enabled = !uiState.isBusy && pickedTreeUri != null && cyq1Code.isNotBlank() && masterPassword.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Connect Synced Vault")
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
        Text("Save Your CYQ1 Recovery Kit", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text(
            "Store this recovery kit offline. It contains zero password-derived bytes and pairs new devices alongside your Master Password.",
            style = MaterialTheme.typography.bodySmall,
        )
        Canvas(
            modifier = Modifier
                .size(220.dp)
                .background(Color.White)
                .padding(12.dp)
        ) {
            val n = created.recoveryQrSize.toInt()
            if (n > 0 && created.recoveryQrModules.size >= n * n) {
                val cell = size.minDimension / n.toFloat()
                for (r in 0 until n) {
                    for (c in 0 until n) {
                        if (created.recoveryQrModules[r * n + c]) {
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
        Text(created.recoveryGroupedCode, fontFamily = FontFamily.Monospace)
        OutlinedButton(
            onClick = {
                SensitiveClipboard.copySecret(context, "CYQ1 Recovery Code", created.recoveryGroupedCode)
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun UnlockedWorkspaceScreen(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    val context = LocalContext.current
    var navTab by remember { mutableIntStateOf(0) }
    var showNewEditor by remember { mutableStateOf(false) }

    val syncFolderLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri != null) {
            viewModel.saveSyncFolderAndSync(uri)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        if (navTab == 0) {
                            if (uiState.showTrash) "Trash" else "Vault (${uiState.status.activeItemCount})"
                        } else {
                            "Security & Trusted Contacts"
                        }
                    )
                },
                actions = {
                    if (navTab == 0) {
                        TextButton(onClick = { showNewEditor = true }) { Text("+ New") }
                        TextButton(onClick = viewModel::toggleTrash) {
                            Text(if (uiState.showTrash) "Active" else "Trash")
                        }
                    }
                    TextButton(onClick = viewModel::lockNow) { Text("Lock") }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = navTab == 0,
                    onClick = { navTab = 0 },
                    icon = {},
                    label = { Text("Vault") },
                )
                NavigationBarItem(
                    selected = navTab == 1,
                    onClick = { navTab = 1 },
                    icon = {},
                    label = { Text("Security & Sync") },
                )
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp),
        ) {
            uiState.bannerMessage?.let { msg ->
                Text(msg, color = Color(0xFFFFD54F), style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(6.dp))
            }
            uiState.errorMessage?.let { err ->
                Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(6.dp))
            }

            if (navTab == 0) {
                OutlinedTextField(
                    value = uiState.searchQuery,
                    onValueChange = viewModel::setSearchQuery,
                    label = { Text("Search titles, usernames, domains") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(uiState.items, key = { it.itemId }) { item ->
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { viewModel.openItemDetail(item.itemId) }
                        ) {
                            Column(modifier = Modifier.padding(14.dp)) {
                                Text(item.title, fontWeight = FontWeight.SemiBold)
                                if (item.subtitle.isNotEmpty()) {
                                    Text(item.subtitle, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                }
            } else {
                TrustedContactsAndSyncSection(
                    uiState = uiState,
                    viewModel = viewModel,
                    onPickSyncFolder = { syncFolderLauncher.launch(null) },
                )
            }
        }
    }

    uiState.selectedDetail?.let { detail ->
        AlertDialog(
            onDismissRequest = viewModel::dismissDetail,
            title = { Text(detail.title) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Username: ${detail.username}")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                SensitiveClipboard.copyPublicText(context, "Username", detail.username)
                            }
                        ) { Text("Copy User") }
                        Button(onClick = { viewModel.copyPassword(detail.itemId) }) {
                            Text("Copy Password")
                        }
                    }
                    if (detail.hasTotp) {
                        val totp = uiState.liveTotp
                        if (totp != null) {
                            Text(
                                "2FA (${totp.secondsRemaining}s): ${totp.code}",
                                fontFamily = FontFamily.Monospace,
                            )
                        } else {
                            Text("2FA: ••• •••", fontFamily = FontFamily.Monospace)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (totp == null) {
                                OutlinedButton(onClick = { viewModel.revealTotp(detail.itemId) }) {
                                    Text("Reveal 2FA")
                                }
                            }
                            OutlinedButton(onClick = { viewModel.copyTotp(detail.itemId) }) {
                                Text("Copy 2FA")
                            }
                        }
                    }
                    detail.url?.let { Text("URL: $it", style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(onClick = viewModel::dismissDetail) { Text("Close") }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.setTrashed(detail.itemId, !uiState.showTrash) }) {
                    Text(if (uiState.showTrash) "Restore" else "Move to Trash")
                }
            }
        )
    }

    if (showNewEditor) {
        NewLoginDialog(
            viewModel = viewModel,
            onDismiss = { showNewEditor = false },
        )
    }
}

@Composable
private fun NewLoginDialog(
    viewModel: CoyoteMobileViewModel,
    onDismiss: () -> Unit,
) {
    var title by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("https://") }
    var totp by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("New Login") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = title, onValueChange = { title = it }, label = { Text("Title") })
                OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("Username") })
                OutlinedTextField(value = password, onValueChange = { password = it }, label = { Text("Password") })
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { password = viewModel.generatePassword() }) { Text("Random") }
                    OutlinedButton(onClick = { password = viewModel.generatePassphrase() }) { Text("Passphrase") }
                }
                OutlinedTextField(value = url, onValueChange = { url = it }, label = { Text("URL or android://") })
                OutlinedTextField(value = totp, onValueChange = { totp = it }, label = { Text("2FA Secret (optional)") })
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    viewModel.saveLogin(
                        itemId = null,
                        title = title,
                        username = username,
                        password = password,
                        url = url,
                        totpUri = totp,
                        notes = null,
                        favorite = false,
                        tagsCsv = "",
                    )
                    onDismiss()
                },
                enabled = title.isNotBlank(),
            ) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun TrustedContactsAndSyncSection(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    onPickSyncFolder: () -> Unit,
) {
    val context = LocalContext.current
    var stepUpPassword by remember { mutableStateOf("") }
    var distressPin by remember { mutableStateOf("") }
    var inviteToken by remember { mutableStateOf("") }
    var requestToken by remember { mutableStateOf("") }
    var challengeToken by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("512 KiB Blind-Pool Cloud Sync", fontWeight = FontWeight.SemiBold)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onPickSyncFolder) { Text("Select SAF Folder") }
            if (uiState.hasSyncFolder) {
                Button(onClick = viewModel::syncNow) { Text("Sync Now") }
            }
        }

        Text("Trusted Contact Emergency Recovery", fontWeight = FontWeight.SemiBold)
        OutlinedButton(onClick = viewModel::copyContactCard) {
            Text("Copy My .coyote-contact Public Card")
        }
        OutlinedTextField(
            value = inviteToken,
            onValueChange = { inviteToken = it },
            label = { Text("Paste CYGI1-... Contact Invite") },
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                viewModel.acceptGuardianInvite(inviteToken)
                inviteToken = ""
            },
            enabled = inviteToken.isNotBlank(),
        ) { Text("Accept Trusted Contact Pass") }

        if (uiState.guardianPasses.isNotEmpty()) {
            OutlinedTextField(
                value = stepUpPassword,
                onValueChange = { stepUpPassword = it },
                label = { Text("Your Master Password (Required to Approve)") },
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = requestToken,
                onValueChange = {
                    requestToken = it
                    viewModel.inspectRequest(it)
                },
                label = { Text("Step 1: Paste CYER1-... Request Token") },
                modifier = Modifier.fillMaxWidth(),
            )
            uiState.inspectedRequest?.let { info ->
                Text("4-Word Safety Phrase: ${info.sasPhrase}", fontFamily = FontFamily.Monospace)
            }
            OutlinedTextField(
                value = challengeToken,
                onValueChange = { challengeToken = it },
                label = { Text("Step 2: Paste CYEC1-... Challenge Ticket") },
                modifier = Modifier.fillMaxWidth(),
            )
            uiState.guardianPasses.forEach { pass ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("${pass.ownerDisplayName} (Contact #${pass.guardianIndex}, ${pass.cooldownHours}h timer)")
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = {
                                    viewModel.startOrExportLocator(pass.passId, requestToken, stepUpPassword)
                                },
                                enabled = requestToken.isNotBlank() && stepUpPassword.isNotEmpty(),
                            ) { Text("Step 1: CYEL1") }
                            OutlinedButton(
                                onClick = {
                                    viewModel.approveShareChallenge(pass.passId, challengeToken, stepUpPassword)
                                },
                                enabled = challengeToken.isNotBlank() && stepUpPassword.isNotEmpty(),
                            ) { Text("Step 2: CYRS1") }
                        }
                    }
                }
            }
            uiState.exportedReplyToken?.let { reply ->
                Button(onClick = { SensitiveClipboard.copyPublicText(context, "Recovery Reply", reply) }) {
                    Text("Copy Reply Token (${reply.take(10)}...)")
                }
            }
        }

        Text("Emergency Distress PIN", fontWeight = FontWeight.SemiBold)
        OutlinedTextField(
            value = stepUpPassword,
            onValueChange = { stepUpPassword = it },
            label = { Text("Current Master Password") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = distressPin,
            onValueChange = { distressPin = it },
            label = { Text("New Emergency Distress PIN") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                val pw = stepUpPassword
                val pin = distressPin
                stepUpPassword = ""
                distressPin = ""
                viewModel.setDistressPin(pw, pin)
            },
            enabled = stepUpPassword.isNotEmpty() && distressPin.length >= 8,
        ) {
            Text("Enroll Distress PIN")
        }
        Spacer(Modifier.height(24.dp))
    }
}
