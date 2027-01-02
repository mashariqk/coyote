// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Unlocked 4-tab Jetpack Compose workspace (`Vault`, `Generator`, `Lookout`, `Security & Sync`)
// plus unified Detail and Editor dialogs covering all 6 `MobileItemType` categories, custom
// fields, encrypted attachments, folders, live 1s rolling TOTP, and coercion/recovery controls.

package com.coyotevault.android.ui

import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import uniffi.coyote_mobile.MobileAliasKind
import uniffi.coyote_mobile.MobileApiCredentialDetails
import uniffi.coyote_mobile.MobileCardDetails
import uniffi.coyote_mobile.MobileCoyoteDropCreated
import uniffi.coyote_mobile.MobileCoyoteDropOpened
import uniffi.coyote_mobile.MobileCoyoteDropTtl
import uniffi.coyote_mobile.MobileCustomField
import uniffi.coyote_mobile.MobileFidoCxfExport
import uniffi.coyote_mobile.MobileFileSummary
import uniffi.coyote_mobile.MobileGuardianInput
import uniffi.coyote_mobile.MobileIdentityDetails
import uniffi.coyote_mobile.MobileItemDetail
import uniffi.coyote_mobile.MobileItemInput
import uniffi.coyote_mobile.MobileItemType
import uniffi.coyote_mobile.MobileSecretField
import uniffi.coyote_mobile.MobileSshKeyAlgorithm
import uniffi.coyote_mobile.MobileSshKeyDetails
import uniffi.coyote_mobile.MobileStepUpAuth
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun UnlockedWorkspaceScreen(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    var navTab by remember { mutableIntStateOf(0) }
    var editorTarget by remember { mutableStateOf<MobileItemDetail?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var confirmEmptyTrash by remember { mutableStateOf(false) }

    val launchSyncFolderPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { uri ->
        if (uri != null) {
            viewModel.saveSyncFolderAndSync(uri)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    val title = when (navTab) {
                        0 -> if (uiState.showTrash) {
                            "Trash"
                        } else {
                            "Vault (${uiState.status.activeItemCount})"
                        }
                        1 -> "Generator"
                        2 -> "Lookout"
                        else -> "Security & Sync"
                    }
                    Text(title)
                },
                actions = {
                    if (navTab == 0) {
                        if (!uiState.showTrash) {
                            TextButton(
                                onClick = {
                                    editorTarget = null
                                    showEditor = true
                                }
                            ) {
                                Text("+ New")
                            }
                        } else if (uiState.items.isNotEmpty()) {
                            TextButton(onClick = { confirmEmptyTrash = true }) {
                                Text("Empty", color = MaterialTheme.colorScheme.error)
                            }
                        }
                        TextButton(onClick = viewModel::toggleTrash) {
                            Text(if (uiState.showTrash) "Active" else "Trash")
                        }
                    }
                    TextButton(onClick = viewModel::lockNow) {
                        Text("Lock")
                    }
                },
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
                    label = { Text("Generator") },
                )
                NavigationBarItem(
                    selected = navTab == 2,
                    onClick = { navTab = 2 },
                    icon = {},
                    label = { Text("Lookout") },
                )
                NavigationBarItem(
                    selected = navTab == 3,
                    onClick = { navTab = 3 },
                    icon = {},
                    label = { Text("Security & Sync") },
                )
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp),
        ) {
            if (uiState.status.pendingHarvestIncidents > 0u && navTab != 3) {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { navTab = 3 },
                ) {
                    Text(
                        text = "Velocity Guard blocked ${uiState.status.pendingHarvestIncidents} rapid-access burst(s). Tap to review in Security & Sync.",
                        color = Color(0xFFFFB74D),
                        fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp),
                    )
                }
                Spacer(Modifier.height(6.dp))
            }
            uiState.bannerMessage?.let { msg ->
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = msg,
                        color = Color(0xFFFFD54F),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = viewModel::clearBanner) {
                        Text("Dismiss")
                    }
                }
            }
            uiState.errorMessage?.let { err ->
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
                Spacer(Modifier.height(6.dp))
            }

            when (navTab) {
                0 -> VaultTabContent(
                    uiState = uiState,
                    viewModel = viewModel,
                )
                1 -> GeneratorTabContent(
                    uiState = uiState,
                    viewModel = viewModel,
                )
                2 -> LookoutTabContent(
                    uiState = uiState,
                    viewModel = viewModel,
                )
                else -> SecurityAndSyncTabContent(
                    uiState = uiState,
                    viewModel = viewModel,
                    onPickSyncFolder = { launchSyncFolderPicker(null) },
                )
            }
        }
    }

    uiState.selectedDetail?.let { detail ->
        UnifiedItemDetailDialog(
            detail = detail,
            attachments = uiState.itemAttachments,
            liveTotp = uiState.liveTotp,
            personalFolders = uiState.personalFolders,
            sharedFolders = uiState.sharedFolders,
            biometricAvailable = uiState.status.biometricEnrolled && !uiState.status.lockedByHarvestGuard,
            isBusy = uiState.isBusy,
            unlocked = uiState.status.unlocked,
            errorMessage = uiState.errorMessage,
            viewModel = viewModel,
            onEdit = {
                editorTarget = detail
                showEditor = true
            },
        )
    }

    if (showEditor) {
        UnifiedItemEditorDialog(
            existing = editorTarget,
            uiState = uiState,
            viewModel = viewModel,
            onDismiss = {
                showEditor = false
                editorTarget = null
            },
        )
    }

    if (confirmEmptyTrash) {
        AlertDialog(
            onDismissRequest = { confirmEmptyTrash = false },
            title = { Text("Empty Trash Permanently?") },
            text = {
                Text(
                    "All trashed items and encrypted attachments will be replaced with scrubbed tombstones and purged from local storage."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmEmptyTrash = false
                        viewModel.emptyTrashNow()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Text("Empty Trash")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmEmptyTrash = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@Composable
private fun VaultTabContent(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    Column(modifier = Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = uiState.searchQuery,
            onValueChange = viewModel::setSearchQuery,
            label = { Text("Search titles, usernames, URLs, tags") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(8.dp))

        Row(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
        ) {
            FilterChip(
                selected = uiState.favoritesOnly,
                onClick = viewModel::toggleFavoritesOnly,
                label = { Text("★ Favorites") },
            )
            FilterChip(
                selected = uiState.selectedCategory == null,
                onClick = { viewModel.setCategoryFilter(null) },
                label = { Text("All Types") },
            )
            MobileItemType.values().forEach { category ->
                FilterChip(
                    selected = uiState.selectedCategory == category,
                    onClick = { viewModel.setCategoryFilter(category) },
                    label = { Text(itemTypeLabel(category)) },
                )
            }
        }

        if (uiState.personalFolders.isNotEmpty() || uiState.sharedFolders.isNotEmpty()) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
            ) {
                FilterChip(
                    selected = uiState.selectedPersonalFolderId == null &&
                        uiState.selectedSharedFolderId == null,
                    onClick = { viewModel.setFolderFilter(null, null) },
                    label = { Text("All Folders") },
                )
                uiState.personalFolders.forEach { pf ->
                    FilterChip(
                        selected = uiState.selectedPersonalFolderId == pf.folderId,
                        onClick = { viewModel.setFolderFilter(pf.folderId, null) },
                        label = { Text("Folder: ${pf.name}") },
                    )
                }
                uiState.sharedFolders.forEach { sf ->
                    FilterChip(
                        selected = uiState.selectedSharedFolderId == sf.folderId,
                        onClick = { viewModel.setFolderFilter(null, sf.folderId) },
                        label = { Text("Shared: ${sf.name}") },
                    )
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        if (uiState.items.isEmpty()) {
            Text(
                text = if (uiState.showTrash) {
                    "Trash is empty."
                } else {
                    "No matching encrypted items."
                },
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(vertical = 20.dp),
            )
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxSize(),
            ) {
                itemsIndexed(
                    items = uiState.items,
                    key = { _, item -> item.itemId },
                ) { index, item ->
                    LaunchedEffect(index, uiState.items.size, uiState.hasMoreItems) {
                        viewModel.loadMoreItemsIfNeeded(index)
                    }
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { viewModel.openItemDetail(item.itemId) }
                    ) {
                        Column(modifier = Modifier.padding(14.dp)) {
                            Row(
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = (if (item.favorite) "★ " else "") + item.title,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f),
                                )
                                Text(
                                    text = itemTypeLabel(item.itemType),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = Color(0xFFFFD54F),
                                )
                            }
                            if (item.subtitle.isNotEmpty()) {
                                Text(
                                    text = item.subtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            val badges = buildList {
                                if (item.hasTotp) add("2FA")
                                if (item.attachmentCount > 0u) add("${item.attachmentCount} file(s)")
                                if (item.folderId != null) add("Shared")
                                if (item.additionalUrls.isNotEmpty()) {
                                    add("+${item.additionalUrls.size} URL(s)")
                                }
                            }
                            if (badges.isNotEmpty()) {
                                Text(
                                    text = badges.joinToString(" • "),
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                        }
                    }
                }
                if (uiState.isLoadingMore) {
                    item(key = "loading_more_footer") {
                        Text(
                            text = "Loading next 200 items…",
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GeneratorTabContent(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    var mode by remember { mutableIntStateOf(0) } // 0 = Password, 1 = Passphrase, 2 = Email Alias

    var lengthFloat by remember { mutableFloatStateOf(28f) }
    var useUpper by remember { mutableStateOf(true) }
    var useLower by remember { mutableStateOf(true) }
    var useDigits by remember { mutableStateOf(true) }
    var useSymbols by remember { mutableStateOf(true) }

    var wordsFloat by remember { mutableFloatStateOf(5f) }
    var separator by remember { mutableStateOf("-") }
    var capitalize by remember { mutableStateOf(true) }
    var includeNumber by remember { mutableStateOf(true) }

    var aliasKind by remember { mutableStateOf(MobileAliasKind.WORD) }
    var aliasNote by remember { mutableStateOf("") }

    LaunchedEffect(Unit) {
        if (uiState.generatedOutput.isEmpty()) {
            viewModel.generateStandalonePassword(28, true, true, true, true)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = mode == 0,
                onClick = {
                    mode = 0
                    viewModel.generateStandalonePassword(
                        lengthFloat.roundToInt(),
                        useLower,
                        useUpper,
                        useDigits,
                        useSymbols,
                    )
                },
                label = { Text("Password") },
            )
            FilterChip(
                selected = mode == 1,
                onClick = {
                    mode = 1
                    viewModel.generateStandalonePassphrase(
                        wordsFloat.roundToInt(),
                        separator,
                        capitalize,
                        includeNumber,
                    )
                },
                label = { Text("EFF Passphrase") },
            )
            FilterChip(
                selected = mode == 2,
                onClick = { mode = 2 },
                label = { Text("Email Alias") },
            )
        }

        if (uiState.generatedOutput.isNotEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = uiState.generatedOutput,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Button(
                        onClick = {
                            viewModel.copyDirectSecret("Generated Secret", uiState.generatedOutput)
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Copy (Sensitive, Clears in 30s)")
                    }
                }
            }
        }

        when (mode) {
            0 -> {
                val len = lengthFloat.roundToInt().coerceIn(12, 64)
                Text("Length: $len characters")
                Slider(
                    value = lengthFloat,
                    onValueChange = { lengthFloat = it },
                    valueRange = 12f..64f,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = useUpper, onCheckedChange = { useUpper = it })
                    Text("Uppercase (A–Z)", modifier = Modifier.padding(start = 10.dp))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = useLower, onCheckedChange = { useLower = it })
                    Text("Lowercase (a–z)", modifier = Modifier.padding(start = 10.dp))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = useDigits, onCheckedChange = { useDigits = it })
                    Text("Digits (2–9)", modifier = Modifier.padding(start = 10.dp))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = useSymbols, onCheckedChange = { useSymbols = it })
                    Text("Symbols", modifier = Modifier.padding(start = 10.dp))
                }
                OutlinedButton(
                    onClick = {
                        viewModel.generateStandalonePassword(
                            len,
                            useLower,
                            useUpper,
                            useDigits,
                            useSymbols,
                        )
                    },
                    enabled = useLower || useUpper || useDigits || useSymbols,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Regenerate Password")
                }
            }
            1 -> {
                val words = wordsFloat.roundToInt().coerceIn(4, 12)
                Text("Words: $words")
                Slider(
                    value = wordsFloat,
                    onValueChange = { wordsFloat = it },
                    valueRange = 4f..12f,
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("-" to "Hyphen (-)", "." to "Dot (.)", "_" to "Underscore (_)", " " to "Space").forEach { (sep, label) ->
                        FilterChip(
                            selected = separator == sep,
                            onClick = { separator = sep },
                            label = { Text(label) },
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = capitalize, onCheckedChange = { capitalize = it })
                    Text("Capitalize Words", modifier = Modifier.padding(start = 10.dp))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = includeNumber, onCheckedChange = { includeNumber = it })
                    Text("Append Digit", modifier = Modifier.padding(start = 10.dp))
                }
                OutlinedButton(
                    onClick = {
                        viewModel.generateStandalonePassphrase(
                            words,
                            separator,
                            capitalize,
                            includeNumber,
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Regenerate Passphrase")
                }
            }
            else -> {
                if (!uiState.status.simpleloginConfigured) {
                    Text(
                        text = "Configure your SimpleLogin BYOK API key in Security & Sync first.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFFB74D),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = aliasKind == MobileAliasKind.WORD,
                        onClick = { aliasKind = MobileAliasKind.WORD },
                        label = { Text("Word Alias") },
                    )
                    FilterChip(
                        selected = aliasKind == MobileAliasKind.UUID,
                        onClick = { aliasKind = MobileAliasKind.UUID },
                        label = { Text("UUID Alias") },
                    )
                }
                OutlinedTextField(
                    value = aliasNote,
                    onValueChange = { aliasNote = it },
                    label = { Text("Optional domain or note") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = { viewModel.generateStandaloneAlias(aliasKind, aliasNote) },
                    enabled = !uiState.isBusy && uiState.status.simpleloginConfigured,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (uiState.isBusy) "Creating Alias..." else "Create SimpleLogin Alias")
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun LookoutTabContent(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    var stepUpPassword by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "Lookout Vault Security Audit",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
        )
        Text(
            text = "Evaluates password entropy, reuse across items, missing 2FA on logins, and expired/expiring payment cards or API tokens locally in Rust after Step-Up authentication.",
            style = MaterialTheme.typography.bodySmall,
        )
        CoyotePasswordField(
            value = stepUpPassword,
            onValueChange = { stepUpPassword = it },
            label = "Master Password (Step-Up Required)",
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                val pw = stepUpPassword
                stepUpPassword = ""
                viewModel.runLookoutAudit(pw)
            },
            enabled = !uiState.isBusy && stepUpPassword.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(if (uiState.isBusy) "Auditing Vault..." else "Run Lookout Audit")
        }

        uiState.lookoutReport?.let { report ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "Vault Health Score: ${report.healthScore}/100",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFFFFD54F),
                    )
                    Text(
                        text = "Weak: ${report.weakPasswords} • Reused: ${report.reusedPasswords} • Missing 2FA: ${report.missingTwoFactor} • Expired/Expiring: ${report.expiringOrExpired}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }

            if (report.findings.isEmpty()) {
                Text("Zero security findings detected across active items.")
            } else {
                report.findings.forEach { finding ->
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { viewModel.openItemDetail(finding.itemId) }
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(finding.title, fontWeight = FontWeight.SemiBold)
                                Text(
                                    text = itemTypeLabel(finding.itemType),
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                            Text(
                                text = finding.issues.joinToString(" • "),
                                style = MaterialTheme.typography.bodySmall,
                                color = Color(0xFFFFB74D),
                            )
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

private class SecurityTabDraft {
    var incidentStepUpPw by mutableStateOf("")
    var newPersonalFolderName by mutableStateOf("")
    var renameTargetFolderId by mutableStateOf<String?>(null)
    var renameFolderInput by mutableStateOf("")
    var newSharedFolderName by mutableStateOf("")
    var sharedInviteInputJson by mutableStateOf("")
    var inviteTargetSharedFolderId by mutableStateOf<String?>(null)
    var inviteMemberLabel by mutableStateOf("")
    var inviteMemberCardJson by mutableStateOf("")
    var revokeSharedStepUpPw by mutableStateOf("")
    var simpleloginApiKey by mutableStateOf("")
    var simpleloginBaseUrl by mutableStateOf("")
    var showOwnerConfigForm by mutableStateOf(false)
    var ownerDisplayName by mutableStateOf("")
    var ownerThreshold by mutableIntStateOf(2)
    var ownerCooldownHours by mutableIntStateOf(48)
    var ownerVerificationQuestion by mutableStateOf("")
    val guardianDraftLabels = mutableStateListOf("Contact 1", "Contact 2")
    val guardianDraftCards = mutableStateListOf("", "")
    var ownerStepUpPw by mutableStateOf("")
    var guardianInviteToken by mutableStateOf("")
    var guardianStepUpPw by mutableStateOf("")
    var requestToken by mutableStateOf("")
    var challengeToken by mutableStateOf("")
    var biometricStepUpPw by mutableStateOf("")
    var biometricLabel by mutableStateOf("Android Biometrics")
    var distressMasterPw by mutableStateOf("")
    var distressNewPin by mutableStateOf("")
    var distressConfirmPin by mutableStateOf("")
    var distressCandidateVerify by mutableStateOf("")
    var kitStepUpPw by mutableStateOf("")
    var confirmKitRotation by mutableStateOf(false)
    var currentMasterForRotate by mutableStateOf("")
    var newMasterForRotate by mutableStateOf("")
    var confirmMasterForRotate by mutableStateOf("")
    var resetMasterPw by mutableStateOf("")
    var resetConfirmedSwitch by mutableStateOf(false)
}

@Composable
private fun SecurityAndSyncTabContent(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    onPickSyncFolder: () -> Unit,
) {
    var nowUnix by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    val draft = remember { SecurityTabDraft() }
    LaunchedEffect(uiState.guardianPasses) {
        while (uiState.guardianPasses.any { it.activeClaimUnlockAtUnix != null }) {
            delay(1_000L)
            nowUnix = System.currentTimeMillis() / 1000L
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        SecurityVelocityGuardCard(uiState = uiState, draft = draft, viewModel = viewModel)
        SecurityVaultProfilesCard(uiState = uiState, viewModel = viewModel)
        SecurityBlindPoolSyncCard(
            uiState = uiState,
            viewModel = viewModel,
            onPickSyncFolder = onPickSyncFolder,
        )
        SecurityCoyoteDropCard(uiState = uiState, viewModel = viewModel)
        SecurityPasskeyPortabilityCard(uiState = uiState, viewModel = viewModel)
        SecurityFoldersCard(uiState = uiState, draft = draft, viewModel = viewModel)
        SecuritySimpleLoginCard(uiState = uiState, draft = draft, viewModel = viewModel)
        SecurityTrustedContactsCard(
            uiState = uiState,
            draft = draft,
            nowUnix = nowUnix,
            viewModel = viewModel,
        )
        SecurityBiometricsCard(uiState = uiState, draft = draft, viewModel = viewModel)
        SecurityDistressPinCard(uiState = uiState, draft = draft, viewModel = viewModel)
        SecurityMasterPasswordAndKitCard(uiState = uiState, draft = draft, viewModel = viewModel)
        SecurityResetLocalVaultCard(uiState = uiState, draft = draft, viewModel = viewModel)
        Spacer(Modifier.height(28.dp))
    }

    SecurityTabDialogs(draft = draft, viewModel = viewModel)
}

@Composable
private fun SecurityVaultProfilesCard(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    var newProfileName by remember { mutableStateOf("") }
    var newProfilePassword by remember { mutableStateOf("") }
    var newProfileEnrollBio by remember { mutableStateOf(false) }
    var pairProfileName by remember { mutableStateOf("") }
    var pairProfileCyq1 by remember { mutableStateOf("") }
    var pairProfilePassword by remember { mutableStateOf("") }
    var pairProfileEnrollBio by remember { mutableStateOf(false) }
    var pairProfileFolderUri by remember { mutableStateOf<android.net.Uri?>(null) }
    val launchPairProfilePicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { uri ->
        if (uri != null) {
            pairProfileFolderUri = uri
        }
    }
    var renameTargetId by remember { mutableStateOf<String?>(null) }
    var renameName by remember { mutableStateOf("") }
    var deleteTargetId by remember { mutableStateOf<String?>(null) }
    var deletePassword by remember { mutableStateOf("") }
    var confirmShredded by remember { mutableStateOf(false) }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Vault Profiles (${uiState.profiles.size}/16)",
                fontWeight = FontWeight.Bold,
            )
            uiState.profiles.forEach { entry ->
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (entry.isActive) "${entry.displayName} (Active)" else entry.displayName,
                                fontWeight = if (entry.isActive) FontWeight.SemiBold else FontWeight.Normal,
                            )
                            if (entry.harvestLocked) {
                                Text(
                                    text = "Cold-locked by Velocity Guard",
                                    color = Color(0xFFFFB74D),
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                        }
                        if (!entry.isActive) {
                            TextButton(onClick = { viewModel.switchProfile(entry.profileId) }) {
                                Text("Switch")
                            }
                        }
                        TextButton(
                            onClick = {
                                renameTargetId = entry.profileId
                                renameName = entry.displayName
                            },
                        ) {
                            Text("Rename")
                        }
                        TextButton(
                            onClick = {
                                deleteTargetId = entry.profileId
                                deletePassword = ""
                                confirmShredded = !entry.vaultExists
                            },
                        ) {
                            Text("Remove", color = MaterialTheme.colorScheme.error)
                        }
                    }
                    if (renameTargetId == entry.profileId) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            OutlinedTextField(
                                value = renameName,
                                onValueChange = { renameName = it },
                                label = { Text("Profile name") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                onClick = {
                                    val n = renameName.trim()
                                    renameTargetId = null
                                    renameName = ""
                                    viewModel.renameProfile(entry.profileId, n)
                                },
                                enabled = renameName.isNotBlank(),
                            ) {
                                Text("Save")
                            }
                            TextButton(onClick = { renameTargetId = null }) {
                                Text("Cancel")
                            }
                        }
                    }
                    if (deleteTargetId == entry.profileId) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (entry.vaultExists && !confirmShredded) {
                                CoyotePasswordField(
                                    value = deletePassword,
                                    onValueChange = { deletePassword = it },
                                    label = "Master Password for ${entry.displayName}",
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Switch(
                                    checked = confirmShredded,
                                    onCheckedChange = { confirmShredded = it },
                                )
                                Text(
                                    text = "Confirm shredded/missing cache removal",
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        val pw = deletePassword
                                        val confirm = confirmShredded
                                        deleteTargetId = null
                                        deletePassword = ""
                                        viewModel.deleteLocalProfile(
                                            profileId = entry.profileId,
                                            masterPassword = if (confirm) null else pw,
                                            confirmShreddedRemoval = confirm,
                                        )
                                    },
                                    enabled = confirmShredded || deletePassword.isNotEmpty(),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = MaterialTheme.colorScheme.error,
                                    ),
                                ) {
                                    Text("Delete Local Profile")
                                }
                                TextButton(onClick = { deleteTargetId = null }) {
                                    Text("Cancel")
                                }
                            }
                        }
                    }
                }
            }
            if (uiState.profiles.size < 16) {
                HorizontalDivider()
                OutlinedTextField(
                    value = newProfileName,
                    onValueChange = { newProfileName = it },
                    label = { Text("New profile name (e.g. Work)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                CoyotePasswordField(
                    value = newProfilePassword,
                    onValueChange = { newProfilePassword = it },
                    label = "New profile Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Switch(
                        checked = newProfileEnrollBio,
                        onCheckedChange = { newProfileEnrollBio = it },
                    )
                    Text("Enable Biometrics", style = MaterialTheme.typography.labelSmall)
                }
                Button(
                    onClick = {
                        val n = newProfileName.trim()
                        val pw = newProfilePassword
                        val bio = newProfileEnrollBio
                        newProfileName = ""
                        newProfilePassword = ""
                        newProfileEnrollBio = false
                        viewModel.createVaultProfile(
                            displayName = n,
                            masterPassword = pw,
                            enrollBiometric = bio,
                        )
                    },
                    enabled = !uiState.isBusy && newProfileName.isNotBlank() && newProfilePassword.isNotEmpty(),
                ) {
                    Text("Create Profile")
                }
                HorizontalDivider()
                Text(
                    text = "Pair Existing Folder as Profile",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                OutlinedTextField(
                    value = pairProfileName,
                    onValueChange = { pairProfileName = it },
                    label = { Text("Profile name (e.g. Family)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = pairProfileCyq1,
                    onValueChange = { pairProfileCyq1 = it },
                    label = { Text("CYQ1-... Recovery Kit Code") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                CoyotePasswordField(
                    value = pairProfilePassword,
                    onValueChange = { pairProfilePassword = it },
                    label = "Existing vault Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(onClick = { launchPairProfilePicker(null) }) {
                    Text(
                        pairProfileFolderUri?.let { "Folder Selected (Change...)" }
                            ?: "Select Vault Data Folder...",
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Switch(
                        checked = pairProfileEnrollBio,
                        onCheckedChange = { pairProfileEnrollBio = it },
                    )
                    Text("Enable Biometrics", style = MaterialTheme.typography.labelSmall)
                }
                Button(
                    onClick = {
                        val uri = pairProfileFolderUri ?: return@Button
                        val n = pairProfileName.trim()
                        val cyq1 = pairProfileCyq1
                        val pw = pairProfilePassword
                        val bio = pairProfileEnrollBio
                        pairProfileName = ""
                        pairProfileCyq1 = ""
                        pairProfilePassword = ""
                        pairProfileFolderUri = null
                        pairProfileEnrollBio = false
                        viewModel.connectVaultProfile(
                            displayName = n,
                            treeUri = uri,
                            cyq1Code = cyq1,
                            masterPassword = pw,
                            enrollBiometric = bio,
                        )
                    },
                    enabled = !uiState.isBusy &&
                        pairProfileFolderUri != null &&
                        pairProfileName.isNotBlank() &&
                        pairProfileCyq1.isNotBlank() &&
                        pairProfilePassword.isNotEmpty(),
                ) {
                    Text("Pair Profile")
                }
            }
        }
    }
}

@Composable
private fun SecurityVelocityGuardCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    if (uiState.harvestIncidents.isEmpty() && uiState.status.pendingHarvestIncidents == 0u) {
        return
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Velocity Guard Burst Alert (${uiState.harvestIncidents.size})",
                fontWeight = FontWeight.Bold,
                color = Color(0xFFFFB74D),
            )
            uiState.harvestIncidents.forEach { inc ->
                val blockedTitle = inc.blockedTargetTitle ?: inc.blockedTargetId.take(8)
                Text(
                    text = "Blocked #10: $blockedTitle • Exposed in ${inc.windowSeconds}s window: ${inc.exposedItems.size}",
                    style = MaterialTheme.typography.bodySmall,
                )
                inc.exposedItems.forEach { exp ->
                    val statusTag = if (exp.rotatedSinceIncident) "rotated" else "rotate recommended"
                    Text(
                        text = "  - ${exp.title} (${exp.accessKind}, $statusTag)",
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }
            CoyotePasswordField(
                value = draft.incidentStepUpPw,
                onValueChange = { draft.incidentStepUpPw = it },
                label = "Master Password to Acknowledge",
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = {
                    val pw = draft.incidentStepUpPw
                    draft.incidentStepUpPw = ""
                    viewModel.acknowledgeHarvestIncidents(pw)
                },
                enabled = !uiState.isBusy && draft.incidentStepUpPw.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Acknowledge & Clear Alert")
            }
        }
    }
}

@Composable
private fun SecurityBlindPoolSyncCard(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    onPickSyncFolder: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text("512 KiB Blind-Pool Cloud Sync", fontWeight = FontWeight.SemiBold)
            val blindChannelId = uiState.status.blindChannelId
            if (blindChannelId != null) {
                Text(
                    text = "Channel: ${blindChannelId.take(16)}…",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                )
            }
            val folderLabel = uiState.syncFolderLabel
            Text(
                text = if (folderLabel != null) {
                    "SAF Folder: $folderLabel"
                } else {
                    "No Synced SAF Folder configured."
                },
                style = MaterialTheme.typography.bodySmall,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onPickSyncFolder) {
                    Text(if (uiState.hasSyncFolder) "Change SAF Folder" else "Select SAF Folder")
                }
                if (uiState.hasSyncFolder) {
                    Button(
                        onClick = viewModel::syncNow,
                        enabled = !uiState.isBusy,
                    ) {
                        Text("Sync Now")
                    }
                }
            }
        }
    }
}

@Composable
private fun SecurityPasskeyPortabilityCard(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    var encryptExport by remember { mutableStateOf(true) }
    var exportPassphrase by remember { mutableStateOf("") }
    var exportStepUpPassword by remember { mutableStateOf("") }
    var importPassphrase by remember { mutableStateOf("") }
    var pendingExport by remember { mutableStateOf<MobileFidoCxfExport?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            pendingExport?.payload?.fill(0)
            pendingExport = null
        }
    }

    val launchCxfSavePicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { destUri ->
        val staged = pendingExport
        pendingExport = null
        if (destUri != null && staged != null) {
            viewModel.writeFidoCxfExportToUri(staged, destUri)
        } else if (staged != null) {
            staged.payload.fill(0)
        }
    }

    val launchCxfOpenPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocument(),
    ) { sourceUri ->
        val phrase = importPassphrase
        importPassphrase = ""
        if (sourceUri != null) {
            viewModel.importFidoCxfFromUri(sourceUri, phrase.ifEmpty { null })
        }
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("FIDO Passkey Portability (CXF)", fontWeight = FontWeight.SemiBold)
            Row(
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Encrypt export (.coyote-cxf)", style = MaterialTheme.typography.bodyMedium)
                Switch(checked = encryptExport, onCheckedChange = { encryptExport = it })
            }
            if (encryptExport) {
                CoyotePasswordField(
                    value = exportPassphrase,
                    onValueChange = { exportPassphrase = it },
                    label = "Export Passphrase (12+ chars)",
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                Text(
                    text = "Unencrypted .cxf JSON writes passkey private keys in plaintext; delete immediately after migrating.",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFFFB74D),
                )
            }
            if (uiState.status.biometricEnrolled) {
                OutlinedButton(
                    onClick = {
                        val phrase = if (encryptExport) exportPassphrase else null
                        exportPassphrase = ""
                        viewModel.prepareFidoCxfExport(
                            stepUp = MobileStepUpAuth.Biometric,
                            passphrase = phrase,
                        ) { prepared ->
                            pendingExport?.payload?.fill(0)
                            pendingExport = prepared
                            launchCxfSavePicker(prepared.suggestedFilename)
                        }
                    },
                    enabled = !uiState.isBusy && (!encryptExport || exportPassphrase.length >= 12),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Export Passkeys with Biometrics")
                }
            }
            CoyotePasswordField(
                value = exportStepUpPassword,
                onValueChange = { exportStepUpPassword = it },
                label = "Master Password (Step-Up to Export)",
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = {
                    val pw = exportStepUpPassword
                    val phrase = if (encryptExport) exportPassphrase else null
                    exportStepUpPassword = ""
                    exportPassphrase = ""
                    viewModel.prepareFidoCxfExport(
                        stepUp = MobileStepUpAuth.MasterPassword(pw),
                        passphrase = phrase,
                    ) { prepared ->
                        pendingExport?.payload?.fill(0)
                        pendingExport = prepared
                        launchCxfSavePicker(prepared.suggestedFilename)
                    }
                },
                enabled = !uiState.isBusy &&
                    exportStepUpPassword.isNotEmpty() &&
                    (!encryptExport || exportPassphrase.length >= 12),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Verify Master Password & Export Passkeys")
            }

            HorizontalDivider()

            CoyotePasswordField(
                value = importPassphrase,
                onValueChange = { importPassphrase = it },
                label = "Import Passphrase (for .coyote-cxf)",
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
                onClick = { launchCxfOpenPicker(arrayOf("*/*")) },
                enabled = !uiState.isBusy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Import Passkeys (.coyote-cxf / .cxf)...")
            }
        }
    }
}

@Composable
private fun SecurityFoldersCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("Personal Folders", fontWeight = FontWeight.SemiBold)
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = draft.newPersonalFolderName,
                    onValueChange = { draft.newPersonalFolderName = it },
                    label = { Text("New folder name") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Button(
                    onClick = {
                        val name = draft.newPersonalFolderName
                        draft.newPersonalFolderName = ""
                        viewModel.createPersonalFolder(name)
                    },
                    enabled = !uiState.isBusy && draft.newPersonalFolderName.isNotBlank(),
                ) {
                    Text("Add")
                }
            }
            uiState.personalFolders.forEach { pf ->
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(pf.name, modifier = Modifier.weight(1f))
                    TextButton(
                        onClick = {
                            draft.renameTargetFolderId = pf.folderId
                            draft.renameFolderInput = pf.name
                        }
                    ) { Text("Rename") }
                    TextButton(
                        onClick = { viewModel.deletePersonalFolder(pf.folderId) }
                    ) {
                        Text("Delete", color = MaterialTheme.colorScheme.error)
                    }
                }
            }

            HorizontalDivider()
            Text("Post-Quantum Shared Folders", fontWeight = FontWeight.SemiBold)
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = draft.newSharedFolderName,
                    onValueChange = { draft.newSharedFolderName = it },
                    label = { Text("New shared folder") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Button(
                    onClick = {
                        val name = draft.newSharedFolderName
                        draft.newSharedFolderName = ""
                        viewModel.createSharedFolder(name)
                    },
                    enabled = !uiState.isBusy && draft.newSharedFolderName.isNotBlank(),
                ) {
                    Text("Create")
                }
            }
            OutlinedTextField(
                value = draft.sharedInviteInputJson,
                onValueChange = { draft.sharedInviteInputJson = it },
                label = { Text("Paste Shared Folder Invite JSON") },
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
                onClick = {
                    val inv = draft.sharedInviteInputJson
                    draft.sharedInviteInputJson = ""
                    viewModel.acceptSharedFolderInvite(inv)
                },
                enabled = !uiState.isBusy && draft.sharedInviteInputJson.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Accept Shared Folder Invite")
            }

            uiState.sharedFolders.forEach { sf ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = "${sf.name} (epoch ${sf.keyEpoch}, ${sf.memberCount} members" +
                                (if (sf.isOwner) ", owner)" else ")"),
                            fontWeight = FontWeight.Medium,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = { viewModel.loadSharedFolderMembers(sf.folderId) }
                            ) {
                                Text("Members")
                            }
                            if (sf.isOwner) {
                                OutlinedButton(
                                    onClick = { draft.inviteTargetSharedFolderId = sf.folderId }
                                ) {
                                    Text("Invite Member")
                                }
                            }
                        }
                        val roster = uiState.sharedFolderMembers[sf.folderId]
                        if (roster != null) {
                            if (sf.isOwner && roster.any { !it.isOwner }) {
                                CoyotePasswordField(
                                    value = draft.revokeSharedStepUpPw,
                                    onValueChange = { draft.revokeSharedStepUpPw = it },
                                    label = "Master Password to Revoke Member",
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                            roster.forEach { member ->
                                Row(
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = "${member.label} (${member.fingerprint.take(12)}…)" +
                                            if (member.isOwner) " [Owner]" else "",
                                        style = MaterialTheme.typography.bodySmall,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (sf.isOwner && !member.isOwner) {
                                        TextButton(
                                            onClick = {
                                                val pw = draft.revokeSharedStepUpPw
                                                draft.revokeSharedStepUpPw = ""
                                                viewModel.revokeSharedFolderMember(
                                                    masterPassword = pw,
                                                    folderId = sf.folderId,
                                                    memberFingerprint = member.fingerprint,
                                                )
                                            },
                                            enabled = draft.revokeSharedStepUpPw.isNotEmpty(),
                                        ) {
                                            Text("Revoke", color = MaterialTheme.colorScheme.error)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            val exportedInvite = uiState.exportedSharedInviteJson
            if (exportedInvite != null) {
                OutlinedButton(
                    onClick = {
                        viewModel.copyPublicField("Shared Folder Invite JSON", exportedInvite)
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Copy Minted Shared Invite JSON")
                }
            }
        }
    }
}

@Composable
private fun SecuritySimpleLoginCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "SimpleLogin BYOK Email Aliases (" +
                    (if (uiState.status.simpleloginConfigured) "Configured" else "Not Set") + ")",
                fontWeight = FontWeight.SemiBold,
            )
            CoyotePasswordField(
                value = draft.simpleloginApiKey,
                onValueChange = { draft.simpleloginApiKey = it },
                label = "SimpleLogin API Key",
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = draft.simpleloginBaseUrl,
                onValueChange = { draft.simpleloginBaseUrl = it },
                label = { Text("Optional Custom HTTPS Base URL") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        val key = draft.simpleloginApiKey
                        val base = draft.simpleloginBaseUrl
                        draft.simpleloginApiKey = ""
                        viewModel.configureSimplelogin(key, base)
                    },
                    enabled = !uiState.isBusy && draft.simpleloginApiKey.isNotBlank(),
                ) {
                    Text("Save Key")
                }
                if (uiState.status.simpleloginConfigured) {
                    OutlinedButton(
                        onClick = { viewModel.configureSimplelogin(null, null) },
                        enabled = !uiState.isBusy,
                    ) {
                        Text("Clear Key")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SecurityTrustedContactsCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    nowUnix: Long,
    viewModel: CoyoteMobileViewModel,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("Trusted Contact Emergency Recovery", fontWeight = FontWeight.SemiBold)
            OutlinedButton(
                onClick = viewModel::copyContactCard,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Copy My .coyote-contact Public Card")
            }

            val emg = uiState.emergencyStatus
            if (emg != null && emg.active) {
                Text(
                    text = "Active Policy: ${emg.threshold}-of-${emg.totalGuardians} contacts, ${emg.cooldownHours}h waiting timer (epoch ${emg.policyEpoch})",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFFFD54F),
                )
                if (emg.guardianLabels.isNotEmpty()) {
                    Text(
                        text = "Contacts: ${emg.guardianLabels.joinToString(", ")}",
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }

            OutlinedButton(
                onClick = { draft.showOwnerConfigForm = !draft.showOwnerConfigForm },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    if (draft.showOwnerConfigForm) {
                        "Hide Owner Enrollment"
                    } else {
                        "Configure My Trusted Contacts"
                    }
                )
            }

            if (draft.showOwnerConfigForm) {
                SecurityOwnerTrustedContactsForm(
                    uiState = uiState,
                    draft = draft,
                    viewModel = viewModel,
                )
            }

            uiState.issuedInvites.forEach { inv ->
                OutlinedButton(
                    onClick = {
                        viewModel.copyPublicField(
                            "CYGI1 Invite for ${inv.label}",
                            inv.inviteToken,
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Copy CYGI1 Invite for ${inv.label} (#${inv.guardianIndex})")
                }
            }

            HorizontalDivider()
            SecurityGuardianHelperSection(
                uiState = uiState,
                draft = draft,
                nowUnix = nowUnix,
                viewModel = viewModel,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SecurityOwnerTrustedContactsForm(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    OutlinedTextField(
        value = draft.ownerDisplayName,
        onValueChange = { draft.ownerDisplayName = it },
        label = { Text("Your Display Name (shown on Contact Passes)") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.ownerVerificationQuestion,
        onValueChange = { draft.ownerVerificationQuestion = it },
        label = { Text("Optional live-call verification question") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    Text("Waiting Timer:")
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        listOf(0, 24, 48, 72).forEach { hrs ->
            FilterChip(
                selected = draft.ownerCooldownHours == hrs,
                onClick = { draft.ownerCooldownHours = hrs },
                label = { Text("${hrs}h") },
            )
        }
    }
    Text("Quorum Threshold (${draft.ownerThreshold} of ${draft.guardianDraftLabels.size}):")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
            onClick = {
                if (draft.ownerThreshold > 1) draft.ownerThreshold -= 1
            }
        ) { Text("-") }
        OutlinedButton(
            onClick = {
                if (draft.ownerThreshold < draft.guardianDraftLabels.size) {
                    draft.ownerThreshold += 1
                }
            }
        ) { Text("+") }
        if (draft.guardianDraftLabels.size < 8) {
            OutlinedButton(
                onClick = {
                    val next = draft.guardianDraftLabels.size + 1
                    draft.guardianDraftLabels.add("Contact $next")
                    draft.guardianDraftCards.add("")
                }
            ) { Text("+ Add Contact") }
        }
    }

    for (idx in draft.guardianDraftLabels.indices) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Contact #${idx + 1}", fontWeight = FontWeight.Medium)
                    if (draft.guardianDraftLabels.size > 1) {
                        TextButton(
                            onClick = {
                                draft.guardianDraftLabels.removeAt(idx)
                                draft.guardianDraftCards.removeAt(idx)
                                if (draft.ownerThreshold > draft.guardianDraftLabels.size) {
                                    draft.ownerThreshold = draft.guardianDraftLabels.size
                                }
                            }
                        ) {
                            Text("Remove", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
                OutlinedTextField(
                    value = draft.guardianDraftLabels[idx],
                    onValueChange = { draft.guardianDraftLabels[idx] = it },
                    label = { Text("Contact Label") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = draft.guardianDraftCards[idx],
                    onValueChange = { draft.guardianDraftCards[idx] = it },
                    label = { Text("Paste .coyote-contact JSON") },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }

    CoyotePasswordField(
        value = draft.ownerStepUpPw,
        onValueChange = { draft.ownerStepUpPw = it },
        label = "Master Password",
        modifier = Modifier.fillMaxWidth(),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
            onClick = {
                val pw = draft.ownerStepUpPw
                draft.ownerStepUpPw = ""
                val inputs = draft.guardianDraftLabels.indices.map { i ->
                    MobileGuardianInput(
                        label = draft.guardianDraftLabels[i].trim(),
                        contactCardJson = draft.guardianDraftCards[i].trim(),
                    )
                }
                viewModel.configureTrustedContacts(
                    masterPassword = pw,
                    ownerDisplayName = draft.ownerDisplayName,
                    threshold = draft.ownerThreshold.toUByte(),
                    cooldownHours = draft.ownerCooldownHours.toUShort(),
                    verificationQuestion = draft.ownerVerificationQuestion,
                    guardians = inputs,
                )
            },
            enabled = !uiState.isBusy &&
                draft.ownerStepUpPw.isNotEmpty() &&
                draft.ownerDisplayName.isNotBlank() &&
                draft.guardianDraftCards.all { it.isNotBlank() },
        ) {
            Text("Save Policy & Mint Invites")
        }
        if (uiState.status.emergencyRecoveryActive) {
            OutlinedButton(
                onClick = {
                    val pw = draft.ownerStepUpPw
                    draft.ownerStepUpPw = ""
                    viewModel.disableTrustedContacts(pw)
                },
                enabled = !uiState.isBusy && draft.ownerStepUpPw.isNotEmpty(),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = MaterialTheme.colorScheme.error,
                ),
            ) {
                Text("Disable")
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SecurityGuardianHelperSection(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    nowUnix: Long,
    viewModel: CoyoteMobileViewModel,
) {
    Text("Help a Friend Recover (Guardian Passes)", fontWeight = FontWeight.SemiBold)
    OutlinedTextField(
        value = draft.guardianInviteToken,
        onValueChange = { draft.guardianInviteToken = it },
        label = { Text("Paste CYGI1-... Contact Invite") },
        modifier = Modifier.fillMaxWidth(),
    )
    Button(
        onClick = {
            val tok = draft.guardianInviteToken
            draft.guardianInviteToken = ""
            viewModel.acceptGuardianInvite(tok)
        },
        enabled = !uiState.isBusy && draft.guardianInviteToken.isNotBlank(),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text("Accept Trusted Contact Pass")
    }

    if (uiState.guardianPasses.isEmpty()) {
        return
    }
    CoyotePasswordField(
        value = draft.guardianStepUpPw,
        onValueChange = { draft.guardianStepUpPw = it },
        label = "Your Master Password (Required to Approve)",
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.requestToken,
        onValueChange = {
            draft.requestToken = it
            viewModel.inspectRequest(it)
        },
        label = { Text("Step 1: Paste CYER1-... Request Token") },
        modifier = Modifier.fillMaxWidth(),
    )
    val inspected = uiState.inspectedRequest
    if (inspected != null) {
        Text(
            text = "4-Word Safety Phrase: ${inspected.sasPhrase}",
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            color = Color(0xFFFFD54F),
        )
        val note = inspected.requesterNote
        if (note != null) {
            Text("Requester Note: $note", style = MaterialTheme.typography.bodySmall)
        }
    }
    OutlinedTextField(
        value = draft.challengeToken,
        onValueChange = { draft.challengeToken = it },
        label = { Text("Step 2: Paste CYEC1-... Challenge Ticket") },
        modifier = Modifier.fillMaxWidth(),
    )

    uiState.guardianPasses.forEach { pass ->
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = "${pass.ownerDisplayName} (Contact #${pass.guardianIndex}, ${pass.threshold}/${pass.totalGuardians}, ${pass.cooldownHours}h timer)",
                    fontWeight = FontWeight.SemiBold,
                )
                val question = pass.verificationQuestion
                if (question != null) {
                    Text(
                        text = "Live-Call Prompt: $question",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFFD54F),
                    )
                }
                val claimSas = pass.activeClaimSasPhrase
                if (claimSas != null) {
                    Text(
                        text = "Active Claim Safety Phrase: $claimSas",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                val claimNote = pass.activeClaimRequesterNote
                if (claimNote != null) {
                    Text(
                        text = "Claim Note: $claimNote",
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
                val unlockUnix = pass.activeClaimUnlockAtUnix
                if (unlockUnix != null) {
                    val remaining = unlockUnix - nowUnix
                    Text(
                        text = if (remaining > 0L) {
                            "Cooldown Remaining: ${formatRemainingDuration(remaining)}"
                        } else {
                            "Cooldown Satisfied — Ready to Approve"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (remaining > 0L) Color(0xFFFFB74D) else Color(0xFF81C784),
                    )
                }

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            val pw = draft.guardianStepUpPw
                            draft.guardianStepUpPw = ""
                            viewModel.startOrExportLocator(
                                passId = pass.passId,
                                requestToken = draft.requestToken,
                                masterPassword = pw,
                            )
                        },
                        enabled = !uiState.isBusy &&
                            draft.requestToken.isNotBlank() &&
                            draft.guardianStepUpPw.isNotEmpty(),
                    ) {
                        Text("Step 1: CYEL1")
                    }
                    OutlinedButton(
                        onClick = {
                            val pw = draft.guardianStepUpPw
                            draft.guardianStepUpPw = ""
                            viewModel.approveShareChallenge(
                                passId = pass.passId,
                                challengeToken = draft.challengeToken,
                                masterPassword = pw,
                                requestToken = draft.requestToken.ifBlank { null },
                            )
                        },
                        enabled = !uiState.isBusy &&
                            draft.challengeToken.isNotBlank() &&
                            draft.guardianStepUpPw.isNotEmpty(),
                    ) {
                        Text("Step 2: CYRS1")
                    }
                    if (pass.activeClaimUnlockAtUnix != null) {
                        TextButton(
                            onClick = { viewModel.cancelGuardianClaim(pass.passId) }
                        ) {
                            Text("Cancel Claim")
                        }
                    }
                    TextButton(
                        onClick = { viewModel.deleteGuardianPass(pass.passId) }
                    ) {
                        Text("Delete Pass", color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }

    val reply = uiState.exportedReplyToken
    if (reply != null) {
        Button(
            onClick = {
                viewModel.copyPublicField("Recovery Reply Token", reply)
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Copy Reply Token (${reply.take(12)}…)")
        }
    }
}

@Composable
private fun SecurityBiometricsCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Biometric AutoFill (" +
                    (if (uiState.status.biometricEnrolled) "Enabled" else "Disabled") + ")",
                fontWeight = FontWeight.SemiBold,
            )
            CoyotePasswordField(
                value = draft.biometricStepUpPw,
                onValueChange = { draft.biometricStepUpPw = it },
                label = "Current Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            if (!uiState.status.biometricEnrolled) {
                OutlinedTextField(
                    value = draft.biometricLabel,
                    onValueChange = { draft.biometricLabel = it },
                    label = { Text("Biometric Slot Label") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val pw = draft.biometricStepUpPw
                        draft.biometricStepUpPw = ""
                        viewModel.enrollBiometrics(pw, draft.biometricLabel)
                    },
                    enabled = !uiState.isBusy && draft.biometricStepUpPw.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Enable Biometric AutoFill")
                }
            } else {
                OutlinedButton(
                    onClick = {
                        val pw = draft.biometricStepUpPw
                        draft.biometricStepUpPw = ""
                        viewModel.revokeBiometrics(pw)
                    },
                    enabled = !uiState.isBusy && draft.biometricStepUpPw.isNotEmpty(),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Disable Biometric AutoFill")
                }
            }
        }
    }
}

@Composable
private fun SecurityDistressPinCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Emergency Distress PIN (" +
                    (if (uiState.status.distressConfigured) "Configured" else "Not Set") + ")",
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = "Entering your Distress PIN at any Coyote password unlock screen shreds local SQLite unlock headers and destroys local device keys without touching your synced cloud Data Folder.",
                style = MaterialTheme.typography.bodySmall,
            )
            CoyotePasswordField(
                value = draft.distressMasterPw,
                onValueChange = { draft.distressMasterPw = it },
                label = "Current Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            CoyotePasswordField(
                value = draft.distressNewPin,
                onValueChange = { draft.distressNewPin = it },
                label = "New Emergency Distress PIN (>= 8 chars)",
                modifier = Modifier.fillMaxWidth(),
            )
            CoyotePasswordField(
                value = draft.distressConfirmPin,
                onValueChange = { draft.distressConfirmPin = it },
                label = "Confirm Emergency Distress PIN",
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        val pw = draft.distressMasterPw
                        val pin = draft.distressNewPin
                        draft.distressMasterPw = ""
                        draft.distressNewPin = ""
                        draft.distressConfirmPin = ""
                        viewModel.setDistressPin(pw, pin)
                    },
                    enabled = !uiState.isBusy &&
                        draft.distressMasterPw.isNotEmpty() &&
                        draft.distressNewPin.length >= 8 &&
                        draft.distressNewPin == draft.distressConfirmPin,
                ) {
                    Text("Enroll PIN")
                }
                if (uiState.status.distressConfigured) {
                    OutlinedButton(
                        onClick = {
                            val pw = draft.distressMasterPw
                            draft.distressMasterPw = ""
                            viewModel.clearDistressPin(pw)
                        },
                        enabled = !uiState.isBusy && draft.distressMasterPw.isNotEmpty(),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.error,
                        ),
                    ) {
                        Text("Clear PIN")
                    }
                }
            }

            HorizontalDivider()
            Text("Non-Destructive Distress PIN Check", style = MaterialTheme.typography.labelLarge)
            CoyotePasswordField(
                value = draft.distressCandidateVerify,
                onValueChange = { draft.distressCandidateVerify = it },
                label = "Test Candidate Distress PIN",
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
                onClick = {
                    val candidate = draft.distressCandidateVerify
                    draft.distressCandidateVerify = ""
                    viewModel.verifyDistressPin(candidate)
                },
                enabled = !uiState.isBusy && draft.distressCandidateVerify.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Verify Distress PIN (Non-Destructive)")
            }
        }
    }
}

@Composable
private fun SecurityMasterPasswordAndKitCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text("Master Password & CYQ1 Recovery Kit", fontWeight = FontWeight.SemiBold)
            CoyotePasswordField(
                value = draft.kitStepUpPw,
                onValueChange = { draft.kitStepUpPw = it },
                label = "Current Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        val pw = draft.kitStepUpPw
                        draft.kitStepUpPw = ""
                        viewModel.viewRecoveryKit(pw)
                    },
                    enabled = !uiState.isBusy && draft.kitStepUpPw.isNotEmpty(),
                    modifier = Modifier.weight(1f),
                ) {
                    Text("View CYQ1 Kit")
                }
                OutlinedButton(
                    onClick = { draft.confirmKitRotation = true },
                    enabled = !uiState.isBusy && draft.kitStepUpPw.isNotEmpty(),
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Rotate CYQ1 Kit")
                }
            }

            HorizontalDivider()
            Text("Rotate Master Password", style = MaterialTheme.typography.labelLarge)
            CoyotePasswordField(
                value = draft.currentMasterForRotate,
                onValueChange = { draft.currentMasterForRotate = it },
                label = "Current Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            CoyotePasswordField(
                value = draft.newMasterForRotate,
                onValueChange = { draft.newMasterForRotate = it },
                label = "New Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            CoyotePasswordField(
                value = draft.confirmMasterForRotate,
                onValueChange = { draft.confirmMasterForRotate = it },
                label = "Confirm New Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = {
                    val cur = draft.currentMasterForRotate
                    val nxt = draft.newMasterForRotate
                    draft.currentMasterForRotate = ""
                    draft.newMasterForRotate = ""
                    draft.confirmMasterForRotate = ""
                    viewModel.rotateMasterPassword(cur, nxt)
                },
                enabled = !uiState.isBusy &&
                    draft.currentMasterForRotate.isNotEmpty() &&
                    draft.newMasterForRotate.isNotEmpty() &&
                    draft.newMasterForRotate == draft.confirmMasterForRotate,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Rotate Master Password")
            }
        }
    }
}

@Composable
private fun SecurityResetLocalVaultCard(
    uiState: CoyoteUiState,
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Reset Local Vault Cache",
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.error,
            )
            Text(
                text = "Destroys local SQLite cache and Android Keystore device keys on this phone without deleting your synced cloud Data Folder.",
                style = MaterialTheme.typography.bodySmall,
            )
            CoyotePasswordField(
                value = draft.resetMasterPw,
                onValueChange = { draft.resetMasterPw = it },
                label = "Current Master Password",
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Switch(
                    checked = draft.resetConfirmedSwitch,
                    onCheckedChange = { draft.resetConfirmedSwitch = it },
                )
                Text(
                    text = "I have my CYQ1 kit & Master Password",
                    modifier = Modifier.padding(start = 10.dp),
                )
            }
            Button(
                onClick = {
                    val pw = draft.resetMasterPw
                    draft.resetMasterPw = ""
                    draft.resetConfirmedSwitch = false
                    viewModel.resetLocalVaultAuthenticated(pw)
                },
                enabled = !uiState.isBusy && draft.resetMasterPw.isNotEmpty() && draft.resetConfirmedSwitch,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Reset Local Vault")
            }
        }
    }
}

@Composable
private fun SecurityTabDialogs(
    draft: SecurityTabDraft,
    viewModel: CoyoteMobileViewModel,
) {
    val renameFolderId = draft.renameTargetFolderId
    if (renameFolderId != null) {
        AlertDialog(
            onDismissRequest = { draft.renameTargetFolderId = null },
            title = { Text("Rename Personal Folder") },
            text = {
                OutlinedTextField(
                    value = draft.renameFolderInput,
                    onValueChange = { draft.renameFolderInput = it },
                    label = { Text("Folder Name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        draft.renameTargetFolderId = null
                        viewModel.renamePersonalFolder(renameFolderId, draft.renameFolderInput)
                    },
                    enabled = draft.renameFolderInput.isNotBlank(),
                ) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { draft.renameTargetFolderId = null }) { Text("Cancel") }
            },
        )
    }

    val inviteFolderId = draft.inviteTargetSharedFolderId
    if (inviteFolderId != null) {
        AlertDialog(
            onDismissRequest = { draft.inviteTargetSharedFolderId = null },
            title = { Text("Invite Shared Folder Member") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = draft.inviteMemberLabel,
                        onValueChange = { draft.inviteMemberLabel = it },
                        label = { Text("Member Label") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = draft.inviteMemberCardJson,
                        onValueChange = { draft.inviteMemberCardJson = it },
                        label = { Text("Paste .coyote-contact JSON") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val lbl = draft.inviteMemberLabel
                        val card = draft.inviteMemberCardJson
                        draft.inviteTargetSharedFolderId = null
                        draft.inviteMemberLabel = ""
                        draft.inviteMemberCardJson = ""
                        viewModel.inviteSharedFolderMember(inviteFolderId, lbl, card)
                    },
                    enabled = draft.inviteMemberLabel.isNotBlank() && draft.inviteMemberCardJson.isNotBlank(),
                ) { Text("Mint Invite") }
            },
            dismissButton = {
                TextButton(onClick = { draft.inviteTargetSharedFolderId = null }) { Text("Cancel") }
            },
        )
    }

    if (draft.confirmKitRotation) {
        AlertDialog(
            onDismissRequest = { draft.confirmKitRotation = false },
            title = { Text("Rotate CYQ1 Recovery Kit?") },
            text = {
                Text(
                    "Rotating your CYQ1 kit invalidates your previously printed paper kit and migrates your synced blind channel. You must save the newly generated CYQ1 kit."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val pw = draft.kitStepUpPw
                        draft.kitStepUpPw = ""
                        draft.confirmKitRotation = false
                        viewModel.rotateRecoveryKit(pw)
                    },
                ) { Text("Rotate Kit") }
            },
            dismissButton = {
                TextButton(onClick = { draft.confirmKitRotation = false }) { Text("Cancel") }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun UnifiedItemDetailDialog(
    detail: MobileItemDetail,
    attachments: List<MobileFileSummary>,
    liveTotp: uniffi.coyote_mobile.MobileTotpCode?,
    personalFolders: List<uniffi.coyote_mobile.MobilePersonalFolderView>,
    sharedFolders: List<uniffi.coyote_mobile.MobileSharedFolderView>,
    biometricAvailable: Boolean,
    isBusy: Boolean,
    unlocked: Boolean,
    errorMessage: String?,
    viewModel: CoyoteMobileViewModel,
    onEdit: () -> Unit,
) {
    var revealPrimarySecret by remember(detail.itemId) { mutableStateOf(false) }
    var revealCardCvv by remember(detail.itemId) { mutableStateOf(false) }
    var revealCardPin by remember(detail.itemId) { mutableStateOf(false) }
    var revealIdNumber by remember(detail.itemId) { mutableStateOf(false) }
    val revealedCustomIndices = remember(detail.itemId) { mutableStateListOf<Int>() }
    var pendingExportFile by remember { mutableStateOf<MobileFileSummary?>(null) }
    var confirmPermanentDelete by remember { mutableStateOf(false) }
    var showUnsharePrompt by remember { mutableStateOf(false) }
    var unshareMasterPassword by remember { mutableStateOf("") }
    var showCoyoteDropCreateDialog by remember(detail.itemId) { mutableStateOf(false) }

    val isTrashed = detail.trashedAtUnix != null

    val launchAttachPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            viewModel.attachFileFromUri(detail.itemId, detail.folderId, uri)
        }
    }

    val launchExportPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { destUri ->
        val file = pendingExportFile
        pendingExportFile = null
        if (destUri != null && file != null) {
            viewModel.exportAttachmentToUri(file.fileId, destUri)
        }
    }

    AlertDialog(
        onDismissRequest = viewModel::dismissDetail,
        title = {
            Column {
                Text((if (detail.favorite) "★ " else "") + detail.title)
                val folderBadge = detail.folderId?.let { sfid ->
                    sharedFolders.firstOrNull { it.folderId == sfid }?.let { "Shared: ${it.name}" }
                } ?: detail.personalFolderId?.let { pfid ->
                    personalFolders.firstOrNull { it.folderId == pfid }?.let { "Folder: ${it.name}" }
                }
                Text(
                    text = listOfNotNull(itemTypeLabel(detail.itemType), folderBadge).joinToString(" • "),
                    style = MaterialTheme.typography.labelSmall,
                    color = Color(0xFFFFD54F),
                )
            }
        },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                when (detail.itemType) {
                    MobileItemType.LOGIN -> {
                        if (detail.username.isNotEmpty()) {
                            DetailRow(
                                label = "Username",
                                value = detail.username,
                                onCopy = {
                                    viewModel.copyPublicField("Username", detail.username)
                                },
                            )
                        }
                        if (detail.password.isNotEmpty()) {
                            SecretDetailRow(
                                label = "Password",
                                value = detail.password,
                                revealed = revealPrimarySecret,
                                onToggleReveal = { revealPrimarySecret = !revealPrimarySecret },
                                onCopy = {
                                    viewModel.copySecretField(
                                        detail.itemId,
                                        MobileSecretField.PasswordOrPrimary,
                                        "Password",
                                    )
                                },
                            )
                        }
                        detail.url?.let { u ->
                            DetailRow(
                                label = "URL",
                                value = u,
                                onCopy = { viewModel.copyPublicField("URL", u) },
                            )
                        }
                        if (detail.hasPasskey) {
                            DetailRow(
                                label = "Passkey",
                                value = "${detail.passkeyRpId.orEmpty()} (${detail.passkeyUserName.orEmpty().ifBlank { "account" }})",
                                onCopy = {
                                    viewModel.copyPublicField("Passkey RP ID", detail.passkeyRpId.orEmpty())
                                },
                            )
                        }
                    }

                    MobileItemType.SECURE_NOTE -> {
                        val noteBody = detail.notes.orEmpty()
                        SecretDetailRow(
                            label = "Secure Note",
                            value = noteBody,
                            revealed = revealPrimarySecret,
                            onToggleReveal = { revealPrimarySecret = !revealPrimarySecret },
                            onCopy = {
                                viewModel.copySecretField(
                                    detail.itemId,
                                    MobileSecretField.Notes,
                                    "Secure Note",
                                )
                            },
                        )
                    }

                    MobileItemType.PAYMENT_CARD -> {
                        val card = detail.card
                        if (card != null) {
                            PaymentCardDetailSection(
                                itemId = detail.itemId,
                                card = card,
                                revealPrimary = revealPrimarySecret,
                                onTogglePrimary = { revealPrimarySecret = !revealPrimarySecret },
                                revealCvv = revealCardCvv,
                                onToggleCvv = { revealCardCvv = !revealCardCvv },
                                revealPin = revealCardPin,
                                onTogglePin = { revealCardPin = !revealCardPin },
                                viewModel = viewModel,
                            )
                        }
                    }

                    MobileItemType.IDENTITY -> {
                        val id = detail.identity
                        if (id != null) {
                            IdentityDetailSection(
                                itemId = detail.itemId,
                                id = id,
                                revealIdNumber = revealIdNumber,
                                onToggleIdNumber = { revealIdNumber = !revealIdNumber },
                                viewModel = viewModel,
                            )
                        }
                    }

                    MobileItemType.SSH_KEY -> {
                        SshKeyDetailSection(
                            detail = detail,
                            revealPrimary = revealPrimarySecret,
                            onTogglePrimary = { revealPrimarySecret = !revealPrimarySecret },
                            viewModel = viewModel,
                        )
                    }

                    MobileItemType.API_CREDENTIAL -> {
                        ApiCredentialDetailSection(
                            detail = detail,
                            revealPrimary = revealPrimarySecret,
                            onTogglePrimary = { revealPrimarySecret = !revealPrimarySecret },
                            viewModel = viewModel,
                        )
                    }
                }

                if (detail.hasTotp) {
                    if (liveTotp != null) {
                        Text(
                            text = "2FA (${liveTotp.secondsRemaining}s): ${liveTotp.code}",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFFFFD54F),
                        )
                    } else {
                        Text("2FA: ••• •••", fontFamily = FontFamily.Monospace)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (liveTotp == null) {
                            OutlinedButton(
                                onClick = { viewModel.revealTotp(detail.itemId) }
                            ) {
                                Text("Reveal 2FA")
                            }
                        }
                        OutlinedButton(
                            onClick = { viewModel.copyTotp(detail.itemId) }
                        ) {
                            Text("Copy 2FA (30s)")
                        }
                    }
                }

                // Custom Fields
                if (detail.customFields.isNotEmpty()) {
                    HorizontalDivider()
                    Text("Custom Fields", fontWeight = FontWeight.SemiBold)
                    detail.customFields.forEachIndexed { idx, cf ->
                        if (cf.kind == "hidden") {
                            val isShown = idx in revealedCustomIndices
                            SecretDetailRow(
                                label = cf.label,
                                value = cf.value,
                                revealed = isShown,
                                onToggleReveal = {
                                    if (isShown) {
                                        revealedCustomIndices.remove(idx)
                                    } else {
                                        revealedCustomIndices.add(idx)
                                    }
                                },
                                onCopy = {
                                    viewModel.copySecretField(
                                        detail.itemId,
                                        MobileSecretField.CustomField(idx.toUInt()),
                                        cf.label,
                                    )
                                },
                            )
                        } else {
                            DetailRow(
                                label = if (cf.kind == "url") "${cf.label} (URL)" else cf.label,
                                value = cf.value,
                                onCopy = { viewModel.copyPublicField(cf.label, cf.value) },
                            )
                        }
                    }
                }

                // Notes (for non-SecureNote items)
                if (detail.itemType != MobileItemType.SECURE_NOTE && !detail.notes.isNullOrBlank()) {
                    HorizontalDivider()
                    Text("Notes", fontWeight = FontWeight.SemiBold)
                    Text(detail.notes!!, style = MaterialTheme.typography.bodySmall)
                }

                if (detail.tags.isNotEmpty()) {
                    Text(
                        text = "Tags: ${detail.tags.joinToString(", ")}",
                        style = MaterialTheme.typography.labelSmall,
                    )
                }

                // Encrypted File Attachments
                HorizontalDivider()
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Encrypted Attachments (${attachments.size})", fontWeight = FontWeight.SemiBold)
                    if (!isTrashed) {
                        TextButton(onClick = { launchAttachPicker(arrayOf("*/*")) }) {
                            Text("+ Attach")
                        }
                    }
                }
                attachments.forEach { file ->
                    Row(
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "${file.filename} (${formatByteSize(file.byteLen)})",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(
                            onClick = {
                                pendingExportFile = file
                                launchExportPicker(file.filename)
                            }
                        ) {
                            Text("Export")
                        }
                        TextButton(
                            onClick = { viewModel.deleteAttachment(file.fileId, detail.itemId) }
                        ) {
                            Text("Delete", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }

                // Actions footer inside scrollable body
                HorizontalDivider()
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (!isTrashed) {
                        OutlinedButton(onClick = onEdit) {
                            Text("Edit")
                        }
                        OutlinedButton(onClick = { showCoyoteDropCreateDialog = true }) {
                            Text("Share via Coyote Drop…")
                        }
                        if (detail.folderId != null) {
                            OutlinedButton(onClick = { showUnsharePrompt = true }) {
                                Text("Unshare to Personal")
                            }
                        }
                        OutlinedButton(
                            onClick = { viewModel.setTrashed(detail.itemId, true) },
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error,
                            ),
                        ) {
                            Text("Move to Trash")
                        }
                    } else {
                        OutlinedButton(
                            onClick = { viewModel.setTrashed(detail.itemId, false) }
                        ) {
                            Text("Restore")
                        }
                        OutlinedButton(
                            onClick = { confirmPermanentDelete = true },
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error,
                            ),
                        ) {
                            Text("Delete Permanently")
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = viewModel::dismissDetail) {
                Text("Close")
            }
        },
    )

    if (confirmPermanentDelete) {
        AlertDialog(
            onDismissRequest = { confirmPermanentDelete = false },
            title = { Text("Delete Item Permanently?") },
            text = {
                Text(
                    "\"${detail.title}\" and any attached files will be permanently scrubbed and replaced with CRDT tombstones."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmPermanentDelete = false
                        viewModel.deleteItemPermanently(detail.itemId)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Text("Delete Permanently")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmPermanentDelete = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (showUnsharePrompt) {
        AlertDialog(
            onDismissRequest = { showUnsharePrompt = false },
            title = { Text("Unshare to Personal Vault") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Clones this item to a fresh Personal UUID and tombstones the Shared Folder copy."
                    )
                    CoyotePasswordField(
                        value = unshareMasterPassword,
                        onValueChange = { unshareMasterPassword = it },
                        label = "Master Password",
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val pw = unshareMasterPassword
                        unshareMasterPassword = ""
                        showUnsharePrompt = false
                        viewModel.unshareItemToPersonal(detail.itemId, if (detail.requireStepUp) pw else null)
                    },
                    enabled = !detail.requireStepUp || unshareMasterPassword.isNotEmpty(),
                ) {
                    Text("Unshare")
                }
            },
            dismissButton = {
                TextButton(onClick = { showUnsharePrompt = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (showCoyoteDropCreateDialog) {
        CoyoteDropCreateDialog(
            detail = detail,
            biometricAvailable = biometricAvailable,
            isBusy = isBusy,
            unlocked = unlocked,
            errorMessage = errorMessage,
            viewModel = viewModel,
            onDismiss = { showCoyoteDropCreateDialog = false },
        )
    }
}

@Composable
private fun PaymentCardDetailSection(
    itemId: String,
    card: MobileCardDetails,
    revealPrimary: Boolean,
    onTogglePrimary: () -> Unit,
    revealCvv: Boolean,
    onToggleCvv: () -> Unit,
    revealPin: Boolean,
    onTogglePin: () -> Unit,
    viewModel: CoyoteMobileViewModel,
) {
    if (card.cardholderName.isNotEmpty()) {
        DetailRow(
            label = "Cardholder",
            value = card.cardholderName,
            onCopy = { viewModel.copyPublicField("Cardholder", card.cardholderName) },
        )
    }
    val brand = card.brand
    if (brand != null) {
        Text("Brand: $brand", style = MaterialTheme.typography.bodySmall)
    }
    if (card.cardNumber.isNotEmpty()) {
        SecretDetailRow(
            label = "Card Number",
            value = card.cardNumber,
            revealed = revealPrimary,
            onToggleReveal = onTogglePrimary,
            onCopy = {
                viewModel.copySecretField(
                    itemId,
                    MobileSecretField.PasswordOrPrimary,
                    "Card Number",
                )
            },
        )
    }
    val expMonth = card.expiryMonth
    val expYear = card.expiryYear
    if (expMonth != null || expYear != null) {
        val mm = if (expMonth != null) expMonth.toString().padStart(2, '0') else "--"
        val yy = if (expYear != null) expYear.toString() else "----"
        Text("Expires: $mm/$yy", style = MaterialTheme.typography.bodySmall)
    }
    val cvvVal = card.cvv
    if (!cvvVal.isNullOrEmpty()) {
        SecretDetailRow(
            label = "CVV",
            value = cvvVal,
            revealed = revealCvv,
            onToggleReveal = onToggleCvv,
            onCopy = {
                viewModel.copySecretField(itemId, MobileSecretField.CardCvv, "Card CVV")
            },
        )
    }
    val pinVal = card.pin
    if (!pinVal.isNullOrEmpty()) {
        SecretDetailRow(
            label = "PIN",
            value = pinVal,
            revealed = revealPin,
            onToggleReveal = onTogglePin,
            onCopy = {
                viewModel.copySecretField(itemId, MobileSecretField.CardPin, "Card PIN")
            },
        )
    }
    val zipVal = card.billingZip
    if (!zipVal.isNullOrEmpty()) {
        Text("Billing ZIP: $zipVal", style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun IdentityDetailSection(
    itemId: String,
    id: MobileIdentityDetails,
    revealIdNumber: Boolean,
    onToggleIdNumber: () -> Unit,
    viewModel: CoyoteMobileViewModel,
) {
    if (id.fullName.isNotEmpty()) {
        DetailRow(
            label = "Full Name",
            value = id.fullName,
            onCopy = { viewModel.copyPublicField("Full Name", id.fullName) },
        )
    }
    val em = id.email
    if (!em.isNullOrEmpty()) {
        DetailRow(
            label = "Email",
            value = em,
            onCopy = { viewModel.copyPublicField("Email", em) },
        )
    }
    val ph = id.phone
    if (!ph.isNullOrEmpty()) {
        DetailRow(
            label = "Phone",
            value = ph,
            onCopy = { viewModel.copyPublicField("Phone", ph) },
        )
    }
    val comp = id.company
    if (!comp.isNullOrEmpty()) {
        Text("Company: $comp", style = MaterialTheme.typography.bodySmall)
    }
    val addr = listOfNotNull(
        id.addressLine1,
        id.addressLine2,
        id.city,
        id.stateOrRegion,
        id.postalCode,
        id.country,
    ).filter { it.isNotBlank() }.joinToString(", ")
    if (addr.isNotEmpty()) {
        DetailRow(
            label = "Address",
            value = addr,
            onCopy = { viewModel.copyPublicField("Address", addr) },
        )
    }
    val idNum = id.idNumber
    if (!idNum.isNullOrEmpty()) {
        SecretDetailRow(
            label = "ID / Passport #",
            value = idNum,
            revealed = revealIdNumber,
            onToggleReveal = onToggleIdNumber,
            onCopy = {
                viewModel.copySecretField(itemId, MobileSecretField.IdentityIdNumber, "ID Number")
            },
        )
    }
}

@Composable
private fun SshKeyDetailSection(
    detail: MobileItemDetail,
    revealPrimary: Boolean,
    onTogglePrimary: () -> Unit,
    viewModel: CoyoteMobileViewModel,
) {
    if (detail.username.isNotEmpty()) {
        DetailRow(
            label = "Username / Host",
            value = detail.username,
            onCopy = { viewModel.copyPublicField("Username / Host", detail.username) },
        )
    }
    val ssh = detail.sshKey ?: return
    val keyType = ssh.keyType
    if (keyType != null) {
        Text("Algorithm: $keyType", style = MaterialTheme.typography.bodySmall)
    }
    Text(
        "SSH Agent: ${if (ssh.sshAgentEnabled) "Enabled (opted in)" else "Disabled"}",
        style = MaterialTheme.typography.bodySmall,
    )
    val fp = ssh.fingerprint
    if (!fp.isNullOrEmpty()) {
        DetailRow(
            label = "Fingerprint",
            value = fp,
            onCopy = { viewModel.copyPublicField("SSH Fingerprint", fp) },
        )
    }
    if (ssh.publicKey.isNotEmpty()) {
        DetailRow(
            label = "Public Key",
            value = ssh.publicKey,
            onCopy = { viewModel.copyPublicField("SSH Public Key", ssh.publicKey) },
        )
    }
    if (ssh.privateKey.isNotEmpty()) {
        SecretDetailRow(
            label = "Private Key",
            value = ssh.privateKey,
            revealed = revealPrimary,
            onToggleReveal = onTogglePrimary,
            onCopy = {
                viewModel.copySecretField(
                    detail.itemId,
                    MobileSecretField.PasswordOrPrimary,
                    "SSH Private Key",
                )
            },
        )
    }
}

@Composable
private fun ApiCredentialDetailSection(
    detail: MobileItemDetail,
    revealPrimary: Boolean,
    onTogglePrimary: () -> Unit,
    viewModel: CoyoteMobileViewModel,
) {
    val api = detail.apiCredential
    if (api != null) {
        if (api.accessKeyId.isNotEmpty()) {
            DetailRow(
                label = "Access Key ID",
                value = api.accessKeyId,
                onCopy = { viewModel.copyPublicField("Access Key ID", api.accessKeyId) },
            )
        }
        val scope = api.scope
        if (!scope.isNullOrEmpty()) {
            Text("Scope: $scope", style = MaterialTheme.typography.bodySmall)
        }
        val expUnix = api.expiresAtUnix
        if (expUnix != null) {
            val iso = runCatching {
                Instant.ofEpochSecond(expUnix).atZone(ZoneOffset.UTC).toLocalDate().toString()
            }.getOrDefault(expUnix.toString())
            Text("Expires: $iso", style = MaterialTheme.typography.bodySmall)
        }
    }
    if (detail.password.isNotEmpty()) {
        SecretDetailRow(
            label = "Secret Token",
            value = detail.password,
            revealed = revealPrimary,
            onToggleReveal = onTogglePrimary,
            onCopy = {
                viewModel.copySecretField(
                    detail.itemId,
                    MobileSecretField.PasswordOrPrimary,
                    "API Secret Token",
                )
            },
        )
    }
    val endpointUrl = detail.url
    if (endpointUrl != null) {
        DetailRow(
            label = "Endpoint URL",
            value = endpointUrl,
            onCopy = { viewModel.copyPublicField("Endpoint URL", endpointUrl) },
        )
    }
}

private class ItemEditorDraft(existing: MobileItemDetail?) {
    var itemType by mutableStateOf(MobileItemType.LOGIN)
    var title by mutableStateOf("")
    var favorite by mutableStateOf(false)
    var requireStepUp by mutableStateOf(existing?.requireStepUp ?: false)
    var tagsCsv by mutableStateOf("")
    var personalFolderId by mutableStateOf<String?>(null)
    var sharedFolderId by mutableStateOf<String?>(null)
    var stepUpPassword by mutableStateOf("")
    var username by mutableStateOf("")
    var password by mutableStateOf("")
    var url by mutableStateOf("")
    var totpUri by mutableStateOf("")
    var clearTotp by mutableStateOf(false)
    var notes by mutableStateOf("")
    var cardholderName by mutableStateOf("")
    var cardBrand by mutableStateOf("")
    var cardNumber by mutableStateOf("")
    var cardExpMonth by mutableStateOf("")
    var cardExpYear by mutableStateOf("")
    var cardCvv by mutableStateOf("")
    var cardPin by mutableStateOf("")
    var cardZip by mutableStateOf("")
    var idFullName by mutableStateOf("")
    var idEmail by mutableStateOf("")
    var idPhone by mutableStateOf("")
    var idCompany by mutableStateOf("")
    var idAddress1 by mutableStateOf("")
    var idAddress2 by mutableStateOf("")
    var idCity by mutableStateOf("")
    var idState by mutableStateOf("")
    var idPostal by mutableStateOf("")
    var idCountry by mutableStateOf("")
    var idNumber by mutableStateOf("")
    var sshKeyType by mutableStateOf("")
    var sshFingerprint by mutableStateOf("")
    var sshPublicKey by mutableStateOf("")
    var sshAgentEnabled by mutableStateOf(false)
    var sshPrivateKey by mutableStateOf("")
    var apiAccessKeyId by mutableStateOf("")
    var apiScope by mutableStateOf("")
    var apiExpiresText by mutableStateOf("")
    var localValidationError by mutableStateOf<String?>(null)
    val customFields = mutableStateListOf<MobileCustomField>()

    init {
        if (existing != null) {
            itemType = existing.itemType
            title = existing.title
            favorite = existing.favorite
            tagsCsv = existing.tags.joinToString(", ")
            personalFolderId = existing.personalFolderId
            sharedFolderId = existing.folderId
            username = existing.username
            password = existing.password
            url = existing.url.orEmpty()
            notes = existing.notes.orEmpty()

            val card = existing.card
            if (card != null) {
                cardholderName = card.cardholderName
                cardBrand = card.brand.orEmpty()
                cardNumber = card.cardNumber
                val mm = card.expiryMonth
                cardExpMonth = if (mm != null) mm.toString() else ""
                val yy = card.expiryYear
                cardExpYear = if (yy != null) yy.toString() else ""
                cardCvv = card.cvv.orEmpty()
                cardPin = card.pin.orEmpty()
                cardZip = card.billingZip.orEmpty()
            }

            val id = existing.identity
            if (id != null) {
                idFullName = id.fullName
                idEmail = id.email.orEmpty()
                idPhone = id.phone.orEmpty()
                idCompany = id.company.orEmpty()
                idAddress1 = id.addressLine1.orEmpty()
                idAddress2 = id.addressLine2.orEmpty()
                idCity = id.city.orEmpty()
                idState = id.stateOrRegion.orEmpty()
                idPostal = id.postalCode.orEmpty()
                idCountry = id.country.orEmpty()
                idNumber = id.idNumber.orEmpty()
            }

            val ssh = existing.sshKey
            if (ssh != null) {
                sshKeyType = ssh.keyType.orEmpty()
                sshFingerprint = ssh.fingerprint.orEmpty()
                sshPublicKey = ssh.publicKey
                sshAgentEnabled = ssh.sshAgentEnabled
                sshPrivateKey = ssh.privateKey
            }

            val api = existing.apiCredential
            if (api != null) {
                apiAccessKeyId = api.accessKeyId
                apiScope = api.scope.orEmpty()
                val expTs = api.expiresAtUnix
                if (expTs != null) {
                    apiExpiresText = runCatching {
                        Instant.ofEpochSecond(expTs).atZone(ZoneOffset.UTC).toLocalDate().toString()
                    }.getOrDefault(expTs.toString())
                }
            }

            for (cf in existing.customFields) {
                if (cf.kind != "item_link") {
                    customFields.add(cf.copy())
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun UnifiedItemEditorDialog(
    existing: MobileItemDetail?,
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    onDismiss: () -> Unit,
) {
    val existingItemId: String? = if (existing != null) existing.itemId else null
    val existingFolderId: String? = if (existing != null) existing.folderId else null
    val existingHasTotp: Boolean = existing != null && existing.hasTotp
    val existingKey: String = existingItemId ?: ""
    val draft = remember(existingKey) { ItemEditorDraft(existing) }
    val requiresSharedStepUp = draft.sharedFolderId != existingFolderId && draft.sharedFolderId != null

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (existing == null) {
                    "New ${itemTypeLabel(draft.itemType)}"
                } else {
                    "Edit ${existing.title}"
                }
            )
        },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                val activeErr = draft.localValidationError ?: uiState.errorMessage
                if (activeErr != null) {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = activeErr,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }

                if (existing == null) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        MobileItemType.values().forEach { candidate ->
                            FilterChip(
                                selected = draft.itemType == candidate,
                                onClick = {
                                    draft.itemType = candidate
                                    draft.localValidationError = null
                                },
                                label = { Text(itemTypeLabel(candidate)) },
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = draft.title,
                    onValueChange = { draft.title = it },
                    label = { Text("Title") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                when (draft.itemType) {
                    MobileItemType.LOGIN -> LoginEditorFields(
                        draft = draft,
                        existingHasTotp = existingHasTotp,
                        simpleloginConfigured = uiState.status.simpleloginConfigured,
                        viewModel = viewModel,
                    )
                    MobileItemType.SECURE_NOTE -> {
                        OutlinedTextField(
                            value = draft.notes,
                            onValueChange = { draft.notes = it },
                            label = { Text("Encrypted Note") },
                            minLines = 4,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    MobileItemType.PAYMENT_CARD -> PaymentCardEditorFields(draft = draft)
                    MobileItemType.IDENTITY -> IdentityEditorFields(draft = draft)
                    MobileItemType.SSH_KEY -> SshKeyEditorFields(draft = draft, viewModel = viewModel)
                    MobileItemType.API_CREDENTIAL -> ApiCredentialEditorFields(
                        draft = draft,
                        viewModel = viewModel,
                    )
                }

                FolderAssignmentEditorSection(
                    draft = draft,
                    existingFolderId = existingFolderId,
                    requiresSharedStepUp = requiresSharedStepUp,
                    uiState = uiState,
                )

                CustomFieldsEditorSection(draft = draft)

                if (draft.itemType != MobileItemType.SECURE_NOTE) {
                    OutlinedTextField(
                        value = draft.notes,
                        onValueChange = { draft.notes = it },
                        label = { Text("Notes (optional)") },
                        minLines = 2,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                OutlinedTextField(
                    value = draft.tagsCsv,
                    onValueChange = { draft.tagsCsv = it },
                    label = { Text("Tags (comma-separated)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = draft.favorite, onCheckedChange = { draft.favorite = it })
                    Text("Favorite", modifier = Modifier.padding(start = 10.dp))
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val built = buildValidatedItemInput(existingItemId, draft) ?: return@Button
                    viewModel.saveUnifiedItem(built, onSaved = onDismiss)
                },
                enabled = !uiState.isBusy &&
                    draft.title.isNotBlank() &&
                    (!requiresSharedStepUp || draft.stepUpPassword.isNotEmpty()),
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun LoginEditorFields(
    draft: ItemEditorDraft,
    existingHasTotp: Boolean,
    simpleloginConfigured: Boolean,
    viewModel: CoyoteMobileViewModel,
) {
    OutlinedTextField(
        value = draft.username,
        onValueChange = { draft.username = it },
        label = { Text("Username or Email") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    if (simpleloginConfigured) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            OutlinedButton(
                onClick = {
                    viewModel.createAliasForEditor(
                        MobileAliasKind.WORD,
                        draft.title.ifBlank { null },
                    ) { draft.username = it }
                }
            ) { Text("Word Alias") }
            OutlinedButton(
                onClick = {
                    viewModel.createAliasForEditor(
                        MobileAliasKind.UUID,
                        draft.title.ifBlank { null },
                    ) { draft.username = it }
                }
            ) { Text("UUID Alias") }
        }
    }
    CoyotePasswordField(
        value = draft.password,
        onValueChange = { draft.password = it },
        label = "Password",
        modifier = Modifier.fillMaxWidth(),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
            onClick = { draft.password = viewModel.generateQuickPassword() }
        ) { Text("Random") }
        OutlinedButton(
            onClick = { draft.password = viewModel.generateQuickPassphrase() }
        ) { Text("Passphrase") }
    }
    OutlinedTextField(
        value = draft.url,
        onValueChange = { draft.url = it },
        label = { Text("Website URL or android://") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    CoyotePasswordField(
        value = draft.totpUri,
        onValueChange = {
            draft.totpUri = it
            if (it.isNotBlank()) draft.clearTotp = false
        },
        label = if (existingHasTotp) {
            "Replace 2FA Secret (leave blank to keep)"
        } else {
            "2FA Secret / otpauth:// (optional)"
        },
        modifier = Modifier.fillMaxWidth(),
    )
    if (existingHasTotp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(
                checked = draft.clearTotp,
                onCheckedChange = {
                    draft.clearTotp = it
                    if (it) draft.totpUri = ""
                },
            )
            Text(
                text = "Remove existing 2FA secret",
                modifier = Modifier.padding(start = 10.dp),
            )
        }
    }
}

@Composable
private fun PaymentCardEditorFields(draft: ItemEditorDraft) {
    OutlinedTextField(
        value = draft.cardholderName,
        onValueChange = { draft.cardholderName = it },
        label = { Text("Cardholder Name") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.cardBrand,
        onValueChange = { draft.cardBrand = it },
        label = { Text("Brand (Visa, Mastercard, Amex…)") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    CoyotePasswordField(
        value = draft.cardNumber,
        onValueChange = { draft.cardNumber = it },
        label = "Card Number",
        modifier = Modifier.fillMaxWidth(),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = draft.cardExpMonth,
            onValueChange = {
                draft.cardExpMonth = it
                draft.localValidationError = null
            },
            label = { Text("Exp MM") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Number,
            ),
            modifier = Modifier.weight(1f),
        )
        OutlinedTextField(
            value = draft.cardExpYear,
            onValueChange = {
                draft.cardExpYear = it
                draft.localValidationError = null
            },
            label = { Text("Exp YYYY") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Number,
            ),
            modifier = Modifier.weight(1f),
        )
    }
    CoyotePasswordField(
        value = draft.cardCvv,
        onValueChange = { draft.cardCvv = it },
        label = "CVV",
        modifier = Modifier.fillMaxWidth(),
    )
    CoyotePasswordField(
        value = draft.cardPin,
        onValueChange = { draft.cardPin = it },
        label = "Card PIN (optional)",
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.cardZip,
        onValueChange = { draft.cardZip = it },
        label = { Text("Billing ZIP / Postal Code") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun IdentityEditorFields(draft: ItemEditorDraft) {
    OutlinedTextField(
        value = draft.idFullName,
        onValueChange = { draft.idFullName = it },
        label = { Text("Full Name") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.idEmail,
        onValueChange = { draft.idEmail = it },
        label = { Text("Email") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.idPhone,
        onValueChange = { draft.idPhone = it },
        label = { Text("Phone") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.idCompany,
        onValueChange = { draft.idCompany = it },
        label = { Text("Company") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.idAddress1,
        onValueChange = { draft.idAddress1 = it },
        label = { Text("Address Line 1") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.idAddress2,
        onValueChange = { draft.idAddress2 = it },
        label = { Text("Address Line 2") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = draft.idCity,
            onValueChange = { draft.idCity = it },
            label = { Text("City") },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
        OutlinedTextField(
            value = draft.idState,
            onValueChange = { draft.idState = it },
            label = { Text("State/Region") },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = draft.idPostal,
            onValueChange = { draft.idPostal = it },
            label = { Text("Postal Code") },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
        OutlinedTextField(
            value = draft.idCountry,
            onValueChange = { draft.idCountry = it },
            label = { Text("Country") },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
    }
    CoyotePasswordField(
        value = draft.idNumber,
        onValueChange = { draft.idNumber = it },
        label = "Government / Passport ID Number",
        modifier = Modifier.fillMaxWidth(),
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SshKeyEditorFields(
    draft: ItemEditorDraft,
    viewModel: CoyoteMobileViewModel,
) {
    Text("Generate OpenSSH Keypair in Rust:", style = MaterialTheme.typography.labelMedium)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedButton(
            onClick = {
                viewModel.generateSshKeypairForEditor(
                    MobileSshKeyAlgorithm.ED25519,
                    draft.title.ifBlank { null },
                ) { pair ->
                    draft.sshKeyType = pair.keyType
                    draft.sshFingerprint = pair.fingerprint
                    draft.sshPublicKey = pair.publicKey
                    draft.sshPrivateKey = pair.privateKey
                }
            }
        ) { Text("Ed25519") }
        OutlinedButton(
            onClick = {
                viewModel.generateSshKeypairForEditor(
                    MobileSshKeyAlgorithm.ECDSA_P256,
                    draft.title.ifBlank { null },
                ) { pair ->
                    draft.sshKeyType = pair.keyType
                    draft.sshFingerprint = pair.fingerprint
                    draft.sshPublicKey = pair.publicKey
                    draft.sshPrivateKey = pair.privateKey
                }
            }
        ) { Text("P-256") }
        OutlinedButton(
            onClick = {
                viewModel.generateSshKeypairForEditor(
                    MobileSshKeyAlgorithm.ECDSA_P384,
                    draft.title.ifBlank { null },
                ) { pair ->
                    draft.sshKeyType = pair.keyType
                    draft.sshFingerprint = pair.fingerprint
                    draft.sshPublicKey = pair.publicKey
                    draft.sshPrivateKey = pair.privateKey
                }
            }
        ) { Text("P-384") }
    }
    OutlinedTextField(
        value = draft.username,
        onValueChange = { draft.username = it },
        label = { Text("Default User / Host (optional)") },
        singleLine = true,
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Ascii,
            autoCorrectEnabled = false,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.sshPublicKey,
        onValueChange = { draft.sshPublicKey = it },
        label = { Text("Public Key (ssh-ed25519 / ecdsa-sha2-*)") },
        minLines = 2,
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Ascii,
            autoCorrectEnabled = false,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.sshPrivateKey,
        onValueChange = { draft.sshPrivateKey = it },
        label = { Text("Private Key PEM") },
        minLines = 3,
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Password,
            autoCorrectEnabled = false,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
    if (draft.sshFingerprint.isNotEmpty()) {
        Text(
            text = "Fingerprint: ${draft.sshFingerprint}",
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace,
        )
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Switch(
            checked = draft.sshAgentEnabled,
            onCheckedChange = { draft.sshAgentEnabled = it },
        )
        Text("Serve over Desktop ssh-agent", style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun ApiCredentialEditorFields(
    draft: ItemEditorDraft,
    viewModel: CoyoteMobileViewModel,
) {
    OutlinedTextField(
        value = draft.apiAccessKeyId,
        onValueChange = { draft.apiAccessKeyId = it },
        label = { Text("Access Key ID / Client ID") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    CoyotePasswordField(
        value = draft.password,
        onValueChange = { draft.password = it },
        label = "Secret Token / API Key",
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedButton(
        onClick = { draft.password = viewModel.generateQuickPassword() }
    ) { Text("Generate Random Token") }
    OutlinedTextField(
        value = draft.apiScope,
        onValueChange = { draft.apiScope = it },
        label = { Text("Scopes (optional)") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.url,
        onValueChange = { draft.url = it },
        label = { Text("Endpoint URL (optional)") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = draft.apiExpiresText,
        onValueChange = {
            draft.apiExpiresText = it
            draft.localValidationError = null
        },
        label = { Text("Expires YYYY-MM-DD (optional)") },
        singleLine = true,
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Ascii,
            autoCorrectEnabled = false,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FolderAssignmentEditorSection(
    draft: ItemEditorDraft,
    existingFolderId: String?,
    requiresSharedStepUp: Boolean,
    uiState: CoyoteUiState,
) {
    if (uiState.personalFolders.isEmpty() && uiState.sharedFolders.isEmpty()) {
        return
    }
    HorizontalDivider()
    Text("Folder Assignment", fontWeight = FontWeight.SemiBold)
    if (existingFolderId != null) {
        Text(
            text = "Shared Folder item — use \"Unshare to Personal\" in item details to move out.",
            style = MaterialTheme.typography.bodySmall,
        )
        return
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        FilterChip(
            selected = draft.personalFolderId == null && draft.sharedFolderId == null,
            onClick = {
                draft.personalFolderId = null
                draft.sharedFolderId = null
            },
            label = { Text("Unfiled Personal") },
        )
        uiState.personalFolders.forEach { pf ->
            FilterChip(
                selected = draft.personalFolderId == pf.folderId && draft.sharedFolderId == null,
                onClick = {
                    draft.personalFolderId = pf.folderId
                    draft.sharedFolderId = null
                },
                label = { Text("Folder: ${pf.name}") },
            )
        }
        uiState.sharedFolders.forEach { sf ->
            FilterChip(
                selected = draft.sharedFolderId == sf.folderId,
                onClick = {
                    draft.sharedFolderId = sf.folderId
                    draft.personalFolderId = null
                },
                label = { Text("Shared: ${sf.name}") },
            )
        }
    }
    if (requiresSharedStepUp) {
        CoyotePasswordField(
            value = draft.stepUpPassword,
            onValueChange = { draft.stepUpPassword = it },
            label = "Master Password (Required for Shared Folder)",
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun CustomFieldsEditorSection(draft: ItemEditorDraft) {
    HorizontalDivider()
    Row(
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text("Custom Fields", fontWeight = FontWeight.SemiBold)
        Row {
            TextButton(
                onClick = {
                    draft.customFields.add(MobileCustomField(label = "", kind = "text", value = ""))
                }
            ) { Text("+ Text") }
            TextButton(
                onClick = {
                    draft.customFields.add(MobileCustomField(label = "", kind = "hidden", value = ""))
                }
            ) { Text("+ Hidden") }
            TextButton(
                onClick = {
                    draft.customFields.add(MobileCustomField(label = "URL", kind = "url", value = ""))
                }
            ) { Text("+ URL") }
        }
    }
    for (idx in draft.customFields.indices) {
        val cf = draft.customFields[idx]
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Type: ${cf.kind.uppercase()}", style = MaterialTheme.typography.labelSmall)
                    TextButton(onClick = { draft.customFields.removeAt(idx) }) {
                        Text("Remove", color = MaterialTheme.colorScheme.error)
                    }
                }
                OutlinedTextField(
                    value = cf.label,
                    onValueChange = { draft.customFields[idx] = cf.copy(label = it) },
                    label = { Text("Field Label") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (cf.kind == "hidden") {
                    CoyotePasswordField(
                        value = cf.value,
                        onValueChange = { draft.customFields[idx] = cf.copy(value = it) },
                        label = "Hidden Value",
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                    OutlinedTextField(
                        value = cf.value,
                        onValueChange = { draft.customFields[idx] = cf.copy(value = it) },
                        label = { Text(if (cf.kind == "url") "Additional URL" else "Value") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
    }
}

private fun buildValidatedItemInput(
    existingItemId: String?,
    draft: ItemEditorDraft,
): MobileItemInput? {
    draft.localValidationError = null
    val tags = draft.tagsCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    val cardPayload = if (draft.itemType == MobileItemType.PAYMENT_CARD) {
        val trimmedMonth = draft.cardExpMonth.trim()
        val parsedMonth: UByte? = if (trimmedMonth.isEmpty()) {
            null
        } else {
            val m = trimmedMonth.toIntOrNull()
            if (m == null || m !in 1..12) {
                draft.localValidationError =
                    "Card expiry month must be a number between 1 and 12 (or left blank)."
                return null
            }
            m.toUByte()
        }
        val trimmedYear = draft.cardExpYear.trim()
        val parsedYear: UShort? = if (trimmedYear.isEmpty()) {
            null
        } else {
            val y = trimmedYear.toIntOrNull()
            if (y == null || y !in 2000..2200) {
                draft.localValidationError =
                    "Card expiry year must be a 4-digit year between 2000 and 2200 (or left blank)."
                return null
            }
            y.toUShort()
        }
        MobileCardDetails(
            cardholderName = draft.cardholderName.trim(),
            brand = draft.cardBrand.trim().ifEmpty { null },
            cardNumber = draft.cardNumber.trim(),
            expiryMonth = parsedMonth,
            expiryYear = parsedYear,
            cvv = draft.cardCvv.trim().ifEmpty { null },
            pin = draft.cardPin.trim().ifEmpty { null },
            billingZip = draft.cardZip.trim().ifEmpty { null },
        )
    } else {
        null
    }
    val identityPayload = if (draft.itemType == MobileItemType.IDENTITY) {
        MobileIdentityDetails(
            fullName = draft.idFullName.trim(),
            email = draft.idEmail.trim().ifEmpty { null },
            phone = draft.idPhone.trim().ifEmpty { null },
            company = draft.idCompany.trim().ifEmpty { null },
            addressLine1 = draft.idAddress1.trim().ifEmpty { null },
            addressLine2 = draft.idAddress2.trim().ifEmpty { null },
            city = draft.idCity.trim().ifEmpty { null },
            stateOrRegion = draft.idState.trim().ifEmpty { null },
            postalCode = draft.idPostal.trim().ifEmpty { null },
            country = draft.idCountry.trim().ifEmpty { null },
            idNumber = draft.idNumber.trim().ifEmpty { null },
        )
    } else {
        null
    }
    val sshPayload = if (draft.itemType == MobileItemType.SSH_KEY) {
        MobileSshKeyDetails(
            publicKey = draft.sshPublicKey.trim(),
            privateKey = draft.sshPrivateKey,
            fingerprint = draft.sshFingerprint.trim().ifEmpty { null },
            keyType = draft.sshKeyType.trim().ifEmpty { null },
            sshAgentEnabled = draft.sshAgentEnabled,
        )
    } else {
        null
    }
    val apiPayload = if (draft.itemType == MobileItemType.API_CREDENTIAL) {
        val parsedExpiry = parseStrictOptionalExpiryUnix(draft.apiExpiresText).getOrElse {
            draft.localValidationError = "API expiry date must use YYYY-MM-DD format."
            return null
        }
        MobileApiCredentialDetails(
            accessKeyId = draft.apiAccessKeyId.trim(),
            scope = draft.apiScope.trim().ifEmpty { null },
            expiresAtUnix = parsedExpiry,
        )
    } else {
        null
    }

    val primaryPassword = when (draft.itemType) {
        MobileItemType.LOGIN, MobileItemType.API_CREDENTIAL -> draft.password
        else -> ""
    }
    val primaryUsername = when (draft.itemType) {
        MobileItemType.LOGIN, MobileItemType.SSH_KEY -> draft.username.trim()
        else -> ""
    }
    val pwStepUp = draft.stepUpPassword.ifEmpty { null }
    draft.stepUpPassword = ""

    return MobileItemInput(
        itemId = existingItemId,
        itemType = draft.itemType,
        title = draft.title.trim(),
        username = primaryUsername,
        password = primaryPassword,
        url = draft.url.trim().ifEmpty { null },
        notes = draft.notes.ifBlank { null },
        totpUri = if (draft.itemType == MobileItemType.LOGIN) {
            draft.totpUri.trim().ifEmpty { null }
        } else {
            null
        },
        clearTotp = draft.itemType == MobileItemType.LOGIN && draft.clearTotp,
        favorite = draft.favorite,
        requireStepUp = draft.requireStepUp,
        personalFolderId = draft.personalFolderId,
        folderId = draft.sharedFolderId,
        stepUpMasterPassword = pwStepUp,
        tags = tags,
        customFields = draft.customFields.toList(),
        card = cardPayload,
        identity = identityPayload,
        sshKey = sshPayload,
        apiCredential = apiPayload,
    )
}

@Composable
private fun DetailRow(
    label: String,
    value: String,
    onCopy: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall)
        Row(
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onCopy) {
                Text("Copy")
            }
        }
    }
}

@Composable
private fun SecretDetailRow(
    label: String,
    value: String,
    revealed: Boolean,
    onToggleReveal: () -> Unit,
    onCopy: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall)
        Row(
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = if (revealed) value else "••••••••••••",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onToggleReveal) {
                Text(if (revealed) "Hide" else "Reveal")
            }
            TextButton(onClick = onCopy) {
                Text("Copy 30s")
            }
        }
    }
}

private fun itemTypeLabel(itemType: MobileItemType): String = when (itemType) {
    MobileItemType.LOGIN -> "Login"
    MobileItemType.SECURE_NOTE -> "Secure Note"
    MobileItemType.PAYMENT_CARD -> "Payment Card"
    MobileItemType.IDENTITY -> "Identity"
    MobileItemType.SSH_KEY -> "SSH Key"
    MobileItemType.API_CREDENTIAL -> "API Credential"
}

private fun formatByteSize(bytes: UInt): String {
    val b = bytes.toLong()
    return when {
        b >= 1_048_576L -> String.format("%.1f MiB", b / 1_048_576.0)
        b >= 1_024L -> String.format("%.1f KiB", b / 1_024.0)
        else -> "$b B"
    }
}

private fun formatRemainingDuration(seconds: Long): String {
    val hrs = seconds / 3600L
    val mins = (seconds % 3600L) / 60L
    val secs = seconds % 60L
    return String.format("%02dh %02dm %02ds", hrs, mins, secs)
}

private fun parseStrictOptionalExpiryUnix(raw: String): Result<Long?> {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return Result.success(null)
    return runCatching {
        require(trimmed.length == 10 && trimmed[0].isDigit()) { "Expected YYYY-MM-DD" }
        val date = LocalDate.parse(trimmed)
        require(date.year in 1..9999) { "Year out of range" }
        date.atStartOfDay(ZoneOffset.UTC).toEpochSecond()
    }
}

@Composable
private fun SecurityCoyoteDropCard(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
) {
    var showOpenDialog by remember { mutableStateOf(false) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text("Coyote Drop (One-Off Secret Share)", fontWeight = FontWeight.Bold)
            Text(
                text = "Decrypt an expiring CYDP1- token or .coyote-drop file offline and optionally save a copy into your personal vault.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(
                onClick = { showOpenDialog = true },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Open Coyote Drop (CYDP1-)…")
            }
        }
    }
    if (showOpenDialog) {
        CoyoteDropOpenDialog(
            uiState = uiState,
            viewModel = viewModel,
            onDismiss = { showOpenDialog = false },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun CoyoteDropCreateDialog(
    detail: MobileItemDetail,
    biometricAvailable: Boolean,
    isBusy: Boolean,
    unlocked: Boolean,
    errorMessage: String?,
    viewModel: CoyoteMobileViewModel,
    onDismiss: () -> Unit,
) {
    var useContactMode by remember(detail.itemId) { mutableStateOf(false) }
    var recipientContactJson by remember(detail.itemId) { mutableStateOf("") }
    var selectedTtl by remember(detail.itemId) { mutableStateOf(MobileCoyoteDropTtl.TWENTY_FOUR_HOURS) }
    var senderNote by remember(detail.itemId) { mutableStateOf("") }
    var stepUpPassword by remember(detail.itemId) { mutableStateOf("") }
    var stepUpPromptVisible by remember(detail.itemId) { mutableStateOf(false) }
    var createdDrop by remember(detail.itemId) { mutableStateOf<MobileCoyoteDropCreated?>(null) }
    var revealPassphrase by remember(detail.itemId) { mutableStateOf(false) }
    var wasUnlocked by remember(detail.itemId) { mutableStateOf(unlocked) }

    val needsStepUp = stepUpPromptVisible

    LaunchedEffect(unlocked) {
        if (wasUnlocked && !unlocked) {
            recipientContactJson = ""
            senderNote = ""
            stepUpPassword = ""
            stepUpPromptVisible = false
            createdDrop = null
            revealPassphrase = false
        }
        wasUnlocked = unlocked
    }

    val launchContactPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            viewModel.readBoundedUtf8FromUri(uri, maxBytes = 64 * 1024) { loaded ->
                recipientContactJson = loaded
            }
        }
    }

    fun executeDrop() {
        val cleanedNote = senderNote.trim().ifEmpty { null }
        if (useContactMode) {
            viewModel.createCoyoteDropForContact(
                itemId = detail.itemId,
                recipientContactJson = recipientContactJson,
                ttl = selectedTtl,
                senderNote = cleanedNote,
                onStepUpRequired = { stepUpPromptVisible = true },
                onCreated = { created ->
                    createdDrop = created
                    revealPassphrase = false
                },
            )
        } else {
            viewModel.createCoyoteDropWithPassphrase(
                itemId = detail.itemId,
                ttl = selectedTtl,
                senderNote = cleanedNote,
                onStepUpRequired = { stepUpPromptVisible = true },
                onCreated = { created ->
                    createdDrop = created
                    revealPassphrase = false
                },
            )
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            recipientContactJson = ""
            senderNote = ""
            stepUpPassword = ""
            createdDrop = null
            revealPassphrase = false
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Share via Coyote Drop") },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                errorMessage?.takeIf { it.isNotBlank() }?.let { err ->
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Text(
                    text = "${itemTypeLabel(detail.itemType)} • ${detail.title}",
                    style = MaterialTheme.typography.labelMedium,
                    color = Color(0xFFFFD54F),
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FilterChip(
                        selected = !useContactMode,
                        onClick = { useContactMode = false },
                        label = { Text("5-Word Passphrase") },
                    )
                    FilterChip(
                        selected = useContactMode,
                        onClick = { useContactMode = true },
                        label = { Text("Recipient .coyote-contact") },
                    )
                }

                if (useContactMode) {
                    OutlinedTextField(
                        value = recipientContactJson,
                        onValueChange = { recipientContactJson = it },
                        label = { Text("Paste Recipient .coyote-contact JSON") },
                        minLines = 3,
                        maxLines = 5,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = { launchContactPicker(arrayOf("*/*")) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Import .coyote-contact File…")
                    }
                }

                Text("Expires After", style = MaterialTheme.typography.labelMedium)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        MobileCoyoteDropTtl.ONE_HOUR to "1h",
                        MobileCoyoteDropTtl.TWENTY_FOUR_HOURS to "24h",
                        MobileCoyoteDropTtl.SEVEN_DAYS to "7d",
                        MobileCoyoteDropTtl.THIRTY_DAYS to "30d",
                    ).forEach { (ttlOption, label) ->
                        FilterChip(
                            selected = selectedTtl == ttlOption,
                            onClick = { selectedTtl = ttlOption },
                            label = { Text(label) },
                        )
                    }
                }

                OutlinedTextField(
                    value = senderNote,
                    onValueChange = { if (it.length <= 512) senderNote = it },
                    label = { Text("Optional encrypted note (<= 512 chars)") },
                    minLines = 2,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (needsStepUp) {
                    HorizontalDivider()
                    Text(
                        text = "This protected item requires Step-Up verification before sealing a Coyote Drop.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFFB74D),
                    )
                    CoyotePasswordField(
                        value = stepUpPassword,
                        onValueChange = { stepUpPassword = it },
                        label = "Master Password for Step-Up",
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (biometricAvailable) {
                        OutlinedButton(
                            onClick = {
                                viewModel.authorizeItemStepUpWithBiometric(detail.itemId) {
                                    stepUpPromptVisible = false
                                    executeDrop()
                                }
                            },
                            enabled = !isBusy && (!useContactMode || recipientContactJson.isNotBlank()),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Authorize with Biometrics & Create")
                        }
                    }
                }

                Button(
                    onClick = {
                        if (needsStepUp) {
                            val pw = stepUpPassword
                            stepUpPassword = ""
                            viewModel.authorizeItemStepUpWithPassword(detail.itemId, pw) {
                                stepUpPromptVisible = false
                                executeDrop()
                            }
                        } else {
                            executeDrop()
                        }
                    },
                    enabled = !isBusy &&
                        (!useContactMode || recipientContactJson.isNotBlank()) &&
                        (!needsStepUp || stepUpPassword.isNotEmpty()),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (isBusy) "Sealing Coyote Drop…" else "Create Coyote Drop")
                }

                createdDrop?.let { created ->
                    HorizontalDivider()
                    Text("Sealed CYDP1- Token", fontWeight = FontWeight.SemiBold)
                    Text(
                        text = created.token,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 5,
                    )
                    val expiryText = runCatching {
                        Instant.ofEpochSecond(created.expiresAtUnix)
                            .atZone(ZoneOffset.UTC)
                            .toLocalDateTime()
                            .toString() + " UTC"
                    }.getOrDefault(created.expiresAtUnix.toString())
                    Text("Expires: $expiryText", style = MaterialTheme.typography.labelSmall)
                    Button(
                        onClick = { viewModel.copyDirectSecret("CYDP1 token", created.token) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Copy CYDP1 Token (30s)")
                    }
                    created.passphrase?.takeIf { it.isNotEmpty() }?.let { phrase ->
                        SecretDetailRow(
                            label = "5-Word Passphrase (Share Separately)",
                            value = phrase,
                            revealed = revealPassphrase,
                            onToggleReveal = { revealPassphrase = !revealPassphrase },
                            onCopy = { viewModel.copyDirectSecret("Drop passphrase", phrase) },
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        },
    )
}

@Composable
internal fun CoyoteDropOpenDialog(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    onDismiss: () -> Unit,
) {
    var tokenInput by remember { mutableStateOf("") }
    var passphraseInput by remember { mutableStateOf("") }
    var openedDrop by remember { mutableStateOf<MobileCoyoteDropOpened?>(null) }
    val revealedKeys = remember { mutableStateListOf<String>() }
    var wasUnlocked by remember { mutableStateOf(uiState.status.unlocked) }

    val launchDropFilePicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            viewModel.readBoundedUtf8FromUri(uri, maxBytes = 192 * 1024) { loaded ->
                tokenInput = loaded
            }
        }
    }

    LaunchedEffect(uiState.status.unlocked) {
        if (wasUnlocked && !uiState.status.unlocked) {
            tokenInput = ""
            passphraseInput = ""
            openedDrop = null
            revealedKeys.clear()
        }
        wasUnlocked = uiState.status.unlocked
    }

    DisposableEffect(Unit) {
        onDispose {
            tokenInput = ""
            passphraseInput = ""
            openedDrop = null
            revealedKeys.clear()
        }
    }

    fun toggleKey(key: String) {
        if (key in revealedKeys) {
            revealedKeys.remove(key)
        } else {
            revealedKeys.add(key)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Open Coyote Drop (CYDP1-)") },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                uiState.errorMessage?.takeIf { it.isNotBlank() }?.let { err ->
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Text(
                    text = "Passphrase-protected drops open even while locked. Contact Card drops require your unlocked vault.",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = tokenInput,
                    onValueChange = { tokenInput = it },
                    label = { Text("Paste CYDP1- token") },
                    minLines = 3,
                    maxLines = 5,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = { launchDropFilePicker(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Import .coyote-drop File…")
                }
                CoyotePasswordField(
                    value = passphraseInput,
                    onValueChange = { passphraseInput = it },
                    label = "Passphrase (required for passphrase drops)",
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val rawToken = tokenInput.trim()
                        val rawPass = passphraseInput.ifEmpty { null }
                        passphraseInput = ""
                        viewModel.openCoyoteDrop(rawToken, rawPass) { opened ->
                            openedDrop = opened
                            revealedKeys.clear()
                        }
                    },
                    enabled = !uiState.isBusy && tokenInput.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (uiState.isBusy) "Decrypting…" else "Decrypt Coyote Drop")
                }

                openedDrop?.let { opened ->
                    HorizontalDivider()
                    Text(
                        text = "${itemTypeLabel(opened.itemType)} • ${opened.title}",
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFFFFD54F),
                    )
                    opened.senderNote?.takeIf { it.isNotBlank() }?.let { note ->
                        Text("Sender note: $note", style = MaterialTheme.typography.bodySmall)
                    }
                    if (opened.username.isNotEmpty()) {
                        val uLabel = if (opened.itemType == MobileItemType.SSH_KEY) "Username / Host" else "Username"
                        DetailRow(
                            label = uLabel,
                            value = opened.username,
                            onCopy = { viewModel.copyPublicField(uLabel, opened.username) },
                        )
                    }
                    if (opened.password.isNotEmpty()) {
                        val pLabel = when (opened.itemType) {
                            MobileItemType.API_CREDENTIAL -> "API Secret / Token"
                            MobileItemType.SSH_KEY -> "Key Passphrase"
                            else -> "Password"
                        }
                        SecretDetailRow(
                            label = pLabel,
                            value = opened.password,
                            revealed = "password" in revealedKeys,
                            onToggleReveal = { toggleKey("password") },
                            onCopy = { viewModel.copyDirectSecret(pLabel, opened.password) },
                        )
                    }
                    opened.totp?.takeIf { it.isNotEmpty() }?.let { totp ->
                        SecretDetailRow(
                            label = "2FA Secret (TOTP)",
                            value = totp,
                            revealed = "totp" in revealedKeys,
                            onToggleReveal = { toggleKey("totp") },
                            onCopy = { viewModel.copyDirectSecret("2FA Secret (TOTP)", totp) },
                        )
                    }
                    opened.url?.takeIf { it.isNotEmpty() }?.let { url ->
                        DetailRow(
                            label = "Website / URL",
                            value = url,
                            onCopy = { viewModel.copyPublicField("Website / URL", url) },
                        )
                    }

                    opened.cardDetails?.let { card ->
                        if (card.cardholderName.isNotEmpty()) {
                            DetailRow(
                                label = "Cardholder",
                                value = card.cardholderName,
                                onCopy = { viewModel.copyPublicField("Cardholder", card.cardholderName) },
                            )
                        }
                        card.brand?.takeIf { it.isNotEmpty() }?.let { brand ->
                            Text("Brand: $brand", style = MaterialTheme.typography.bodySmall)
                        }
                        if (card.cardNumber.isNotEmpty()) {
                            SecretDetailRow(
                                label = "Card Number",
                                value = card.cardNumber,
                                revealed = "card_number" in revealedKeys,
                                onToggleReveal = { toggleKey("card_number") },
                                onCopy = { viewModel.copyDirectSecret("Card Number", card.cardNumber) },
                            )
                        }
                        if (card.expiryMonth != null || card.expiryYear != null) {
                            val mm = card.expiryMonth?.toString()?.padStart(2, '0') ?: "--"
                            val yy = card.expiryYear?.toString() ?: "----"
                            Text("Expires: $mm / $yy", style = MaterialTheme.typography.bodySmall)
                        }
                        card.cvv?.takeIf { it.isNotEmpty() }?.let { cvv ->
                            SecretDetailRow(
                                label = "CVV",
                                value = cvv,
                                revealed = "card_cvv" in revealedKeys,
                                onToggleReveal = { toggleKey("card_cvv") },
                                onCopy = { viewModel.copyDirectSecret("CVV", cvv) },
                            )
                        }
                        card.pin?.takeIf { it.isNotEmpty() }?.let { pin ->
                            SecretDetailRow(
                                label = "PIN",
                                value = pin,
                                revealed = "card_pin" in revealedKeys,
                                onToggleReveal = { toggleKey("card_pin") },
                                onCopy = { viewModel.copyDirectSecret("PIN", pin) },
                            )
                        }
                        card.billingZip?.takeIf { it.isNotEmpty() }?.let { zip ->
                            DetailRow(
                                label = "Billing ZIP",
                                value = zip,
                                onCopy = { viewModel.copyPublicField("Billing ZIP", zip) },
                            )
                        }
                    }

                    opened.identityDetails?.let { id ->
                        if (id.fullName.isNotEmpty()) {
                            DetailRow(
                                label = "Full Name",
                                value = id.fullName,
                                onCopy = { viewModel.copyPublicField("Full Name", id.fullName) },
                            )
                        }
                        id.email?.takeIf { it.isNotEmpty() }?.let { v ->
                            DetailRow(label = "Email", value = v, onCopy = { viewModel.copyPublicField("Email", v) })
                        }
                        id.phone?.takeIf { it.isNotEmpty() }?.let { v ->
                            DetailRow(label = "Phone", value = v, onCopy = { viewModel.copyPublicField("Phone", v) })
                        }
                        id.company?.takeIf { it.isNotEmpty() }?.let { v ->
                            DetailRow(label = "Company", value = v, onCopy = { viewModel.copyPublicField("Company", v) })
                        }
                        val addrLines = listOfNotNull(
                            id.addressLine1?.takeIf { it.isNotEmpty() },
                            id.addressLine2?.takeIf { it.isNotEmpty() },
                            listOfNotNull(
                                id.city?.takeIf { it.isNotEmpty() },
                                id.stateOrRegion?.takeIf { it.isNotEmpty() },
                                id.postalCode?.takeIf { it.isNotEmpty() },
                            ).joinToString(", ").takeIf { it.isNotEmpty() },
                            id.country?.takeIf { it.isNotEmpty() },
                        )
                        if (addrLines.isNotEmpty()) {
                            val addr = addrLines.joinToString("\n")
                            DetailRow(
                                label = "Address",
                                value = addr,
                                onCopy = { viewModel.copyPublicField("Address", addr) },
                            )
                        }
                        id.idNumber?.takeIf { it.isNotEmpty() }?.let { idNum ->
                            SecretDetailRow(
                                label = "ID / Passport #",
                                value = idNum,
                                revealed = "identity_id" in revealedKeys,
                                onToggleReveal = { toggleKey("identity_id") },
                                onCopy = { viewModel.copyDirectSecret("ID / Passport #", idNum) },
                            )
                        }
                    }

                    opened.sshKeyDetails?.let { ssh ->
                        ssh.keyType?.takeIf { it.isNotEmpty() }?.let { kt ->
                            Text("Key Type: $kt", style = MaterialTheme.typography.bodySmall)
                        }
                        ssh.fingerprint?.takeIf { it.isNotEmpty() }?.let { fp ->
                            DetailRow(
                                label = "Fingerprint",
                                value = fp,
                                onCopy = { viewModel.copyPublicField("Fingerprint", fp) },
                            )
                        }
                        if (ssh.publicKey.isNotEmpty()) {
                            DetailRow(
                                label = "Public Key",
                                value = ssh.publicKey,
                                onCopy = { viewModel.copyPublicField("Public Key", ssh.publicKey) },
                            )
                        }
                        if (ssh.privateKey.isNotEmpty()) {
                            SecretDetailRow(
                                label = "Private Key",
                                value = ssh.privateKey,
                                revealed = "ssh_private" in revealedKeys,
                                onToggleReveal = { toggleKey("ssh_private") },
                                onCopy = { viewModel.copyDirectSecret("Private Key", ssh.privateKey) },
                            )
                        }
                    }

                    opened.apiCredentialDetails?.let { api ->
                        if (api.accessKeyId.isNotEmpty()) {
                            DetailRow(
                                label = "Access Key ID",
                                value = api.accessKeyId,
                                onCopy = { viewModel.copyPublicField("Access Key ID", api.accessKeyId) },
                            )
                        }
                        api.scope?.takeIf { it.isNotEmpty() }?.let { scope ->
                            DetailRow(
                                label = "Scope",
                                value = scope,
                                onCopy = { viewModel.copyPublicField("Scope", scope) },
                            )
                        }
                        api.expiresAtUnix?.let { exp ->
                            val iso = runCatching {
                                Instant.ofEpochSecond(exp).atZone(ZoneOffset.UTC).toLocalDate().toString()
                            }.getOrDefault(exp.toString())
                            Text("Expires: $iso", style = MaterialTheme.typography.bodySmall)
                        }
                    }

                    opened.notes?.takeIf { it.isNotEmpty() }?.let { notes ->
                        if (opened.itemType == MobileItemType.SECURE_NOTE) {
                            SecretDetailRow(
                                label = "Secure Note",
                                value = notes,
                                revealed = "secure_note" in revealedKeys,
                                onToggleReveal = { toggleKey("secure_note") },
                                onCopy = { viewModel.copyDirectSecret("Secure Note", notes) },
                            )
                        } else {
                            DetailRow(
                                label = "Notes",
                                value = notes,
                                onCopy = { viewModel.copyPublicField("Notes", notes) },
                            )
                        }
                    }

                    val visibleCustomFields = opened.customFields.filter { it.kind != "item_link" }
                    if (visibleCustomFields.isNotEmpty()) {
                        HorizontalDivider()
                        Text("Custom Fields", fontWeight = FontWeight.SemiBold)
                        visibleCustomFields.forEachIndexed { idx, cf ->
                            if (cf.kind == "hidden") {
                                val key = "cf_$idx"
                                SecretDetailRow(
                                    label = cf.label,
                                    value = cf.value,
                                    revealed = key in revealedKeys,
                                    onToggleReveal = { toggleKey(key) },
                                    onCopy = { viewModel.copyDirectSecret(cf.label, cf.value) },
                                )
                            } else {
                                DetailRow(
                                    label = cf.label,
                                    value = cf.value,
                                    onCopy = { viewModel.copyPublicField(cf.label, cf.value) },
                                )
                            }
                        }
                    }

                    if (uiState.status.unlocked) {
                        HorizontalDivider()
                        Button(
                            onClick = {
                                viewModel.saveOpenedCoyoteDrop(opened) {
                                    onDismiss()
                                }
                            },
                            enabled = !uiState.isBusy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Save to Vault")
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        },
    )
}
