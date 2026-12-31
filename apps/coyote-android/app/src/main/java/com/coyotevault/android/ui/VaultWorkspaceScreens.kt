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
import uniffi.coyote_mobile.MobileCustomField
import uniffi.coyote_mobile.MobileFileSummary
import uniffi.coyote_mobile.MobileGuardianInput
import uniffi.coyote_mobile.MobileIdentityDetails
import uniffi.coyote_mobile.MobileItemDetail
import uniffi.coyote_mobile.MobileItemInput
import uniffi.coyote_mobile.MobileItemType
import uniffi.coyote_mobile.MobileSecretField
import uniffi.coyote_mobile.MobileSshKeyAlgorithm
import uniffi.coyote_mobile.MobileSshKeyDetails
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SecurityAndSyncTabContent(
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    onPickSyncFolder: () -> Unit,
) {
    var nowUnix by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(uiState.guardianPasses) {
        while (uiState.guardianPasses.any { it.activeClaimUnlockAtUnix != null }) {
            delay(1_000L)
            nowUnix = System.currentTimeMillis() / 1000L
        }
    }

    // Velocity Guard acknowledgment
    var incidentStepUpPw by remember { mutableStateOf("") }

    // Personal & Shared folders
    var newPersonalFolderName by remember { mutableStateOf("") }
    var renameTargetFolderId by remember { mutableStateOf<String?>(null) }
    var renameFolderInput by remember { mutableStateOf("") }
    var newSharedFolderName by remember { mutableStateOf("") }
    var sharedInviteInputJson by remember { mutableStateOf("") }
    var inviteTargetSharedFolderId by remember { mutableStateOf<String?>(null) }
    var inviteMemberLabel by remember { mutableStateOf("") }
    var inviteMemberCardJson by remember { mutableStateOf("") }
    var revokeSharedStepUpPw by remember { mutableStateOf("") }

    // SimpleLogin BYOK
    var simpleloginApiKey by remember { mutableStateOf("") }
    var simpleloginBaseUrl by remember { mutableStateOf("") }

    // Trusted Contacts Owner Enrollment
    var showOwnerConfigForm by remember { mutableStateOf(false) }
    var ownerDisplayName by remember { mutableStateOf("") }
    var ownerThreshold by remember { mutableIntStateOf(2) }
    var ownerCooldownHours by remember { mutableIntStateOf(48) }
    var ownerVerificationQuestion by remember { mutableStateOf("") }
    val guardianDraftLabels = remember { mutableStateListOf("Contact 1", "Contact 2") }
    val guardianDraftCards = remember { mutableStateListOf("", "") }
    var ownerStepUpPw by remember { mutableStateOf("") }

    // Trusted Contacts Guardian Helper
    var guardianInviteToken by remember { mutableStateOf("") }
    var guardianStepUpPw by remember { mutableStateOf("") }
    var requestToken by remember { mutableStateOf("") }
    var challengeToken by remember { mutableStateOf("") }

    // Biometrics
    var biometricStepUpPw by remember { mutableStateOf("") }
    var biometricLabel by remember { mutableStateOf("Android Biometrics") }

    // Distress PIN
    var distressMasterPw by remember { mutableStateOf("") }
    var distressNewPin by remember { mutableStateOf("") }
    var distressConfirmPin by remember { mutableStateOf("") }
    var distressCandidateVerify by remember { mutableStateOf("") }

    // Master Password & CYQ1 Kit
    var kitStepUpPw by remember { mutableStateOf("") }
    var confirmKitRotation by remember { mutableStateOf(false) }
    var currentMasterForRotate by remember { mutableStateOf("") }
    var newMasterForRotate by remember { mutableStateOf("") }
    var confirmMasterForRotate by remember { mutableStateOf("") }

    // Authenticated Reset Local Vault
    var resetMasterPw by remember { mutableStateOf("") }
    var resetConfirmedSwitch by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        // 1. Velocity Guard Forensics Banner
        if (uiState.harvestIncidents.isNotEmpty() || uiState.status.pendingHarvestIncidents > 0u) {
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
                        Text(
                            text = "Blocked #10: ${inc.blockedTargetTitle ?: inc.blockedTargetId.take(8)} • Exposed in ${inc.windowSeconds}s window: ${inc.exposedItems.size}",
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
                        value = incidentStepUpPw,
                        onValueChange = { incidentStepUpPw = it },
                        label = "Master Password to Acknowledge",
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            val pw = incidentStepUpPw
                            incidentStepUpPw = ""
                            viewModel.acknowledgeHarvestIncidents(pw)
                        },
                        enabled = !uiState.isBusy && incidentStepUpPw.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Acknowledge & Clear Alert")
                    }
                }
            }
        }

        // 2. 512 KiB Blind-Pool Cloud Sync
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("512 KiB Blind-Pool Cloud Sync", fontWeight = FontWeight.SemiBold)
                uiState.status.blindChannelId?.let { ch ->
                    Text(
                        text = "Channel: ${ch.take(16)}…",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    text = uiState.syncFolderLabel?.let { "SAF Folder: $it" }
                        ?: "No Synced SAF Folder configured.",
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

        // 3. Personal & Post-Quantum Shared Folders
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
                        value = newPersonalFolderName,
                        onValueChange = { newPersonalFolderName = it },
                        label = { Text("New folder name") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = {
                            val name = newPersonalFolderName
                            newPersonalFolderName = ""
                            viewModel.createPersonalFolder(name)
                        },
                        enabled = !uiState.isBusy && newPersonalFolderName.isNotBlank(),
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
                                renameTargetFolderId = pf.folderId
                                renameFolderInput = pf.name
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
                        value = newSharedFolderName,
                        onValueChange = { newSharedFolderName = it },
                        label = { Text("New shared folder") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = {
                            val name = newSharedFolderName
                            newSharedFolderName = ""
                            viewModel.createSharedFolder(name)
                        },
                        enabled = !uiState.isBusy && newSharedFolderName.isNotBlank(),
                    ) {
                        Text("Create")
                    }
                }
                OutlinedTextField(
                    value = sharedInviteInputJson,
                    onValueChange = { sharedInviteInputJson = it },
                    label = { Text("Paste Shared Folder Invite JSON") },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = {
                        val inv = sharedInviteInputJson
                        sharedInviteInputJson = ""
                        viewModel.acceptSharedFolderInvite(inv)
                    },
                    enabled = !uiState.isBusy && sharedInviteInputJson.isNotBlank(),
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
                                        onClick = { inviteTargetSharedFolderId = sf.folderId }
                                    ) {
                                        Text("Invite Member")
                                    }
                                }
                            }
                            val roster = uiState.sharedFolderMembers[sf.folderId]
                            if (roster != null) {
                                if (sf.isOwner && roster.any { !it.isOwner }) {
                                    CoyotePasswordField(
                                        value = revokeSharedStepUpPw,
                                        onValueChange = { revokeSharedStepUpPw = it },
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
                                                    val pw = revokeSharedStepUpPw
                                                    revokeSharedStepUpPw = ""
                                                    viewModel.revokeSharedFolderMember(
                                                        masterPassword = pw,
                                                        folderId = sf.folderId,
                                                        memberFingerprint = member.fingerprint,
                                                    )
                                                },
                                                enabled = revokeSharedStepUpPw.isNotEmpty(),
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

                uiState.exportedSharedInviteJson?.let { invJson ->
                    OutlinedButton(
                        onClick = {
                            viewModel.copyPublicField("Shared Folder Invite JSON", invJson)
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Copy Minted Shared Invite JSON")
                    }
                }
            }
        }

        // 4. SimpleLogin BYOK Email Aliases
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
                    value = simpleloginApiKey,
                    onValueChange = { simpleloginApiKey = it },
                    label = "SimpleLogin API Key",
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = simpleloginBaseUrl,
                    onValueChange = { simpleloginBaseUrl = it },
                    label = { Text("Optional Custom HTTPS Base URL") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            val key = simpleloginApiKey
                            val base = simpleloginBaseUrl
                            simpleloginApiKey = ""
                            viewModel.configureSimplelogin(key, base)
                        },
                        enabled = !uiState.isBusy && simpleloginApiKey.isNotBlank(),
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

        // 5. Trusted Contact Emergency Recovery (ADR-036)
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

                uiState.emergencyStatus?.let { emg ->
                    if (emg.active) {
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
                }

                OutlinedButton(
                    onClick = { showOwnerConfigForm = !showOwnerConfigForm },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        if (showOwnerConfigForm) {
                            "Hide Owner Enrollment"
                        } else {
                            "Configure My Trusted Contacts"
                        }
                    )
                }

                if (showOwnerConfigForm) {
                    OutlinedTextField(
                        value = ownerDisplayName,
                        onValueChange = { ownerDisplayName = it },
                        label = { Text("Your Display Name (shown on Contact Passes)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = ownerVerificationQuestion,
                        onValueChange = { ownerVerificationQuestion = it },
                        label = { Text("Optional live-call verification question") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text("Waiting Timer:")
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(0, 24, 48, 72).forEach { hrs ->
                            FilterChip(
                                selected = ownerCooldownHours == hrs,
                                onClick = { ownerCooldownHours = hrs },
                                label = { Text("${hrs}h") },
                            )
                        }
                    }
                    Text("Quorum Threshold (${ownerThreshold} of ${guardianDraftLabels.size}):")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                if (ownerThreshold > 1) ownerThreshold -= 1
                            }
                        ) { Text("-") }
                        OutlinedButton(
                            onClick = {
                                if (ownerThreshold < guardianDraftLabels.size) ownerThreshold += 1
                            }
                        ) { Text("+") }
                        if (guardianDraftLabels.size < 8) {
                            OutlinedButton(
                                onClick = {
                                    val next = guardianDraftLabels.size + 1
                                    guardianDraftLabels.add("Contact $next")
                                    guardianDraftCards.add("")
                                }
                            ) { Text("+ Add Contact") }
                        }
                    }

                    for (idx in guardianDraftLabels.indices) {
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
                                    if (guardianDraftLabels.size > 1) {
                                        TextButton(
                                            onClick = {
                                                guardianDraftLabels.removeAt(idx)
                                                guardianDraftCards.removeAt(idx)
                                                if (ownerThreshold > guardianDraftLabels.size) {
                                                    ownerThreshold = guardianDraftLabels.size
                                                }
                                            }
                                        ) {
                                            Text("Remove", color = MaterialTheme.colorScheme.error)
                                        }
                                    }
                                }
                                OutlinedTextField(
                                    value = guardianDraftLabels[idx],
                                    onValueChange = { guardianDraftLabels[idx] = it },
                                    label = { Text("Contact Label") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = guardianDraftCards[idx],
                                    onValueChange = { guardianDraftCards[idx] = it },
                                    label = { Text("Paste .coyote-contact JSON") },
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                        }
                    }

                    CoyotePasswordField(
                        value = ownerStepUpPw,
                        onValueChange = { ownerStepUpPw = it },
                        label = "Master Password",
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                val pw = ownerStepUpPw
                                ownerStepUpPw = ""
                                val inputs = guardianDraftLabels.indices.map { i ->
                                    MobileGuardianInput(
                                        label = guardianDraftLabels[i].trim(),
                                        contactCardJson = guardianDraftCards[i].trim(),
                                    )
                                }
                                viewModel.configureTrustedContacts(
                                    masterPassword = pw,
                                    ownerDisplayName = ownerDisplayName,
                                    threshold = ownerThreshold.toUByte(),
                                    cooldownHours = ownerCooldownHours.toUShort(),
                                    verificationQuestion = ownerVerificationQuestion,
                                    guardians = inputs,
                                )
                            },
                            enabled = !uiState.isBusy &&
                                ownerStepUpPw.isNotEmpty() &&
                                ownerDisplayName.isNotBlank() &&
                                guardianDraftCards.all { it.isNotBlank() },
                        ) {
                            Text("Save Policy & Mint Invites")
                        }
                        if (uiState.status.emergencyRecoveryActive) {
                            OutlinedButton(
                                onClick = {
                                    val pw = ownerStepUpPw
                                    ownerStepUpPw = ""
                                    viewModel.disableTrustedContacts(pw)
                                },
                                enabled = !uiState.isBusy && ownerStepUpPw.isNotEmpty(),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    contentColor = MaterialTheme.colorScheme.error,
                                ),
                            ) {
                                Text("Disable")
                            }
                        }
                    }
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
                Text("Help a Friend Recover (Guardian Passes)", fontWeight = FontWeight.SemiBold)
                OutlinedTextField(
                    value = guardianInviteToken,
                    onValueChange = { guardianInviteToken = it },
                    label = { Text("Paste CYGI1-... Contact Invite") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val tok = guardianInviteToken
                        guardianInviteToken = ""
                        viewModel.acceptGuardianInvite(tok)
                    },
                    enabled = !uiState.isBusy && guardianInviteToken.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Accept Trusted Contact Pass")
                }

                if (uiState.guardianPasses.isNotEmpty()) {
                    CoyotePasswordField(
                        value = guardianStepUpPw,
                        onValueChange = { guardianStepUpPw = it },
                        label = "Your Master Password (Required to Approve)",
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
                        Text(
                            text = "4-Word Safety Phrase: ${info.sasPhrase}",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFFFFD54F),
                        )
                        info.requesterNote?.let { note ->
                            Text("Requester Note: $note", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    OutlinedTextField(
                        value = challengeToken,
                        onValueChange = { challengeToken = it },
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
                                pass.verificationQuestion?.let { question ->
                                    Text(
                                        text = "Live-Call Prompt: $question",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color(0xFFFFD54F),
                                    )
                                }
                                pass.activeClaimSasPhrase?.let { claimSas ->
                                    Text(
                                        text = "Active Claim Safety Phrase: $claimSas",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                pass.activeClaimRequesterNote?.let { note ->
                                    Text(
                                        text = "Claim Note: $note",
                                        style = MaterialTheme.typography.labelSmall,
                                    )
                                }
                                pass.activeClaimUnlockAtUnix?.let { unlockUnix ->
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
                                            val pw = guardianStepUpPw
                                            guardianStepUpPw = ""
                                            viewModel.startOrExportLocator(
                                                passId = pass.passId,
                                                requestToken = requestToken,
                                                masterPassword = pw,
                                            )
                                        },
                                        enabled = !uiState.isBusy &&
                                            requestToken.isNotBlank() &&
                                            guardianStepUpPw.isNotEmpty(),
                                    ) {
                                        Text("Step 1: CYEL1")
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            val pw = guardianStepUpPw
                                            guardianStepUpPw = ""
                                            viewModel.approveShareChallenge(
                                                passId = pass.passId,
                                                challengeToken = challengeToken,
                                                masterPassword = pw,
                                                requestToken = requestToken.ifBlank { null },
                                            )
                                        },
                                        enabled = !uiState.isBusy &&
                                            challengeToken.isNotBlank() &&
                                            guardianStepUpPw.isNotEmpty(),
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

                    uiState.exportedReplyToken?.let { reply ->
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
            }
        }

        // 6. Biometric AutoFill Enable & Disable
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
                    value = biometricStepUpPw,
                    onValueChange = { biometricStepUpPw = it },
                    label = "Current Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!uiState.status.biometricEnrolled) {
                    OutlinedTextField(
                        value = biometricLabel,
                        onValueChange = { biometricLabel = it },
                        label = { Text("Biometric Slot Label") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            val pw = biometricStepUpPw
                            biometricStepUpPw = ""
                            viewModel.enrollBiometrics(pw, biometricLabel)
                        },
                        enabled = !uiState.isBusy && biometricStepUpPw.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Enable Biometric AutoFill")
                    }
                } else {
                    OutlinedButton(
                        onClick = {
                            val pw = biometricStepUpPw
                            biometricStepUpPw = ""
                            viewModel.revokeBiometrics(pw)
                        },
                        enabled = !uiState.isBusy && biometricStepUpPw.isNotEmpty(),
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

        // 7. Emergency Distress PIN (Enroll + Confirm, Verify, Clear)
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
                    value = distressMasterPw,
                    onValueChange = { distressMasterPw = it },
                    label = "Current Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                CoyotePasswordField(
                    value = distressNewPin,
                    onValueChange = { distressNewPin = it },
                    label = "New Emergency Distress PIN (>= 8 chars)",
                    modifier = Modifier.fillMaxWidth(),
                )
                CoyotePasswordField(
                    value = distressConfirmPin,
                    onValueChange = { distressConfirmPin = it },
                    label = "Confirm Emergency Distress PIN",
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            val pw = distressMasterPw
                            val pin = distressNewPin
                            distressMasterPw = ""
                            distressNewPin = ""
                            distressConfirmPin = ""
                            viewModel.setDistressPin(pw, pin)
                        },
                        enabled = !uiState.isBusy &&
                            distressMasterPw.isNotEmpty() &&
                            distressNewPin.length >= 8 &&
                            distressNewPin == distressConfirmPin,
                    ) {
                        Text("Enroll PIN")
                    }
                    if (uiState.status.distressConfigured) {
                        OutlinedButton(
                            onClick = {
                                val pw = distressMasterPw
                                distressMasterPw = ""
                                viewModel.clearDistressPin(pw)
                            },
                            enabled = !uiState.isBusy && distressMasterPw.isNotEmpty(),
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
                    value = distressCandidateVerify,
                    onValueChange = { distressCandidateVerify = it },
                    label = "Test Candidate Distress PIN",
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = {
                        val candidate = distressCandidateVerify
                        distressCandidateVerify = ""
                        viewModel.verifyDistressPin(candidate)
                    },
                    enabled = !uiState.isBusy && distressCandidateVerify.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Verify Distress PIN (Non-Destructive)")
                }
            }
        }

        // 8. Master Password & CYQ1 Recovery Kit View / Rotation
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Master Password & CYQ1 Recovery Kit", fontWeight = FontWeight.SemiBold)
                CoyotePasswordField(
                    value = kitStepUpPw,
                    onValueChange = { kitStepUpPw = it },
                    label = "Current Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val pw = kitStepUpPw
                            kitStepUpPw = ""
                            viewModel.viewRecoveryKit(pw)
                        },
                        enabled = !uiState.isBusy && kitStepUpPw.isNotEmpty(),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("View CYQ1 Kit")
                    }
                    OutlinedButton(
                        onClick = { confirmKitRotation = true },
                        enabled = !uiState.isBusy && kitStepUpPw.isNotEmpty(),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Rotate CYQ1 Kit")
                    }
                }

                HorizontalDivider()
                Text("Rotate Master Password", style = MaterialTheme.typography.labelLarge)
                CoyotePasswordField(
                    value = currentMasterForRotate,
                    onValueChange = { currentMasterForRotate = it },
                    label = "Current Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                CoyotePasswordField(
                    value = newMasterForRotate,
                    onValueChange = { newMasterForRotate = it },
                    label = "New Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                CoyotePasswordField(
                    value = confirmMasterForRotate,
                    onValueChange = { confirmMasterForRotate = it },
                    label = "Confirm New Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val cur = currentMasterForRotate
                        val nxt = newMasterForRotate
                        currentMasterForRotate = ""
                        newMasterForRotate = ""
                        confirmMasterForRotate = ""
                        viewModel.rotateMasterPassword(cur, nxt)
                    },
                    enabled = !uiState.isBusy &&
                        currentMasterForRotate.isNotEmpty() &&
                        newMasterForRotate.isNotEmpty() &&
                        newMasterForRotate == confirmMasterForRotate,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Rotate Master Password")
                }
            }
        }

        // 9. Danger Zone — Authenticated Reset Local Vault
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
                    value = resetMasterPw,
                    onValueChange = { resetMasterPw = it },
                    label = "Current Master Password",
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(
                        checked = resetConfirmedSwitch,
                        onCheckedChange = { resetConfirmedSwitch = it },
                    )
                    Text(
                        text = "I have my CYQ1 kit & Master Password",
                        modifier = Modifier.padding(start = 10.dp),
                    )
                }
                Button(
                    onClick = {
                        val pw = resetMasterPw
                        resetMasterPw = ""
                        resetConfirmedSwitch = false
                        viewModel.resetLocalVaultAuthenticated(pw)
                    },
                    enabled = !uiState.isBusy && resetMasterPw.isNotEmpty() && resetConfirmedSwitch,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Reset Local Vault")
                }
            }
        }

        Spacer(Modifier.height(28.dp))
    }

    if (renameTargetFolderId != null) {
        AlertDialog(
            onDismissRequest = { renameTargetFolderId = null },
            title = { Text("Rename Personal Folder") },
            text = {
                OutlinedTextField(
                    value = renameFolderInput,
                    onValueChange = { renameFolderInput = it },
                    label = { Text("Folder Name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val fid = renameTargetFolderId ?: return@Button
                        renameTargetFolderId = null
                        viewModel.renamePersonalFolder(fid, renameFolderInput)
                    },
                    enabled = renameFolderInput.isNotBlank(),
                ) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { renameTargetFolderId = null }) { Text("Cancel") }
            },
        )
    }

    if (inviteTargetSharedFolderId != null) {
        AlertDialog(
            onDismissRequest = { inviteTargetSharedFolderId = null },
            title = { Text("Invite Shared Folder Member") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = inviteMemberLabel,
                        onValueChange = { inviteMemberLabel = it },
                        label = { Text("Member Label") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = inviteMemberCardJson,
                        onValueChange = { inviteMemberCardJson = it },
                        label = { Text("Paste .coyote-contact JSON") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val fid = inviteTargetSharedFolderId ?: return@Button
                        val lbl = inviteMemberLabel
                        val card = inviteMemberCardJson
                        inviteTargetSharedFolderId = null
                        inviteMemberLabel = ""
                        inviteMemberCardJson = ""
                        viewModel.inviteSharedFolderMember(fid, lbl, card)
                    },
                    enabled = inviteMemberLabel.isNotBlank() && inviteMemberCardJson.isNotBlank(),
                ) { Text("Mint Invite") }
            },
            dismissButton = {
                TextButton(onClick = { inviteTargetSharedFolderId = null }) { Text("Cancel") }
            },
        )
    }

    if (confirmKitRotation) {
        AlertDialog(
            onDismissRequest = { confirmKitRotation = false },
            title = { Text("Rotate CYQ1 Recovery Kit?") },
            text = {
                Text(
                    "Rotating your CYQ1 kit invalidates your previously printed paper kit and migrates your synced blind channel. You must save the newly generated CYQ1 kit."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val pw = kitStepUpPw
                        kitStepUpPw = ""
                        confirmKitRotation = false
                        viewModel.rotateRecoveryKit(pw)
                    },
                ) { Text("Rotate Kit") }
            },
            dismissButton = {
                TextButton(onClick = { confirmKitRotation = false }) { Text("Cancel") }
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
                        detail.card?.let { card ->
                            if (card.cardholderName.isNotEmpty()) {
                                DetailRow(
                                    label = "Cardholder",
                                    value = card.cardholderName,
                                    onCopy = {
                                        viewModel.copyPublicField("Cardholder", card.cardholderName)
                                    },
                                )
                            }
                            card.brand?.let { Text("Brand: $it", style = MaterialTheme.typography.bodySmall) }
                            if (card.cardNumber.isNotEmpty()) {
                                SecretDetailRow(
                                    label = "Card Number",
                                    value = card.cardNumber,
                                    revealed = revealPrimarySecret,
                                    onToggleReveal = { revealPrimarySecret = !revealPrimarySecret },
                                    onCopy = {
                                        viewModel.copySecretField(
                                            detail.itemId,
                                            MobileSecretField.PasswordOrPrimary,
                                            "Card Number",
                                        )
                                    },
                                )
                            }
                            if (card.expiryMonth != null || card.expiryYear != null) {
                                val mm = card.expiryMonth?.toString()?.padStart(2, '0') ?: "--"
                                val yy = card.expiryYear?.toString() ?: "----"
                                Text("Expires: $mm/$yy", style = MaterialTheme.typography.bodySmall)
                            }
                            card.cvv?.takeIf { it.isNotEmpty() }?.let { cvvVal ->
                                SecretDetailRow(
                                    label = "CVV",
                                    value = cvvVal,
                                    revealed = revealCardCvv,
                                    onToggleReveal = { revealCardCvv = !revealCardCvv },
                                    onCopy = {
                                        viewModel.copySecretField(
                                            detail.itemId,
                                            MobileSecretField.CardCvv,
                                            "Card CVV",
                                        )
                                    },
                                )
                            }
                            card.pin?.takeIf { it.isNotEmpty() }?.let { pinVal ->
                                SecretDetailRow(
                                    label = "PIN",
                                    value = pinVal,
                                    revealed = revealCardPin,
                                    onToggleReveal = { revealCardPin = !revealCardPin },
                                    onCopy = {
                                        viewModel.copySecretField(
                                            detail.itemId,
                                            MobileSecretField.CardPin,
                                            "Card PIN",
                                        )
                                    },
                                )
                            }
                            card.billingZip?.takeIf { it.isNotEmpty() }?.let {
                                Text("Billing ZIP: $it", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }

                    MobileItemType.IDENTITY -> {
                        detail.identity?.let { id ->
                            if (id.fullName.isNotEmpty()) {
                                DetailRow(
                                    label = "Full Name",
                                    value = id.fullName,
                                    onCopy = { viewModel.copyPublicField("Full Name", id.fullName) },
                                )
                            }
                            id.email?.takeIf { it.isNotEmpty() }?.let { em ->
                                DetailRow(
                                    label = "Email",
                                    value = em,
                                    onCopy = { viewModel.copyPublicField("Email", em) },
                                )
                            }
                            id.phone?.takeIf { it.isNotEmpty() }?.let { ph ->
                                DetailRow(
                                    label = "Phone",
                                    value = ph,
                                    onCopy = { viewModel.copyPublicField("Phone", ph) },
                                )
                            }
                            id.company?.takeIf { it.isNotEmpty() }?.let {
                                Text("Company: $it", style = MaterialTheme.typography.bodySmall)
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
                            id.idNumber?.takeIf { it.isNotEmpty() }?.let { idNum ->
                                SecretDetailRow(
                                    label = "ID / Passport #",
                                    value = idNum,
                                    revealed = revealIdNumber,
                                    onToggleReveal = { revealIdNumber = !revealIdNumber },
                                    onCopy = {
                                        viewModel.copySecretField(
                                            detail.itemId,
                                            MobileSecretField.IdentityIdNumber,
                                            "ID Number",
                                        )
                                    },
                                )
                            }
                        }
                    }

                    MobileItemType.SSH_KEY -> {
                        if (detail.username.isNotEmpty()) {
                            DetailRow(
                                label = "Username / Host",
                                value = detail.username,
                                onCopy = {
                                    viewModel.copyPublicField("Username / Host", detail.username)
                                },
                            )
                        }
                        detail.sshKey?.let { ssh ->
                            ssh.keyType?.let {
                                Text("Algorithm: $it", style = MaterialTheme.typography.bodySmall)
                            }
                            ssh.fingerprint?.takeIf { it.isNotEmpty() }?.let { fp ->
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
                                    revealed = revealPrimarySecret,
                                    onToggleReveal = { revealPrimarySecret = !revealPrimarySecret },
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
                    }

                    MobileItemType.API_CREDENTIAL -> {
                        detail.apiCredential?.let { api ->
                            if (api.accessKeyId.isNotEmpty()) {
                                DetailRow(
                                    label = "Access Key ID",
                                    value = api.accessKeyId,
                                    onCopy = {
                                        viewModel.copyPublicField("Access Key ID", api.accessKeyId)
                                    },
                                )
                            }
                            api.scope?.takeIf { it.isNotEmpty() }?.let {
                                Text("Scope: $it", style = MaterialTheme.typography.bodySmall)
                            }
                            api.expiresAtUnix?.let { expUnix ->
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
                                revealed = revealPrimarySecret,
                                onToggleReveal = { revealPrimarySecret = !revealPrimarySecret },
                                onCopy = {
                                    viewModel.copySecretField(
                                        detail.itemId,
                                        MobileSecretField.PasswordOrPrimary,
                                        "API Secret Token",
                                    )
                                },
                            )
                        }
                        detail.url?.let { u ->
                            DetailRow(
                                label = "Endpoint URL",
                                value = u,
                                onCopy = { viewModel.copyPublicField("Endpoint URL", u) },
                            )
                        }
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
                        viewModel.unshareItemToPersonal(detail.itemId, pw)
                    },
                    enabled = unshareMasterPassword.isNotEmpty(),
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
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun UnifiedItemEditorDialog(
    existing: MobileItemDetail?,
    uiState: CoyoteUiState,
    viewModel: CoyoteMobileViewModel,
    onDismiss: () -> Unit,
) {
    var itemType by remember(existing?.itemId) {
        mutableStateOf(existing?.itemType ?: MobileItemType.LOGIN)
    }
    var title by remember(existing?.itemId) { mutableStateOf(existing?.title.orEmpty()) }
    var favorite by remember(existing?.itemId) { mutableStateOf(existing?.favorite ?: false) }
    var tagsCsv by remember(existing?.itemId) {
        mutableStateOf(existing?.tags?.joinToString(", ").orEmpty())
    }
    var personalFolderId by remember(existing?.itemId) {
        mutableStateOf(existing?.personalFolderId)
    }
    var sharedFolderId by remember(existing?.itemId) {
        mutableStateOf(existing?.folderId)
    }
    var stepUpPassword by remember(existing?.itemId) { mutableStateOf("") }

    // Login / common fields
    var username by remember(existing?.itemId) { mutableStateOf(existing?.username.orEmpty()) }
    var password by remember(existing?.itemId) { mutableStateOf(existing?.password.orEmpty()) }
    var url by remember(existing?.itemId) { mutableStateOf(existing?.url.orEmpty()) }
    var totpUri by remember(existing?.itemId) { mutableStateOf("") }
    var clearTotp by remember(existing?.itemId) { mutableStateOf(false) }
    var notes by remember(existing?.itemId) { mutableStateOf(existing?.notes.orEmpty()) }

    // Payment Card fields
    var cardholderName by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.cardholderName.orEmpty())
    }
    var cardBrand by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.brand.orEmpty())
    }
    var cardNumber by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.cardNumber.orEmpty())
    }
    var cardExpMonth by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.expiryMonth?.toString().orEmpty())
    }
    var cardExpYear by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.expiryYear?.toString().orEmpty())
    }
    var cardCvv by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.cvv.orEmpty())
    }
    var cardPin by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.pin.orEmpty())
    }
    var cardZip by remember(existing?.itemId) {
        mutableStateOf(existing?.card?.billingZip.orEmpty())
    }

    // Identity fields
    var idFullName by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.fullName.orEmpty())
    }
    var idEmail by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.email.orEmpty())
    }
    var idPhone by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.phone.orEmpty())
    }
    var idCompany by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.company.orEmpty())
    }
    var idAddress1 by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.addressLine1.orEmpty())
    }
    var idAddress2 by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.addressLine2.orEmpty())
    }
    var idCity by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.city.orEmpty())
    }
    var idState by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.stateOrRegion.orEmpty())
    }
    var idPostal by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.postalCode.orEmpty())
    }
    var idCountry by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.country.orEmpty())
    }
    var idNumber by remember(existing?.itemId) {
        mutableStateOf(existing?.identity?.idNumber.orEmpty())
    }

    // SSH Key fields
    var sshKeyType by remember(existing?.itemId) {
        mutableStateOf(existing?.sshKey?.keyType.orEmpty())
    }
    var sshFingerprint by remember(existing?.itemId) {
        mutableStateOf(existing?.sshKey?.fingerprint.orEmpty())
    }
    var sshPublicKey by remember(existing?.itemId) {
        mutableStateOf(existing?.sshKey?.publicKey.orEmpty())
    }
    var sshPrivateKey by remember(existing?.itemId) {
        mutableStateOf(existing?.sshKey?.privateKey.orEmpty())
    }

    // API Credential fields
    var apiAccessKeyId by remember(existing?.itemId) {
        mutableStateOf(existing?.apiCredential?.accessKeyId.orEmpty())
    }
    var apiScope by remember(existing?.itemId) {
        mutableStateOf(existing?.apiCredential?.scope.orEmpty())
    }
    var apiExpiresText by remember(existing?.itemId) {
        mutableStateOf(
            existing?.apiCredential?.expiresAtUnix?.let { ts ->
                runCatching {
                    Instant.ofEpochSecond(ts).atZone(ZoneOffset.UTC).toLocalDate().toString()
                }.getOrDefault(ts.toString())
            }.orEmpty()
        )
    }
    var localValidationError by remember(existing?.itemId) {
        mutableStateOf<String?>(null)
    }

    val customFields = remember(existing?.itemId) {
        mutableStateListOf<MobileCustomField>().apply {
            existing?.customFields
                ?.filter { it.kind != "item_link" }
                ?.forEach { add(it.copy()) }
        }
    }

    val requiresSharedStepUp = sharedFolderId != existing?.folderId && sharedFolderId != null

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(if (existing == null) "New ${itemTypeLabel(itemType)}" else "Edit ${existing.title}")
        },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                (localValidationError ?: uiState.errorMessage)?.let { err ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = err,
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
                                selected = itemType == candidate,
                                onClick = {
                                    itemType = candidate
                                    localValidationError = null
                                },
                                label = { Text(itemTypeLabel(candidate)) },
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("Title") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                when (itemType) {
                    MobileItemType.LOGIN -> {
                        OutlinedTextField(
                            value = username,
                            onValueChange = { username = it },
                            label = { Text("Username or Email") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (uiState.status.simpleloginConfigured) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(
                                    onClick = {
                                        viewModel.createAliasForEditor(
                                            MobileAliasKind.WORD,
                                            title.ifBlank { null },
                                        ) { username = it }
                                    }
                                ) { Text("Word Alias") }
                                OutlinedButton(
                                    onClick = {
                                        viewModel.createAliasForEditor(
                                            MobileAliasKind.UUID,
                                            title.ifBlank { null },
                                        ) { username = it }
                                    }
                                ) { Text("UUID Alias") }
                            }
                        }
                        CoyotePasswordField(
                            value = password,
                            onValueChange = { password = it },
                            label = "Password",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = { password = viewModel.generateQuickPassword() }
                            ) { Text("Random") }
                            OutlinedButton(
                                onClick = { password = viewModel.generateQuickPassphrase() }
                            ) { Text("Passphrase") }
                        }
                        OutlinedTextField(
                            value = url,
                            onValueChange = { url = it },
                            label = { Text("Website URL or android://") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        CoyotePasswordField(
                            value = totpUri,
                            onValueChange = {
                                totpUri = it
                                if (it.isNotBlank()) clearTotp = false
                            },
                            label = if (existing?.hasTotp == true) {
                                "Replace 2FA Secret (leave blank to keep)"
                            } else {
                                "2FA Secret / otpauth:// (optional)"
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (existing?.hasTotp == true) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Switch(
                                    checked = clearTotp,
                                    onCheckedChange = {
                                        clearTotp = it
                                        if (it) totpUri = ""
                                    },
                                )
                                Text(
                                    text = "Remove existing 2FA secret",
                                    modifier = Modifier.padding(start = 10.dp),
                                )
                            }
                        }
                    }

                    MobileItemType.SECURE_NOTE -> {
                        OutlinedTextField(
                            value = notes,
                            onValueChange = { notes = it },
                            label = { Text("Encrypted Note") },
                            minLines = 4,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    MobileItemType.PAYMENT_CARD -> {
                        OutlinedTextField(
                            value = cardholderName,
                            onValueChange = { cardholderName = it },
                            label = { Text("Cardholder Name") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = cardBrand,
                            onValueChange = { cardBrand = it },
                            label = { Text("Brand (Visa, Mastercard, Amex…)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        CoyotePasswordField(
                            value = cardNumber,
                            onValueChange = { cardNumber = it },
                            label = "Card Number",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = cardExpMonth,
                                onValueChange = {
                                    cardExpMonth = it
                                    localValidationError = null
                                },
                                label = { Text("Exp MM") },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Number,
                                ),
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = cardExpYear,
                                onValueChange = {
                                    cardExpYear = it
                                    localValidationError = null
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
                            value = cardCvv,
                            onValueChange = { cardCvv = it },
                            label = "CVV",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        CoyotePasswordField(
                            value = cardPin,
                            onValueChange = { cardPin = it },
                            label = "Card PIN (optional)",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = cardZip,
                            onValueChange = { cardZip = it },
                            label = { Text("Billing ZIP / Postal Code") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    MobileItemType.IDENTITY -> {
                        OutlinedTextField(
                            value = idFullName,
                            onValueChange = { idFullName = it },
                            label = { Text("Full Name") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = idEmail,
                            onValueChange = { idEmail = it },
                            label = { Text("Email") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = idPhone,
                            onValueChange = { idPhone = it },
                            label = { Text("Phone") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = idCompany,
                            onValueChange = { idCompany = it },
                            label = { Text("Company") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = idAddress1,
                            onValueChange = { idAddress1 = it },
                            label = { Text("Address Line 1") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = idAddress2,
                            onValueChange = { idAddress2 = it },
                            label = { Text("Address Line 2") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = idCity,
                                onValueChange = { idCity = it },
                                label = { Text("City") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = idState,
                                onValueChange = { idState = it },
                                label = { Text("State/Region") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = idPostal,
                                onValueChange = { idPostal = it },
                                label = { Text("Postal Code") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = idCountry,
                                onValueChange = { idCountry = it },
                                label = { Text("Country") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        CoyotePasswordField(
                            value = idNumber,
                            onValueChange = { idNumber = it },
                            label = "Government / Passport ID Number",
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    MobileItemType.SSH_KEY -> {
                        Text("Generate OpenSSH Keypair in Rust:", style = MaterialTheme.typography.labelMedium)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(
                                onClick = {
                                    viewModel.generateSshKeypairForEditor(
                                        MobileSshKeyAlgorithm.ED25519,
                                        title.ifBlank { null },
                                    ) { pair ->
                                        sshKeyType = pair.keyType
                                        sshFingerprint = pair.fingerprint
                                        sshPublicKey = pair.publicKey
                                        sshPrivateKey = pair.privateKey
                                    }
                                }
                            ) { Text("Ed25519") }
                            OutlinedButton(
                                onClick = {
                                    viewModel.generateSshKeypairForEditor(
                                        MobileSshKeyAlgorithm.ECDSA_P256,
                                        title.ifBlank { null },
                                    ) { pair ->
                                        sshKeyType = pair.keyType
                                        sshFingerprint = pair.fingerprint
                                        sshPublicKey = pair.publicKey
                                        sshPrivateKey = pair.privateKey
                                    }
                                }
                            ) { Text("P-256") }
                            OutlinedButton(
                                onClick = {
                                    viewModel.generateSshKeypairForEditor(
                                        MobileSshKeyAlgorithm.ECDSA_P384,
                                        title.ifBlank { null },
                                    ) { pair ->
                                        sshKeyType = pair.keyType
                                        sshFingerprint = pair.fingerprint
                                        sshPublicKey = pair.publicKey
                                        sshPrivateKey = pair.privateKey
                                    }
                                }
                            ) { Text("P-384") }
                        }
                        OutlinedTextField(
                            value = username,
                            onValueChange = { username = it },
                            label = { Text("Default User / Host (optional)") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Ascii,
                                autoCorrectEnabled = false,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = sshPublicKey,
                            onValueChange = { sshPublicKey = it },
                            label = { Text("Public Key (ssh-ed25519 / ecdsa-sha2-*)") },
                            minLines = 2,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Ascii,
                                autoCorrectEnabled = false,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = sshPrivateKey,
                            onValueChange = { sshPrivateKey = it },
                            label = { Text("Private Key PEM") },
                            minLines = 3,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Ascii,
                                autoCorrectEnabled = false,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (sshFingerprint.isNotEmpty()) {
                            Text(
                                text = "Fingerprint: $sshFingerprint",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }

                    MobileItemType.API_CREDENTIAL -> {
                        OutlinedTextField(
                            value = apiAccessKeyId,
                            onValueChange = { apiAccessKeyId = it },
                            label = { Text("Access Key ID / Client ID") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        CoyotePasswordField(
                            value = password,
                            onValueChange = { password = it },
                            label = "Secret Token / API Key",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedButton(
                            onClick = { password = viewModel.generateQuickPassword() }
                        ) { Text("Generate Random Token") }
                        OutlinedTextField(
                            value = apiScope,
                            onValueChange = { apiScope = it },
                            label = { Text("Scopes (optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = url,
                            onValueChange = { url = it },
                            label = { Text("Endpoint URL (optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = apiExpiresText,
                            onValueChange = {
                                apiExpiresText = it
                                localValidationError = null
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
                }

                // Folder assignment
                if (uiState.personalFolders.isNotEmpty() || uiState.sharedFolders.isNotEmpty()) {
                    HorizontalDivider()
                    Text("Folder Assignment", fontWeight = FontWeight.SemiBold)
                    if (existing?.folderId != null) {
                        Text(
                            text = "Shared Folder item — use \"Unshare to Personal\" in item details to move out.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    } else {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilterChip(
                                selected = personalFolderId == null && sharedFolderId == null,
                                onClick = {
                                    personalFolderId = null
                                    sharedFolderId = null
                                },
                                label = { Text("Unfiled Personal") },
                            )
                            uiState.personalFolders.forEach { pf ->
                                FilterChip(
                                    selected = personalFolderId == pf.folderId && sharedFolderId == null,
                                    onClick = {
                                        personalFolderId = pf.folderId
                                        sharedFolderId = null
                                    },
                                    label = { Text("Folder: ${pf.name}") },
                                )
                            }
                            uiState.sharedFolders.forEach { sf ->
                                FilterChip(
                                    selected = sharedFolderId == sf.folderId,
                                    onClick = {
                                        sharedFolderId = sf.folderId
                                        personalFolderId = null
                                    },
                                    label = { Text("Shared: ${sf.name}") },
                                )
                            }
                        }
                        if (requiresSharedStepUp) {
                            CoyotePasswordField(
                                value = stepUpPassword,
                                onValueChange = { stepUpPassword = it },
                                label = "Master Password (Required for Shared Folder)",
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }

                // Custom Fields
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
                                customFields.add(MobileCustomField(label = "", kind = "text", value = ""))
                            }
                        ) { Text("+ Text") }
                        TextButton(
                            onClick = {
                                customFields.add(MobileCustomField(label = "", kind = "hidden", value = ""))
                            }
                        ) { Text("+ Hidden") }
                        TextButton(
                            onClick = {
                                customFields.add(MobileCustomField(label = "URL", kind = "url", value = ""))
                            }
                        ) { Text("+ URL") }
                    }
                }
                for (idx in customFields.indices) {
                    val cf = customFields[idx]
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
                                TextButton(onClick = { customFields.removeAt(idx) }) {
                                    Text("Remove", color = MaterialTheme.colorScheme.error)
                                }
                            }
                            OutlinedTextField(
                                value = cf.label,
                                onValueChange = { customFields[idx] = cf.copy(label = it) },
                                label = { Text("Field Label") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            if (cf.kind == "hidden") {
                                CoyotePasswordField(
                                    value = cf.value,
                                    onValueChange = { customFields[idx] = cf.copy(value = it) },
                                    label = "Hidden Value",
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            } else {
                                OutlinedTextField(
                                    value = cf.value,
                                    onValueChange = { customFields[idx] = cf.copy(value = it) },
                                    label = { Text(if (cf.kind == "url") "Additional URL" else "Value") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                        }
                    }
                }

                if (itemType != MobileItemType.SECURE_NOTE) {
                    OutlinedTextField(
                        value = notes,
                        onValueChange = { notes = it },
                        label = { Text("Notes (optional)") },
                        minLines = 2,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                OutlinedTextField(
                    value = tagsCsv,
                    onValueChange = { tagsCsv = it },
                    label = { Text("Tags (comma-separated)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(checked = favorite, onCheckedChange = { favorite = it })
                    Text("Favorite", modifier = Modifier.padding(start = 10.dp))
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    localValidationError = null
                    val tags = tagsCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    val cardPayload = if (itemType == MobileItemType.PAYMENT_CARD) {
                        val trimmedMonth = cardExpMonth.trim()
                        val parsedMonth: UByte? = if (trimmedMonth.isEmpty()) {
                            null
                        } else {
                            val m = trimmedMonth.toIntOrNull()
                            if (m == null || m !in 1..12) {
                                localValidationError =
                                    "Card expiry month must be a number between 1 and 12 (or left blank)."
                                return@Button
                            }
                            m.toUByte()
                        }
                        val trimmedYear = cardExpYear.trim()
                        val parsedYear: UShort? = if (trimmedYear.isEmpty()) {
                            null
                        } else {
                            val y = trimmedYear.toIntOrNull()
                            if (y == null || y !in 2000..2200) {
                                localValidationError =
                                    "Card expiry year must be a 4-digit year between 2000 and 2200 (or left blank)."
                                return@Button
                            }
                            y.toUShort()
                        }
                        MobileCardDetails(
                            cardholderName = cardholderName.trim(),
                            brand = cardBrand.trim().ifEmpty { null },
                            cardNumber = cardNumber.trim(),
                            expiryMonth = parsedMonth,
                            expiryYear = parsedYear,
                            cvv = cardCvv.trim().ifEmpty { null },
                            pin = cardPin.trim().ifEmpty { null },
                            billingZip = cardZip.trim().ifEmpty { null },
                        )
                    } else {
                        null
                    }
                    val identityPayload = if (itemType == MobileItemType.IDENTITY) {
                        MobileIdentityDetails(
                            fullName = idFullName.trim(),
                            email = idEmail.trim().ifEmpty { null },
                            phone = idPhone.trim().ifEmpty { null },
                            company = idCompany.trim().ifEmpty { null },
                            addressLine1 = idAddress1.trim().ifEmpty { null },
                            addressLine2 = idAddress2.trim().ifEmpty { null },
                            city = idCity.trim().ifEmpty { null },
                            stateOrRegion = idState.trim().ifEmpty { null },
                            postalCode = idPostal.trim().ifEmpty { null },
                            country = idCountry.trim().ifEmpty { null },
                            idNumber = idNumber.trim().ifEmpty { null },
                        )
                    } else {
                        null
                    }
                    val sshPayload = if (itemType == MobileItemType.SSH_KEY) {
                        MobileSshKeyDetails(
                            publicKey = sshPublicKey.trim(),
                            privateKey = sshPrivateKey,
                            fingerprint = sshFingerprint.trim().ifEmpty { null },
                            keyType = sshKeyType.trim().ifEmpty { null },
                        )
                    } else {
                        null
                    }
                    val apiPayload = if (itemType == MobileItemType.API_CREDENTIAL) {
                        val parsedExpiry = parseStrictOptionalExpiryUnix(apiExpiresText).getOrElse {
                            localValidationError = "API expiry date must use YYYY-MM-DD format."
                            return@Button
                        }
                        MobileApiCredentialDetails(
                            accessKeyId = apiAccessKeyId.trim(),
                            scope = apiScope.trim().ifEmpty { null },
                            expiresAtUnix = parsedExpiry,
                        )
                    } else {
                        null
                    }

                    val primaryPassword = when (itemType) {
                        MobileItemType.LOGIN, MobileItemType.API_CREDENTIAL -> password
                        else -> ""
                    }
                    val primaryUsername = when (itemType) {
                        MobileItemType.LOGIN, MobileItemType.SSH_KEY -> username.trim()
                        else -> ""
                    }
                    val pwStepUp = stepUpPassword.trim().ifEmpty { null }
                    stepUpPassword = ""

                    viewModel.saveUnifiedItem(
                        MobileItemInput(
                            itemId = existing?.itemId,
                            itemType = itemType,
                            title = title.trim(),
                            username = primaryUsername,
                            password = primaryPassword,
                            url = url.trim().ifEmpty { null },
                            notes = notes.ifBlank { null },
                            totpUri = if (itemType == MobileItemType.LOGIN) {
                                totpUri.trim().ifEmpty { null }
                            } else {
                                null
                            },
                            clearTotp = itemType == MobileItemType.LOGIN && clearTotp,
                            favorite = favorite,
                            personalFolderId = personalFolderId,
                            folderId = sharedFolderId,
                            stepUpMasterPassword = pwStepUp,
                            tags = tags,
                            customFields = customFields.toList(),
                            card = cardPayload,
                            identity = identityPayload,
                            sshKey = sshPayload,
                            apiCredential = apiPayload,
                        ),
                        onSaved = onDismiss,
                    )
                },
                enabled = !uiState.isBusy &&
                    title.isNotBlank() &&
                    (!requiresSharedStepUp || stepUpPassword.isNotEmpty()),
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
