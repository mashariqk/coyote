// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Portability, Trusted Contact Emergency Recovery, FIDO Passkey (CXF), and Coyote Drop (CYDP1-)
// Jetpack Compose screens and lifecycle-aware modal dialogs extracted from
// `VaultWorkspaceScreens.kt` to keep every Android UI module comfortably below 3,800 LOC.

package com.coyotevault.android.ui

import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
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
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import uniffi.coyote_mobile.MobileCoyoteDropCreated
import uniffi.coyote_mobile.MobileCoyoteDropOpened
import uniffi.coyote_mobile.MobileCoyoteDropTtl
import uniffi.coyote_mobile.MobileFidoCxfExport
import uniffi.coyote_mobile.MobileGuardianInput
import uniffi.coyote_mobile.MobileItemDetail
import uniffi.coyote_mobile.MobileItemType
import uniffi.coyote_mobile.MobileStepUpAuth
import java.time.Instant
import java.time.ZoneOffset

@Composable
internal fun SecurityPasskeyPortabilityCard(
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SecurityTrustedContactsCard(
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
internal fun SecurityCoyoteDropCard(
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
    val lifecycleOwner = LocalLifecycleOwner.current
    var useContactMode by remember(detail.itemId) { mutableStateOf(false) }
    var recipientContactJson by remember(detail.itemId) { mutableStateOf("") }
    var selectedTtl by remember(detail.itemId) { mutableStateOf(MobileCoyoteDropTtl.TWENTY_FOUR_HOURS) }
    var senderNote by remember(detail.itemId) { mutableStateOf("") }
    var stepUpPassword by remember(detail.itemId) { mutableStateOf("") }
    var stepUpPromptVisible by remember(detail.itemId) { mutableStateOf(false) }
    var createdDrop by remember(detail.itemId) { mutableStateOf<MobileCoyoteDropCreated?>(null) }
    var revealPassphrase by remember(detail.itemId) { mutableStateOf(false) }
    var wasUnlocked by remember(detail.itemId) { mutableStateOf(unlocked) }
    var dropLifecycleEpoch by remember(detail.itemId) { mutableLongStateOf(0L) }

    val needsStepUp = stepUpPromptVisible

    fun clearCreatedDropOutput() {
        dropLifecycleEpoch += 1L
        createdDrop = null
        revealPassphrase = false
    }

    LaunchedEffect(unlocked) {
        if (wasUnlocked && !unlocked) {
            dropLifecycleEpoch += 1L
            recipientContactJson = ""
            senderNote = ""
            stepUpPassword = ""
            stepUpPromptVisible = false
            createdDrop = null
            revealPassphrase = false
        }
        wasUnlocked = unlocked
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                dropLifecycleEpoch += 1L
                stepUpPassword = ""
                stepUpPromptVisible = false
                createdDrop = null
                revealPassphrase = false
                if (!viewModel.isExternalDocumentPickerActive()) {
                    recipientContactJson = ""
                    senderNote = ""
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    val launchContactPicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            val expectedEpoch = dropLifecycleEpoch
            viewModel.readBoundedUtf8FromUri(uri, maxBytes = 64 * 1024) { loaded ->
                if (
                    dropLifecycleEpoch == expectedEpoch &&
                    lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) &&
                    loaded != recipientContactJson
                ) {
                    recipientContactJson = loaded
                    clearCreatedDropOutput()
                }
            }
        }
    }

    fun executeDrop(expectedEpoch: Long = dropLifecycleEpoch) {
        if (
            dropLifecycleEpoch != expectedEpoch ||
            !lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        ) {
            return
        }
        val cleanedNote = senderNote.trim().ifEmpty { null }
        if (useContactMode) {
            viewModel.createCoyoteDropForContact(
                itemId = detail.itemId,
                recipientContactJson = recipientContactJson,
                ttl = selectedTtl,
                senderNote = cleanedNote,
                onStepUpRequired = {
                    if (
                        dropLifecycleEpoch == expectedEpoch &&
                        lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                    ) {
                        stepUpPromptVisible = true
                    }
                },
                onCreated = { created ->
                    if (
                        dropLifecycleEpoch == expectedEpoch &&
                        lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                    ) {
                        createdDrop = created
                        revealPassphrase = false
                    }
                },
            )
        } else {
            viewModel.createCoyoteDropWithPassphrase(
                itemId = detail.itemId,
                ttl = selectedTtl,
                senderNote = cleanedNote,
                onStepUpRequired = {
                    if (
                        dropLifecycleEpoch == expectedEpoch &&
                        lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                    ) {
                        stepUpPromptVisible = true
                    }
                },
                onCreated = { created ->
                    if (
                        dropLifecycleEpoch == expectedEpoch &&
                        lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                    ) {
                        createdDrop = created
                        revealPassphrase = false
                    }
                },
            )
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            dropLifecycleEpoch += 1L
            recipientContactJson = ""
            senderNote = ""
            stepUpPassword = ""
            stepUpPromptVisible = false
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
                        enabled = !isBusy,
                        onClick = {
                            if (useContactMode) {
                                useContactMode = false
                                clearCreatedDropOutput()
                            }
                        },
                        label = { Text("5-Word Passphrase") },
                    )
                    FilterChip(
                        selected = useContactMode,
                        enabled = !isBusy,
                        onClick = {
                            if (!useContactMode) {
                                useContactMode = true
                                clearCreatedDropOutput()
                            }
                        },
                        label = { Text("Recipient .coyote-contact") },
                    )
                }

                if (useContactMode) {
                    OutlinedTextField(
                        value = recipientContactJson,
                        onValueChange = {
                            if (it != recipientContactJson) {
                                recipientContactJson = it
                                clearCreatedDropOutput()
                            }
                        },
                        label = { Text("Paste Recipient .coyote-contact JSON") },
                        minLines = 3,
                        maxLines = 5,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = { launchContactPicker(arrayOf("*/*")) },
                        enabled = !isBusy,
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
                            enabled = !isBusy,
                            onClick = {
                                if (selectedTtl != ttlOption) {
                                    selectedTtl = ttlOption
                                    clearCreatedDropOutput()
                                }
                            },
                            label = { Text(label) },
                        )
                    }
                }

                OutlinedTextField(
                    value = senderNote,
                    onValueChange = {
                        if (it.length <= 512 && it != senderNote) {
                            senderNote = it
                            clearCreatedDropOutput()
                        }
                    },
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
                                val expectedEpoch = dropLifecycleEpoch
                                viewModel.authorizeItemStepUpWithBiometric(detail.itemId) {
                                    if (
                                        dropLifecycleEpoch == expectedEpoch &&
                                        lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                                    ) {
                                        stepUpPromptVisible = false
                                        executeDrop(expectedEpoch)
                                    }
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
                        val expectedEpoch = dropLifecycleEpoch
                        if (needsStepUp) {
                            val pw = stepUpPassword
                            stepUpPassword = ""
                            viewModel.authorizeItemStepUpWithPassword(detail.itemId, pw) {
                                if (
                                    dropLifecycleEpoch == expectedEpoch &&
                                    lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                                ) {
                                    stepUpPromptVisible = false
                                    executeDrop(expectedEpoch)
                                }
                            }
                        } else {
                            executeDrop(expectedEpoch)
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
    val lifecycleOwner = LocalLifecycleOwner.current
    var tokenInput by remember { mutableStateOf("") }
    var passphraseInput by remember { mutableStateOf("") }
    var openedDrop by remember { mutableStateOf<MobileCoyoteDropOpened?>(null) }
    val revealedKeys = remember { mutableStateListOf<String>() }
    var wasUnlocked by remember { mutableStateOf(uiState.status.unlocked) }
    var dropLifecycleEpoch by remember { mutableLongStateOf(0L) }

    val launchDropFilePicker = rememberVaultSafeLauncher(
        viewModel = viewModel,
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            val expectedEpoch = dropLifecycleEpoch
            viewModel.readBoundedUtf8FromUri(uri, maxBytes = 192 * 1024) { loaded ->
                if (
                    dropLifecycleEpoch == expectedEpoch &&
                    lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                ) {
                    tokenInput = loaded
                }
            }
        }
    }

    LaunchedEffect(uiState.status.unlocked) {
        if (wasUnlocked && !uiState.status.unlocked) {
            dropLifecycleEpoch += 1L
            tokenInput = ""
            passphraseInput = ""
            openedDrop = null
            revealedKeys.clear()
        }
        wasUnlocked = uiState.status.unlocked
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                dropLifecycleEpoch += 1L
                passphraseInput = ""
                openedDrop = null
                revealedKeys.clear()
                if (!viewModel.isExternalDocumentPickerActive()) {
                    tokenInput = ""
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            dropLifecycleEpoch += 1L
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
                        val expectedEpoch = dropLifecycleEpoch
                        val rawToken = tokenInput.trim()
                        val rawPass = passphraseInput.ifEmpty { null }
                        passphraseInput = ""
                        viewModel.openCoyoteDrop(rawToken, rawPass) { opened ->
                            if (
                                dropLifecycleEpoch == expectedEpoch &&
                                lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                            ) {
                                openedDrop = opened
                                revealedKeys.clear()
                            }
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
