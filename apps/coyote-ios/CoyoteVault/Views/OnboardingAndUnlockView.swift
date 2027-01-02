// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Pre-vault 3-flow onboarding (`New Vault`, `Pair Folder`, `Emergency Recovery`), post-vault
// `Unlock` screen with dynamic `LAContext` biometry & static recovery escape hatch, and `CYQ1`
// Recovery Kit QR presentation.

import SwiftUI
import UniformTypeIdentifiers

/// Password input row with explicit Show/Hide eye toggle and disabled autocorrect/autocapitalization.
struct CoyoteRevealableSecureField: View {
    let placeholder: String
    @Binding var text: String
    var onSubmitAction: (() -> Void)? = nil

    @State private var isRevealed: Bool = false

    var body: some View {
        HStack(spacing: 8) {
            Group {
                if isRevealed {
                    TextField(placeholder, text: $text)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } else {
                    SecureField(placeholder, text: $text)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }
            .textFieldStyle(.roundedBorder)
            .onSubmit {
                onSubmitAction?()
            }

            Button {
                isRevealed.toggle()
            } label: {
                Image(systemName: isRevealed ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(isRevealed ? "Hide password" : "Show password")
        }
    }
}

struct OnboardingAndUnlockView: View {
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject var viewModel: CoyoteMobileViewModel

    @State private var preVaultTab: PreVaultTab = .create
    @State private var showUnlockRecoveryOptions: Bool = false
    @State private var showUnlockEmergencySheet: Bool = false
    @State private var showLockedCoyoteDropSheet: Bool = false
    @State private var isLockedDropImporterActive: Bool = false

    @State private var masterPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var deviceLabel: String = "iPhone"
    @State private var cyq1Code: String = ""
    @State private var enrollBiometric: Bool = true

    // Folder pickers
    private enum FolderPickPurpose {
        case createOptional
        case pairRequired
        case emergencyRecovery
    }
    @State private var folderPickPurpose: FolderPickPurpose = .pairRequired
    @State private var showFolderPicker: Bool = false
    @State private var createFolderURL: URL?
    @State private var pairFolderURL: URL?
    @State private var recoveryFolderURL: URL?

    // Emergency Recovery wizard inputs
    @State private var requesterNote: String = ""
    @State private var locatorTokenInput: String = ""
    @State private var shareReplyTokenInput: String = ""

    private enum PreVaultTab: String, CaseIterable {
        case create = "New Vault"
        case connect = "Pair Folder"
        case recovery = "Emergency Recovery"
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Coyote Vault", systemImage: "lock.shield.fill")
                            .font(.title2.weight(.bold))
                            .foregroundStyle(.yellow)
                        Text("Zero-knowledge, post-quantum vault backed by hardware-sealed 512-bit device keys.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    if let banner = viewModel.bannerMessage {
                        Text(banner)
                            .font(.footnote.weight(.medium))
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.yellow.opacity(0.18))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    if viewModel.status.lockedByHarvestGuard {
                        Text("Velocity Guard cold-locked this vault after rapid secret reads. Enter your Master Password to resume.")
                            .font(.footnote.weight(.medium))
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.orange.opacity(0.18))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    if let err = viewModel.errorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.red.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    if viewModel.status.vaultExists {
                        unlockCard
                    } else {
                        Picker("Onboarding", selection: $preVaultTab) {
                            ForEach(PreVaultTab.allCases, id: \.self) { tab in
                                Text(tab.rawValue).tag(tab)
                            }
                        }
                        .pickerStyle(.segmented)

                        switch preVaultTab {
                        case .create:
                            createCard
                        case .connect:
                            connectCard
                        case .recovery:
                            emergencyRecoveryWizard
                        }
                    }

                    Button {
                        showLockedCoyoteDropSheet = true
                    } label: {
                        Label("Open Coyote Drop (CYDP1-)…", systemImage: "paperplane.fill")
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(.bordered)
                }
                .padding(20)
            }
            .fileImporter(
                isPresented: $showFolderPicker,
                allowedContentTypes: [.folder],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let picked = urls.first {
                    switch folderPickPurpose {
                    case .createOptional:
                        createFolderURL = picked
                    case .pairRequired:
                        pairFolderURL = picked
                    case .emergencyRecovery:
                        recoveryFolderURL = picked
                    }
                }
            }
            .sheet(isPresented: $showUnlockEmergencySheet) {
                NavigationStack {
                    ScrollView {
                        emergencyRecoveryWizard
                            .padding(20)
                    }
                    .navigationTitle("Emergency Recovery")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Close") { showUnlockEmergencySheet = false }
                        }
                    }
                }
            }
            .sheet(isPresented: $showLockedCoyoteDropSheet) {
                CoyoteDropOpenSheet(
                    viewModel: viewModel,
                    isImporterActive: $isLockedDropImporterActive
                )
            }
            .onChange(of: scenePhase) { _, nextPhase in
                if nextPhase == .background && !showFolderPicker && !isLockedDropImporterActive {
                    showLockedCoyoteDropSheet = false
                }
            }
        }
    }

    private var unlockCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            if viewModel.profiles.count > 1 {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(viewModel.profiles, id: \.profileId) { entry in
                            Button {
                                if !entry.isActive {
                                    masterPassword = ""
                                    Task { await viewModel.switchProfile(profileId: entry.profileId) }
                                }
                            } label: {
                                Text(entry.displayName)
                                    .font(.caption.weight(entry.isActive ? .semibold : .regular))
                            }
                            .buttonStyle(.bordered)
                            .tint(entry.isActive ? .yellow : .secondary)
                        }
                    }
                }
            }

            CoyoteRevealableSecureField(
                placeholder: "Master Password",
                text: $masterPassword,
                onSubmitAction: submitUnlock
            )

            Button(action: submitUnlock) {
                Text(viewModel.isBusy ? "Unlocking..." : "Unlock with Master Password")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(.yellow)
            .foregroundStyle(.black)
            .disabled(viewModel.isBusy || masterPassword.isEmpty)

            if viewModel.status.biometricEnrolled && !viewModel.status.lockedByHarvestGuard {
                Button {
                    Task {
                        await viewModel.unlockWithBiometrics()
                    }
                } label: {
                    Label(
                        "Unlock with \(viewModel.biometryLabel)",
                        systemImage: viewModel.biometrySymbol
                    )
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isBusy)
            }

            DisclosureGroup("Recovery Options", isExpanded: $showUnlockRecoveryOptions) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Recover via Trusted Contacts (ADR-036) or remove a post-Distress unopenable local cache without touching your synced Data Folder.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Button {
                        showUnlockEmergencySheet = true
                    } label: {
                        Label("Trusted Contact Emergency Recovery...", systemImage: "person.2.badge.key.fill")
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(.bordered)

                    Button(role: .destructive) {
                        Task {
                            await viewModel.resetShreddedVault()
                        }
                    } label: {
                        Label("Reset Shredded Local Cache", systemImage: "trash.slash")
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(.bordered)
                    .disabled(viewModel.isBusy)
                }
                .padding(.top, 8)
            }
            .font(.footnote.weight(.medium))
            .padding(.top, 4)
        }
    }

    private var createCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            TextField("Device Label (e.g. Personal iPhone)", text: $deviceLabel)
                .textFieldStyle(.roundedBorder)

            CoyoteRevealableSecureField(
                placeholder: "Choose Master Password",
                text: $masterPassword
            )
            CoyoteRevealableSecureField(
                placeholder: "Confirm Master Password",
                text: $confirmPassword
            )

            HStack {
                Button {
                    folderPickPurpose = .createOptional
                    showFolderPicker = true
                } label: {
                    Label(
                        createFolderURL?.lastPathComponent
                            ?? viewModel.folderStore.savedFolderDisplayName(forProfileId: viewModel.activeProfile?.profileId)
                            ?? "Optional: Select Synced Data Folder...",
                        systemImage: "folder.badge.plus"
                    )
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.bordered)

                if createFolderURL != nil || viewModel.folderStore.hasSavedFolder(forProfileId: viewModel.activeProfile?.profileId) {
                    Button("Clear") {
                        createFolderURL = nil
                        viewModel.clearSavedSyncFolder()
                    }
                    .font(.caption)
                }
            }

            Toggle(
                "Enable \(viewModel.biometryLabel) AutoFill (< 20 MB split-secret slot)",
                isOn: $enrollBiometric
            )
            .font(.subheadline)

            Button {
                let pw = masterPassword
                let folder = createFolderURL
                masterPassword = ""
                confirmPassword = ""
                Task {
                    await viewModel.createNewVault(
                        masterPassword: pw,
                        deviceLabel: deviceLabel,
                        enrollBiometric: enrollBiometric,
                        initialFolderURL: folder
                    )
                }
            } label: {
                Text(viewModel.isBusy ? "Sealing Device Key..." : "Create Encrypted Vault")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(.yellow)
            .foregroundStyle(.black)
            .disabled(
                viewModel.isBusy
                    || masterPassword.isEmpty
                    || masterPassword != confirmPassword
            )
        }
    }

    private var connectCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Button {
                folderPickPurpose = .pairRequired
                showFolderPicker = true
            } label: {
                Label(
                    pairFolderURL?.lastPathComponent ?? "Select Synced Vault Data Folder...",
                    systemImage: "folder.badge.gearshape"
                )
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.bordered)

            TextField("CYQ1 Recovery Kit Code", text: $cyq1Code)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .textFieldStyle(.roundedBorder)

            CoyoteRevealableSecureField(
                placeholder: "Current Master Password",
                text: $masterPassword
            )

            Toggle("Enable \(viewModel.biometryLabel) AutoFill", isOn: $enrollBiometric)
                .font(.subheadline)

            Button {
                guard let folderURL = pairFolderURL else { return }
                let pw = masterPassword
                let code = cyq1Code
                masterPassword = ""
                Task {
                    await viewModel.connectExistingFolder(
                        folderURL: folderURL,
                        cyq1Code: code,
                        masterPassword: pw,
                        enrollBiometric: enrollBiometric
                    )
                }
            } label: {
                Text(viewModel.isBusy ? "Pairing & Syncing..." : "Connect Synced Vault")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(.yellow)
            .foregroundStyle(.black)
            .disabled(
                viewModel.isBusy
                    || pairFolderURL == nil
                    || cyq1Code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    || masterPassword.isEmpty
            )
        }
    }

    private var emergencyRecoveryWizard: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Trusted Contact Emergency Recovery")
                .font(.headline)
            Text("Recover your synced vault via M-of-N Trusted Contacts without knowing your previous Master Password or CYQ1 kit.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if let ceremony = viewModel.ceremonyStatus, ceremony.active {
                // Step 1 summary: CYER1 + SAS phrase
                VStack(alignment: .leading, spacing: 8) {
                    Text("Step 1 — Share Request & Verify 4-Word Safety Phrase")
                        .font(.subheadline.weight(.semibold))
                    if let sas = ceremony.sasPhrase {
                        Text("4-Word Safety Phrase: \(sas)")
                            .font(.system(.footnote, design: .monospaced).weight(.bold))
                            .foregroundStyle(.yellow)
                    }
                    if let reqToken = ceremony.requestToken {
                        Button {
                            ExpiringPasteboard.copyPublicText(reqToken)
                            viewModel.bannerMessage = "Copied CYER1 request token."
                        } label: {
                            Label("Copy CYER1 Request Token", systemImage: "doc.on.doc")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(12)
                .background(Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 10))

                // Step 2: Select Data Folder & Apply CYEL1 Locator
                VStack(alignment: .leading, spacing: 8) {
                    Text("Step 2 — Select Vault Data Folder & Apply CYEL1 Locator")
                        .font(.subheadline.weight(.semibold))

                    Button {
                        folderPickPurpose = .emergencyRecovery
                        showFolderPicker = true
                    } label: {
                        Label(
                            recoveryFolderURL?.lastPathComponent
                                ?? viewModel.folderStore.savedFolderDisplayName(forProfileId: viewModel.activeProfile?.profileId)
                                ?? "Select Synced Vault Data Folder...",
                            systemImage: "folder"
                        )
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(.bordered)

                    TextField("Paste CYEL1-... Locator Token from any 1 Contact", text: $locatorTokenInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textFieldStyle(.roundedBorder)

                    Button("Locate 0x07 Emergency Capsule") {
                        let tok = locatorTokenInput
                        locatorTokenInput = ""
                        Task {
                            await viewModel.applyTrustedContactLocator(
                                folderURL: recoveryFolderURL,
                                locatorToken: tok
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.yellow)
                    .foregroundStyle(.black)
                    .disabled(
                        viewModel.isBusy
                            || locatorTokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || (recoveryFolderURL == nil && !viewModel.folderStore.hasSavedFolder(forProfileId: viewModel.activeProfile?.profileId))
                    )
                }
                .padding(12)
                .background(Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 10))

                // Step 3: Per-Contact CYEC1 Challenges & CYRS1 Share Replies
                if ceremony.locatorApplied {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(
                            "Step 3 — Challenges & Shares (\(ceremony.collectedGuardianIndices.count)/\(ceremony.threshold) collected)"
                        )
                        .font(.subheadline.weight(.semibold))

                        ForEach(viewModel.ceremonyChallenges, id: \.guardianIndex) { ch in
                            HStack {
                                Text("Contact #\(ch.guardianIndex) (\(String(ch.recipientFingerprint.prefix(8)))...)")
                                    .font(.caption)
                                Spacer()
                                if ch.replyReceived {
                                    Text("Received")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(.green)
                                }
                                Button("Copy CYEC1") {
                                    ExpiringPasteboard.copyPublicText(ch.challengeToken)
                                    viewModel.bannerMessage = "Copied CYEC1 ticket for Contact #\(ch.guardianIndex)."
                                }
                                .font(.caption)
                                .buttonStyle(.bordered)
                            }
                        }

                        TextField("Paste CYRS1-... Share Reply from Contact", text: $shareReplyTokenInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .textFieldStyle(.roundedBorder)

                        Button("Collect Contact Share Reply") {
                            let reply = shareReplyTokenInput
                            shareReplyTokenInput = ""
                            Task {
                                await viewModel.collectTrustedContactShare(shareReplyToken: reply)
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(
                            viewModel.isBusy
                                || shareReplyTokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        )
                    }
                    .padding(12)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                // Step 4: New Master Password Cutover
                if ceremony.readyToComplete {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Step 4 — Set New Master Password & Rotate CYQ1 Kit")
                            .font(.subheadline.weight(.semibold))
                        TextField("Device Label", text: $deviceLabel)
                            .textFieldStyle(.roundedBorder)
                        CoyoteRevealableSecureField(
                            placeholder: "New Master Password",
                            text: $masterPassword
                        )
                        CoyoteRevealableSecureField(
                            placeholder: "Confirm New Master Password",
                            text: $confirmPassword
                        )
                        Toggle("Enable \(viewModel.biometryLabel) AutoFill", isOn: $enrollBiometric)
                            .font(.footnote)

                        Button {
                            let pw = masterPassword
                            let folder = recoveryFolderURL
                            masterPassword = ""
                            confirmPassword = ""
                            showUnlockEmergencySheet = false
                            Task {
                                await viewModel.completeTrustedContactRecovery(
                                    folderURL: folder,
                                    newMasterPassword: pw,
                                    deviceLabel: deviceLabel,
                                    enrollBiometric: enrollBiometric
                                )
                            }
                        } label: {
                            Text(viewModel.isBusy ? "Rotating Channel & Recovering..." : "Complete Recovery Cutover")
                                .fontWeight(.semibold)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.yellow)
                        .foregroundStyle(.black)
                        .disabled(
                            viewModel.isBusy
                                || masterPassword.isEmpty
                                || masterPassword != confirmPassword
                                || (recoveryFolderURL == nil && !viewModel.folderStore.hasSavedFolder(forProfileId: viewModel.activeProfile?.profileId))
                        )
                    }
                    .padding(12)
                    .background(Color.yellow.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                Button(role: .destructive) {
                    viewModel.cancelTrustedContactRecovery()
                } label: {
                    Text("Cancel Recovery Ceremony")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            } else {
                TextField("Optional context note for contacts (e.g. Lost phone while traveling)", text: $requesterNote)
                    .textFieldStyle(.roundedBorder)

                Button {
                    let note = requesterNote.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        await viewModel.beginTrustedContactRecovery(note: note.isEmpty ? nil : note)
                    }
                } label: {
                    Text(viewModel.isBusy ? "Generating Ephemeral PQ Keys..." : "Begin Emergency Recovery (CYER1)")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.yellow)
                .foregroundStyle(.black)
                .disabled(viewModel.isBusy)
            }
        }
    }

    private func submitUnlock() {
        let pw = masterPassword
        masterPassword = ""
        Task {
            await viewModel.unlockWithPassword(pw)
        }
    }
}

/// Presents the immutable 37-byte `CYQ1` Recovery Kit QR matrix and grouped code at creation,
/// cutover, or Step-Up inspection from `Security & Sync`.
struct RecoveryKitPresentationView: View {
    let title: String
    let blindChannelId: String
    let groupedCode: String
    let qrSize: Int
    let qrModules: [Bool]
    let requireConfirmation: Bool
    let onDone: () -> Void

    @State private var confirmedSaved: Bool = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    Text(title)
                        .font(.title3.weight(.bold))
                    Text("Print or store this kit offline. It contains zero password-derived bytes and pairs new devices alongside your Master Password.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)

                    Cyq1QrMatrixCanvas(size: qrSize, modules: qrModules)
                        .frame(width: 220, height: 220)
                        .padding(14)
                        .background(Color.white)
                        .clipShape(RoundedRectangle(cornerRadius: 14))

                    Text(groupedCode)
                        .font(.system(.footnote, design: .monospaced))
                        .padding(12)
                        .background(Color.secondary.opacity(0.16))
                        .clipShape(RoundedRectangle(cornerRadius: 10))

                    Text("Channel: \(String(blindChannelId.prefix(16)))...")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)

                    Button {
                        ExpiringPasteboard.copySecret(groupedCode)
                    } label: {
                        Label("Copy Recovery Code (30s local-only)", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)

                    if requireConfirmation {
                        Toggle("I have stored my CYQ1 Recovery Kit offline", isOn: $confirmedSaved)
                            .font(.footnote)
                    }

                    Button(action: onDone) {
                        Text(requireConfirmation ? "Continue to Vault" : "Done")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.yellow)
                    .foregroundStyle(.black)
                    .disabled(requireConfirmation && !confirmedSaved)
                }
                .padding(22)
            }
        }
    }
}

/// Pure SwiftUI `Canvas` renderer for the boolean QR module matrix returned by Rust `vault-core`.
struct Cyq1QrMatrixCanvas: View {
    let size: Int
    let modules: [Bool]

    var body: some View {
        Canvas { context, canvasSize in
            guard size > 0, modules.count >= size * size else { return }
            let cell = min(canvasSize.width, canvasSize.height) / CGFloat(size)
            for row in 0..<size {
                for col in 0..<size where modules[row * size + col] {
                    let rect = CGRect(
                        x: CGFloat(col) * cell,
                        y: CGFloat(row) * cell,
                        width: ceil(cell),
                        height: ceil(cell)
                    )
                    context.fill(Path(rect), with: .color(.black))
                }
            }
        }
    }
}
