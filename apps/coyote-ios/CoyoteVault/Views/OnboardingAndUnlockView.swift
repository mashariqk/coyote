// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Onboarding, `CYQ1` Recovery Kit display, iCloud Vault Data Folder pairing, and unlock screens.

import SwiftUI
import UniformTypeIdentifiers

struct OnboardingAndUnlockView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel

    @State private var mode: EntryMode = .unlock
    @State private var masterPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var deviceLabel: String = "iPhone"
    @State private var cyq1Code: String = ""
    @State private var enrollBiometric: Bool = true
    @State private var pickedFolderURL: URL?
    @State private var showFolderPicker: Bool = false

    private enum EntryMode: String, CaseIterable {
        case unlock = "Unlock"
        case create = "New Vault"
        case connect = "Pair Folder"
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Coyote Vault", systemImage: "lock.shield.fill")
                            .font(.title2.weight(.bold))
                            .foregroundStyle(.yellow)
                        Text("Zero-knowledge, local-first vault backed by hardware-sealed device keys.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    if viewModel.status.vaultExists {
                        Picker("Mode", selection: $mode) {
                            ForEach(EntryMode.allCases, id: \.self) { tab in
                                Text(tab.rawValue).tag(tab)
                            }
                        }
                        .pickerStyle(.segmented)
                    } else {
                        Picker("Setup", selection: $mode) {
                            Text("New Vault").tag(EntryMode.create)
                            Text("Pair Synced Folder").tag(EntryMode.connect)
                        }
                        .pickerStyle(.segmented)
                        .onAppear {
                            if mode == .unlock {
                                mode = .create
                            }
                        }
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

                    switch mode {
                    case .unlock:
                        unlockCard
                    case .create:
                        createCard
                    case .connect:
                        connectCard
                    }
                }
                .padding(20)
            }
            .fileImporter(
                isPresented: $showFolderPicker,
                allowedContentTypes: [.folder],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result {
                    pickedFolderURL = urls.first
                }
            }
        }
    }

    private var unlockCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            SecureField("Master Password", text: $masterPassword)
                .textFieldStyle(.roundedBorder)
                .submitLabel(.go)
                .onSubmit {
                    submitUnlock()
                }

            Button {
                submitUnlock()
            } label: {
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
                    Label("Unlock with Face ID", systemImage: "faceid")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isBusy)
            }
        }
    }

    private var createCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            TextField("Device Label (e.g. Personal iPhone)", text: $deviceLabel)
                .textFieldStyle(.roundedBorder)
            SecureField("Choose Master Password", text: $masterPassword)
                .textFieldStyle(.roundedBorder)
            SecureField("Confirm Master Password", text: $confirmPassword)
                .textFieldStyle(.roundedBorder)
            Toggle("Enable Face ID AutoFill (< 20 MB split-secret slot)", isOn: $enrollBiometric)
                .font(.subheadline)

            Button {
                let pw = masterPassword
                masterPassword = ""
                confirmPassword = ""
                Task {
                    await viewModel.createNewVault(
                        masterPassword: pw,
                        deviceLabel: deviceLabel,
                        enrollBiometric: enrollBiometric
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
                showFolderPicker = true
            } label: {
                Label(
                    pickedFolderURL?.lastPathComponent ?? "Select Synced Vault Data Folder...",
                    systemImage: "folder.badge.gearshape"
                )
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.bordered)

            TextField("CYQ1 Recovery Kit Code", text: $cyq1Code)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .textFieldStyle(.roundedBorder)

            SecureField("Current Master Password", text: $masterPassword)
                .textFieldStyle(.roundedBorder)

            Toggle("Enable Face ID AutoFill", isOn: $enrollBiometric)
                .font(.subheadline)

            Button {
                guard let folderURL = pickedFolderURL else { return }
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
                    || pickedFolderURL == nil
                    || cyq1Code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    || masterPassword.isEmpty
            )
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

/// Presents the newly minted 37-byte `CYQ1` Recovery Kit QR matrix and grouped code once at creation.
struct RecoveryKitPresentationView: View {
    let created: MobileVaultCreated
    let onConfirmSaved: () -> Void

    @State private var confirmedSaved: Bool = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    Text("Save Your CYQ1 Recovery Kit")
                        .font(.title3.weight(.bold))
                    Text("Print or store this kit offline. It contains zero password-derived bytes and pairs new devices alongside your Master Password.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)

                    Cyq1QrMatrixCanvas(
                        size: Int(created.recoveryQrSize),
                        modules: created.recoveryQrModules
                    )
                    .frame(width: 220, height: 220)
                    .padding(14)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    Text(created.recoveryGroupedCode)
                        .font(.system(.footnote, design: .monospaced))
                        .padding(12)
                        .background(Color.secondary.opacity(0.16))
                        .clipShape(RoundedRectangle(cornerRadius: 10))

                    Button {
                        ExpiringPasteboard.copySecret(created.recoveryGroupedCode)
                    } label: {
                        Label("Copy Recovery Code (30s local-only)", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)

                    Toggle("I have stored my CYQ1 Recovery Kit offline", isOn: $confirmedSaved)
                        .font(.footnote)

                    Button(action: onConfirmSaved) {
                        Text("Continue to Vault")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.yellow)
                    .foregroundStyle(.black)
                    .disabled(!confirmedSaved)
                }
                .padding(22)
            }
        }
    }
}

/// Pure SwiftUI `Canvas` renderer for the boolean QR module matrix returned by Rust `vault-core`.
private struct Cyq1QrMatrixCanvas: View {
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
