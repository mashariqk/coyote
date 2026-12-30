// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Unlocked SwiftUI workspace: paginated 0-decrypt item list, single-item detail & editor sheet,
// Trusted Contact Emergency Recovery (`ADR-036`), iCloud blind-pool sync, and Distress PIN settings.

import SwiftUI
import UniformTypeIdentifiers

struct VaultWorkspaceView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel

    @State private var showNewLoginSheet = false
    @State private var showFolderPicker = false

    var body: some View {
        TabView {
            vaultItemsTab
                .tabItem {
                    Label("Vault", systemImage: "key.fill")
                }

            TrustedContactsSettingsView(
                viewModel: viewModel,
                onPickSyncFolder: { showFolderPicker = true }
            )
            .tabItem {
                Label("Security", systemImage: "person.2.badge.key.fill")
            }
        }
        .sheet(isPresented: $showNewLoginSheet) {
            LoginEditorSheet(viewModel: viewModel, existing: nil)
        }
        .sheet(item: Binding(
            get: { viewModel.selectedDetail.map(IdentifiableDetail.init) },
            set: { if $0 == nil { viewModel.refreshStatusAndList() } }
        )) { wrapped in
            LoginDetailSheet(viewModel: viewModel, detail: wrapped.detail)
        }
        .fileImporter(
            isPresented: $showFolderPicker,
            allowedContentTypes: [.folder],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let first = urls.first {
                try? viewModel.folderStore.saveSecurityScopedFolder(first)
                Task { await viewModel.syncNow() }
            }
        }
    }

    private var vaultItemsTab: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if let banner = viewModel.bannerMessage {
                    Text(banner)
                        .font(.caption.weight(.medium))
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.yellow.opacity(0.18))
                }
                if let err = viewModel.errorMessage {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                List(viewModel.items, id: \.itemId) { item in
                    Button {
                        viewModel.loadLoginDetail(itemId: item.itemId)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(item.title)
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(.primary)
                                    if item.favorite {
                                        Image(systemName: "star.fill")
                                            .font(.caption2)
                                            .foregroundStyle(.yellow)
                                    }
                                }
                                if !item.subtitle.isEmpty {
                                    Text(item.subtitle)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if item.hasTotp {
                                Text("2FA")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.secondary.opacity(0.2))
                                    .clipShape(RoundedRectangle(cornerRadius: 5))
                            }
                        }
                    }
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            viewModel.moveItemToTrash(
                                itemId: item.itemId,
                                trashed: !viewModel.showTrash
                            )
                        } label: {
                            Label(
                                viewModel.showTrash ? "Restore" : "Trash",
                                systemImage: viewModel.showTrash ? "arrow.uturn.backward" : "trash"
                            )
                        }
                    }
                }
                .listStyle(.plain)
                .searchable(text: $viewModel.searchQuery, prompt: "Search titles, usernames, domains")
                .onChange(of: viewModel.searchQuery) { _, _ in
                    viewModel.refreshStatusAndList()
                }
            }
            .navigationTitle(viewModel.showTrash ? "Trash" : "Vault (\(viewModel.status.activeItemCount))")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        viewModel.lockImmediately()
                    } label: {
                        Image(systemName: "lock.fill")
                    }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        viewModel.showTrash.toggle()
                        viewModel.refreshStatusAndList()
                    } label: {
                        Image(systemName: viewModel.showTrash ? "tray.full" : "trash")
                    }
                    Button {
                        showNewLoginSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
        }
    }
}

private struct IdentifiableDetail: Identifiable {
    let detail: MobileLoginDetail
    var id: String { detail.itemId }
}

private struct LoginDetailSheet: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel
    let detail: MobileLoginDetail

    @Environment(\.dismiss) private var dismiss
    @State private var revealPassword = false
    @State private var showEditor = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Credentials") {
                    LabeledContent("Username", value: detail.username)
                        .onTapGesture {
                            ExpiringPasteboard.copyPublicText(detail.username)
                            viewModel.bannerMessage = "Username copied."
                        }
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Password")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(revealPassword ? detail.password : "••••••••••••")
                                .font(.system(.body, design: .monospaced))
                        }
                        Spacer()
                        Button {
                            revealPassword.toggle()
                        } label: {
                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                        }
                        .buttonStyle(.borderless)
                        Button("Copy") {
                            viewModel.copyPrimarySecret(itemId: detail.itemId)
                        }
                        .buttonStyle(.bordered)
                    }
                    if detail.hasTotp {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                if let totp = viewModel.liveTotp {
                                    Text("Verification Code (\(totp.secondsRemaining)s)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Text(totp.code)
                                        .font(.system(.title3, design: .monospaced).weight(.bold))
                                } else {
                                    Text("Verification Code")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Text("••• •••")
                                        .font(.system(.title3, design: .monospaced).weight(.bold))
                                }
                            }
                            Spacer()
                            if viewModel.liveTotp == nil {
                                Button("Reveal 2FA") {
                                    viewModel.revealTotp(itemId: detail.itemId)
                                }
                                .buttonStyle(.bordered)
                            }
                            Button("Copy 2FA") {
                                viewModel.copyTotp(itemId: detail.itemId)
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    if let url = detail.url {
                        LabeledContent("Website", value: url)
                    }
                }
                if let notes = detail.notes, !notes.isEmpty {
                    Section("Notes") {
                        Text(notes)
                            .font(.callout)
                    }
                }
            }
            .navigationTitle(detail.title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button("Edit") { showEditor = true }
                }
            }
            .sheet(isPresented: $showEditor) {
                LoginEditorSheet(viewModel: viewModel, existing: detail)
            }
        }
    }
}

private struct LoginEditorSheet: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel
    let existing: MobileLoginDetail?

    @Environment(\.dismiss) private var dismiss
    @State private var title: String = ""
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var url: String = "https://"
    @State private var totpUri: String = ""
    @State private var notes: String = ""
    @State private var favorite: Bool = false
    @State private var tagsText: String = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Login") {
                    TextField("Title", text: $title)
                    HStack {
                        TextField("Email or Username", text: $username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if viewModel.status.simpleloginConfigured {
                            Button("Alias") {
                                Task {
                                    if let alias = await viewModel.createAlias(note: title) {
                                        username = alias
                                    }
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    HStack {
                        SecureField("Password", text: $password)
                        Menu("Generate") {
                            Button("28-Char Random Password") {
                                password = viewModel.generateStrongPassword()
                            }
                            Button("5-Word EFF Passphrase") {
                                password = viewModel.generateMemorablePassphrase()
                            }
                        }
                    }
                    TextField("Website (https://...)", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("2FA Secret / otpauth:// (optional)", text: $totpUri)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section("Organization") {
                    Toggle("Favorite", isOn: $favorite)
                    TextField("Tags (comma-separated)", text: $tagsText)
                    TextField("Notes", text: $notes, axis: .vertical)
                        .lineLimit(3...6)
                }
            }
            .navigationTitle(existing == nil ? "New Login" : "Edit Login")
            .onAppear {
                if let item = existing {
                    title = item.title
                    username = item.username
                    password = item.password
                    url = item.url ?? "https://"
                    notes = item.notes ?? ""
                    favorite = item.favorite
                    tagsText = item.tags.joined(separator: ", ")
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let cleanTotp = totpUri.trimmingCharacters(in: .whitespacesAndNewlines)
                        let ok = viewModel.saveLoginEntry(
                            itemId: existing?.itemId,
                            title: title,
                            username: username,
                            password: password,
                            url: url,
                            totpUri: cleanTotp.isEmpty ? nil : cleanTotp,
                            notes: notes,
                            favorite: favorite,
                            tagsText: tagsText
                        )
                        if ok { dismiss() }
                    }
                    .disabled(title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

/// Security & Trusted Contact Emergency Recovery (`ADR-036`) management tab on iOS.
struct TrustedContactsSettingsView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel
    let onPickSyncFolder: () -> Void

    @State private var stepUpPassword = ""
    @State private var distressPin = ""
    @State private var inviteTokenInput = ""
    @State private var requestTokenInput = ""
    @State private var challengeTokenInput = ""
    @State private var inspectedRequest: MobileEmergencyRequestInspection?
    @State private var exportedReplyToken: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Blind-Pool Cloud Sync (512 KiB Uniform Objects)") {
                    if let ch = viewModel.status.blindChannelId {
                        LabeledContent("Channel Prefix", value: String(ch.prefix(16)) + "...")
                    }
                    Button("Select iCloud / Files Vault Data Folder", action: onPickSyncFolder)
                    if viewModel.folderStore.hasSavedFolder {
                        Button("Sync Now") {
                            Task { await viewModel.syncNow() }
                        }
                    }
                }

                Section("Trusted Contact Emergency Recovery") {
                    if let emg = viewModel.emergencyStatus, emg.active {
                        LabeledContent(
                            "Active Quorum",
                            value: "\(emg.threshold) of \(emg.totalGuardians) (\(emg.cooldownHours)h timer)"
                        )
                        LabeledContent("Contacts", value: emg.guardianLabels.joined(separator: ", "))
                    } else {
                        Text("Export your .coyote-contact card to help a friend, or accept a CYGI1 Contact Pass below.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Button("Copy My .coyote-contact Public Card") {
                        if let json = viewModel.exportMyContactCard(labelHint: nil) {
                            ExpiringPasteboard.copyPublicText(json)
                            viewModel.bannerMessage = "Contact card JSON copied."
                        }
                    }
                    TextField("Paste CYGI1-... Contact Invite", text: $inviteTokenInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Accept Trusted Contact Pass") {
                        viewModel.acceptContactInvite(token: inviteTokenInput)
                        inviteTokenInput = ""
                    }
                    .disabled(inviteTokenInput.isEmpty)
                }

                if !viewModel.guardianPasses.isEmpty {
                    Section("Help a Contact Recover Their Vault") {
                        SecureField("Your Master Password (Required to Approve)", text: $stepUpPassword)
                        TextField("Step 1: Paste CYER1-... Request Token", text: $requestTokenInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .onChange(of: requestTokenInput) { _, next in
                                inspectedRequest = next.isEmpty ? nil : viewModel.inspectRecoveryRequest(token: next)
                            }
                        if let info = inspectedRequest {
                            LabeledContent("4-Word Safety Phrase", value: info.sasPhrase)
                        }
                        TextField("Step 2: Paste CYEC1-... Challenge Ticket", text: $challengeTokenInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()

                        ForEach(viewModel.guardianPasses, id: \.passId) { pass in
                            VStack(alignment: .leading, spacing: 8) {
                                Text("\(pass.ownerDisplayName) (Contact #\(pass.guardianIndex), \(pass.cooldownHours)h timer)")
                                    .font(.subheadline.weight(.semibold))
                                HStack {
                                    Button("Step 1: Start / Export CYEL1") {
                                        let pw = stepUpPassword
                                        Task {
                                            exportedReplyToken = await viewModel.startOrExportLocatorToken(
                                                passId: pass.passId,
                                                requestToken: requestTokenInput,
                                                masterPassword: pw
                                            )
                                        }
                                    }
                                    .disabled(requestTokenInput.isEmpty || stepUpPassword.isEmpty)

                                    Button("Step 2: Approve CYRS1") {
                                        let pw = stepUpPassword
                                        Task {
                                            exportedReplyToken = await viewModel.approveShareChallenge(
                                                passId: pass.passId,
                                                challengeToken: challengeTokenInput,
                                                masterPassword: pw
                                            )
                                        }
                                    }
                                    .disabled(challengeTokenInput.isEmpty || stepUpPassword.isEmpty)
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                        if let reply = exportedReplyToken {
                            Button("Copy Reply Token (\(String(reply.prefix(10)))...)") {
                                ExpiringPasteboard.copyPublicText(reply)
                            }
                        }
                    }
                }

                Section("Biometrics & Emergency Distress PIN") {
                    SecureField("Confirm Current Master Password", text: $stepUpPassword)
                    if !viewModel.status.biometricEnrolled {
                        Button("Enable Face ID AutoFill") {
                            let pw = stepUpPassword
                            stepUpPassword = ""
                            Task { await viewModel.enrollBiometric(masterPassword: pw) }
                        }
                        .disabled(stepUpPassword.isEmpty)
                    }
                    SecureField("New Emergency Distress PIN", text: $distressPin)
                    Button("Enroll Distress PIN") {
                        let pw = stepUpPassword
                        let pin = distressPin
                        stepUpPassword = ""
                        distressPin = ""
                        Task { await viewModel.updateDistressPin(masterPassword: pw, distressPin: pin) }
                    }
                    .disabled(stepUpPassword.isEmpty || distressPin.count < 8)
                }
            }
            .navigationTitle("Security & Sync")
        }
    }
}
