// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Unlocked 4-tab SwiftUI workspace (`Vault`, `Generator`, `Lookout`, `Security & Sync`) supporting
// all 6 item types, custom fields, encrypted file attachments, infinite-scroll pagination, live 1s
// TOTP countdowns, Personal & Shared Folders, SimpleLogin BYOK, Velocity Guard forensics, Distress
// PIN lifecycle, and `ADR-036` Trusted Contact Emergency Recovery.

import SwiftUI
import UniformTypeIdentifiers

extension MobileItemType: CaseIterable {
    public static var allCases: [MobileItemType] {
        [.login, .secureNote, .paymentCard, .identity, .sshKey, .apiCredential]
    }

    var displayLabel: String {
        switch self {
        case .login: return "Login"
        case .secureNote: return "Secure Note"
        case .paymentCard: return "Payment Card"
        case .identity: return "Identity"
        case .sshKey: return "SSH Key"
        case .apiCredential: return "API Credential"
        }
    }

    var symbolName: String {
        switch self {
        case .login: return "key.fill"
        case .secureNote: return "doc.text.fill"
        case .paymentCard: return "creditcard.fill"
        case .identity: return "person.text.rectangle.fill"
        case .sshKey: return "terminal.fill"
        case .apiCredential: return "curlybraces.square.fill"
        }
    }
}

struct VaultWorkspaceView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel

    @State private var activeTab: Int = 0
    @State private var showNewItemSheet = false
    @State private var newItemType: MobileItemType = .login
    @State private var showFolderPicker = false

    var body: some View {
        TabView(selection: $activeTab) {
            vaultItemsTab
                .tabItem {
                    Label("Vault", systemImage: "key.fill")
                }
                .tag(0)

            MobileGeneratorTabView(viewModel: viewModel)
                .tabItem {
                    Label("Generator", systemImage: "wand.and.stars")
                }
                .tag(1)

            MobileLookoutTabView(viewModel: viewModel)
                .tabItem {
                    Label("Lookout", systemImage: "shield.lefthalf.filled")
                }
                .tag(2)

            SecurityAndSyncTabView(
                viewModel: viewModel,
                onPickSyncFolder: { showFolderPicker = true }
            )
            .tabItem {
                Label("Security & Sync", systemImage: "person.2.badge.key.fill")
            }
            .tag(3)
        }
        .sheet(isPresented: $showNewItemSheet) {
            ItemEditorSheet(viewModel: viewModel, existing: nil, initialType: newItemType)
        }
        .sheet(item: Binding(
            get: { viewModel.selectedDetail.map(IdentifiableItemDetail.init) },
            set: { if $0 == nil { viewModel.dismissDetail() } }
        )) { wrapped in
            ItemDetailSheet(viewModel: viewModel, detail: wrapped.detail)
        }
        .sheet(item: Binding(
            get: { viewModel.viewedRecoveryKit.map(IdentifiableRecoveryKit.init) },
            set: { if $0 == nil { viewModel.viewedRecoveryKit = nil } }
        )) { wrapped in
            RecoveryKitPresentationView(
                title: "Your CYQ1 Recovery Kit",
                blindChannelId: wrapped.kit.blindChannelId,
                groupedCode: wrapped.kit.recoveryGroupedCode,
                qrSize: Int(wrapped.kit.recoveryQrSize),
                qrModules: wrapped.kit.recoveryQrModules,
                requireConfirmation: false
            ) {
                viewModel.viewedRecoveryKit = nil
            }
        }
        .fileImporter(
            isPresented: $showFolderPicker,
            allowedContentTypes: [.folder],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let first = urls.first {
                try? viewModel.folderStore.saveSecurityScopedFolder(
                    first,
                    forProfileId: viewModel.activeProfile?.profileId
                )
                Task { await viewModel.syncNow() }
            }
        }
    }

    private var vaultItemsTab: some View {
        NavigationStack {
            VStack(spacing: 0) {
                statusBanners

                filterChipsBar

                List {
                    ForEach(viewModel.items, id: \.itemId) { item in
                        Button {
                            viewModel.loadItemDetail(itemId: item.itemId)
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: item.itemType.symbolName)
                                    .foregroundStyle(.yellow)
                                    .frame(width: 22)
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
                                        if item.folderId != nil {
                                            Image(systemName: "person.2.fill")
                                                .font(.caption2)
                                                .foregroundStyle(.cyan)
                                        }
                                    }
                                    if !item.subtitle.isEmpty {
                                        Text(item.subtitle)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                if item.attachmentCount > 0 {
                                    Image(systemName: "paperclip")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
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
                        .onAppear {
                            viewModel.loadMoreItemsIfNeeded(currentItem: item)
                        }
                        .swipeActions(edge: .trailing) {
                            if viewModel.showTrash {
                                Button(role: .destructive) {
                                    viewModel.deleteItemPermanently(itemId: item.itemId)
                                } label: {
                                    Label("Delete", systemImage: "trash.slash")
                                }
                                Button {
                                    viewModel.moveItemToTrash(itemId: item.itemId, trashed: false)
                                } label: {
                                    Label("Restore", systemImage: "arrow.uturn.backward")
                                }
                                .tint(.green)
                            } else {
                                Button(role: .destructive) {
                                    viewModel.moveItemToTrash(itemId: item.itemId, trashed: true)
                                } label: {
                                    Label("Trash", systemImage: "trash")
                                }
                            }
                        }
                    }

                    if viewModel.isLoadingMore {
                        HStack {
                            Spacer()
                            ProgressView()
                            Spacer()
                        }
                    }
                }
                .listStyle(.plain)
                .searchable(text: $viewModel.searchQuery, prompt: "Search titles, usernames, domains, tags")
                .onChange(of: viewModel.searchQuery) { _, _ in
                    viewModel.scheduleDebouncedSearch()
                }
            }
            .navigationTitle(
                viewModel.showTrash
                    ? "Trash"
                    : "Vault (\(viewModel.status.activeItemCount))"
            )
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        viewModel.lockImmediately()
                    } label: {
                        Image(systemName: "lock.fill")
                    }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    if viewModel.showTrash && !viewModel.items.isEmpty {
                        Button("Empty Trash", role: .destructive) {
                            viewModel.emptyTrashNow()
                        }
                    }
                    Menu {
                        ForEach(MobileItemType.allCases, id: \.self) { kind in
                            Button {
                                newItemType = kind
                                showNewItemSheet = true
                            } label: {
                                Label("New \(kind.displayLabel)", systemImage: kind.symbolName)
                            }
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var statusBanners: some View {
        if viewModel.status.pendingHarvestIncidents > 0 {
            Button {
                activeTab = 3
            } label: {
                HStack {
                    Image(systemName: "exclamationmark.shield.fill")
                    Text("Velocity Guard blocked \(viewModel.status.pendingHarvestIncidents) rapid-access burst(s). Review in Security & Sync.")
                        .font(.caption.weight(.semibold))
                    Spacer()
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Color.orange.opacity(0.24))
                .foregroundStyle(.orange)
            }
        }
        if let banner = viewModel.bannerMessage {
            HStack {
                Text(banner)
                    .font(.caption.weight(.medium))
                Spacer()
                Button("Dismiss") { viewModel.bannerMessage = nil }
                    .font(.caption2)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(Color.yellow.opacity(0.18))
        }
        if let err = viewModel.errorMessage {
            HStack {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
                Spacer()
                Button("Dismiss") { viewModel.errorMessage = nil }
                    .font(.caption2)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(Color.red.opacity(0.12))
        }
    }

    private var filterChipsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                Button {
                    viewModel.favoritesOnly = false
                    viewModel.showTrash = false
                    viewModel.selectedCategory = nil
                    viewModel.selectedPersonalFolderId = nil
                    viewModel.selectedSharedFolderId = nil
                    viewModel.refreshStatusAndList()
                } label: {
                    Text("All")
                        .font(.caption.weight(.semibold))
                }
                .buttonStyle(.bordered)

                Button {
                    viewModel.favoritesOnly.toggle()
                    if viewModel.favoritesOnly { viewModel.showTrash = false }
                    viewModel.refreshStatusAndList()
                } label: {
                    Label("Favorites", systemImage: viewModel.favoritesOnly ? "star.fill" : "star")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .tint(viewModel.favoritesOnly ? .yellow : .secondary)

                Menu {
                    Button("All Categories") {
                        viewModel.selectedCategory = nil
                        viewModel.refreshStatusAndList()
                    }
                    ForEach(MobileItemType.allCases, id: \.self) { kind in
                        Button(kind.displayLabel) {
                            viewModel.selectedCategory = kind
                            viewModel.refreshStatusAndList()
                        }
                    }
                } label: {
                    Label(
                        viewModel.selectedCategory?.displayLabel ?? "Category",
                        systemImage: "square.grid.2x2"
                    )
                    .font(.caption)
                }
                .buttonStyle(.bordered)

                Menu {
                    Button("All Folders") {
                        viewModel.selectedPersonalFolderId = nil
                        viewModel.selectedSharedFolderId = nil
                        viewModel.refreshStatusAndList()
                    }
                    if !viewModel.personalFolders.isEmpty {
                        Section("Personal Folders") {
                            ForEach(viewModel.personalFolders, id: \.folderId) { pf in
                                Button(pf.name) {
                                    viewModel.selectedPersonalFolderId = pf.folderId
                                    viewModel.selectedSharedFolderId = nil
                                    viewModel.refreshStatusAndList()
                                }
                            }
                        }
                    }
                    if !viewModel.sharedFolders.isEmpty {
                        Section("Shared Folders") {
                            ForEach(viewModel.sharedFolders, id: \.folderId) { sf in
                                Button(sf.name) {
                                    viewModel.selectedSharedFolderId = sf.folderId
                                    viewModel.selectedPersonalFolderId = nil
                                    viewModel.refreshStatusAndList()
                                }
                            }
                        }
                    }
                } label: {
                    Label(activeFolderFilterLabel, systemImage: "folder")
                        .font(.caption)
                }
                .buttonStyle(.bordered)

                Button {
                    viewModel.showTrash.toggle()
                    if viewModel.showTrash { viewModel.favoritesOnly = false }
                    viewModel.refreshStatusAndList()
                } label: {
                    Label("Trash", systemImage: viewModel.showTrash ? "trash.fill" : "trash")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .tint(viewModel.showTrash ? .red : .secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
    }

    private var activeFolderFilterLabel: String {
        if let pfid = viewModel.selectedPersonalFolderId,
           let match = viewModel.personalFolders.first(where: { $0.folderId == pfid }) {
            return match.name
        }
        if let sfid = viewModel.selectedSharedFolderId,
           let match = viewModel.sharedFolders.first(where: { $0.folderId == sfid }) {
            return "Shared: \(match.name)"
        }
        return "Folders"
    }
}

private struct IdentifiableItemDetail: Identifiable {
    let detail: MobileItemDetail
    var id: String { detail.itemId }
}

private struct IdentifiableRecoveryKit: Identifiable {
    let kit: MobileRecoveryKitView
    var id: String { kit.blindChannelId }
}

/// FileDocument wrapper used by `.fileExporter` when exporting a decrypted attachment.
private struct ExportedAttachmentDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    let bytes: Data

    init(bytes: Data) {
        self.bytes = bytes
    }

    init(configuration: ReadConfiguration) throws {
        self.bytes = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: bytes)
    }
}

// MARK: - Unified 6-Type Item Detail Sheet

private struct ItemDetailSheet: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel
    let detail: MobileItemDetail

    @State private var revealPrimarySecret = false
    @State private var revealCardCvv = false
    @State private var revealCardPin = false
    @State private var revealedCustomIndices: Set<Int> = []
    @State private var showEditor = false
    @State private var showAttachImporter = false
    @State private var exportDocument: ExportedAttachmentDocument?
    @State private var exportFilename: String = "attachment.bin"
    @State private var showAttachmentExporter = false
    @State private var unsharePassword: String = ""
    @State private var showUnsharePrompt: Bool = false
    @State private var showCoyoteDropCreateSheet: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section(detail.itemType.displayLabel) {
                    if !detail.username.isEmpty {
                        LabeledContent(
                            detail.itemType == .sshKey ? "Username / Host" : "Username",
                            value: detail.username
                        )
                        .onTapGesture {
                            ExpiringPasteboard.copyPublicText(detail.username)
                            viewModel.bannerMessage = "Copied username."
                        }
                    }

                    switch detail.itemType {
                    case .login, .apiCredential:
                        if !detail.password.isEmpty {
                            secretRow(
                                label: detail.itemType == .apiCredential ? "API Secret / Token" : "Password",
                                value: detail.password,
                                revealed: $revealPrimarySecret
                            ) {
                                viewModel.copySecretField(
                                    itemId: detail.itemId,
                                    field: .passwordOrPrimary,
                                    label: detail.itemType == .apiCredential ? "API token" : "Password"
                                )
                            }
                        }
                        if detail.itemType == .login, detail.hasPasskey {
                            LabeledContent(
                                "Passkey",
                                value: "\(detail.passkeyRpId ?? "") (\(detail.passkeyUserName ?? "account"))"
                            )
                        }
                    case .secureNote:
                        if let bodyText = detail.notes, !bodyText.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(revealPrimarySecret ? bodyText : "•••••••• Encrypted Secure Note ••••••••")
                                    .font(.callout)
                                HStack {
                                    Button(revealPrimarySecret ? "Hide Note" : "Reveal Note") {
                                        revealPrimarySecret.toggle()
                                    }
                                    Button("Copy Note (30s)") {
                                        viewModel.copySecretField(
                                            itemId: detail.itemId,
                                            field: .passwordOrPrimary,
                                            label: "Secure note"
                                        )
                                    }
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    case .paymentCard:
                        if let card = detail.card {
                            if !card.cardholderName.isEmpty {
                                LabeledContent("Cardholder", value: card.cardholderName)
                            }
                            if let brand = card.brand {
                                LabeledContent("Brand", value: brand)
                            }
                            if !card.cardNumber.isEmpty {
                                secretRow(
                                    label: "Card Number",
                                    value: card.cardNumber,
                                    revealed: $revealPrimarySecret
                                ) {
                                    viewModel.copySecretField(
                                        itemId: detail.itemId,
                                        field: .passwordOrPrimary,
                                        label: "Card number"
                                    )
                                }
                            }
                            if let mm = card.expiryMonth, let yy = card.expiryYear {
                                LabeledContent("Expires", value: String(format: "%02d / %04d", mm, yy))
                            }
                            if let cvv = card.cvv {
                                secretRow(label: "CVV", value: cvv, revealed: $revealCardCvv) {
                                    viewModel.copySecretField(
                                        itemId: detail.itemId,
                                        field: .cardCvv,
                                        label: "Card CVV"
                                    )
                                }
                            }
                            if let pin = card.pin {
                                secretRow(label: "PIN", value: pin, revealed: $revealCardPin) {
                                    viewModel.copySecretField(
                                        itemId: detail.itemId,
                                        field: .cardPin,
                                        label: "Card PIN"
                                    )
                                }
                            }
                            if let zip = card.billingZip {
                                LabeledContent("Billing ZIP", value: zip)
                            }
                        }
                    case .identity:
                        if let id = detail.identity {
                            LabeledContent("Full Name", value: id.fullName)
                            if let email = id.email { LabeledContent("Email", value: email) }
                            if let phone = id.phone { LabeledContent("Phone", value: phone) }
                            if let company = id.company { LabeledContent("Company", value: company) }
                            if let line1 = id.addressLine1 { LabeledContent("Address 1", value: line1) }
                            if let line2 = id.addressLine2 { LabeledContent("Address 2", value: line2) }
                            if let city = id.city { LabeledContent("City", value: city) }
                            if let region = id.stateOrRegion { LabeledContent("State / Region", value: region) }
                            if let postal = id.postalCode { LabeledContent("Postal Code", value: postal) }
                            if let country = id.country { LabeledContent("Country", value: country) }
                            if let idNum = id.idNumber {
                                secretRow(label: "ID / Passport #", value: idNum, revealed: $revealPrimarySecret) {
                                    viewModel.copySecretField(
                                        itemId: detail.itemId,
                                        field: .identityIdNumber,
                                        label: "ID number"
                                    )
                                }
                            }
                        }
                    case .sshKey:
                        if let ssh = detail.sshKey {
                            if let kt = ssh.keyType { LabeledContent("Key Type", value: kt) }
                            if let fp = ssh.fingerprint {
                                LabeledContent("Fingerprint", value: fp)
                                    .font(.caption.monospaced())
                            }
                            LabeledContent(
                                "SSH Agent",
                                value: ssh.sshAgentEnabled ? "Enabled (opted in)" : "Disabled"
                            )
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Public Key")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(ssh.publicKey)
                                    .font(.caption2.monospaced())
                                    .lineLimit(3)
                                Button("Copy Public Key") {
                                    ExpiringPasteboard.copyPublicText(ssh.publicKey)
                                    viewModel.bannerMessage = "Copied OpenSSH public key."
                                }
                                .buttonStyle(.bordered)
                            }
                            secretRow(label: "Private Key", value: ssh.privateKey, revealed: $revealPrimarySecret) {
                                viewModel.copySecretField(
                                    itemId: detail.itemId,
                                    field: .passwordOrPrimary,
                                    label: "SSH private key"
                                )
                            }
                        }
                    }

                    if let api = detail.apiCredential {
                        if !api.accessKeyId.isEmpty {
                            LabeledContent("Access Key ID", value: api.accessKeyId)
                                .onTapGesture {
                                    ExpiringPasteboard.copyPublicText(api.accessKeyId)
                                    viewModel.bannerMessage = "Copied Access Key ID."
                                }
                        }
                        if let scope = api.scope {
                            LabeledContent("Scopes", value: scope)
                        }
                        if let exp = api.expiresAtUnix {
                            LabeledContent(
                                "Expires",
                                value: Date(timeIntervalSince1970: TimeInterval(exp))
                                    .formatted(date: .abbreviated, time: .omitted)
                            )
                        }
                    }

                    if detail.hasTotp {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                if let totp = viewModel.liveTotp {
                                    Text("Verification Code (renews in \(totp.secondsRemaining)s)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Text(totp.code)
                                        .font(.system(.title3, design: .monospaced).weight(.bold))
                                        .foregroundStyle(.yellow)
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
                        LabeledContent("Website / URI", value: url)
                    }
                }

                if !detail.customFields.isEmpty {
                    Section("Custom Fields") {
                        ForEach(Array(detail.customFields.enumerated()), id: \.offset) { idx, cf in
                            if cf.kind == "hidden" {
                                let isShown = Binding<Bool>(
                                    get: { revealedCustomIndices.contains(idx) },
                                    set: { show in
                                        if show { revealedCustomIndices.insert(idx) }
                                        else { revealedCustomIndices.remove(idx) }
                                    }
                                )
                                secretRow(label: cf.label, value: cf.value, revealed: isShown) {
                                    viewModel.copySecretField(
                                        itemId: detail.itemId,
                                        field: .customField(index: UInt32(idx)),
                                        label: cf.label
                                    )
                                }
                            } else {
                                LabeledContent(cf.label, value: cf.value)
                                    .onTapGesture {
                                        ExpiringPasteboard.copyPublicText(cf.value)
                                        viewModel.bannerMessage = "Copied \(cf.label)."
                                    }
                            }
                        }
                    }
                }

                if detail.itemType != .secureNote, let notes = detail.notes, !notes.isEmpty {
                    Section("Notes") {
                        Text(notes)
                            .font(.callout)
                    }
                }

                Section("Encrypted File Attachments (\(viewModel.itemAttachments.count))") {
                    ForEach(viewModel.itemAttachments, id: \.fileId) { file in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(file.filename)
                                    .font(.subheadline.weight(.medium))
                                Text("\(ByteCountFormatter.string(fromByteCount: Int64(file.byteLen), countStyle: .file))")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Export") {
                                if let raw = viewModel.decryptAttachmentBytes(fileId: file.fileId) {
                                    exportFilename = file.filename
                                    exportDocument = ExportedAttachmentDocument(bytes: raw)
                                    showAttachmentExporter = true
                                }
                            }
                            .buttonStyle(.bordered)
                            Button(role: .destructive) {
                                viewModel.deleteAttachment(fileId: file.fileId, itemId: detail.itemId)
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    if detail.trashedAtUnix == nil {
                        Button {
                            showAttachImporter = true
                        } label: {
                            Label("Attach Encrypted File (<= 12 MiB)...", systemImage: "paperclip.badge.ellipsis")
                        }
                    }
                }

                Section("Actions") {
                    if detail.trashedAtUnix == nil {
                        Button {
                            showCoyoteDropCreateSheet = true
                        } label: {
                            Label("Share via Coyote Drop…", systemImage: "paperplane.fill")
                        }
                    }

                    if detail.folderId != nil && detail.trashedAtUnix == nil {
                        DisclosureGroup("Unshare Item to Personal Vault", isExpanded: $showUnsharePrompt) {
                            CoyoteRevealableSecureField(
                                placeholder: "Confirm Master Password",
                                text: $unsharePassword
                            )
                            Button("Clone to Personal & Tombstone Shared Copy") {
                                let pw = unsharePassword
                                unsharePassword = ""
                                showUnsharePrompt = false
                                Task {
                                    if detail.requireStepUp && !pw.isEmpty {
                                        let ok = await viewModel.authorizeItemStepUp(itemId: detail.itemId, masterPassword: pw)
                                        if !ok { return }
                                    }
                                    await viewModel.unshareItem(itemId: detail.itemId)
                                }
                            }
                            .disabled(detail.requireStepUp && unsharePassword.isEmpty)
                        }
                    }

                    if detail.trashedAtUnix == nil {
                        Button("Move to Trash", role: .destructive) {
                            viewModel.moveItemToTrash(itemId: detail.itemId, trashed: true)
                        }
                    } else {
                        Button("Restore from Trash") {
                            viewModel.moveItemToTrash(itemId: detail.itemId, trashed: false)
                        }
                    }

                    Button("Delete Permanently", role: .destructive) {
                        viewModel.deleteItemPermanently(itemId: detail.itemId)
                    }
                }
            }
            .navigationTitle(detail.title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { viewModel.dismissDetail() }
                }
                if detail.trashedAtUnix == nil {
                    ToolbarItem(placement: .primaryAction) {
                        Button("Edit") { showEditor = true }
                    }
                }
            }
            .sheet(isPresented: $showEditor) {
                ItemEditorSheet(viewModel: viewModel, existing: detail, initialType: detail.itemType)
            }
            .sheet(isPresented: $showCoyoteDropCreateSheet) {
                CoyoteDropCreateSheet(viewModel: viewModel, detail: detail)
            }
            .fileImporter(
                isPresented: $showAttachImporter,
                allowedContentTypes: [.item],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let url = urls.first {
                    viewModel.attachFileToItem(itemId: detail.itemId, fileURL: url)
                }
            }
            .fileExporter(
                isPresented: $showAttachmentExporter,
                document: exportDocument,
                contentType: .data,
                defaultFilename: exportFilename
            ) { _ in
                exportDocument = nil
            }
        }
    }

    private func secretRow(
        label: String,
        value: String,
        revealed: Binding<Bool>,
        onCopy: @escaping () -> Void
    ) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(revealed.wrappedValue ? value : "••••••••••••")
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(3)
            }
            Spacer()
            Button {
                revealed.wrappedValue.toggle()
            } label: {
                Image(systemName: revealed.wrappedValue ? "eye.slash" : "eye")
            }
            .buttonStyle(.borderless)
            Button("Copy", action: onCopy)
                .buttonStyle(.bordered)
        }
    }
}

// MARK: - Unified 6-Type Item Editor Sheet

private struct EditableCustomField: Identifiable {
    let id = UUID()
    var label: String
    var kind: String
    var value: String
}

private struct ItemEditorSheet: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel
    let existing: MobileItemDetail?
    let initialType: MobileItemType

    @Environment(\.dismiss) private var dismiss

    @State private var itemType: MobileItemType = .login
    @State private var title: String = ""
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var url: String = "https://"
    @State private var totpUri: String = ""
    @State private var clearExistingTotp: Bool = false
    @State private var notes: String = ""
    @State private var favorite: Bool = false
    @State private var personalFolderId: String = ""
    @State private var sharedFolderId: String = ""
    @State private var stepUpMasterPassword: String = ""
    @State private var tagsText: String = ""
    @State private var customFields: [EditableCustomField] = []

    // Payment Card fields
    @State private var cardholderName: String = ""
    @State private var cardBrand: String = ""
    @State private var cardNumber: String = ""
    @State private var cardExpMonth: String = ""
    @State private var cardExpYear: String = ""
    @State private var cardCvv: String = ""
    @State private var cardPin: String = ""
    @State private var cardZip: String = ""

    // Identity fields
    @State private var fullName: String = ""
    @State private var idEmail: String = ""
    @State private var idPhone: String = ""
    @State private var idCompany: String = ""
    @State private var idAddress1: String = ""
    @State private var idAddress2: String = ""
    @State private var idCity: String = ""
    @State private var idRegion: String = ""
    @State private var idPostal: String = ""
    @State private var idCountry: String = ""
    @State private var idNumber: String = ""

    // SSH Key fields
    @State private var sshPublicKey: String = ""
    @State private var sshPrivateKey: String = ""
    @State private var sshFingerprint: String = ""
    @State private var sshKeyType: String = ""
    @State private var sshAgentEnabled: Bool = false

    // API Credential fields
    @State private var apiAccessKeyId: String = ""
    @State private var apiScope: String = ""
    @State private var apiExpiresIso: String = ""

    @State private var localEditorError: String?

    private var needsSharedPromotionStepUp: Bool {
        !sharedFolderId.isEmpty && existing?.folderId != sharedFolderId
    }

    var body: some View {
        NavigationStack {
            Form {
                if let err = localEditorError ?? viewModel.errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section("Category & Title") {
                    if existing == nil {
                        Picker("Item Type", selection: $itemType) {
                            ForEach(MobileItemType.allCases, id: \.self) { kind in
                                Text(kind.displayLabel).tag(kind)
                            }
                        }
                    }
                    TextField("Title", text: $title)
                }

                categoryFieldsSection

                Section("Custom Fields") {
                    ForEach($customFields) { $field in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                TextField("Label", text: $field.label)
                                Picker("Kind", selection: $field.kind) {
                                    Text("Text").tag("text")
                                    Text("Hidden").tag("hidden")
                                    Text("URL").tag("url")
                                }
                                .labelsHidden()
                                Button(role: .destructive) {
                                    customFields.removeAll { $0.id == field.id }
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                }
                                .buttonStyle(.borderless)
                            }
                            if field.kind == "hidden" {
                                CoyoteRevealableSecureField(placeholder: "Secret Value", text: $field.value)
                            } else {
                                TextField(
                                    field.kind == "url" ? "https://..." : "Value",
                                    text: $field.value
                                )
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                            }
                        }
                    }
                    Button {
                        customFields.append(EditableCustomField(label: "", kind: "text", value: ""))
                    } label: {
                        Label("Add Custom Field", systemImage: "plus.circle")
                    }
                }

                Section("Organization") {
                    Toggle("Favorite", isOn: $favorite)

                    if sharedFolderId.isEmpty {
                        Picker("Personal Folder", selection: $personalFolderId) {
                            Text("Unfiled").tag("")
                            ForEach(viewModel.personalFolders, id: \.folderId) { pf in
                                Text(pf.name).tag(pf.folderId)
                            }
                        }
                    }

                    if existing?.folderId == nil {
                        Picker("Shared Folder", selection: $sharedFolderId) {
                            Text("Private (Not Shared)").tag("")
                            ForEach(viewModel.sharedFolders, id: \.folderId) { sf in
                                Text(sf.name).tag(sf.folderId)
                            }
                        }
                    }

                    if needsSharedPromotionStepUp {
                        CoyoteRevealableSecureField(
                            placeholder: "Confirm Master Password to Share",
                            text: $stepUpMasterPassword
                        )
                    }

                    TextField("Tags (comma-separated)", text: $tagsText)
                    if itemType != .secureNote {
                        TextField("Notes", text: $notes, axis: .vertical)
                            .lineLimit(3...6)
                    }
                }
            }
            .navigationTitle(existing == nil ? "New \(itemType.displayLabel)" : "Edit \(itemType.displayLabel)")
            .onAppear(perform: populateFromExisting)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: submitSave)
                        .disabled(
                            title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                || (needsSharedPromotionStepUp && stepUpMasterPassword.isEmpty)
                        )
                }
            }
        }
    }

    @ViewBuilder
    private var categoryFieldsSection: some View {
        switch itemType {
        case .login:
            Section("Login Credentials") {
                HStack {
                    TextField("Email or Username", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    if viewModel.status.simpleloginConfigured {
                        Menu("Alias") {
                            Button("Random Word Alias") {
                                Task {
                                    if let alias = await viewModel.createAlias(kind: .word, note: title) {
                                        username = alias
                                    }
                                }
                            }
                            Button("Random UUID Alias") {
                                Task {
                                    if let alias = await viewModel.createAlias(kind: .uuid, note: title) {
                                        username = alias
                                    }
                                }
                            }
                        }
                    }
                }
                HStack {
                    CoyoteRevealableSecureField(placeholder: "Password", text: $password)
                    Menu("Generate") {
                        Button("28-Char Strong Password") {
                            password = viewModel.generateCustomPassword(
                                length: 28,
                                lowercase: true,
                                uppercase: true,
                                digits: true,
                                symbols: true
                            )
                        }
                        Button("5-Word EFF Passphrase") {
                            password = viewModel.generateCustomPassphrase(
                                words: 5,
                                separator: "-",
                                capitalize: true,
                                includeNumber: true
                            )
                        }
                    }
                }
                TextField("Website or android:// URI", text: $url)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                CoyoteRevealableSecureField(
                    placeholder: existing?.hasTotp == true
                        ? "Replace 2FA Secret (leave blank to keep)"
                        : "2FA Secret / otpauth:// (optional)",
                    text: $totpUri
                )
                .onChange(of: totpUri) { _, next in
                    if !next.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        clearExistingTotp = false
                    }
                }
                if existing?.hasTotp == true {
                    Toggle("Remove Existing 2FA Secret", isOn: $clearExistingTotp)
                        .tint(.red)
                        .onChange(of: clearExistingTotp) { _, shouldClear in
                            if shouldClear {
                                totpUri = ""
                            }
                        }
                }
            }

        case .secureNote:
            Section("Encrypted Note Body") {
                TextField("Write encrypted note...", text: $notes, axis: .vertical)
                    .lineLimit(6...14)
            }

        case .paymentCard:
            Section("Payment Card") {
                TextField("Cardholder Name", text: $cardholderName)
                TextField("Brand (Visa, Mastercard...)", text: $cardBrand)
                CoyoteRevealableSecureField(placeholder: "Card Number", text: $cardNumber)
                HStack {
                    TextField("Exp Month (1-12)", text: $cardExpMonth)
                        .keyboardType(.numberPad)
                    TextField("Exp Year (YYYY)", text: $cardExpYear)
                        .keyboardType(.numberPad)
                }
                CoyoteRevealableSecureField(placeholder: "CVV", text: $cardCvv)
                CoyoteRevealableSecureField(placeholder: "Card PIN", text: $cardPin)
                TextField("Billing ZIP / Postal Code", text: $cardZip)
            }

        case .identity:
            Section("Identity & Address") {
                TextField("Full Name", text: $fullName)
                TextField("Email", text: $idEmail)
                    .textInputAutocapitalization(.never)
                TextField("Phone", text: $idPhone)
                TextField("Company", text: $idCompany)
                TextField("Address Line 1", text: $idAddress1)
                TextField("Address Line 2", text: $idAddress2)
                HStack {
                    TextField("City", text: $idCity)
                    TextField("State / Region", text: $idRegion)
                }
                HStack {
                    TextField("Postal Code", text: $idPostal)
                    TextField("Country", text: $idCountry)
                }
                CoyoteRevealableSecureField(placeholder: "Passport / Government ID #", text: $idNumber)
            }

        case .sshKey:
            Section("OpenSSH Keypair") {
                Menu("Generate Fresh OpenSSH Keypair") {
                    Button("Ed25519 (Recommended)") {
                        applyGeneratedSsh(.ed25519)
                    }
                    Button("ECDSA P-256") {
                        applyGeneratedSsh(.ecdsaP256)
                    }
                    Button("ECDSA P-384") {
                        applyGeneratedSsh(.ecdsaP384)
                    }
                }
                TextField("Default User / Host (optional)", text: $username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Public Key (ssh-ed25519 ...)", text: $sshPublicKey, axis: .vertical)
                    .font(.caption.monospaced())
                    .lineLimit(2...4)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.asciiCapable)
                TextField("OpenSSH Private Key PEM", text: $sshPrivateKey, axis: .vertical)
                    .font(.caption.monospaced())
                    .lineLimit(3...6)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.asciiCapable)
                    .textContentType(.password)
                    .privacySensitive()
                if !sshFingerprint.isEmpty {
                    LabeledContent("Fingerprint", value: sshFingerprint)
                        .font(.caption2.monospaced())
                }
                Toggle("Serve over Desktop ssh-agent", isOn: $sshAgentEnabled)
                    .font(.subheadline)
            }

        case .apiCredential:
            Section("API Credential") {
                TextField("Access Key ID / Client ID", text: $apiAccessKeyId)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                CoyoteRevealableSecureField(placeholder: "Secret Key / Bearer Token", text: $password)
                TextField("Scopes (e.g. repo:read, s3:PutObject)", text: $apiScope)
                TextField("Endpoint URL (https://api...)", text: $url)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Expires YYYY-MM-DD (optional)", text: $apiExpiresIso)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
        }
    }

    private func applyGeneratedSsh(_ alg: MobileSshKeyAlgorithm) {
        if let pair = viewModel.generateSshKey(algorithm: alg, comment: title.isEmpty ? nil : title) {
            sshKeyType = pair.keyType
            sshPublicKey = pair.publicKey
            sshPrivateKey = pair.privateKey
            sshFingerprint = pair.fingerprint
        }
    }

    private func populateFromExisting() {
        itemType = existing?.itemType ?? initialType
        guard let item = existing else { return }
        title = item.title
        username = item.username
        password = item.password
        url = item.url ?? "https://"
        notes = item.notes ?? ""
        favorite = item.favorite
        personalFolderId = item.personalFolderId ?? ""
        sharedFolderId = item.folderId ?? ""
        tagsText = item.tags.joined(separator: ", ")
        customFields = item.customFields
            .filter { $0.kind != "item_link" }
            .map { EditableCustomField(label: $0.label, kind: $0.kind, value: $0.value) }

        if let c = item.card {
            cardholderName = c.cardholderName
            cardBrand = c.brand ?? ""
            cardNumber = c.cardNumber
            cardExpMonth = c.expiryMonth.map(String.init) ?? ""
            cardExpYear = c.expiryYear.map(String.init) ?? ""
            cardCvv = c.cvv ?? ""
            cardPin = c.pin ?? ""
            cardZip = c.billingZip ?? ""
        }
        if let id = item.identity {
            fullName = id.fullName
            idEmail = id.email ?? ""
            idPhone = id.phone ?? ""
            idCompany = id.company ?? ""
            idAddress1 = id.addressLine1 ?? ""
            idAddress2 = id.addressLine2 ?? ""
            idCity = id.city ?? ""
            idRegion = id.stateOrRegion ?? ""
            idPostal = id.postalCode ?? ""
            idCountry = id.country ?? ""
            idNumber = id.idNumber ?? ""
        }
        if let ssh = item.sshKey {
            sshPublicKey = ssh.publicKey
            sshPrivateKey = ssh.privateKey
            sshFingerprint = ssh.fingerprint ?? ""
            sshKeyType = ssh.keyType ?? ""
            sshAgentEnabled = ssh.sshAgentEnabled
        }
        if let api = item.apiCredential {
            apiAccessKeyId = api.accessKeyId
            apiScope = api.scope ?? ""
            apiExpiresIso = api.expiresAtUnix.map(Self.formatUtcDateIso) ?? ""
        }
    }

    private static func formatUtcDateIso(_ unixSecs: Int64) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
        let comps = calendar.dateComponents(
            [.year, .month, .day],
            from: Date(timeIntervalSince1970: TimeInterval(unixSecs))
        )
        guard let y = comps.year, let m = comps.month, let d = comps.day else {
            return String(unixSecs)
        }
        return String(format: "%04d-%02d-%02d", y, m, d)
    }

    private enum OptionalExpiryParseOutcome {
        case valid(Int64?)
        case invalid(String)
    }

    private static func parseOptionalExpiryUnix(_ raw: String) -> OptionalExpiryParseOutcome {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return .valid(nil)
        }
        let parts = trimmed.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 3,
              parts[0].count == 4,
              parts[1].count == 2,
              parts[2].count == 2,
              parts.allSatisfy({ $0.allSatisfy { $0 >= "0" && $0 <= "9" } }),
              let year = Int(parts[0]), (1...9999).contains(year),
              let month = Int(parts[1]), (1...12).contains(month),
              let day = Int(parts[2]), (1...31).contains(day) else {
            return .invalid("API credential expiry must use YYYY-MM-DD format (e.g. 2027-06-30) or be left blank.")
        }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
        var dc = DateComponents()
        dc.year = year
        dc.month = month
        dc.day = day
        dc.hour = 0
        dc.minute = 0
        dc.second = 0
        guard let date = calendar.date(from: dc) else {
            return .invalid("Invalid calendar date for API credential expiry.")
        }
        let check = calendar.dateComponents([.year, .month, .day], from: date)
        guard check.year == year && check.month == month && check.day == day else {
            return .invalid("Invalid calendar date for API credential expiry.")
        }
        return .valid(Int64(date.timeIntervalSince1970))
    }

    private func submitSave() {
        localEditorError = nil
        let tags = tagsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let cleanTotp = totpUri.trimmingCharacters(in: .whitespacesAndNewlines)
        let cfs = customFields.map {
            MobileCustomField(label: $0.label, kind: $0.kind, value: $0.value)
        }
        let expUnix: Int64?
        if itemType == .apiCredential {
            switch Self.parseOptionalExpiryUnix(apiExpiresIso) {
            case .valid(let parsedExp):
                expUnix = parsedExp
            case .invalid(let reason):
                localEditorError = reason
                return
            }
        } else {
            expUnix = nil
        }

        var parsedCardExpMonth: UInt8?
        var parsedCardExpYear: UInt16?
        if itemType == .paymentCard {
            let trimmedMonth = cardExpMonth.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedMonth.isEmpty {
                guard let m = Int(trimmedMonth), (1...12).contains(m) else {
                    localEditorError = "Card expiry month must be a number between 1 and 12 (or left blank)."
                    return
                }
                parsedCardExpMonth = UInt8(m)
            }
            let trimmedYear = cardExpYear.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedYear.isEmpty {
                guard let y = Int(trimmedYear), (2000...2200).contains(y) else {
                    localEditorError = "Card expiry year must be a 4-digit year between 2000 and 2200 (or left blank)."
                    return
                }
                parsedCardExpYear = UInt16(y)
            }
        }

        let canonicalUsername: String = (itemType == .login || itemType == .sshKey)
            ? username.trimmingCharacters(in: .whitespacesAndNewlines)
            : ""
        let canonicalPassword: String = (itemType == .login || itemType == .apiCredential)
            ? password
            : ""

        let stepPw = stepUpMasterPassword
        stepUpMasterPassword = ""

        let input = MobileItemInput(
            itemId: existing?.itemId,
            itemType: itemType,
            title: title,
            username: canonicalUsername,
            password: canonicalPassword,
            url: url,
            notes: notes.isEmpty ? nil : notes,
            totpUri: itemType == .login ? (cleanTotp.isEmpty ? nil : cleanTotp) : nil,
            clearTotp: itemType == .login && clearExistingTotp,
            favorite: favorite,
            requireStepUp: existing?.requireStepUp ?? false,
            personalFolderId: personalFolderId.isEmpty ? nil : personalFolderId,
            folderId: sharedFolderId.isEmpty ? nil : sharedFolderId,
            stepUpMasterPassword: stepPw.isEmpty ? nil : stepPw,
            tags: tags,
            customFields: cfs,
            card: itemType == .paymentCard ? MobileCardDetails(
                cardholderName: cardholderName,
                brand: cardBrand.isEmpty ? nil : cardBrand,
                cardNumber: cardNumber,
                expiryMonth: parsedCardExpMonth,
                expiryYear: parsedCardExpYear,
                cvv: cardCvv.isEmpty ? nil : cardCvv,
                pin: cardPin.isEmpty ? nil : cardPin,
                billingZip: cardZip.isEmpty ? nil : cardZip
            ) : nil,
            identity: itemType == .identity ? MobileIdentityDetails(
                fullName: fullName,
                email: idEmail.isEmpty ? nil : idEmail,
                phone: idPhone.isEmpty ? nil : idPhone,
                company: idCompany.isEmpty ? nil : idCompany,
                addressLine1: idAddress1.isEmpty ? nil : idAddress1,
                addressLine2: idAddress2.isEmpty ? nil : idAddress2,
                city: idCity.isEmpty ? nil : idCity,
                stateOrRegion: idRegion.isEmpty ? nil : idRegion,
                postalCode: idPostal.isEmpty ? nil : idPostal,
                country: idCountry.isEmpty ? nil : idCountry,
                idNumber: idNumber.isEmpty ? nil : idNumber
            ) : nil,
            sshKey: itemType == .sshKey ? MobileSshKeyDetails(
                publicKey: sshPublicKey,
                privateKey: sshPrivateKey,
                fingerprint: sshFingerprint.isEmpty ? nil : sshFingerprint,
                keyType: sshKeyType.isEmpty ? nil : sshKeyType,
                sshAgentEnabled: sshAgentEnabled
            ) : nil,
            apiCredential: itemType == .apiCredential ? MobileApiCredentialDetails(
                accessKeyId: apiAccessKeyId,
                scope: apiScope.isEmpty ? nil : apiScope,
                expiresAtUnix: expUnix
            ) : nil
        )
        if viewModel.saveUnifiedItem(input) {
            dismiss()
        }
    }
}

// MARK: - Tab 2: Standalone Generator (`Password`, `Passphrase`, `SimpleLogin Alias`)

private struct MobileGeneratorTabView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel

    private enum GeneratorMode: String, CaseIterable {
        case password = "Password"
        case passphrase = "Passphrase"
        case alias = "Email Alias"
    }

    @State private var mode: GeneratorMode = .password
    @State private var length: Double = 28
    @State private var useUpper: Bool = true
    @State private var useLower: Bool = true
    @State private var useDigits: Bool = true
    @State private var useSymbols: Bool = true

    @State private var words: Double = 5
    @State private var separator: String = "-"
    @State private var capitalize: Bool = true
    @State private var includeNumber: Bool = true

    @State private var aliasKind: MobileAliasKind = .word
    @State private var aliasNote: String = ""
    @State private var outputValue: String = ""

    var body: some View {
        NavigationStack {
            Form {
                Picker("Generator", selection: $mode) {
                    ForEach(GeneratorMode.allCases, id: \.self) { m in
                        Text(m.rawValue).tag(m)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: mode) { _, next in
                    if next != .alias { regenerateLocal() }
                }

                Section("Generated Output") {
                    Text(outputValue.isEmpty ? "Tap Generate below" : outputValue)
                        .font(.system(.body, design: .monospaced).weight(.semibold))
                        .textSelection(.enabled)

                    HStack {
                        if mode != .alias {
                            Button("Regenerate", action: regenerateLocal)
                        }
                        Button("Copy (30s local-only)") {
                            guard !outputValue.isEmpty else { return }
                            ExpiringPasteboard.copySecret(outputValue)
                            viewModel.bannerMessage = "Copied generated value (clears in 30s)."
                        }
                        .disabled(outputValue.isEmpty)
                    }
                    .buttonStyle(.bordered)
                }

                switch mode {
                case .password:
                    Section("Password Options") {
                        Stepper("Length: \(Int(length))", value: $length, in: 12...64, step: 1)
                            .onChange(of: length) { _, _ in regenerateLocal() }
                        Toggle("Uppercase (A–Z)", isOn: $useUpper)
                            .onChange(of: useUpper) { _, _ in regenerateLocal() }
                        Toggle("Lowercase (a–z)", isOn: $useLower)
                            .onChange(of: useLower) { _, _ in regenerateLocal() }
                        Toggle("Digits (2–9)", isOn: $useDigits)
                            .onChange(of: useDigits) { _, _ in regenerateLocal() }
                        Toggle("Symbols", isOn: $useSymbols)
                            .onChange(of: useSymbols) { _, _ in regenerateLocal() }
                    }
                case .passphrase:
                    Section("EFF Passphrase Options") {
                        Stepper("Words: \(Int(words))", value: $words, in: 4...12, step: 1)
                            .onChange(of: words) { _, _ in regenerateLocal() }
                        Picker("Separator", selection: $separator) {
                            Text("Hyphen (-)").tag("-")
                            Text("Period (.)").tag(".")
                            Text("Underscore (_)").tag("_")
                            Text("Space").tag(" ")
                        }
                        .onChange(of: separator) { _, _ in regenerateLocal() }
                        Toggle("Capitalize Words", isOn: $capitalize)
                            .onChange(of: capitalize) { _, _ in regenerateLocal() }
                        Toggle("Add Random Digit", isOn: $includeNumber)
                            .onChange(of: includeNumber) { _, _ in regenerateLocal() }
                    }
                case .alias:
                    Section("SimpleLogin Random Alias") {
                        if !viewModel.status.simpleloginConfigured {
                            Text("Configure your BYOK SimpleLogin API key in Security & Sync first.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Picker("Alias Style", selection: $aliasKind) {
                            Text("Random Words").tag(MobileAliasKind.word)
                            Text("Random UUID").tag(MobileAliasKind.uuid)
                        }
                        .pickerStyle(.segmented)
                        TextField("Optional context note", text: $aliasNote)
                        Button("Create SimpleLogin Alias") {
                            let note = aliasNote.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task {
                                if let minted = await viewModel.createAlias(
                                    kind: aliasKind,
                                    note: note.isEmpty ? nil : note
                                ) {
                                    outputValue = minted
                                }
                            }
                        }
                        .disabled(!viewModel.status.simpleloginConfigured || viewModel.isBusy)
                    }
                }
            }
            .navigationTitle("Generator")
            .onAppear {
                if outputValue.isEmpty {
                    regenerateLocal()
                }
            }
        }
    }

    private func regenerateLocal() {
        switch mode {
        case .password:
            let safeLower = useLower || (!useUpper && !useDigits && !useSymbols)
            outputValue = viewModel.generateCustomPassword(
                length: UInt8(length),
                lowercase: safeLower,
                uppercase: useUpper,
                digits: useDigits,
                symbols: useSymbols
            )
        case .passphrase:
            outputValue = viewModel.generateCustomPassphrase(
                words: UInt8(words),
                separator: separator,
                capitalize: capitalize,
                includeNumber: includeNumber
            )
        case .alias:
            break
        }
    }
}

// MARK: - Tab 3: Lookout Security Audit

private struct MobileLookoutTabView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel

    @State private var stepUpPassword: String = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Step-Up Local Security Audit") {
                    Text("Scans active items locally in Rust for weak entropy, reused passwords, missing 2FA, and expired cards or API tokens.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    CoyoteRevealableSecureField(
                        placeholder: "Confirm Master Password",
                        text: $stepUpPassword
                    )
                    Button {
                        let pw = stepUpPassword
                        stepUpPassword = ""
                        Task { await viewModel.runLookout(masterPassword: pw) }
                    } label: {
                        Text(viewModel.isBusy ? "Auditing Vault..." : "Run Lookout Audit")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.yellow)
                    .foregroundStyle(.black)
                    .disabled(viewModel.isBusy || stepUpPassword.isEmpty)
                }

                if let report = viewModel.lookoutReport {
                    Section("Health Score: \(report.healthScore) / 100") {
                        LabeledContent("Weak Passwords", value: "\(report.weakPasswords)")
                        LabeledContent("Reused Passwords", value: "\(report.reusedPasswords)")
                        LabeledContent("Missing 2FA", value: "\(report.missingTwoFactor)")
                        LabeledContent("Expired / Expiring Soon", value: "\(report.expiringOrExpired)")
                    }

                    Section("Findings (\(report.findings.count))") {
                        if report.findings.isEmpty {
                            Text("Zero credential hygiene issues detected.")
                                .foregroundStyle(.green)
                        } else {
                            ForEach(report.findings, id: \.itemId) { finding in
                                Button {
                                    viewModel.loadItemDetail(itemId: finding.itemId)
                                } label: {
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(finding.title)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(.primary)
                                        Text(finding.issues.joined(separator: " • "))
                                            .font(.caption)
                                            .foregroundStyle(.orange)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Lookout")
        }
    }
}

// MARK: - Tab 4: Security, Folders, Integrations, Trusted Contacts & Sync

struct SecurityAndSyncTabView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel
    let onPickSyncFolder: () -> Void

    @State private var nowUnix: Int64 = Int64(Date().timeIntervalSince1970)

    // Folders
    @State private var newPersonalFolderName = ""
    @State private var renameFolderTargetId: String?
    @State private var renameFolderName = ""
    @State private var newSharedFolderName = ""
    @State private var sharedInviteFolderId = ""
    @State private var sharedMemberLabel = ""
    @State private var sharedContactCardJson = ""
    @State private var incomingSharedInviteJson = ""
    @State private var sharedStepUpPassword = ""

    // SimpleLogin
    @State private var simpleLoginApiKey = ""
    @State private var simpleLoginBaseUrl = ""

private struct GuardianDraft: Identifiable {
    let id = UUID()
    var label: String = ""
    var cardJson: String = ""
}

    // Trusted Contacts Owner Enrollment
    @State private var ownerStepUpPassword = ""
    @State private var ownerDisplayName = "My Coyote Vault"
    @State private var ownerThreshold: Int = 1
    @State private var ownerCooldownHours: Int = 48
    @State private var ownerQuestion = ""
    @State private var guardianDrafts: [GuardianDraft] = [GuardianDraft()]

    // Trusted Contacts Guardian Helper
    @State private var inviteTokenInput = ""
    @State private var guardianStepUpPassword = ""
    @State private var requestTokenInput = ""
    @State private var challengeTokenInput = ""

    // Auth, Biometrics, Distress, Rotations & Reset
    @State private var authStepUpPassword = ""
    @State private var newMasterPassword = ""
    @State private var confirmNewMasterPassword = ""
    @State private var distressPin = ""
    @State private var confirmDistressPin = ""
    @State private var verifyDistressCandidate = ""
    @State private var resetVaultPassword = ""

    // Vault Profiles
    @State private var newProfileName = ""
    @State private var newProfilePassword = ""
    @State private var newProfileEnrollBiometric = false
    @State private var showPairProfilePicker = false
    @State private var pairProfileName = ""
    @State private var pairProfileCyq1 = ""
    @State private var pairProfilePassword = ""
    @State private var pairProfileEnrollBiometric = false
    @State private var pairProfileFolderURL: URL?
    @State private var renameProfileTargetId: String?
    @State private var renameProfileName = ""
    @State private var deleteProfileTargetId: String?
    @State private var deleteProfilePassword = ""
    @State private var deleteProfileConfirmShredded = false

    // FIDO Passkey Portability (CXF)
    @State private var cxfEncryptExport = true
    @State private var cxfExportPassphrase = ""
    @State private var cxfExportStepUpPassword = ""
    @State private var cxfImportPassphrase = ""
    @State private var cxfExportDocument: ExportedAttachmentDocument?
    @State private var cxfExportFilename = "coyote-passkeys.coyote-cxf"
    @State private var showCxfExporter = false
    @State private var showCxfImporter = false
    @State private var showCoyoteDropOpenSheet = false

    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            Form {
                if !viewModel.harvestIncidents.isEmpty {
                    velocityIncidentsSection
                }
                vaultProfilesSection
                blindPoolSyncSection
                coyoteDropSection
                passkeyCxfPortabilitySection
                personalAndSharedFoldersSection
                simpleLoginSection
                trustedContactsOwnerSection
                if !viewModel.guardianPasses.isEmpty {
                    guardianHelperSection
                }
                biometricsAndDistressSection
                passwordAndRecoveryKitSection
                resetLocalVaultSection
            }
            .navigationTitle("Security & Sync")
            .onReceive(timer) { tick in
                nowUnix = Int64(tick.timeIntervalSince1970)
            }
            .sheet(isPresented: $showCoyoteDropOpenSheet) {
                CoyoteDropOpenSheet(viewModel: viewModel)
            }
        }
    }

    private var coyoteDropSection: some View {
        Section("Coyote Drop (One-Off Secret Share)") {
            Text("Decrypt an expiring CYDP1- token or .coyote-drop file offline and optionally save a copy into your personal vault.")
                .font(.caption)
                .foregroundStyle(.secondary)
            Button {
                showCoyoteDropOpenSheet = true
            } label: {
                Label("Open Coyote Drop (CYDP1-)…", systemImage: "paperplane.fill")
            }
        }
    }

    private var velocityIncidentsSection: some View {
        Section("Velocity Guard Forensics") {
            ForEach(viewModel.harvestIncidents, id: \.incidentId) { inc in
                VStack(alignment: .leading, spacing: 4) {
                    Text(
                        "Burst blocked (\(inc.exposedItems.count) prior items in \(inc.windowSeconds)s)"
                    )
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.orange)
                    if let blocked = inc.blockedTargetTitle {
                        Text("Blocked target #10: \(blocked)")
                            .font(.caption)
                    }
                    Text(
                        "Prior targets: " + inc.exposedItems.map(\.title).joined(separator: ", ")
                    )
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
            }
            if viewModel.status.pendingHarvestIncidents > 0 {
                CoyoteRevealableSecureField(
                    placeholder: "Master Password to Acknowledge",
                    text: $authStepUpPassword
                )
                Button("Acknowledge Velocity Guard Incidents") {
                    let pw = authStepUpPassword
                    authStepUpPassword = ""
                    Task { await viewModel.acknowledgeHarvestIncidents(masterPassword: pw) }
                }
                .disabled(authStepUpPassword.isEmpty)
            }
        }
    }

    private var vaultProfilesSection: some View {
        Section("Vault Profiles (\(viewModel.profiles.count)/16)") {
            ForEach(viewModel.profiles, id: \.profileId) { entry in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.isActive ? "\(entry.displayName) (Active)" : entry.displayName)
                                .font(.subheadline.weight(entry.isActive ? .semibold : .regular))
                            if entry.harvestLocked {
                                Text("Cold-locked by Velocity Guard")
                                    .font(.caption2)
                                    .foregroundStyle(.orange)
                            }
                        }
                        Spacer()
                        if !entry.isActive {
                            Button("Switch") {
                                Task { await viewModel.switchProfile(profileId: entry.profileId) }
                            }
                            .buttonStyle(.borderless)
                        }
                        Button("Rename") {
                            renameProfileTargetId = entry.profileId
                            renameProfileName = entry.displayName
                        }
                        .buttonStyle(.borderless)
                        Button("Remove", role: .destructive) {
                            deleteProfileTargetId = entry.profileId
                            deleteProfilePassword = ""
                            deleteProfileConfirmShredded = !entry.vaultExists
                        }
                        .buttonStyle(.borderless)
                    }
                    if renameProfileTargetId == entry.profileId {
                        HStack {
                            TextField("Profile name", text: $renameProfileName)
                            Button("Save") {
                                let name = renameProfileName
                                renameProfileTargetId = nil
                                renameProfileName = ""
                                Task { await viewModel.renameProfile(profileId: entry.profileId, displayName: name) }
                            }
                            .disabled(renameProfileName.trimmingCharacters(in: .whitespaces).isEmpty)
                            Button("Cancel") { renameProfileTargetId = nil }
                        }
                    }
                    if deleteProfileTargetId == entry.profileId {
                        VStack(alignment: .leading, spacing: 6) {
                            if entry.vaultExists && !deleteProfileConfirmShredded {
                                CoyoteRevealableSecureField(
                                    placeholder: "Master Password for \(entry.displayName)",
                                    text: $deleteProfilePassword
                                )
                            }
                            Toggle("Confirm shredded/missing cache removal", isOn: $deleteProfileConfirmShredded)
                                .font(.caption)
                            HStack {
                                Button("Delete Local Profile", role: .destructive) {
                                    let pw = deleteProfilePassword
                                    let confirmShred = deleteProfileConfirmShredded
                                    deleteProfileTargetId = nil
                                    deleteProfilePassword = ""
                                    Task {
                                        await viewModel.deleteLocalProfile(
                                            profileId: entry.profileId,
                                            masterPassword: confirmShred ? nil : pw,
                                            confirmShreddedRemoval: confirmShred
                                        )
                                    }
                                }
                                .disabled(!deleteProfileConfirmShredded && deleteProfilePassword.isEmpty)
                                Button("Cancel") { deleteProfileTargetId = nil }
                            }
                        }
                    }
                }
            }
            if viewModel.profiles.count < 16 {
                VStack(alignment: .leading, spacing: 8) {
                    TextField("New profile name (e.g. Work)", text: $newProfileName)
                    CoyoteRevealableSecureField(
                        placeholder: "New profile Master Password",
                        text: $newProfilePassword
                    )
                    Toggle("Enable \(viewModel.biometryLabel) on new profile", isOn: $newProfileEnrollBiometric)
                        .font(.caption)
                    Button("Create Profile") {
                        let name = newProfileName.trimmingCharacters(in: .whitespaces)
                        let pw = newProfilePassword
                        let bio = newProfileEnrollBiometric
                        newProfileName = ""
                        newProfilePassword = ""
                        newProfileEnrollBiometric = false
                        Task {
                            await viewModel.createVaultProfile(
                                displayName: name,
                                masterPassword: pw,
                                enrollBiometric: bio
                            )
                        }
                    }
                    .disabled(
                        viewModel.isBusy
                            || newProfileName.trimmingCharacters(in: .whitespaces).isEmpty
                            || newProfilePassword.isEmpty
                    )
                }
                VStack(alignment: .leading, spacing: 8) {
                    Text("Pair Existing Folder as Profile")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextField("Profile name (e.g. Family)", text: $pairProfileName)
                    TextField("CYQ1-... Recovery Kit Code", text: $pairProfileCyq1)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    CoyoteRevealableSecureField(
                        placeholder: "Existing vault Master Password",
                        text: $pairProfilePassword
                    )
                    Button(
                        pairProfileFolderURL.map { "Folder: \($0.lastPathComponent)" }
                            ?? "Select Vault Data Folder..."
                    ) {
                        showPairProfilePicker = true
                    }
                    .fileImporter(
                        isPresented: $showPairProfilePicker,
                        allowedContentTypes: [.folder],
                        allowsMultipleSelection: false
                    ) { result in
                        if case .success(let urls) = result, let picked = urls.first {
                            pairProfileFolderURL = picked
                        }
                    }
                    Toggle("Enable \(viewModel.biometryLabel)", isOn: $pairProfileEnrollBiometric)
                        .font(.caption)
                    Button("Pair Profile") {
                        guard let folderURL = pairProfileFolderURL else { return }
                        let name = pairProfileName.trimmingCharacters(in: .whitespaces)
                        let cyq1 = pairProfileCyq1
                        let pw = pairProfilePassword
                        let bio = pairProfileEnrollBiometric
                        pairProfileName = ""
                        pairProfileCyq1 = ""
                        pairProfilePassword = ""
                        pairProfileFolderURL = nil
                        pairProfileEnrollBiometric = false
                        Task {
                            await viewModel.connectVaultProfileWithCyq1(
                                displayName: name,
                                folderURL: folderURL,
                                cyq1Code: cyq1,
                                masterPassword: pw,
                                enrollBiometric: bio
                            )
                        }
                    }
                    .disabled(
                        viewModel.isBusy
                            || pairProfileFolderURL == nil
                            || pairProfileName.trimmingCharacters(in: .whitespaces).isEmpty
                            || pairProfileCyq1.trimmingCharacters(in: .whitespaces).isEmpty
                            || pairProfilePassword.isEmpty
                    )
                }
            }
        }
    }

    private var blindPoolSyncSection: some View {
        let activeProfileId = viewModel.activeProfile?.profileId
        return Section("Blind-Pool Cloud Sync (512 KiB Quantum-8 Objects)") {
            if let ch = viewModel.status.blindChannelId {
                LabeledContent("Channel Prefix", value: String(ch.prefix(16)) + "...")
                    .font(.caption.monospaced())
            }
            if let fp = viewModel.status.publicKeyFingerprint {
                LabeledContent("Vault Fingerprint", value: String(fp.prefix(16)) + "...")
                    .font(.caption.monospaced())
            }
            Button(
                viewModel.folderStore.savedFolderDisplayName(forProfileId: activeProfileId).map { "Folder: \($0) (Change...)" }
                    ?? "Select iCloud / Files Vault Data Folder",
                action: onPickSyncFolder
            )
            if viewModel.folderStore.hasSavedFolder(forProfileId: activeProfileId) {
                Button("Sync Now") {
                    Task { await viewModel.syncNow() }
                }
                .disabled(viewModel.isBusy)
            }
        }
    }

    private var passkeyCxfPortabilitySection: some View {
        Section("FIDO Passkey Portability (CXF)") {
            Toggle("Encrypt export (.coyote-cxf)", isOn: $cxfEncryptExport)
            if cxfEncryptExport {
                CoyoteRevealableSecureField(
                    placeholder: "Export Passphrase (12+ chars)",
                    text: $cxfExportPassphrase
                )
            } else {
                Text("Unencrypted .cxf JSON writes passkey private keys in plaintext; delete immediately after migrating.")
                    .font(.caption2)
                    .foregroundStyle(.orange)
            }
            if viewModel.status.biometricEnrolled {
                Button("Export Passkeys with \(viewModel.biometryLabel)") {
                    let phrase = cxfEncryptExport ? cxfExportPassphrase : nil
                    cxfExportPassphrase = ""
                    Task {
                        if let exported = await viewModel.exportFidoCxf(
                            useBiometric: true,
                            masterPassword: nil,
                            passphrase: phrase
                        ) {
                            cxfExportFilename = exported.suggestedFilename
                            cxfExportDocument = ExportedAttachmentDocument(bytes: exported.payload)
                            showCxfExporter = true
                        }
                    }
                }
                .disabled(viewModel.isBusy || (cxfEncryptExport && cxfExportPassphrase.count < 12))
            }
            CoyoteRevealableSecureField(
                placeholder: "Master Password (Step-Up to Export)",
                text: $cxfExportStepUpPassword
            )
            Button("Verify Master Password & Export Passkeys") {
                let pw = cxfExportStepUpPassword
                let phrase = cxfEncryptExport ? cxfExportPassphrase : nil
                cxfExportStepUpPassword = ""
                cxfExportPassphrase = ""
                Task {
                    if let exported = await viewModel.exportFidoCxf(
                        useBiometric: false,
                        masterPassword: pw,
                        passphrase: phrase
                    ) {
                        cxfExportFilename = exported.suggestedFilename
                        cxfExportDocument = ExportedAttachmentDocument(bytes: exported.payload)
                        showCxfExporter = true
                    }
                }
            }
            .disabled(
                viewModel.isBusy
                    || cxfExportStepUpPassword.isEmpty
                    || (cxfEncryptExport && cxfExportPassphrase.count < 12)
            )
            .fileExporter(
                isPresented: $showCxfExporter,
                document: cxfExportDocument,
                contentType: .data,
                defaultFilename: cxfExportFilename
            ) { _ in
                cxfExportDocument = nil
            }

            Divider()

            CoyoteRevealableSecureField(
                placeholder: "Import Passphrase (for .coyote-cxf)",
                text: $cxfImportPassphrase
            )
            Button("Import Passkeys (.coyote-cxf / .cxf)...") {
                showCxfImporter = true
            }
            .disabled(viewModel.isBusy)
            .fileImporter(
                isPresented: $showCxfImporter,
                allowedContentTypes: [.data, .json],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let picked = urls.first {
                    let phrase = cxfImportPassphrase.isEmpty ? nil : cxfImportPassphrase
                    cxfImportPassphrase = ""
                    Task.detached(priority: .userInitiated) {
                        let maxBytes = 64 * 1024 * 1024 + 16 * 1024
                        let accessed = picked.startAccessingSecurityScopedResource()
                        defer {
                            if accessed { picked.stopAccessingSecurityScopedResource() }
                        }
                        let fileSize = (try? picked.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                        if fileSize > maxBytes {
                            await MainActor.run {
                                viewModel.errorMessage = "FIDO CXF file exceeds the 64 MiB limit."
                            }
                            return
                        }
                        var raw = Data()
                        defer {
                            if !raw.isEmpty {
                                raw.resetBytes(in: 0..<raw.count)
                            }
                        }
                        do {
                            let handle = try FileHandle(forReadingFrom: picked)
                            defer { try? handle.close() }
                            while raw.count <= maxBytes {
                                let remaining = (maxBytes + 1) - raw.count
                                let chunkSize = min(64 * 1024, remaining)
                                guard let chunk = try handle.read(upToCount: chunkSize), !chunk.isEmpty else {
                                    break
                                }
                                raw.append(chunk)
                            }
                        } catch {
                            await MainActor.run {
                                viewModel.errorMessage = "Unable to read FIDO CXF file."
                            }
                            return
                        }
                        if raw.isEmpty || raw.count > maxBytes {
                            await MainActor.run {
                                viewModel.errorMessage = "FIDO CXF file is empty or exceeds the 64 MiB limit."
                            }
                            return
                        }
                        _ = await viewModel.importFidoCxf(payload: raw, passphrase: phrase)
                    }
                }
            }
        }
    }

    private var personalAndSharedFoldersSection: some View {
        Section("Personal & Post-Quantum Shared Folders") {
            HStack {
                TextField("New Personal Folder", text: $newPersonalFolderName)
                Button("Add") {
                    let name = newPersonalFolderName
                    newPersonalFolderName = ""
                    viewModel.createPersonalFolder(name: name)
                }
                .disabled(newPersonalFolderName.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            ForEach(viewModel.personalFolders, id: \.folderId) { pf in
                HStack {
                    if renameFolderTargetId == pf.folderId {
                        TextField("New name", text: $renameFolderName)
                        Button("Save") {
                            viewModel.renamePersonalFolder(folderId: pf.folderId, newName: renameFolderName)
                            renameFolderTargetId = nil
                        }
                    } else {
                        Text(pf.name)
                        Spacer()
                        Button("Rename") {
                            renameFolderTargetId = pf.folderId
                            renameFolderName = pf.name
                        }
                        .font(.caption)
                        Button(role: .destructive) {
                            viewModel.deletePersonalFolder(folderId: pf.folderId)
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                }
            }

            Divider()

            HStack {
                TextField("New Shared Folder", text: $newSharedFolderName)
                Button("Create") {
                    let name = newSharedFolderName
                    newSharedFolderName = ""
                    viewModel.createSharedFolder(name: name)
                }
                .disabled(newSharedFolderName.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            ForEach(viewModel.sharedFolders, id: \.folderId) { sf in
                DisclosureGroup(
                    "\(sf.name) (epoch \(sf.keyEpoch), \(sf.memberCount) members)"
                ) {
                    Button("Load Roster") {
                        viewModel.loadSharedFolderMembers(folderId: sf.folderId)
                    }
                    .font(.caption)
                    if let members = viewModel.sharedFolderMembers[sf.folderId] {
                        ForEach(members, id: \.fingerprint) { member in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(member.isOwner ? "\(member.label) (Owner)" : member.label)
                                        .font(.caption.weight(.semibold))
                                    Text(String(member.fingerprint.prefix(16)) + "...")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if sf.isOwner && !member.isOwner {
                                    Button("Revoke", role: .destructive) {
                                        let pw = sharedStepUpPassword
                                        sharedStepUpPassword = ""
                                        Task {
                                            await viewModel.revokeSharedFolderMember(
                                                masterPassword: pw,
                                                folderId: sf.folderId,
                                                fingerprint: member.fingerprint
                                            )
                                        }
                                    }
                                    .font(.caption)
                                    .disabled(sharedStepUpPassword.isEmpty)
                                }
                            }
                        }
                        if sf.isOwner {
                            CoyoteRevealableSecureField(
                                placeholder: "Master Password to Revoke Member",
                                text: $sharedStepUpPassword
                            )
                        }
                    }
                }
            }

            if !viewModel.sharedFolders.isEmpty {
                Picker("Invite to Shared Folder", selection: $sharedInviteFolderId) {
                    Text("Select Folder...").tag("")
                    ForEach(viewModel.sharedFolders.filter(\.isOwner), id: \.folderId) { sf in
                        Text(sf.name).tag(sf.folderId)
                    }
                }
                if !sharedInviteFolderId.isEmpty {
                    TextField("Member Label", text: $sharedMemberLabel)
                    TextField("Paste Member .coyote-contact JSON", text: $sharedContactCardJson, axis: .vertical)
                        .lineLimit(2...4)
                    Button("Generate Shared Folder Invite") {
                        viewModel.exportedSharedInviteJson = viewModel.inviteSharedFolderMember(
                            folderId: sharedInviteFolderId,
                            memberLabel: sharedMemberLabel,
                            contactCardJson: sharedContactCardJson
                        )
                        sharedContactCardJson = ""
                    }
                    .disabled(sharedContactCardJson.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    if let inv = viewModel.exportedSharedInviteJson {
                        Button("Copy Shared Folder Invite JSON") {
                            ExpiringPasteboard.copyPublicText(inv)
                            viewModel.bannerMessage = "Copied Shared Folder invite JSON."
                        }
                    }
                }
            }

            TextField("Paste Shared Folder Invite JSON to Join", text: $incomingSharedInviteJson, axis: .vertical)
                .lineLimit(2...4)
            Button("Accept Shared Folder Invite") {
                let raw = incomingSharedInviteJson
                incomingSharedInviteJson = ""
                viewModel.acceptSharedFolderInvite(inviteJson: raw)
            }
            .disabled(incomingSharedInviteJson.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    private var simpleLoginSection: some View {
        Section("SimpleLogin BYOK Email Aliases") {
            LabeledContent(
                "Status",
                value: viewModel.status.simpleloginConfigured ? "Configured (BYOK)" : "Disabled"
            )
            CoyoteRevealableSecureField(
                placeholder: "SimpleLogin API Key (empty to disable)",
                text: $simpleLoginApiKey
            )
            TextField("Custom HTTPS Base URL (optional)", text: $simpleLoginBaseUrl)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            HStack {
                Button("Save SimpleLogin Key") {
                    let key = simpleLoginApiKey
                    let url = simpleLoginBaseUrl
                    simpleLoginApiKey = ""
                    viewModel.saveSimpleLoginConfig(
                        apiKey: key.isEmpty ? nil : key,
                        baseUrl: url.isEmpty ? nil : url
                    )
                }
                if viewModel.status.simpleloginConfigured {
                    Button("Disable", role: .destructive) {
                        simpleLoginApiKey = ""
                        viewModel.saveSimpleLoginConfig(apiKey: nil, baseUrl: nil)
                    }
                }
            }
        }
    }

    private var trustedContactsOwnerSection: some View {
        Section("Trusted Contact Emergency Recovery (ADR-036)") {
            Button("Copy My .coyote-contact Public Card") {
                if let json = viewModel.exportMyContactCard() {
                    ExpiringPasteboard.copyPublicText(json)
                    viewModel.bannerMessage = "Copied canonical .coyote-contact JSON."
                }
            }

            if let emg = viewModel.emergencyStatus, emg.active {
                LabeledContent(
                    "Active Quorum",
                    value: "\(emg.threshold) of \(emg.totalGuardians) (\(emg.cooldownHours)h timer)"
                )
                LabeledContent("Contacts", value: emg.guardianLabels.joined(separator: ", "))
                if let q = emg.verificationQuestion {
                    LabeledContent("Live-Call Question", value: q)
                }
            }

            DisclosureGroup("Configure / Rotate Trusted Contacts") {
                TextField("Your Display Name", text: $ownerDisplayName)
                Stepper("Quorum Threshold: \(ownerThreshold)", value: $ownerThreshold, in: 1...max(1, guardianDrafts.count))
                Picker("Waiting Timer", selection: $ownerCooldownHours) {
                    Text("0 hours (Instant)").tag(0)
                    Text("24 hours").tag(24)
                    Text("48 hours (Recommended)").tag(48)
                    Text("72 hours").tag(72)
                }
                TextField("Live-Call Verification Question (optional)", text: $ownerQuestion)

                ForEach($guardianDrafts) { $draft in
                    let draftId = draft.id
                    let contactNumber = (guardianDrafts.firstIndex(where: { $0.id == draftId }) ?? 0) + 1
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Contact #\(contactNumber)")
                                .font(.caption.weight(.semibold))
                            Spacer()
                            if guardianDrafts.count > 1 {
                                Button("Remove", role: .destructive) {
                                    guardianDrafts.removeAll { $0.id == draftId }
                                    ownerThreshold = min(ownerThreshold, max(1, guardianDrafts.count))
                                }
                                .font(.caption2)
                            }
                        }
                        TextField("Contact Label", text: $draft.label)
                        TextField(
                            "Paste .coyote-contact JSON",
                            text: $draft.cardJson,
                            axis: .vertical
                        )
                        .lineLimit(2...4)
                    }
                }
                if guardianDrafts.count < 8 {
                    Button("Add Another Trusted Contact") {
                        guardianDrafts.append(GuardianDraft())
                    }
                }
                CoyoteRevealableSecureField(
                    placeholder: "Confirm Master Password",
                    text: $ownerStepUpPassword
                )
                Button("Enroll Contacts & Flush 0x07 Capsule") {
                    let pw = ownerStepUpPassword
                    ownerStepUpPassword = ""
                    let inputs = guardianDrafts.map {
                        MobileGuardianInput(label: $0.label, contactCardJson: $0.cardJson)
                    }
                    let q = ownerQuestion.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        await viewModel.configureTrustedContacts(
                            masterPassword: pw,
                            ownerName: ownerDisplayName,
                            threshold: UInt8(ownerThreshold),
                            cooldownHours: UInt16(ownerCooldownHours),
                            question: q.isEmpty ? nil : q,
                            guardians: inputs
                        )
                    }
                }
                .disabled(
                    ownerStepUpPassword.isEmpty
                        || guardianDrafts.contains { $0.label.trimmingCharacters(in: .whitespaces).isEmpty || $0.cardJson.isEmpty }
                )

                ForEach(viewModel.issuedInvites, id: \.guardianIndex) { inv in
                    Button("Copy CYGI1 Invite for \(inv.label) (#\(inv.guardianIndex))") {
                        ExpiringPasteboard.copyPublicText(inv.inviteToken)
                        viewModel.bannerMessage = "Copied CYGI1 invite for \(inv.label)."
                    }
                }

                if viewModel.emergencyStatus?.active == true {
                    Button("Disable Trusted Contact Recovery", role: .destructive) {
                        let pw = ownerStepUpPassword
                        ownerStepUpPassword = ""
                        Task { await viewModel.disableTrustedContacts(masterPassword: pw) }
                    }
                    .disabled(ownerStepUpPassword.isEmpty)
                }
            }

            TextField("Paste CYGI1-... Contact Invite", text: $inviteTokenInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("Accept Trusted Contact Pass") {
                viewModel.acceptContactInvite(token: inviteTokenInput)
                inviteTokenInput = ""
            }
            .disabled(inviteTokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    private var guardianHelperSection: some View {
        Section("Help a Contact Recover Their Vault") {
            CoyoteRevealableSecureField(
                placeholder: "Your Master Password (Required to Approve)",
                text: $guardianStepUpPassword
            )
            TextField("Step 1: Paste CYER1-... Request Token", text: $requestTokenInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .onChange(of: requestTokenInput) { _, next in
                    viewModel.inspectedRequest = viewModel.inspectRecoveryRequest(token: next)
                }
            if let info = viewModel.inspectedRequest {
                LabeledContent("4-Word Safety Phrase", value: info.sasPhrase)
                    .font(.caption.monospaced())
                if let note = info.requesterNote {
                    LabeledContent("Requester Note", value: note)
                }
            }
            TextField("Step 2: Paste CYEC1-... Challenge Ticket", text: $challengeTokenInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

            ForEach(viewModel.guardianPasses, id: \.passId) { pass in
                VStack(alignment: .leading, spacing: 6) {
                    Text("\(pass.ownerDisplayName) (Contact #\(pass.guardianIndex), \(pass.threshold)/\(pass.totalGuardians), \(pass.cooldownHours)h timer)")
                        .font(.subheadline.weight(.semibold))
                    if let q = pass.verificationQuestion {
                        Text("Ask Live: \(q)")
                            .font(.caption)
                            .foregroundStyle(.yellow)
                    }
                    if let sas = pass.activeClaimSasPhrase {
                        Text("Active Claim SAS: \(sas)")
                            .font(.caption2.monospaced())
                    }
                    if let note = pass.activeClaimRequesterNote {
                        Text("Note: \(note)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if let unlockAt = pass.activeClaimUnlockAtUnix {
                        let remaining = max(0, unlockAt - nowUnix)
                        Text(
                            remaining > 0
                                ? "Cooldown Remaining: \(remaining / 3600)h \((remaining % 3600) / 60)m \(remaining % 60)s"
                                : "Cooldown Complete — Ready to Export / Approve"
                        )
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(remaining > 0 ? .orange : .green)
                    }
                    HStack {
                        Button("Step 1: CYEL1") {
                            let pw = guardianStepUpPassword
                            guardianStepUpPassword = ""
                            Task {
                                viewModel.exportedReplyToken = await viewModel.startOrExportLocatorToken(
                                    passId: pass.passId,
                                    requestToken: requestTokenInput,
                                    masterPassword: pw
                                )
                            }
                        }
                        .disabled(requestTokenInput.isEmpty || guardianStepUpPassword.isEmpty)

                        Button("Step 2: CYRS1") {
                            let pw = guardianStepUpPassword
                            guardianStepUpPassword = ""
                            let req = requestTokenInput
                            Task {
                                viewModel.exportedReplyToken = await viewModel.approveShareChallenge(
                                    passId: pass.passId,
                                    challengeToken: challengeTokenInput,
                                    masterPassword: pw,
                                    requestToken: req
                                )
                            }
                        }
                        .disabled(challengeTokenInput.isEmpty || guardianStepUpPassword.isEmpty)
                    }
                    .buttonStyle(.bordered)

                    HStack {
                        if pass.activeClaimUnlockAtUnix != nil {
                            Button("Cancel Claim") {
                                viewModel.cancelContactClaim(passId: pass.passId)
                            }
                            .font(.caption)
                        }
                        Button("Delete Pass", role: .destructive) {
                            viewModel.deleteContactPass(passId: pass.passId)
                        }
                        .font(.caption)
                    }
                }
            }
            if let reply = viewModel.exportedReplyToken {
                Button("Copy Reply Token (\(String(reply.prefix(10)))...)") {
                    ExpiringPasteboard.copyPublicText(reply)
                    viewModel.bannerMessage = "Copied recovery reply token."
                }
            }
        }
    }

    private var biometricsAndDistressSection: some View {
        Section("\(viewModel.biometryLabel) & Emergency Distress PIN") {
            CoyoteRevealableSecureField(
                placeholder: "Confirm Current Master Password",
                text: $authStepUpPassword
            )

            if viewModel.status.biometricEnrolled {
                Button("Disable \(viewModel.biometryLabel) AutoFill", role: .destructive) {
                    let pw = authStepUpPassword
                    authStepUpPassword = ""
                    Task { await viewModel.revokeBiometric(masterPassword: pw) }
                }
                .disabled(authStepUpPassword.isEmpty)
            } else {
                Button("Enable \(viewModel.biometryLabel) AutoFill") {
                    let pw = authStepUpPassword
                    authStepUpPassword = ""
                    Task { await viewModel.enrollBiometric(masterPassword: pw) }
                }
                .disabled(authStepUpPassword.isEmpty)
            }

            Divider()

            LabeledContent(
                "Distress PIN Status",
                value: viewModel.status.distressConfigured ? "Enrolled" : "Not Enrolled"
            )
            CoyoteRevealableSecureField(
                placeholder: "New Emergency Distress PIN (>= 8 chars)",
                text: $distressPin
            )
            CoyoteRevealableSecureField(
                placeholder: "Confirm Emergency Distress PIN",
                text: $confirmDistressPin
            )
            HStack {
                Button("Enroll Distress PIN") {
                    let pw = authStepUpPassword
                    let pin = distressPin
                    authStepUpPassword = ""
                    distressPin = ""
                    confirmDistressPin = ""
                    Task { await viewModel.updateDistressPin(masterPassword: pw, distressPin: pin) }
                }
                .disabled(
                    authStepUpPassword.isEmpty
                        || distressPin.count < 8
                        || distressPin != confirmDistressPin
                )

                if viewModel.status.distressConfigured {
                    Button("Clear Distress PIN", role: .destructive) {
                        let pw = authStepUpPassword
                        authStepUpPassword = ""
                        Task { await viewModel.clearDistressPin(masterPassword: pw) }
                    }
                    .disabled(authStepUpPassword.isEmpty)
                }
            }

            if viewModel.status.distressConfigured {
                CoyoteRevealableSecureField(
                    placeholder: "Test Remembered Distress PIN (Safe Check)",
                    text: $verifyDistressCandidate
                )
                Button("Verify Distress PIN Non-Destructively") {
                    let cand = verifyDistressCandidate
                    verifyDistressCandidate = ""
                    Task { await viewModel.verifyRememberedDistressPin(candidatePin: cand) }
                }
                .disabled(verifyDistressCandidate.isEmpty)
            }
        }
    }

    private var passwordAndRecoveryKitSection: some View {
        Section("Master Password & CYQ1 Recovery Kit") {
            CoyoteRevealableSecureField(
                placeholder: "Current Master Password",
                text: $authStepUpPassword
            )

            HStack {
                Button("View CYQ1 Recovery Kit") {
                    let pw = authStepUpPassword
                    authStepUpPassword = ""
                    Task { await viewModel.viewRecoveryKit(masterPassword: pw) }
                }
                .disabled(authStepUpPassword.isEmpty)

                Button("Rotate CYQ1 Kit", role: .destructive) {
                    let pw = authStepUpPassword
                    authStepUpPassword = ""
                    Task { await viewModel.rotateRecoveryKit(masterPassword: pw) }
                }
                .disabled(authStepUpPassword.isEmpty)
            }

            CoyoteRevealableSecureField(
                placeholder: "New Master Password",
                text: $newMasterPassword
            )
            CoyoteRevealableSecureField(
                placeholder: "Confirm New Master Password",
                text: $confirmNewMasterPassword
            )
            Button("Rotate Master Password") {
                let cur = authStepUpPassword
                let next = newMasterPassword
                authStepUpPassword = ""
                newMasterPassword = ""
                confirmNewMasterPassword = ""
                Task {
                    await viewModel.rotateMasterPassword(currentPassword: cur, newPassword: next)
                }
            }
            .disabled(
                authStepUpPassword.isEmpty
                    || newMasterPassword.isEmpty
                    || newMasterPassword != confirmNewMasterPassword
            )
        }
    }

    private var resetLocalVaultSection: some View {
        Section("Reset Local Device Cache") {
            Text("Wipes local device keys and local .vault cache after authenticating your Master Password without deleting your synced Vault Data Folder.")
                .font(.caption)
                .foregroundStyle(.secondary)
            CoyoteRevealableSecureField(
                placeholder: "Master Password to Reset Local Vault",
                text: $resetVaultPassword
            )
            Button("Reset Local Vault", role: .destructive) {
                let pw = resetVaultPassword
                resetVaultPassword = ""
                Task { await viewModel.resetLocalVaultAuthenticated(masterPassword: pw) }
            }
            .disabled(resetVaultPassword.isEmpty)
        }
    }
}

// MARK: - Coyote Drop (CYDP1-) Create & Open Sheets

struct CoyoteDropCreateSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject var viewModel: CoyoteMobileViewModel
    let detail: MobileItemDetail

    private enum DropMode: String, CaseIterable {
        case passphrase = "5-Word Passphrase"
        case contact = "Recipient .coyote-contact"
    }

    @State private var mode: DropMode = .passphrase
    @State private var recipientContactJson: String = ""
    @State private var ttl: MobileCoyoteDropTtl = .twentyFourHours
    @State private var senderNote: String = ""
    @State private var stepUpPassword: String = ""
    @State private var stepUpPromptVisible: Bool = false
    @State private var showContactImporter: Bool = false
    @State private var createdDrop: MobileCoyoteDropCreated?
    @State private var revealPassphrase: Bool = false
    @State private var dropLifecycleEpoch: UInt64 = 0
    @State private var isBackgrounded: Bool = false

    private var needsStepUpControls: Bool {
        stepUpPromptVisible
    }

    var body: some View {
        NavigationStack {
            Form {
                if let err = viewModel.errorMessage, !err.isEmpty {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section("Item") {
                    LabeledContent("Title", value: detail.title)
                    LabeledContent("Type", value: detail.itemType.displayLabel)
                }

                Section("Protection Mode") {
                    Picker("Mode", selection: $mode) {
                        ForEach(DropMode.allCases, id: \.self) { m in
                            Text(m.rawValue).tag(m)
                        }
                    }
                    .pickerStyle(.segmented)
                    .disabled(viewModel.isBusy)

                    if mode == .contact {
                        TextField(
                            "Paste Recipient .coyote-contact JSON",
                            text: $recipientContactJson,
                            axis: .vertical
                        )
                        .lineLimit(3...6)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        Button {
                            showContactImporter = true
                        } label: {
                            Label("Import .coyote-contact File…", systemImage: "doc.badge.plus")
                        }
                        .disabled(viewModel.isBusy)
                    }
                }

                Section("Expiry & Optional Note") {
                    Picker("Expires After", selection: $ttl) {
                        Text("1 hour").tag(MobileCoyoteDropTtl.oneHour)
                        Text("24 hours").tag(MobileCoyoteDropTtl.twentyFourHours)
                        Text("7 days").tag(MobileCoyoteDropTtl.sevenDays)
                        Text("30 days").tag(MobileCoyoteDropTtl.thirtyDays)
                    }
                    .disabled(viewModel.isBusy)
                    TextField(
                        "Optional encrypted note (<= 512 chars)",
                        text: $senderNote,
                        axis: .vertical
                    )
                    .lineLimit(2...4)
                }

                if needsStepUpControls {
                    Section("Item Step-Up Authorization") {
                        Text("This protected item requires Step-Up verification before sealing a Coyote Drop.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        CoyoteRevealableSecureField(
                            placeholder: "Master Password for Step-Up",
                            text: $stepUpPassword
                        )
                        if viewModel.status.biometricEnrolled && !viewModel.status.lockedByHarvestGuard {
                            Button {
                                let expectedEpoch = dropLifecycleEpoch
                                Task {
                                    let ok = await viewModel.authorizeItemStepUpWithBiometric(itemId: detail.itemId)
                                    guard ok, expectedEpoch == dropLifecycleEpoch, !isBackgrounded else {
                                        return
                                    }
                                    stepUpPromptVisible = false
                                    await executeCreateDrop(expectedEpoch: expectedEpoch)
                                }
                            } label: {
                                Label(
                                    "Authorize with \(viewModel.biometryLabel) & Create",
                                    systemImage: viewModel.biometrySymbol
                                )
                            }
                            .disabled(viewModel.isBusy || (mode == .contact && recipientContactJson.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                        }
                    }
                }

                Section {
                    Button {
                        let pw = stepUpPassword
                        let expectedEpoch = dropLifecycleEpoch
                        stepUpPassword = ""
                        Task {
                            if needsStepUpControls && !pw.isEmpty {
                                let ok = await viewModel.authorizeItemStepUp(
                                    itemId: detail.itemId,
                                    masterPassword: pw
                                )
                                guard ok, expectedEpoch == dropLifecycleEpoch, !isBackgrounded else {
                                    return
                                }
                                stepUpPromptVisible = false
                            }
                            await executeCreateDrop(expectedEpoch: expectedEpoch)
                        }
                    } label: {
                        Text(viewModel.isBusy ? "Sealing Coyote Drop…" : "Create Coyote Drop")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(
                        viewModel.isBusy
                            || (mode == .contact && recipientContactJson.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            || (needsStepUpControls && stepUpPassword.isEmpty)
                    )
                }

                if let created = createdDrop {
                    Section("Sealed CYDP1- Token") {
                        Text(created.token)
                            .font(.caption2.monospaced())
                            .lineLimit(5)
                        LabeledContent(
                            "Expires",
                            value: Date(timeIntervalSince1970: TimeInterval(created.expiresAtUnix))
                                .formatted(date: .abbreviated, time: .shortened)
                        )
                        Button("Copy CYDP1 Token (30s)") {
                            viewModel.copyDirectSecret(created.token, label: "CYDP1 token")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.yellow)
                        .foregroundStyle(.black)

                        if let phrase = created.passphrase, !phrase.isEmpty {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Share 5-Word Passphrase Separately")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(revealPassphrase ? phrase : "••••-••••-••••-••••-••••")
                                    .font(.system(.body, design: .monospaced))
                                HStack {
                                    Button(revealPassphrase ? "Hide" : "Reveal") {
                                        revealPassphrase.toggle()
                                    }
                                    .buttonStyle(.bordered)
                                    Button("Copy Passphrase (30s)") {
                                        viewModel.copyDirectSecret(phrase, label: "Drop passphrase")
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Share via Coyote Drop")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
            .fileImporter(
                isPresented: $showContactImporter,
                allowedContentTypes: [.json, .plainText, .data],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let url = urls.first {
                    let expectedEpoch = dropLifecycleEpoch
                    Task {
                        if let loaded = await viewModel.readBoundedUtf8File(url: url, maxBytes: 64 * 1024) {
                            guard expectedEpoch == dropLifecycleEpoch, !isBackgrounded else {
                                return
                            }
                            recipientContactJson = loaded
                        }
                    }
                }
            }
            .onChange(of: mode) { _, _ in
                dropLifecycleEpoch &+= 1
                createdDrop = nil
                revealPassphrase = false
            }
            .onChange(of: ttl) { _, _ in
                dropLifecycleEpoch &+= 1
                createdDrop = nil
                revealPassphrase = false
            }
            .onChange(of: recipientContactJson) { _, _ in
                dropLifecycleEpoch &+= 1
                createdDrop = nil
                revealPassphrase = false
            }
            .onChange(of: senderNote) { _, _ in
                dropLifecycleEpoch &+= 1
                createdDrop = nil
                revealPassphrase = false
            }
            .onChange(of: scenePhase) { _, nextPhase in
                isBackgrounded = (nextPhase == .background)
                if nextPhase == .background {
                    dropLifecycleEpoch &+= 1
                    stepUpPassword = ""
                    stepUpPromptVisible = false
                    createdDrop = nil
                    revealPassphrase = false
                    if !showContactImporter {
                        recipientContactJson = ""
                        senderNote = ""
                    }
                }
            }
            .onChange(of: viewModel.status.unlocked) { wasUnlocked, isUnlocked in
                if wasUnlocked && !isUnlocked {
                    dropLifecycleEpoch &+= 1
                    recipientContactJson = ""
                    senderNote = ""
                    stepUpPassword = ""
                    stepUpPromptVisible = false
                    createdDrop = nil
                    revealPassphrase = false
                }
            }
            .onDisappear {
                dropLifecycleEpoch &+= 1
                recipientContactJson = ""
                senderNote = ""
                stepUpPassword = ""
                stepUpPromptVisible = false
                createdDrop = nil
                revealPassphrase = false
            }
        }
    }

    private func executeCreateDrop(expectedEpoch: UInt64) async {
        guard expectedEpoch == dropLifecycleEpoch, !isBackgrounded else {
            return
        }
        let trimmedNote = senderNote.trimmingCharacters(in: .whitespacesAndNewlines)
        let noteArg: String? = trimmedNote.isEmpty ? nil : trimmedNote
        let result: MobileCoyoteDropCreated?
        if mode == .contact {
            result = await viewModel.createCoyoteDropForContact(
                itemId: detail.itemId,
                recipientContactJson: recipientContactJson,
                ttl: ttl,
                senderNote: noteArg
            )
        } else {
            result = await viewModel.createCoyoteDropWithPassphrase(
                itemId: detail.itemId,
                ttl: ttl,
                senderNote: noteArg
            )
        }
        guard expectedEpoch == dropLifecycleEpoch, !isBackgrounded else {
            return
        }
        if let created = result {
            createdDrop = created
            revealPassphrase = false
        } else if viewModel.errorMessage?.localizedCaseInsensitiveContains("step-up") == true {
            stepUpPromptVisible = true
        }
    }
}

struct CoyoteDropOpenSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject var viewModel: CoyoteMobileViewModel
    @Binding var isImporterActive: Bool

    @State private var tokenInput: String = ""
    @State private var passphraseInput: String = ""
    @State private var showDropFileImporter: Bool = false
    @State private var openedDrop: MobileCoyoteDropOpened?
    @State private var revealedFields: Set<String> = []
    @State private var savingCopy: Bool = false
    @State private var dropLifecycleEpoch: UInt64 = 0
    @State private var isBackgrounded: Bool = false

    init(
        viewModel: CoyoteMobileViewModel,
        isImporterActive: Binding<Bool> = .constant(false)
    ) {
        self.viewModel = viewModel
        self._isImporterActive = isImporterActive
    }

    var body: some View {
        NavigationStack {
            Form {
                if let err = viewModel.errorMessage, !err.isEmpty {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section("Decrypt CYDP1- Coyote Drop") {
                    Text("Passphrase-protected drops open even while your vault is locked. Contact Card drops require your unlocked vault.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("Paste CYDP1- token", text: $tokenInput, axis: .vertical)
                        .lineLimit(3...6)
                        .font(.caption.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button {
                        showDropFileImporter = true
                    } label: {
                        Label("Import .coyote-drop File…", systemImage: "doc.badge.plus")
                    }
                    CoyoteRevealableSecureField(
                        placeholder: "Passphrase (required for passphrase drops)",
                        text: $passphraseInput
                    )
                    Button {
                        let rawToken = tokenInput.trimmingCharacters(in: .whitespacesAndNewlines)
                        let rawPass = passphraseInput
                        let expectedEpoch = dropLifecycleEpoch
                        passphraseInput = ""
                        Task {
                            let res = await viewModel.openCoyoteDrop(
                                token: rawToken,
                                passphrase: rawPass.isEmpty ? nil : rawPass
                            )
                            guard expectedEpoch == dropLifecycleEpoch, !isBackgrounded else {
                                return
                            }
                            if let res {
                                openedDrop = res
                                revealedFields = []
                            }
                        }
                    } label: {
                        Text(viewModel.isBusy ? "Decrypting…" : "Decrypt Coyote Drop")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.yellow)
                    .foregroundStyle(.black)
                    .disabled(viewModel.isBusy || tokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if let opened = openedDrop {
                    Section(opened.itemType.displayLabel) {
                        LabeledContent("Title", value: opened.title)
                        if let note = opened.senderNote, !note.isEmpty {
                            LabeledContent("Sender Note", value: note)
                        }
                        if !opened.username.isEmpty {
                            publicFieldRow(
                                label: opened.itemType == .sshKey ? "Username / Host" : "Username",
                                value: opened.username
                            )
                        }
                        if !opened.password.isEmpty {
                            concealedFieldRow(
                                key: "password",
                                label: opened.itemType == .apiCredential
                                    ? "API Secret / Token"
                                    : (opened.itemType == .sshKey ? "Key Passphrase" : "Password"),
                                value: opened.password
                            )
                        }
                        if let totp = opened.totp, !totp.isEmpty {
                            concealedFieldRow(key: "totp", label: "2FA Secret (TOTP)", value: totp)
                        }
                        if let url = opened.url, !url.isEmpty {
                            publicFieldRow(label: "Website / URL", value: url)
                        }

                        if let card = opened.cardDetails {
                            if !card.cardholderName.isEmpty {
                                publicFieldRow(label: "Cardholder", value: card.cardholderName)
                            }
                            if let brand = card.brand, !brand.isEmpty {
                                LabeledContent("Brand", value: brand)
                            }
                            if !card.cardNumber.isEmpty {
                                concealedFieldRow(key: "card_number", label: "Card Number", value: card.cardNumber)
                            }
                            if card.expiryMonth != nil || card.expiryYear != nil {
                                let mm = card.expiryMonth.map { String(format: "%02d", $0) } ?? "--"
                                let yy = card.expiryYear.map { String(format: "%04d", $0) } ?? "----"
                                LabeledContent("Expires", value: "\(mm) / \(yy)")
                            }
                            if let cvv = card.cvv, !cvv.isEmpty {
                                concealedFieldRow(key: "card_cvv", label: "CVV", value: cvv)
                            }
                            if let pin = card.pin, !pin.isEmpty {
                                concealedFieldRow(key: "card_pin", label: "PIN", value: pin)
                            }
                            if let zip = card.billingZip, !zip.isEmpty {
                                publicFieldRow(label: "Billing ZIP", value: zip)
                            }
                        }

                        if let id = opened.identityDetails {
                            if !id.fullName.isEmpty {
                                publicFieldRow(label: "Full Name", value: id.fullName)
                            }
                            if let email = id.email, !email.isEmpty { publicFieldRow(label: "Email", value: email) }
                            if let phone = id.phone, !phone.isEmpty { publicFieldRow(label: "Phone", value: phone) }
                            if let company = id.company, !company.isEmpty { publicFieldRow(label: "Company", value: company) }
                            let addrLines = [
                                id.addressLine1,
                                id.addressLine2,
                                [id.city, id.stateOrRegion, id.postalCode].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ", "),
                                id.country
                            ].compactMap { $0 }.filter { !$0.isEmpty }
                            if !addrLines.isEmpty {
                                publicFieldRow(label: "Address", value: addrLines.joined(separator: "\n"))
                            }
                            if let idNum = id.idNumber, !idNum.isEmpty {
                                concealedFieldRow(key: "identity_id", label: "ID / Passport #", value: idNum)
                            }
                        }

                        if let ssh = opened.sshKeyDetails {
                            if let kt = ssh.keyType, !kt.isEmpty { LabeledContent("Key Type", value: kt) }
                            if let fp = ssh.fingerprint, !fp.isEmpty {
                                publicFieldRow(label: "Fingerprint", value: fp)
                            }
                            if !ssh.publicKey.isEmpty {
                                publicFieldRow(label: "Public Key", value: ssh.publicKey)
                            }
                            if !ssh.privateKey.isEmpty {
                                concealedFieldRow(key: "ssh_private", label: "Private Key", value: ssh.privateKey)
                            }
                        }

                        if let api = opened.apiCredentialDetails {
                            if !api.accessKeyId.isEmpty {
                                publicFieldRow(label: "Access Key ID", value: api.accessKeyId)
                            }
                            if let scope = api.scope, !scope.isEmpty {
                                publicFieldRow(label: "Scope", value: scope)
                            }
                            if let exp = api.expiresAtUnix {
                                LabeledContent(
                                    "Expires",
                                    value: Date(timeIntervalSince1970: TimeInterval(exp))
                                        .formatted(date: .abbreviated, time: .omitted)
                                )
                            }
                        }

                        if let notes = opened.notes, !notes.isEmpty {
                            if opened.itemType == .secureNote {
                                concealedFieldRow(key: "secure_note", label: "Secure Note", value: notes)
                            } else {
                                publicFieldRow(label: "Notes", value: notes)
                            }
                        }
                    }

                    let visibleCustomFields = opened.customFields.filter { $0.kind != "item_link" }
                    if !visibleCustomFields.isEmpty {
                        Section("Custom Fields") {
                            ForEach(Array(visibleCustomFields.enumerated()), id: \.offset) { idx, cf in
                                if cf.kind == "hidden" {
                                    concealedFieldRow(
                                        key: "cf_\(idx)",
                                        label: cf.label,
                                        value: cf.value
                                    )
                                } else {
                                    publicFieldRow(label: cf.label, value: cf.value)
                                }
                            }
                        }
                    }

                    if viewModel.status.unlocked {
                        Section {
                            Button {
                                savingCopy = true
                                Task {
                                    let savedId = await viewModel.saveOpenedCoyoteDrop(opened)
                                    savingCopy = false
                                    if savedId != nil {
                                        dismiss()
                                    }
                                }
                            } label: {
                                Text(savingCopy ? "Saving to Vault…" : "Save to Vault")
                                    .fontWeight(.semibold)
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.yellow)
                            .foregroundStyle(.black)
                            .disabled(savingCopy || viewModel.isBusy)
                        }
                    }
                }
            }
            .navigationTitle("Open Coyote Drop")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
            .fileImporter(
                isPresented: $showDropFileImporter,
                allowedContentTypes: [.plainText, .data],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let url = urls.first {
                    let expectedEpoch = dropLifecycleEpoch
                    Task {
                        if let loaded = await viewModel.readBoundedUtf8File(url: url, maxBytes: 192 * 1024) {
                            guard expectedEpoch == dropLifecycleEpoch, !isBackgrounded else {
                                return
                            }
                            tokenInput = loaded
                        }
                    }
                }
            }
            .onChange(of: showDropFileImporter) { _, active in
                isImporterActive = active
            }
            .onChange(of: scenePhase) { _, nextPhase in
                isBackgrounded = (nextPhase == .background)
                if nextPhase == .background {
                    dropLifecycleEpoch &+= 1
                    passphraseInput = ""
                    openedDrop = nil
                    revealedFields = []
                    if !showDropFileImporter {
                        tokenInput = ""
                    }
                }
            }
            .onChange(of: viewModel.status.unlocked) { wasUnlocked, isUnlocked in
                if wasUnlocked && !isUnlocked {
                    dropLifecycleEpoch &+= 1
                    tokenInput = ""
                    passphraseInput = ""
                    openedDrop = nil
                    revealedFields = []
                }
            }
            .onDisappear {
                dropLifecycleEpoch &+= 1
                isImporterActive = false
                tokenInput = ""
                passphraseInput = ""
                openedDrop = nil
                revealedFields = []
            }
        }
    }

    private func publicFieldRow(label: String, value: String) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.callout)
            }
            Spacer()
            Button("Copy") {
                ExpiringPasteboard.copyPublicText(value)
                viewModel.bannerMessage = "Copied \(label)."
            }
            .buttonStyle(.bordered)
        }
    }

    private func concealedFieldRow(key: String, label: String, value: String) -> some View {
        let isShown = revealedFields.contains(key)
        return HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(isShown ? value : "••••••••••••")
                    .font(.system(.callout, design: .monospaced))
            }
            Spacer()
            Button {
                if isShown {
                    revealedFields.remove(key)
                } else {
                    revealedFields.insert(key)
                }
            } label: {
                Image(systemName: isShown ? "eye.slash" : "eye")
            }
            .buttonStyle(.borderless)
            Button("Copy (30s)") {
                viewModel.copyDirectSecret(value, label: label)
            }
            .buttonStyle(.bordered)
        }
    }
}
