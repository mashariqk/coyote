// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Thin SwiftUI state coordinator delegating 100% of storage, key derivation, sync, autofill,
// secret generation, Lookout audits, Velocity Guard forensics, Distress PIN, and Trusted Contact
// recovery to Rust (`crates/vault-uniffi`) without holding DEKs or cipher logic in Swift.

import Foundation
import SwiftUI

/// Main-actor UI state holder wrapping the Rust `CoyoteMobileVault` handle.
@MainActor
public final class CoyoteMobileViewModel: ObservableObject {
    private static let pageSize: UInt32 = 200

    @Published public private(set) var isContainerReady: Bool = false
    @Published public private(set) var biometryLabel: String = "Face ID"
    @Published public private(set) var biometrySymbol: String = "faceid"

    @Published public private(set) var profiles: [MobileProfileSummary] = []
    @Published public private(set) var activeProfile: MobileProfileSummary?
    @Published public private(set) var status = MobileVaultStatus(
        vaultExists: false,
        unlocked: false,
        biometricEnrolled: false,
        lockedByHarvestGuard: false,
        activeItemCount: 0,
        blindChannelId: nil,
        publicKeyFingerprint: nil,
        simpleloginConfigured: false,
        emergencyRecoveryActive: false,
        distressConfigured: false,
        pendingHarvestIncidents: 0
    )
    @Published public private(set) var items: [MobileItemSummary] = []
    @Published public private(set) var hasMoreItems: Bool = false
    @Published public private(set) var isLoadingMore: Bool = false

    @Published public private(set) var selectedDetail: MobileItemDetail?
    @Published public private(set) var itemAttachments: [MobileFileSummary] = []
    @Published public private(set) var liveTotp: MobileTotpCode?

    /// Newly minted `CYQ1` Recovery Kit preserved across backgrounding behind `PrivacyShieldOverlay`
    /// until the user explicitly confirms offline storage via `acknowledgeRecoveryKit()`.
    @Published public private(set) var createdKit: MobileVaultCreated?
    /// Re-viewed or rotated `CYQ1` Recovery Kit opened from `Security & Sync` (cleared on lock).
    @Published public var viewedRecoveryKit: MobileRecoveryKitView?

    @Published public private(set) var personalFolders: [MobilePersonalFolderView] = []
    @Published public private(set) var sharedFolders: [MobileSharedFolderView] = []
    @Published public private(set) var sharedFolderMembers: [String: [MobileSharedFolderMemberView]] = [:]

    @Published public private(set) var lookoutReport: MobileLookoutReport?
    @Published public private(set) var harvestIncidents: [MobileHarvestIncidentView] = []

    @Published public private(set) var emergencyStatus: MobileEmergencyStatus?
    @Published public private(set) var ceremonyStatus: MobileEmergencyCeremonyStatus?
    @Published public private(set) var ceremonyChallenges: [MobileEmergencyChallenge] = []
    @Published public private(set) var guardianPasses: [MobileGuardianPassView] = []
    @Published public private(set) var issuedInvites: [MobileEmergencyInvite] = []
    @Published public var inspectedRequest: MobileEmergencyRequestInspection?
    @Published public var exportedReplyToken: String?
    @Published public var exportedSharedInviteJson: String?
    @Published public private(set) var lastSyncReport: MobileSyncReport?

    @Published public var searchQuery: String = ""
    @Published public var selectedCategory: MobileItemType?
    @Published public var selectedPersonalFolderId: String?
    @Published public var selectedSharedFolderId: String?
    @Published public var favoritesOnly: Bool = false
    @Published public var showTrash: Bool = false

    @Published public var bannerMessage: String?
    @Published public var errorMessage: String?
    @Published public private(set) var isBusy: Bool = false

    private var vault: CoyoteMobileVault?
    public let folderStore = ICloudFolderBookmarkStore()

    private var querySequence: UInt64 = 0
    private var searchDebounceTask: Task<Void, Never>?
    private var totpTimerTask: Task<Void, Never>?

    public init() {
        refreshBiometryPresentation()
        initializeContainer()
    }

    public func retryContainerInitialization() {
        initializeContainer()
    }

    public func refreshBiometryPresentation() {
        let presentation = KeychainSecureStore.currentBiometryPresentation()
        biometryLabel = presentation.label
        biometrySymbol = presentation.systemImage
    }

    private func initializeContainer() {
        do {
            let stateURL = try KeychainSecureStore.resolveSharedStateDirectory()
            let keystore = KeychainSecureStore.makeSharedStore()
            let handle = try CoyoteMobileVault(stateDir: stateURL.path, store: keystore)
            self.vault = handle
            self.isContainerReady = true
            self.errorMessage = nil
            if let current = try? handle.status() {
                self.status = current
            }
            self.profiles = (try? handle.listProfiles()) ?? []
            self.activeProfile = try? handle.activeProfile()
            KeychainSecureStore.setActiveProfileId(self.activeProfile?.profileId)
            self.ceremonyStatus = try? handle.emergencyRecoveryCeremonyStatus()
            if self.ceremonyStatus?.locatorApplied == true {
                self.ceremonyChallenges = (try? handle.issueEmergencyShareChallenges()) ?? []
            }
        } catch {
            self.vault = nil
            self.isContainerReady = false
            self.errorMessage = "Device storage is currently locked. Unlock your iPhone and tap Retry."
        }
    }

    // MARK: - Lifecycle, Locking & Paginated Off-Main-Thread Queries

    /// Clears all profile-scoped secrets, invites, cached item details, and search filters.
    private func clearProfileSessionState() {
        searchDebounceTask?.cancel()
        searchDebounceTask = nil
        totpTimerTask?.cancel()
        totpTimerTask = nil
        querySequence &+= 1
        items = []
        hasMoreItems = false
        selectedDetail = nil
        itemAttachments = []
        liveTotp = nil
        viewedRecoveryKit = nil
        lookoutReport = nil
        harvestIncidents = []
        personalFolders = []
        sharedFolders = []
        sharedFolderMembers = [:]
        issuedInvites = []
        inspectedRequest = nil
        exportedReplyToken = nil
        exportedSharedInviteJson = nil
        lastSyncReport = nil
        emergencyStatus = nil
        guardianPasses = []
        searchQuery = ""
        selectedCategory = nil
        selectedPersonalFolderId = nil
        selectedSharedFolderId = nil
        favoritesOnly = false
        showTrash = false
    }

    /// Locks the Rust vault immediately without wiping any unacknowledged `createdKit`.
    public func lockImmediately() {
        vault?.lock()
        clearProfileSessionState()
        refreshStatusAndList()
    }

    public func acknowledgeRecoveryKit() {
        createdKit = nil
        refreshStatusAndList()
    }

    public func dismissDetail() {
        totpTimerTask?.cancel()
        totpTimerTask = nil
        selectedDetail = nil
        itemAttachments = []
        liveTotp = nil
    }

    public func scheduleDebouncedSearch() {
        searchDebounceTask?.cancel()
        querySequence &+= 1
        let seq = querySequence
        searchDebounceTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 150_000_000)
            guard !Task.isCancelled, let self else { return }
            await self.executeQueryPage(reset: true, expectedSeq: seq)
        }
    }

    public func refreshStatusAndList() {
        guard let handle = vault else {
            initializeContainer()
            return
        }
        searchDebounceTask?.cancel()
        querySequence &+= 1
        let seq = querySequence

        do {
            status = try handle.status()
            profiles = (try? handle.listProfiles()) ?? []
            activeProfile = try? handle.activeProfile()
            KeychainSecureStore.setActiveProfileId(activeProfile?.profileId)
            ceremonyStatus = try? handle.emergencyRecoveryCeremonyStatus()
            if ceremonyStatus?.locatorApplied == true {
                ceremonyChallenges = (try? handle.issueEmergencyShareChallenges()) ?? []
            }
            if status.unlocked {
                personalFolders = (try? handle.listPersonalFolders()) ?? []
                sharedFolders = (try? handle.listSharedFolders()) ?? []
                emergencyStatus = try? handle.emergencyRecoveryStatus()
                guardianPasses = (try? handle.listGuardianPasses()) ?? []
                harvestIncidents = (try? handle.listHarvestIncidents()) ?? []
                Task { [weak self] in
                    await self?.executeQueryPage(reset: true, expectedSeq: seq)
                    if #available(iOS 17.0, *),
                       let self,
                       self.status.unlocked,
                       let activeHandle = self.vault {
                        KeychainSecureStore.syncPasskeyCredentialIdentityStore(from: activeHandle)
                    }
                }
            } else {
                dismissDetail()
                items = []
                hasMoreItems = false
                personalFolders = []
                sharedFolders = []
                sharedFolderMembers = [:]
                lookoutReport = nil
                harvestIncidents = []
            }
        } catch {
            presentError(error)
        }
    }

    public func loadMoreItemsIfNeeded(currentItem: MobileItemSummary) {
        guard hasMoreItems, !isLoadingMore, status.unlocked else { return }
        guard let idx = items.firstIndex(where: { $0.itemId == currentItem.itemId }),
              idx >= max(0, items.count - 20) else {
            return
        }
        let seq = querySequence
        Task { [weak self] in
            await self?.executeQueryPage(reset: false, expectedSeq: seq)
        }
    }

    private func executeQueryPage(reset: Bool, expectedSeq: UInt64) async {
        guard let handle = vault, status.unlocked else { return }
        let offset: UInt32 = reset ? 0 : UInt32(items.count)
        if !reset {
            isLoadingMore = true
        }
        defer {
            if !reset {
                isLoadingMore = false
            }
        }

        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let queryOpt = trimmed.isEmpty ? nil : trimmed
        let cat = selectedCategory
        let pfid = selectedPersonalFolderId
        let sfid = selectedSharedFolderId
        let favOnly = favoritesOnly
        let trashed = showTrash
        let limit = Self.pageSize

        do {
            let page = try await Task.detached(priority: .userInitiated) {
                try handle.queryItems(
                    searchQuery: queryOpt,
                    category: cat,
                    personalFolderId: pfid,
                    folderId: sfid,
                    favoritesOnly: favOnly,
                    includeTrashed: trashed,
                    offset: offset,
                    limit: limit
                )
            }.value
            guard expectedSeq == querySequence, status.unlocked else { return }
            if reset {
                items = page
            } else {
                let existingIds = Set(items.map(\.itemId))
                items.append(contentsOf: page.filter { !existingIds.contains($0.itemId) })
            }
            hasMoreItems = UInt32(page.count) >= limit
        } catch {
            guard expectedSeq == querySequence else { return }
            presentError(error)
        }
    }

    // MARK: - Onboarding & Unlock

    public func clearSavedSyncFolder() {
        folderStore.clearSavedFolder(forProfileId: activeProfile?.profileId)
        objectWillChange.send()
    }

    public func createNewVault(
        masterPassword: String,
        deviceLabel: String,
        enrollBiometric: Bool,
        initialFolderURL: URL?
    ) async {
        guard let handle = vault else { return }
        let priorProfileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if let folderURL = initialFolderURL {
                let isScoped = folderURL.startAccessingSecurityScopedResource()
                defer {
                    if isScoped { folderURL.stopAccessingSecurityScopedResource() }
                }
                let transport = ICloudBlindPoolTransport(rootURL: folderURL)
                let created = try handle.createVault(
                    masterPassword: masterPassword,
                    deviceLabel: deviceLabel,
                    enrollBiometric: enrollBiometric,
                    initialTransport: transport
                )
                if let newPid = (try? handle.activeProfile())?.profileId {
                    try? folderStore.saveSecurityScopedFolder(folderURL, forProfileId: newPid)
                }
                return created
            }
            if folderStore.hasSavedFolder(forProfileId: priorProfileId) {
                return try folderStore.withScopedTransport(forProfileId: priorProfileId) { transport in
                    let created = try handle.createVault(
                        masterPassword: masterPassword,
                        deviceLabel: deviceLabel,
                        enrollBiometric: enrollBiometric,
                        initialTransport: transport
                    )
                    if let newPid = (try? handle.activeProfile())?.profileId {
                        folderStore.migrateBookmarkIfNeeded(from: priorProfileId, to: newPid)
                    }
                    return created
                }
            }
            return try handle.createVault(
                masterPassword: masterPassword,
                deviceLabel: deviceLabel,
                enrollBiometric: enrollBiometric,
                initialTransport: nil
            )
        } onSuccess: { created in
            self.createdKit = created
            self.refreshStatusAndList()
        }
    }

    public func connectExistingFolder(
        folderURL: URL,
        cyq1Code: String,
        masterPassword: String,
        enrollBiometric: Bool
    ) async {
        guard let handle = vault else { return }
        await runAsync { [folderStore] in
            let isScoped = folderURL.startAccessingSecurityScopedResource()
            defer {
                if isScoped { folderURL.stopAccessingSecurityScopedResource() }
            }
            let transport = ICloudBlindPoolTransport(rootURL: folderURL)
            let report = try handle.connectVaultWithCyq1(
                transport: transport,
                recoveryQrCode: cyq1Code,
                masterPassword: masterPassword,
                enrollBiometric: enrollBiometric
            )
            if let newPid = (try? handle.activeProfile())?.profileId {
                try? folderStore.saveSecurityScopedFolder(folderURL, forProfileId: newPid)
            }
            return report
        } onSuccess: { report in
            self.lastSyncReport = report
            self.bannerMessage = "Synced \(report.appliedItems) items."
            self.refreshStatusAndList()
        }
    }

    public func connectVaultProfileWithCyq1(
        displayName: String,
        folderURL: URL,
        cyq1Code: String,
        masterPassword: String,
        enrollBiometric: Bool
    ) async {
        guard let handle = vault else { return }
        await runAsync { [folderStore] in
            let isScoped = folderURL.startAccessingSecurityScopedResource()
            defer {
                if isScoped { folderURL.stopAccessingSecurityScopedResource() }
            }
            let transport = ICloudBlindPoolTransport(rootURL: folderURL)
            let report = try handle.connectVaultProfileWithCyq1(
                displayName: displayName,
                transport: transport,
                recoveryQrCode: cyq1Code,
                masterPassword: masterPassword,
                enrollBiometric: enrollBiometric
            )
            if let newPid = (try? handle.activeProfile())?.profileId {
                try? folderStore.saveSecurityScopedFolder(folderURL, forProfileId: newPid)
            }
            return report
        } onSuccess: { report in
            self.clearProfileSessionState()
            self.lastSyncReport = report
            self.bannerMessage = "Paired profile \"\(displayName)\" (\(report.appliedItems) items)."
            self.refreshStatusAndList()
        }
    }

    /// Suppresses status/biometric pill refresh when `unlockWithPassword` fails while already
    /// locked so Distress PIN execution never hides the Biometrics button as a coercion oracle.
    public func unlockWithPassword(_ password: String) async {
        guard let handle = vault else { return }
        let wasAlreadyLocked = !status.unlocked
        await runAsync(refreshOnFailure: !wasAlreadyLocked) {
            try handle.unlockWithPassword(masterPassword: password)
        } onSuccess: { updated in
            self.status = updated
            self.errorMessage = nil
            self.refreshStatusAndList()
        }
    }

    public func unlockWithBiometrics() async {
        guard let handle = vault else { return }
        let prompt = "Unlock Coyote with \(biometryLabel)"
        await runAsync {
            try handle.unlockWithBiometricFast(prompt: prompt)
        } onSuccess: { updated in
            self.status = updated
            self.errorMessage = nil
            self.refreshStatusAndList()
        }
    }

    public func resetShreddedVault() async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.resetShreddedLocalVault()
        } onSuccess: { _ in
            KeychainSecureStore.wipeAllCredentialIdentitiesFromStore()
            self.bannerMessage = "Removed unopenable local cache. You can now pair or create a vault."
            self.refreshStatusAndList()
        }
    }

    public func resetLocalVaultAuthenticated(masterPassword: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.resetLocalVault(currentMasterPassword: masterPassword)
        } onSuccess: { _ in
            KeychainSecureStore.wipeAllCredentialIdentitiesFromStore()
            self.createdKit = nil
            self.viewedRecoveryKit = nil
            self.bannerMessage = "Local vault cache reset."
            self.refreshStatusAndList()
        }
    }

    // MARK: - Sync, Items, Files & Rolling 1s TOTP

    public func syncNow() async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                try handle.syncWithTransport(transport: transport)
            }
        } onSuccess: { report in
            self.lastSyncReport = report
            self.bannerMessage = "Sync complete (\(report.appliedItems) merged, \(report.pushedObjects) pushed)."
            self.refreshStatusAndList()
        }
    }

    public func loadItemDetail(itemId: String) {
        guard let handle = vault else { return }
        totpTimerTask?.cancel()
        totpTimerTask = nil
        do {
            let detail = try handle.getItemDetail(itemId: itemId)
            selectedDetail = detail
            liveTotp = nil
            itemAttachments = (try? handle.listFiles(
                attachedToItemId: itemId,
                includeTrashed: detail.trashedAtUnix != nil
            )) ?? []
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    public func revealTotp(itemId: String) {
        guard let handle = vault else { return }
        do {
            liveTotp = try handle.generateTotp(itemId: itemId)
            startTotpCountdownLoop(itemId: itemId)
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    private func startTotpCountdownLoop(itemId: String) {
        totpTimerTask?.cancel()
        totpTimerTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled, let self else { return }
                guard self.status.unlocked,
                      self.selectedDetail?.itemId == itemId,
                      let current = self.liveTotp,
                      let handle = self.vault else {
                    return
                }
                if current.secondsRemaining > 1 {
                    self.liveTotp = MobileTotpCode(
                        code: current.code,
                        period: current.period,
                        secondsRemaining: current.secondsRemaining - 1,
                        digits: current.digits
                    )
                } else {
                    do {
                        self.liveTotp = try handle.generateTotp(itemId: itemId)
                    } catch {
                        self.presentError(error)
                        self.refreshStatusAndList()
                        return
                    }
                }
            }
        }
    }

    public func copySecretField(itemId: String, field: MobileSecretField, label: String) {
        guard let handle = vault else { return }
        do {
            let secret = try handle.getItemSecret(itemId: itemId, field: field)
            ExpiringPasteboard.copySecret(secret)
            bannerMessage = "\(label) copied (clears in 30s)."
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    public func copyTotp(itemId: String) {
        guard let handle = vault else { return }
        do {
            let totp = try handle.generateTotp(itemId: itemId)
            liveTotp = totp
            startTotpCountdownLoop(itemId: itemId)
            ExpiringPasteboard.copySecret(totp.code)
            bannerMessage = "2FA code copied (clears in 30s)."
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    public func saveUnifiedItem(_ input: MobileItemInput) -> Bool {
        guard let handle = vault else { return false }
        errorMessage = nil
        do {
            let savedId = try handle.saveItem(input: input)
            refreshStatusAndList()
            loadItemDetail(itemId: savedId)
            bannerMessage = "Saved encrypted item."
            return true
        } catch {
            presentError(error)
            refreshStatusAndList()
            return false
        }
    }

    public func moveItemToTrash(itemId: String, trashed: Bool) {
        guard let handle = vault else { return }
        do {
            try handle.setItemTrashed(itemId: itemId, trashed: trashed)
            if selectedDetail?.itemId == itemId {
                dismissDetail()
            }
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func deleteItemPermanently(itemId: String) {
        guard let handle = vault else { return }
        do {
            try handle.deleteItem(itemId: itemId)
            if selectedDetail?.itemId == itemId {
                dismissDetail()
            }
            bannerMessage = "Permanently deleted item."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func emptyTrashNow() {
        guard let handle = vault else { return }
        do {
            let removed = try handle.emptyTrash()
            dismissDetail()
            bannerMessage = "Emptied Trash (\(removed) records scrubbed)."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    private static let maxAttachmentBytes = 12 * 1024 * 1024

    public func attachFileToItem(itemId: String, fileURL: URL) {
        Task {
            await attachFile(itemId: itemId, fileURL: fileURL)
        }
    }

    public func attachFile(itemId: String, fileURL: URL) async {
        guard let handle = vault else { return }
        let includeTrashed = selectedDetail?.trashedAtUnix != nil
        let maxBytes = Self.maxAttachmentBytes
        await runAsync {
            let accessed = fileURL.startAccessingSecurityScopedResource()
            defer {
                if accessed {
                    fileURL.stopAccessingSecurityScopedResource()
                }
            }
            let values = try fileURL.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            if values.isRegularFile == false {
                throw MobileVaultError.InvalidInput(
                    reason: "Selected attachment must be a regular file."
                )
            }
            if let declaredSize = values.fileSize, declaredSize > maxBytes {
                throw MobileVaultError.InvalidInput(
                    reason: "Encrypted attachments must be 12 MiB or smaller."
                )
            }
            let fileHandle = try FileHandle(forReadingFrom: fileURL)
            defer {
                try? fileHandle.close()
            }
            let bytes = try fileHandle.read(upToCount: maxBytes + 1) ?? Data()
            if bytes.count > maxBytes {
                throw MobileVaultError.InvalidInput(
                    reason: "Encrypted attachments must be 12 MiB or smaller."
                )
            }
            let name = fileURL.lastPathComponent
            _ = try handle.addFileBytes(
                filename: name,
                mimeType: "application/octet-stream",
                bytes: bytes,
                attachedToItemId: itemId,
                folderId: nil
            )
            let updated = (try? handle.listFiles(
                attachedToItemId: itemId,
                includeTrashed: includeTrashed
            )) ?? []
            return (name, updated)
        } onSuccess: { (name, updated) in
            self.itemAttachments = updated
            self.bannerMessage = "Encrypted and attached \(name)."
            self.refreshStatusAndList()
        }
    }

    public func decryptAttachmentBytes(fileId: String) -> Data? {
        guard let handle = vault else { return nil }
        do {
            return try handle.getFileBytes(fileId: fileId)
        } catch {
            presentError(error)
            refreshStatusAndList()
            return nil
        }
    }

    public func deleteAttachment(fileId: String, itemId: String) {
        guard let handle = vault else { return }
        let includeTrashed = selectedDetail?.trashedAtUnix != nil
        do {
            try handle.deleteFile(fileId: fileId)
            itemAttachments = (try? handle.listFiles(
                attachedToItemId: itemId,
                includeTrashed: includeTrashed
            )) ?? []
            bannerMessage = "Deleted encrypted attachment."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    // MARK: - Folders (Personal & Shared)

    public func createPersonalFolder(name: String) {
        guard let handle = vault else { return }
        do {
            _ = try handle.createPersonalFolder(name: name)
            bannerMessage = "Created personal folder."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func renamePersonalFolder(folderId: String, newName: String) {
        guard let handle = vault else { return }
        do {
            try handle.renamePersonalFolder(folderId: folderId, newName: newName)
            bannerMessage = "Renamed personal folder."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func deletePersonalFolder(folderId: String) {
        guard let handle = vault else { return }
        do {
            try handle.deletePersonalFolder(folderId: folderId)
            if selectedPersonalFolderId == folderId {
                selectedPersonalFolderId = nil
            }
            bannerMessage = "Deleted personal folder (items kept unfiled)."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func createSharedFolder(name: String) {
        guard let handle = vault else { return }
        do {
            _ = try handle.createSharedFolder(folderName: name)
            bannerMessage = "Created post-quantum Shared Folder."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func inviteSharedFolderMember(
        folderId: String,
        memberLabel: String,
        contactCardJson: String
    ) -> String? {
        guard let handle = vault else { return nil }
        do {
            let invite = try handle.inviteSharedFolderMemberJson(
                folderId: folderId,
                memberLabel: memberLabel,
                contactCardJson: contactCardJson
            )
            loadSharedFolderMembers(folderId: folderId)
            refreshStatusAndList()
            bannerMessage = "Generated Shared Folder invite JSON."
            return invite
        } catch {
            presentError(error)
            return nil
        }
    }

    public func acceptSharedFolderInvite(inviteJson: String) {
        guard let handle = vault else { return }
        do {
            _ = try handle.acceptSharedFolderInviteJson(inviteJson: inviteJson)
            bannerMessage = "Accepted Shared Folder invite. Sync to pull shared items."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func loadSharedFolderMembers(folderId: String) {
        guard let handle = vault else { return }
        if let members = try? handle.listSharedFolderMembers(folderId: folderId) {
            sharedFolderMembers[folderId] = members
        }
    }

    public func revokeSharedFolderMember(
        masterPassword: String,
        folderId: String,
        fingerprint: String
    ) async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if folderStore.hasSavedFolder(forProfileId: profileId) {
                try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                    try handle.revokeSharedFolderMember(
                        currentMasterPassword: masterPassword,
                        folderId: folderId,
                        memberFingerprint: fingerprint,
                        transport: transport
                    )
                }
            } else {
                try handle.revokeSharedFolderMember(
                    currentMasterPassword: masterPassword,
                    folderId: folderId,
                    memberFingerprint: fingerprint,
                    transport: nil
                )
            }
        } onSuccess: { _ in
            self.loadSharedFolderMembers(folderId: folderId)
            self.bannerMessage = "Revoked member and rotated Shared Folder key epoch."
            self.refreshStatusAndList()
        }
    }

    public func unshareItem(itemId: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.unshareItemToPersonal(itemId: itemId)
        } onSuccess: { newPersonalId in
            self.bannerMessage = "Cloned item to personal vault and tombstoned shared copy."
            self.refreshStatusAndList()
            self.loadItemDetail(itemId: newPersonalId)
        }
    }

    public func unshareFile(fileId: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.unshareFileToPersonal(fileId: fileId)
        } onSuccess: { _ in
            self.bannerMessage = "Moved file to personal vault and tombstoned shared copy."
            self.refreshStatusAndList()
        }
    }

    public func authorizeItemStepUp(itemId: String, masterPassword: String) async -> Bool {
        guard let handle = vault else { return false }
        var ok = false
        await runAsync {
            try handle.authorizeItemStepUpWithPassword(itemId: itemId, masterPassword: masterPassword)
        } onSuccess: { _ in
            ok = true
        }
        return ok
    }

    public func authorizeItemStepUpWithBiometric(itemId: String) async -> Bool {
        guard let handle = vault else { return false }
        var ok = false
        await runAsync {
            try handle.authorizeItemStepUpWithBiometric(itemId: itemId)
        } onSuccess: { _ in
            ok = true
        }
        return ok
    }

    public func copyDirectSecret(_ secret: String, label: String) {
        guard !secret.isEmpty else { return }
        ExpiringPasteboard.copySecret(secret)
        bannerMessage = "\(label) copied (clears in 30s)."
    }

    public func readBoundedUtf8File(url: URL, maxBytes: Int = 192 * 1024) async -> String? {
        errorMessage = nil
        do {
            let text = try await Task.detached(priority: .userInitiated) {
                let accessed = url.startAccessingSecurityScopedResource()
                defer {
                    if accessed {
                        url.stopAccessingSecurityScopedResource()
                    }
                }
                let values = try url.resourceValues(forKeys: [.isRegularFileKey])
                if values.isRegularFile == false {
                    throw MobileVaultError.InvalidInput(
                        reason: "Selected file must be a regular file."
                    )
                }
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
                if data.count > maxBytes {
                    throw MobileVaultError.InvalidInput(
                        reason: "Selected file exceeds the \(maxBytes / 1024) KiB limit."
                    )
                }
                guard let decoded = String(data: data, encoding: .utf8) else {
                    throw MobileVaultError.InvalidInput(
                        reason: "Selected file is not valid UTF-8 text."
                    )
                }
                return decoded
            }.value
            return text
        } catch {
            presentError(error)
            return nil
        }
    }

    public func createCoyoteDropForContact(
        itemId: String,
        recipientContactJson: String,
        ttl: MobileCoyoteDropTtl = .twentyFourHours,
        senderNote: String? = nil
    ) async -> MobileCoyoteDropCreated? {
        guard let handle = vault else { return nil }
        var created: MobileCoyoteDropCreated?
        await runAsync {
            try handle.createCoyoteDropForContact(
                itemId: itemId,
                recipientContactJson: recipientContactJson,
                ttl: ttl,
                senderNote: senderNote
            )
        } onSuccess: { result in
            created = result
            self.bannerMessage = "Created post-quantum Coyote Drop token."
        }
        return created
    }

    public func createCoyoteDropWithPassphrase(
        itemId: String,
        ttl: MobileCoyoteDropTtl = .twentyFourHours,
        senderNote: String? = nil
    ) async -> MobileCoyoteDropCreated? {
        guard let handle = vault else { return nil }
        var created: MobileCoyoteDropCreated?
        await runAsync {
            try handle.createCoyoteDropWithPassphrase(
                itemId: itemId,
                ttl: ttl,
                senderNote: senderNote
            )
        } onSuccess: { result in
            created = result
            self.bannerMessage = "Created passphrase Coyote Drop token."
        }
        return created
    }

    public func openCoyoteDrop(token: String, passphrase: String? = nil) async -> MobileCoyoteDropOpened? {
        guard let handle = vault else { return nil }
        var opened: MobileCoyoteDropOpened?
        let shouldRefreshOnFailure = status.unlocked
        await runAsync(refreshOnFailure: shouldRefreshOnFailure) {
            try handle.openCoyoteDrop(token: token, passphrase: passphrase)
        } onSuccess: { result in
            opened = result
        }
        return opened
    }

    public func saveOpenedCoyoteDrop(_ opened: MobileCoyoteDropOpened) async -> String? {
        guard let handle = vault else { return nil }
        var savedId: String?
        await runAsync {
            try handle.saveOpenedCoyoteDrop(opened: opened)
        } onSuccess: { newId in
            savedId = newId
            self.bannerMessage = "Saved Coyote Drop to personal vault."
            self.refreshStatusAndList()
            self.loadItemDetail(itemId: newId)
        }
        return savedId
    }

    // MARK: - FIDO Passkey Portability (CXF)

    public func exportFidoCxf(
        useBiometric: Bool,
        masterPassword: String?,
        passphrase: String?,
        includeTrashed: Bool = false
    ) async -> MobileFidoCxfExport? {
        guard let handle = vault else { return nil }
        let stepUp: MobileStepUpAuth = useBiometric
            ? .biometric
            : .masterPassword(password: masterPassword ?? "")
        let cleanPassphrase = passphrase.flatMap { $0.isEmpty ? nil : $0 }
        let nowUnix = Int64(Date().timeIntervalSince1970)
        var exported: MobileFidoCxfExport?
        await runAsync {
            try handle.exportFidoCxf(
                stepUp: stepUp,
                passphrase: cleanPassphrase,
                includeTrashed: includeTrashed,
                nowUnix: nowUnix
            )
        } onSuccess: { result in
            exported = result
            self.bannerMessage = result.encrypted
                ? "Prepared encrypted FIDO CXF export (\(result.exportedItems) passkey(s))."
                : "Prepared unencrypted FIDO CXF JSON (\(result.exportedItems) passkey(s))."
        }
        return exported
    }

    public func importFidoCxf(
        payload: Data,
        passphrase: String?,
        dryRun: Bool = false
    ) async -> MobileFidoCxfImportReport? {
        guard let handle = vault else { return nil }
        let cleanPassphrase = passphrase.flatMap { $0.isEmpty ? nil : $0 }
        let nowUnix = Int64(Date().timeIntervalSince1970)
        var report: MobileFidoCxfImportReport?
        await runAsync {
            try handle.importFidoCxf(
                payload: payload,
                passphrase: cleanPassphrase,
                dryRun: dryRun,
                nowUnix: nowUnix
            )
        } onSuccess: { result in
            report = result
            if !dryRun {
                self.refreshStatusAndList()
            }
            self.bannerMessage = dryRun
                ? "Preview: \(result.importedItems) passkey(s) ready (\(result.skippedDuplicates) duplicate(s))."
                : "Imported \(result.importedItems) passkey(s) (\(result.skippedDuplicates) duplicate(s) skipped)."
        }
        return report
    }

    // MARK: - Multi-Vault Profiles & AutoFill Quick-Sync

    public func refreshProfiles() {
        guard let handle = vault else { return }
        profiles = (try? handle.listProfiles()) ?? []
        activeProfile = try? handle.activeProfile()
        KeychainSecureStore.setActiveProfileId(activeProfile?.profileId)
    }

    public func switchProfile(profileId: String) async {
        guard let handle = vault else { return }
        KeychainSecureStore.wipeAllCredentialIdentitiesFromStore()
        clearProfileSessionState()
        vault?.lock()
        await runAsync {
            try handle.switchProfile(profileId: profileId)
        } onSuccess: { updated in
            self.status = updated
            self.refreshStatusAndList()
            self.bannerMessage = "Switched vault profile."
        }
    }

    public func renameProfile(profileId: String, displayName: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.renameProfile(profileId: profileId, newDisplayName: displayName)
        } onSuccess: { _ in
            self.refreshProfiles()
            self.bannerMessage = "Profile renamed."
        }
    }

    public func createVaultProfile(
        displayName: String,
        masterPassword: String,
        deviceLabel: String = "iPhone",
        enrollBiometric: Bool = false
    ) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.createVaultProfile(
                displayName: displayName,
                masterPassword: masterPassword,
                deviceLabel: deviceLabel,
                enrollBiometric: enrollBiometric,
                initialTransport: nil
            )
        } onSuccess: { created in
            self.clearProfileSessionState()
            self.createdKit = created
            self.refreshStatusAndList()
            self.bannerMessage = "Created vault profile \"\(displayName)\"."
        }
    }

    public func deleteLocalProfile(
        profileId: String,
        masterPassword: String?,
        confirmShreddedRemoval: Bool = false
    ) async {
        guard let handle = vault else { return }
        let wasActive = activeProfile?.profileId == profileId
        let wasUnlocked = status.unlocked
        await runAsync(refreshOnFailure: wasUnlocked) {
            try handle.deleteLocalProfile(
                profileId: profileId,
                masterPassword: masterPassword,
                confirmShreddedRemoval: confirmShreddedRemoval
            )
        } onSuccess: { _ in
            self.folderStore.clearSavedFolder(forProfileId: profileId)
            let remaining = (try? handle.listProfiles()) ?? []
            if remaining.isEmpty {
                self.folderStore.clearSavedFolder(forProfileId: nil)
            }
            if wasActive || remaining.isEmpty {
                KeychainSecureStore.wipeAllCredentialIdentitiesFromStore()
                self.clearProfileSessionState()
            }
            self.refreshStatusAndList()
            self.bannerMessage = "Local profile removed. Cloud data folder was not touched."
        }
    }

    public func autofillQuickSync(maxNewShards: UInt32 = 16) async -> MobileSyncReport? {
        guard let handle = vault else { return nil }
        let profileId = activeProfile?.profileId
        var report: MobileSyncReport?
        await runAsync {
            try self.folderStore.withScopedTransport(forProfileId: profileId) { transport in
                try handle.autofillQuickSync(transport: transport, maxNewShards: maxNewShards)
            }
        } onSuccess: { result in
            report = result
            self.lastSyncReport = result
            if #available(iOS 17.0, *) {
                KeychainSecureStore.syncPasskeyCredentialIdentityStore(from: handle)
            }
            self.bannerMessage = "Synced \(result.pulledObjects) update(s)."
        }
        return report
    }

    // MARK: - Generators, SimpleLogin Aliases & Lookout

    public func generateCustomPassword(
        length: UInt8,
        lowercase: Bool,
        uppercase: Bool,
        digits: Bool,
        symbols: Bool
    ) -> String {
        guard let handle = vault else { return "" }
        return (try? handle.generatePasswordFull(
            length: length,
            lowercase: lowercase,
            uppercase: uppercase,
            digits: digits,
            symbols: symbols
        )) ?? ""
    }

    public func generateCustomPassphrase(
        words: UInt8,
        separator: String,
        capitalize: Bool,
        includeNumber: Bool
    ) -> String {
        guard let handle = vault else { return "" }
        return (try? handle.generatePassphraseFull(
            words: words,
            separator: separator,
            capitalize: capitalize,
            includeNumber: includeNumber
        )) ?? ""
    }

    public func generateSshKey(
        algorithm: MobileSshKeyAlgorithm,
        comment: String?
    ) -> MobileSshKeypair? {
        guard let handle = vault else { return nil }
        do {
            return try handle.generateSshKeypair(algorithm: algorithm, comment: comment)
        } catch {
            presentError(error)
            return nil
        }
    }

    public func saveSimpleLoginConfig(apiKey: String?, baseUrl: String?) {
        guard let handle = vault else { return }
        do {
            try handle.configureSimplelogin(apiKey: apiKey, customBaseUrl: baseUrl)
            bannerMessage = (apiKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
                ? "SimpleLogin BYOK configured."
                : "SimpleLogin disabled."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func createAlias(kind: MobileAliasKind, note: String?) async -> String? {
        guard let handle = vault else { return nil }
        isBusy = true
        defer { isBusy = false }
        do {
            return try await Task.detached(priority: .userInitiated) {
                try handle.createSimpleloginAliasWithKind(kind: kind, note: note)
            }.value
        } catch {
            presentError(error)
            return nil
        }
    }

    public func runLookout(masterPassword: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.runLookoutAudit(currentMasterPassword: masterPassword)
        } onSuccess: { report in
            self.lookoutReport = report
            self.bannerMessage = "Lookout audit complete (score \(report.healthScore)/100)."
        }
    }

    // MARK: - Biometrics, Distress PIN, Rotations & Velocity Forensics

    public func enrollBiometric(masterPassword: String) async {
        guard let handle = vault else { return }
        let label = "iOS \(biometryLabel)"
        await runAsync {
            try handle.enrollBiometricAutofill(
                currentMasterPassword: masterPassword,
                deviceLabel: label
            )
        } onSuccess: { _ in
            self.bannerMessage = "\(self.biometryLabel) AutoFill enabled."
            self.refreshStatusAndList()
        }
    }

    public func revokeBiometric(masterPassword: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.revokeBiometricAutofill(currentMasterPassword: masterPassword)
        } onSuccess: { _ in
            self.bannerMessage = "\(self.biometryLabel) AutoFill disabled."
            self.refreshStatusAndList()
        }
    }

    public func updateDistressPin(masterPassword: String, distressPin: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.setDistressPin(
                currentMasterPassword: masterPassword,
                distressPin: distressPin
            )
        } onSuccess: { _ in
            self.bannerMessage = "Emergency Distress PIN configured."
            self.refreshStatusAndList()
        }
    }

    public func verifyRememberedDistressPin(candidatePin: String) async {
        guard let handle = vault else { return }
        await runAsync(refreshOnFailure: false) {
            try handle.verifyDistressPin(candidatePin: candidatePin)
        } onSuccess: { matched in
            self.bannerMessage = matched
                ? "Verified: matches your enrolled Emergency Distress PIN."
                : "Did not match your enrolled Emergency Distress PIN."
        }
    }

    public func clearDistressPin(masterPassword: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.clearDistressPin(currentMasterPassword: masterPassword)
        } onSuccess: { _ in
            self.bannerMessage = "Emergency Distress PIN cleared."
            self.refreshStatusAndList()
        }
    }

    public func rotateMasterPassword(currentPassword: String, newPassword: String) async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if folderStore.hasSavedFolder(forProfileId: profileId) {
                try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                    try handle.rotateMasterPassword(
                        currentMasterPassword: currentPassword,
                        newMasterPassword: newPassword,
                        transport: transport
                    )
                }
            } else {
                try handle.rotateMasterPassword(
                    currentMasterPassword: currentPassword,
                    newMasterPassword: newPassword,
                    transport: nil
                )
            }
        } onSuccess: { _ in
            self.bannerMessage = "Master Password rotated (CYQ1 kit preserved)."
            self.refreshStatusAndList()
        }
    }

    public func viewRecoveryKit(masterPassword: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.exportRecoveryKit(currentMasterPassword: masterPassword)
        } onSuccess: { kit in
            self.viewedRecoveryKit = kit
        }
    }

    public func rotateRecoveryKit(masterPassword: String) async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if folderStore.hasSavedFolder(forProfileId: profileId) {
                return try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                    try handle.rotateRecoveryKit(
                        currentMasterPassword: masterPassword,
                        transport: transport
                    )
                }
            }
            return try handle.rotateRecoveryKit(
                currentMasterPassword: masterPassword,
                transport: nil
            )
        } onSuccess: { rotated in
            self.viewedRecoveryKit = rotated
            self.bannerMessage = "Rotated CYQ1 Recovery Kit and blind sync channel."
            self.refreshStatusAndList()
        }
    }

    public func acknowledgeHarvestIncidents(masterPassword: String) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.acknowledgeHarvestIncident(currentMasterPassword: masterPassword)
        } onSuccess: { _ in
            self.bannerMessage = "Acknowledged Velocity Guard incident report."
            self.refreshStatusAndList()
        }
    }

    // MARK: - Trusted Contact Emergency Recovery (`ADR-036`)

    public func exportMyContactCard() -> String? {
        guard let handle = vault else { return nil }
        do {
            return try handle.exportContactCardJson()
        } catch {
            presentError(error)
            return nil
        }
    }

    public func configureTrustedContacts(
        masterPassword: String,
        ownerName: String,
        threshold: UInt8,
        cooldownHours: UInt16,
        question: String?,
        guardians: [MobileGuardianInput]
    ) async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if folderStore.hasSavedFolder(forProfileId: profileId) {
                return try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                    try handle.configureEmergencyRecovery(
                        currentMasterPassword: masterPassword,
                        ownerDisplayName: ownerName,
                        threshold: threshold,
                        cooldownHours: cooldownHours,
                        verificationQuestion: question,
                        guardians: guardians,
                        transport: transport
                    )
                }
            }
            return try handle.configureEmergencyRecovery(
                currentMasterPassword: masterPassword,
                ownerDisplayName: ownerName,
                threshold: threshold,
                cooldownHours: cooldownHours,
                verificationQuestion: question,
                guardians: guardians,
                transport: nil
            )
        } onSuccess: { invites in
            self.issuedInvites = invites
            self.bannerMessage = "Trusted Contact recovery configured."
            self.refreshStatusAndList()
        }
    }

    public func disableTrustedContacts(masterPassword: String) async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if folderStore.hasSavedFolder(forProfileId: profileId) {
                try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                    try handle.disableEmergencyRecovery(
                        currentMasterPassword: masterPassword,
                        transport: transport
                    )
                }
            } else {
                try handle.disableEmergencyRecovery(
                    currentMasterPassword: masterPassword,
                    transport: nil
                )
            }
        } onSuccess: { _ in
            self.issuedInvites = []
            self.bannerMessage = "Trusted Contact recovery disabled."
            self.refreshStatusAndList()
        }
    }

    public func beginTrustedContactRecovery(note: String?) async {
        guard let handle = vault else { return }
        await runAsync {
            try handle.beginEmergencyRecovery(requesterNote: note)
        } onSuccess: { started in
            self.ceremonyStatus = started
            self.ceremonyChallenges = []
            self.bannerMessage = "Share your CYER1 token and verify the 4-Word Safety Phrase live."
        }
    }

    public func cancelTrustedContactRecovery() {
        guard let handle = vault else { return }
        do {
            try handle.cancelEmergencyRecovery()
            ceremonyStatus = try? handle.emergencyRecoveryCeremonyStatus()
            ceremonyChallenges = []
            bannerMessage = "Canceled emergency recovery ceremony."
        } catch {
            presentError(error)
        }
    }

    public func applyTrustedContactLocator(folderURL: URL?, locatorToken: String) async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if let folderURL {
                let isScoped = folderURL.startAccessingSecurityScopedResource()
                defer {
                    if isScoped { folderURL.stopAccessingSecurityScopedResource() }
                }
                let transport = ICloudBlindPoolTransport(rootURL: folderURL)
                let st = try handle.applyEmergencyLocator(
                    transport: transport,
                    locatorToken: locatorToken
                )
                try? folderStore.saveSecurityScopedFolder(folderURL, forProfileId: profileId)
                let challenges = try handle.issueEmergencyShareChallenges()
                return (st, challenges)
            }
            return try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                let st = try handle.applyEmergencyLocator(
                    transport: transport,
                    locatorToken: locatorToken
                )
                let challenges = try handle.issueEmergencyShareChallenges()
                return (st, challenges)
            }
        } onSuccess: { (st, challenges) in
            self.ceremonyStatus = st
            self.ceremonyChallenges = challenges
            self.bannerMessage = "Emergency Capsule located. Send each contact their CYEC1 ticket."
        }
    }

    public func collectTrustedContactShare(shareReplyToken: String) async {
        guard let handle = vault else { return }
        await runAsync {
            let st = try handle.collectEmergencyShare(shareReplyToken: shareReplyToken)
            let challenges = (try? handle.issueEmergencyShareChallenges()) ?? []
            return (st, challenges)
        } onSuccess: { (st, challenges) in
            self.ceremonyStatus = st
            self.ceremonyChallenges = challenges
            self.bannerMessage = st.readyToComplete
                ? "Quorum reached. Choose a new Master Password to complete recovery."
                : "Collected \(st.collectedGuardianIndices.count) of \(st.threshold) shares."
        }
    }

    public func completeTrustedContactRecovery(
        folderURL: URL? = nil,
        newMasterPassword: String,
        deviceLabel: String,
        enrollBiometric: Bool
    ) async {
        guard let handle = vault else { return }
        let profileId = activeProfile?.profileId
        await runAsync { [folderStore] in
            if let folderURL {
                let isScoped = folderURL.startAccessingSecurityScopedResource()
                defer {
                    if isScoped { folderURL.stopAccessingSecurityScopedResource() }
                }
                let transport = ICloudBlindPoolTransport(rootURL: folderURL)
                let recoveredKit = try handle.completeEmergencyRecovery(
                    transport: transport,
                    newMasterPassword: newMasterPassword,
                    deviceLabel: deviceLabel,
                    enrollBiometric: enrollBiometric
                )
                if let newPid = (try? handle.activeProfile())?.profileId {
                    try? folderStore.saveSecurityScopedFolder(folderURL, forProfileId: newPid)
                }
                return recoveredKit
            }
            return try folderStore.withScopedTransport(forProfileId: profileId) { transport in
                let recoveredKit = try handle.completeEmergencyRecovery(
                    transport: transport,
                    newMasterPassword: newMasterPassword,
                    deviceLabel: deviceLabel,
                    enrollBiometric: enrollBiometric
                )
                if let newPid = (try? handle.activeProfile())?.profileId {
                    folderStore.migrateBookmarkIfNeeded(from: profileId, to: newPid)
                }
                return recoveredKit
            }
        } onSuccess: { recoveredKit in
            self.ceremonyChallenges = []
            self.createdKit = recoveredKit
            self.refreshStatusAndList()
        }
    }

    public func acceptContactInvite(token: String) {
        guard let handle = vault else { return }
        do {
            let pass = try handle.acceptGuardianInvite(inviteToken: token)
            bannerMessage = "Accepted Contact Pass for \(pass.ownerDisplayName)."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func deleteContactPass(passId: String) {
        guard let handle = vault else { return }
        do {
            try handle.deleteGuardianPass(passId: passId)
            bannerMessage = "Deleted Contact Pass."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func cancelContactClaim(passId: String) {
        guard let handle = vault else { return }
        do {
            try handle.cancelGuardianClaim(passId: passId)
            bannerMessage = "Canceled active waiting-period claim."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func inspectRecoveryRequest(token: String) -> MobileEmergencyRequestInspection? {
        guard let handle = vault else { return nil }
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return try? handle.inspectEmergencyRequest(requestToken: trimmed)
    }

    public func startOrExportLocatorToken(
        passId: String,
        requestToken: String,
        masterPassword: String
    ) async -> String? {
        guard let handle = vault else { return nil }
        isBusy = true
        defer { isBusy = false }
        do {
            let result = try await Task.detached(priority: .userInitiated) {
                try handle.startOrApproveGuardianLocator(
                    passId: passId,
                    requestToken: requestToken,
                    currentMasterPassword: masterPassword
                )
            }.value
            refreshStatusAndList()
            bannerMessage = result == nil
                ? "Waiting-period timer started. Approve once cooldown completes."
                : "Step-1 CYEL1 Locator Token ready."
            return result
        } catch {
            presentError(error)
            refreshStatusAndList()
            return nil
        }
    }

    public func approveShareChallenge(
        passId: String,
        challengeToken: String,
        masterPassword: String,
        requestToken: String?
    ) async -> String? {
        guard let handle = vault else { return nil }
        isBusy = true
        defer { isBusy = false }
        let trimmedReq = requestToken?.trimmingCharacters(in: .whitespacesAndNewlines)
        let reqOpt = (trimmedReq?.isEmpty == false) ? trimmedReq : nil
        do {
            let result = try await Task.detached(priority: .userInitiated) {
                try handle.approveGuardianShare(
                    passId: passId,
                    challengeToken: challengeToken,
                    currentMasterPassword: masterPassword,
                    requestToken: reqOpt
                )
            }.value
            refreshStatusAndList()
            bannerMessage = "Step-2 CYRS1 Share Reply ready."
            return result
        } catch {
            presentError(error)
            refreshStatusAndList()
            return nil
        }
    }

    // MARK: - Async Helper & Error Presentation

    private func runAsync<T: Sendable>(
        refreshOnFailure: Bool = true,
        _ work: @escaping @Sendable () throws -> T,
        onSuccess: @escaping (T) -> Void
    ) async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            let value = try await Task.detached(priority: .userInitiated) {
                try work()
            }.value
            onSuccess(value)
        } catch {
            presentError(error)
            if refreshOnFailure {
                refreshStatusAndList()
            }
        }
    }

    private func presentError(_ error: Error) {
        if let mobileError = error as? MobileVaultError {
            switch mobileError {
            case .AuthenticationFailed:
                errorMessage = "Authentication failed. Verify your credentials."
            case .HarvestLocked:
                ExpiringPasteboard.clearNow()
                dismissDetail()
                errorMessage = "Rapid secret reads tripped Velocity Guard. Unlock with your Master Password."
            case .StepUpRequired:
                errorMessage = "Step-Up authentication is required before accessing or modifying this item."
            case .InvalidInput(let reason):
                errorMessage = reason
            case .NotFound:
                errorMessage = "Requested record was not found."
            case .UpdateRequired(let objectBytes):
                errorMessage = "Update Coyote to support \(objectBytes)-byte sync objects."
            case .Storage(let reason):
                errorMessage = reason
            case .Network(let reason):
                errorMessage = reason
            }
        } else {
            errorMessage = error.localizedDescription
        }
    }
}
