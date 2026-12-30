// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Thin SwiftUI state coordinator delegating 100% of storage, key derivation, sync, autofill,
// secret generation, Velocity Guard, Distress PIN, and Trusted Contact recovery to Rust via UniFFI.

import Foundation
import SwiftUI

/// Main-actor UI state holder wrapping the Rust `CoyoteMobileVault` handle.
@MainActor
public final class CoyoteMobileViewModel: ObservableObject {
    @Published public private(set) var status = MobileVaultStatus(
        vaultExists: false,
        unlocked: false,
        biometricEnrolled: false,
        lockedByHarvestGuard: false,
        activeItemCount: 0,
        blindChannelId: nil,
        publicKeyFingerprint: nil,
        simpleloginConfigured: false,
        emergencyRecoveryActive: false
    )
    @Published public private(set) var items: [MobileItemSummary] = []
    @Published public private(set) var selectedDetail: MobileLoginDetail?
    @Published public private(set) var liveTotp: MobileTotpCode?
    @Published public private(set) var createdKit: MobileVaultCreated?
    @Published public private(set) var emergencyStatus: MobileEmergencyStatus?
    @Published public private(set) var ceremonyStatus: MobileEmergencyCeremonyStatus?
    @Published public private(set) var ceremonyChallenges: [MobileEmergencyChallenge] = []
    @Published public private(set) var guardianPasses: [MobileGuardianPassView] = []
    @Published public private(set) var issuedInvites: [MobileEmergencyInvite] = []
    @Published public private(set) var lastSyncReport: MobileSyncReport?
    @Published public var searchQuery: String = ""
    @Published public var selectedCategory: MobileItemType?
    @Published public var favoritesOnly: Bool = false
    @Published public var showTrash: Bool = false
    @Published public var bannerMessage: String?
    @Published public var errorMessage: String?
    @Published public private(set) var isBusy: Bool = false

    private let vault: CoyoteMobileVault
    public let folderStore = ICloudFolderBookmarkStore()

    public init() {
        do {
            let stateURL = try KeychainSecureStore.resolveSharedStateDirectory()
            let keystore = KeychainSecureStore()
            self.vault = try CoyoteMobileVault(stateDir: stateURL.path, store: keystore)
            if let current = try? self.vault.status() {
                self.status = current
            }
            self.ceremonyStatus = try? self.vault.emergencyRecoveryCeremonyStatus()
        } catch {
            fatalError("Failed to initialize CoyoteMobileVault container: \(error)")
        }
    }

    public func refreshStatusAndList() {
        do {
            status = try vault.status()
            ceremonyStatus = try? vault.emergencyRecoveryCeremonyStatus()
            if status.unlocked {
                let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                items = try vault.queryItems(
                    searchQuery: trimmed.isEmpty ? nil : trimmed,
                    category: selectedCategory,
                    favoritesOnly: favoritesOnly,
                    includeTrashed: showTrash,
                    offset: 0,
                    limit: 200
                )
                emergencyStatus = try? vault.emergencyRecoveryStatus()
                guardianPasses = (try? vault.listGuardianPasses()) ?? []
            } else {
                items = []
                selectedDetail = nil
                liveTotp = nil
            }
        } catch {
            presentError(error)
        }
    }

    public func lockImmediately() {
        vault.lock()
        selectedDetail = nil
        liveTotp = nil
        createdKit = nil
        refreshStatusAndList()
    }

    public func acknowledgeRecoveryKit() {
        createdKit = nil
        refreshStatusAndList()
    }

    public func createNewVault(
        masterPassword: String,
        deviceLabel: String,
        enrollBiometric: Bool
    ) async {
        await runAsync { [vault, folderStore] in
            if folderStore.hasSavedFolder {
                return try folderStore.withScopedTransport { transport in
                    try vault.createVault(
                        masterPassword: masterPassword,
                        deviceLabel: deviceLabel,
                        enrollBiometric: enrollBiometric,
                        initialTransport: transport
                    )
                }
            }
            return try vault.createVault(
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
        do {
            try folderStore.saveSecurityScopedFolder(folderURL)
        } catch {
            presentError(error)
            return
        }
        await runAsync { [vault, folderStore] in
            try folderStore.withScopedTransport { transport in
                try vault.connectVaultWithCyq1(
                    transport: transport,
                    recoveryQrCode: cyq1Code,
                    masterPassword: masterPassword,
                    enrollBiometric: enrollBiometric
                )
            }
        } onSuccess: { report in
            self.lastSyncReport = report
            self.bannerMessage = "Synced \(report.appliedItems) items."
            self.refreshStatusAndList()
        }
    }

    /// Suppresses status/biometric pill refresh when `unlockWithPassword` fails while already
    /// locked so Distress PIN execution never hides the Face ID button as a coercion oracle.
    public func unlockWithPassword(_ password: String) async {
        let wasAlreadyLocked = !status.unlocked
        await runAsync(refreshOnFailure: !wasAlreadyLocked) { [vault] in
            try vault.unlockWithPassword(masterPassword: password)
        } onSuccess: { updated in
            self.status = updated
            self.errorMessage = nil
            self.refreshStatusAndList()
        }
    }

    public func unlockWithBiometrics() async {
        await runAsync { [vault] in
            try vault.unlockWithBiometricFast(prompt: "Unlock Coyote")
        } onSuccess: { updated in
            self.status = updated
            self.errorMessage = nil
            self.refreshStatusAndList()
        }
    }

    public func syncNow() async {
        await runAsync { [vault, folderStore] in
            try folderStore.withScopedTransport { transport in
                try vault.syncWithTransport(transport: transport)
            }
        } onSuccess: { report in
            self.lastSyncReport = report
            self.bannerMessage = "Sync complete (\(report.appliedItems) merged, \(report.pushedObjects) pushed)."
            self.refreshStatusAndList()
        }
    }

    /// Loads single-item details (`1` Velocity Guard slot) without eagerly generating TOTP codes.
    public func loadLoginDetail(itemId: String) {
        do {
            let detail = try vault.getLoginDetail(itemId: itemId)
            selectedDetail = detail
            liveTotp = nil
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    /// Explicitly reveals the live 2FA code only when tapped by the user.
    public func revealTotp(itemId: String) {
        do {
            liveTotp = try vault.generateTotp(itemId: itemId)
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    public func copyPrimarySecret(itemId: String) {
        do {
            let secret = try vault.getItemSecret(itemId: itemId, field: .passwordOrPrimary)
            ExpiringPasteboard.copySecret(secret)
            bannerMessage = "Copied to local pasteboard (clears in 30s)."
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    public func copyTotp(itemId: String) {
        do {
            let totp = try vault.generateTotp(itemId: itemId)
            liveTotp = totp
            ExpiringPasteboard.copySecret(totp.code)
            bannerMessage = "2FA code copied (clears in 30s)."
        } catch {
            presentError(error)
            refreshStatusAndList()
        }
    }

    public func saveLoginEntry(
        itemId: String?,
        title: String,
        username: String,
        password: String,
        url: String?,
        totpUri: String?,
        notes: String?,
        favorite: Bool,
        tagsText: String
    ) -> Bool {
        let tags = tagsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        do {
            let savedId = try vault.saveLogin(
                itemId: itemId,
                title: title,
                username: username,
                password: password,
                url: url,
                totpUri: totpUri,
                preserveExistingTotp: totpUri == nil && itemId != nil,
                notes: notes,
                favorite: favorite,
                tags: tags
            )
            refreshStatusAndList()
            loadLoginDetail(itemId: savedId)
            bannerMessage = "Saved encrypted item."
            return true
        } catch {
            presentError(error)
            return false
        }
    }

    public func moveItemToTrash(itemId: String, trashed: Bool) {
        do {
            try vault.setItemTrashed(itemId: itemId, trashed: trashed)
            if selectedDetail?.itemId == itemId {
                selectedDetail = nil
                liveTotp = nil
            }
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func generateStrongPassword() -> String {
        (try? vault.generatePassword(length: 28, uppercase: true, digits: true, symbols: true)) ?? ""
    }

    public func generateMemorablePassphrase() -> String {
        (try? vault.generatePassphrase(words: 5, capitalize: true, includeNumber: true)) ?? ""
    }

    public func createAlias(note: String?) async -> String? {
        do {
            let v = self.vault
            return try await Task.detached(priority: .userInitiated) {
                try v.createSimpleloginAlias(note: note)
            }.value
        } catch {
            presentError(error)
            return nil
        }
    }

    public func enrollBiometric(masterPassword: String) async {
        await runAsync { [vault] in
            try vault.enrollBiometricAutofill(
                currentMasterPassword: masterPassword,
                deviceLabel: "iOS Biometrics"
            )
        } onSuccess: { _ in
            self.bannerMessage = "Biometric AutoFill enabled."
            self.refreshStatusAndList()
        }
    }

    public func updateDistressPin(masterPassword: String, distressPin: String) async {
        await runAsync { [vault] in
            try vault.setDistressPin(
                currentMasterPassword: masterPassword,
                distressPin: distressPin
            )
        } onSuccess: { _ in
            self.bannerMessage = "Emergency Distress PIN configured."
        }
    }

    public func exportMyContactCard(labelHint: String?) -> String? {
        do {
            return try vault.exportContactCardJson(labelHint: labelHint)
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
        await runAsync { [vault, folderStore] in
            if folderStore.hasSavedFolder {
                return try folderStore.withScopedTransport { transport in
                    try vault.configureEmergencyRecovery(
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
            return try vault.configureEmergencyRecovery(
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

    public func beginTrustedContactRecovery(note: String?) async {
        await runAsync { [vault] in
            try vault.beginEmergencyRecovery(requesterNote: note)
        } onSuccess: { started in
            self.ceremonyStatus = started
            self.ceremonyChallenges = []
            self.bannerMessage = "Share your CYER1 token and verify the 4-Word Safety Phrase live."
        }
    }

    public func applyTrustedContactLocator(folderURL: URL?, locatorToken: String) async {
        if let folderURL {
            do {
                try folderStore.saveSecurityScopedFolder(folderURL)
            } catch {
                presentError(error)
                return
            }
        }
        await runAsync { [vault, folderStore] in
            try folderStore.withScopedTransport { transport in
                let st = try vault.applyEmergencyLocator(
                    transport: transport,
                    locatorToken: locatorToken
                )
                let challenges = try vault.issueEmergencyShareChallenges()
                return (st, challenges)
            }
        } onSuccess: { (st, challenges) in
            self.ceremonyStatus = st
            self.ceremonyChallenges = challenges
            self.bannerMessage = "Emergency Capsule located. Send each contact their CYEC1 ticket."
        }
    }

    public func collectTrustedContactShare(shareReplyToken: String) async {
        await runAsync { [vault] in
            let st = try vault.collectEmergencyShare(shareReplyToken: shareReplyToken)
            let challenges = (try? vault.issueEmergencyShareChallenges()) ?? []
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
        newMasterPassword: String,
        deviceLabel: String,
        enrollBiometric: Bool
    ) async {
        await runAsync { [vault, folderStore] in
            try folderStore.withScopedTransport { transport in
                try vault.completeEmergencyRecovery(
                    transport: transport,
                    newMasterPassword: newMasterPassword,
                    deviceLabel: deviceLabel,
                    enrollBiometric: enrollBiometric
                )
            }
        } onSuccess: { recoveredKit in
            self.ceremonyChallenges = []
            self.createdKit = recoveredKit
            self.refreshStatusAndList()
        }
    }

    public func acceptContactInvite(token: String) {
        do {
            let pass = try vault.acceptGuardianInvite(inviteToken: token)
            bannerMessage = "Accepted Contact Pass for \(pass.ownerDisplayName)."
            refreshStatusAndList()
        } catch {
            presentError(error)
        }
    }

    public func inspectRecoveryRequest(token: String) -> MobileEmergencyRequestInspection? {
        do {
            return try vault.inspectEmergencyRequest(requestToken: token)
        } catch {
            presentError(error)
            return nil
        }
    }

    public func startOrExportLocatorToken(
        passId: String,
        requestToken: String,
        masterPassword: String
    ) async -> String? {
        isBusy = true
        defer { isBusy = false }
        do {
            let v = self.vault
            let result = try await Task.detached(priority: .userInitiated) {
                try v.startOrApproveGuardianLocator(
                    passId: passId,
                    requestToken: requestToken,
                    currentMasterPassword: masterPassword
                )
            }.value
            refreshStatusAndList()
            if result == nil {
                bannerMessage = "Waiting-period timer started. Approve once cooldown completes."
            }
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
        masterPassword: String
    ) async -> String? {
        isBusy = true
        defer { isBusy = false }
        do {
            let v = self.vault
            let result = try await Task.detached(priority: .userInitiated) {
                try v.approveGuardianShare(
                    passId: passId,
                    challengeToken: challengeToken,
                    currentMasterPassword: masterPassword
                )
            }.value
            refreshStatusAndList()
            return result
        } catch {
            presentError(error)
            refreshStatusAndList()
            return nil
        }
    }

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
                selectedDetail = nil
                liveTotp = nil
                errorMessage = "Rapid secret reads tripped Velocity Guard. Unlock with your Master Password."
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
