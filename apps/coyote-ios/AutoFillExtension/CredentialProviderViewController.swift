// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// iOS AutoFill Credential Provider Extension (`ASCredentialProviderViewController`) unlocking
// `CoyoteMobileVault` in `< 20 MB` RAM via the split-secret biometric slot (with Master Password +
// pre-slot Distress PIN fallback), handling `ShowsConfigurationUI`, live candidate search, 30s
// local-only TOTP clipboard copy on fill, and cross-process `10-in-10s` Velocity Guard enforcement.

import AuthenticationServices
import LocalAuthentication
import UIKit

public final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var vault: CoyoteMobileVault?
    private var activeOrigin: String?
    private var pendingCredentialIdentity: ASPasswordCredentialIdentity?
    private var pendingPasskeyRegistration: AnyObject?
    private var pendingPasskeyAssertion: AnyObject?
    private var pendingPasskeyListParams: AnyObject?
    private var pendingStepUpItemId: String?
    private var pendingStepUpOrigin: String?
    private var pendingStepUpPasskeyCandidate: MobilePasskeyCandidate?
    private var passkeyCandidates: [MobilePasskeyCandidate] = []
    private var candidates: [MobileAutofillCandidate] = []
    private var biometricAvailable: Bool = false
    private var harvestLocked: Bool = false
    private var didFinishExtensionRequest: Bool = false
    private var reloadSequence: UInt64 = 0
    private var needsIdentityStoreSyncOnUnlock: Bool = false

    private let headerBar = UIView()
    private let titleLabel = UILabel()
    private let originLabel = UILabel()
    private let syncStatusLabel = UILabel()
    private let profileButton = UIButton(type: .system)
    private let quickSyncButton = UIButton(type: .system)
    private let cancelButton = UIButton(type: .system)
    private var availableProfiles: [MobileProfileSummary] = []
    private let folderStore = ICloudFolderBookmarkStore()

    // Picker UI
    private let pickerContainer = UIView()
    private let searchBar = UISearchBar()
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)
    private let emptyStateLabel = UILabel()

    // Master Password fallback UI
    private let unlockContainer = UIView()
    private let unlockNoticeLabel = UILabel()
    private let passwordField = UITextField()
    private let revealPasswordButton = UIButton(type: .system)
    private let unlockPasswordButton = UIButton(type: .system)
    private let retryBiometricButton = UIButton(type: .system)

    // Configuration UI (`ShowsConfigurationUI: true`)
    private let configContainer = UIView()

    deinit {
        vault?.lock()
    }

    public override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        pendingPasskeyRegistration = nil
        pendingPasskeyAssertion = nil
        pendingPasskeyListParams = nil
        pendingStepUpItemId = nil
        pendingStepUpOrigin = nil
        pendingStepUpPasskeyCandidate = nil
        passkeyCandidates = []
        needsIdentityStoreSyncOnUnlock = false
        vault?.lock()
        vault = nil
    }

    public override func viewDidLoad() {
        super.viewDidLoad()
        overrideUserInterfaceStyle = .dark
        view.backgroundColor = .systemBackground
        buildHeaderUI()
        buildPickerUI()
        buildUnlockFallbackUI()
        buildConfigurationUI()
    }

    private func finishExtensionRequest(
        _ complete: (ASCredentialProviderExtensionContext) -> Void
    ) {
        guard !didFinishExtensionRequest else { return }
        didFinishExtensionRequest = true
        cancelButton.isEnabled = false
        complete(extensionContext)
    }

    /// Presents the iOS Settings -> Passwords -> AutoFill configuration confirmation screen.
    public override func prepareInterfaceForExtensionConfiguration() {
        loadViewIfNeeded()
        didFinishExtensionRequest = false
        cancelButton.isEnabled = true
        vault?.lock()
        vault = nil
        activeOrigin = nil
        pendingCredentialIdentity = nil
        pendingPasskeyRegistration = nil
        pendingPasskeyAssertion = nil
        pendingPasskeyListParams = nil
        pendingStepUpItemId = nil
        pendingStepUpOrigin = nil
        pendingStepUpPasskeyCandidate = nil
        passkeyCandidates = []
        needsIdentityStoreSyncOnUnlock = false
        originLabel.text = "Credential Provider Enabled"
        cancelButton.isHidden = true
        pickerContainer.isHidden = true
        unlockContainer.isHidden = true
        configContainer.isHidden = false
    }

    public override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        beginCredentialList(for: serviceIdentifiers, passkeyParameters: nil)
    }

    /// Presents matching WebAuthn passkeys and password logins when iOS 17+ requests a credential
    /// list during an active passkey sign-in ceremony (including passkeys synced from other
    /// devices before `ASCredentialIdentityStore` has been refreshed).
    @available(iOS 17.0, *)
    public override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        didFinishExtensionRequest = false
        cancelButton.isEnabled = true
        guard requestParameters.clientDataHash.count == 32 else {
            finishExtensionRequest { ctx in
                ctx.cancelRequest(
                    withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.credentialIdentityNotFound.rawValue
                    )
                )
            }
            return
        }
        beginCredentialList(for: serviceIdentifiers, passkeyParameters: requestParameters)
    }

    private func beginCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        passkeyParameters: AnyObject?
    ) {
        loadViewIfNeeded()
        didFinishExtensionRequest = false
        cancelButton.isEnabled = true
        reloadSequence &+= 1
        vault?.lock()
        vault = nil
        activeOrigin = nil
        pendingCredentialIdentity = nil
        pendingPasskeyRegistration = nil
        pendingPasskeyAssertion = nil
        pendingPasskeyListParams = passkeyParameters
        pendingStepUpItemId = nil
        pendingStepUpOrigin = nil
        pendingStepUpPasskeyCandidate = nil
        passkeyCandidates = []
        candidates = []
        needsIdentityStoreSyncOnUnlock = false
        searchBar.text = ""
        cancelButton.isHidden = false
        configContainer.isHidden = true

        var effectiveIdentifiers = serviceIdentifiers
        if effectiveIdentifiers.isEmpty,
           #available(iOS 17.0, *),
           let params = passkeyParameters as? ASPasskeyCredentialRequestParameters {
            let rpTrimmed = params.relyingPartyIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
            if !rpTrimmed.isEmpty {
                effectiveIdentifiers = [
                    ASCredentialServiceIdentifier(identifier: rpTrimmed, type: .domain)
                ]
            }
        }
        guard let origin = Self.canonicalOrigin(from: effectiveIdentifiers) else {
            pendingPasskeyListParams = nil
            finishExtensionRequest { ctx in
                ctx.cancelRequest(
                    withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.credentialIdentityNotFound.rawValue
                    )
                )
            }
            return
        }
        activeOrigin = origin
        originLabel.text = origin

        do {
            let stateDir = try KeychainSecureStore.resolveSharedStateDirectory()
            let handle = try CoyoteMobileVault(
                stateDir: stateDir.path,
                store: KeychainSecureStore.makeSharedStore()
            )
            let st = try handle.status()
            guard st.vaultExists else {
                presentPasswordFallback(
                    message: "Open Coyote Vault to create or pair your vault before using AutoFill.",
                    allowInputs: false
                )
                return
            }
            self.vault = handle
            self.availableProfiles = (try? handle.listProfiles()) ?? []
            self.refreshProfileSelectorUI()
            self.harvestLocked = st.lockedByHarvestGuard
            self.biometricAvailable = st.biometricEnrolled && !st.lockedByHarvestGuard

            if st.lockedByHarvestGuard {
                ExpiringPasteboard.clearNow()
                presentPasswordFallback(
                    message: "Rapid secret reads tripped Coyote's Velocity Guard. Enter your Master Password to continue.",
                    allowInputs: true
                )
                return
            }

            if self.biometricAvailable {
                attemptBiometricUnlock()
            } else {
                presentPasswordFallback(
                    message: "Enter your Master Password to unlock matching credentials.",
                    allowInputs: true
                )
            }
        } catch {
            presentPasswordFallback(
                message: "Unable to open Coyote container: \(Self.describeError(error))",
                allowInputs: false
            )
        }
    }

    public override func prepareInterfaceToProvideCredential(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        loadViewIfNeeded()
        didFinishExtensionRequest = false
        cancelButton.isEnabled = true
        vault?.lock()
        vault = nil
        pendingCredentialIdentity = nil
        pendingPasskeyRegistration = nil
        pendingPasskeyAssertion = nil
        pendingPasskeyListParams = nil
        pendingStepUpItemId = nil
        pendingStepUpOrigin = nil
        pendingStepUpPasskeyCandidate = nil
        passkeyCandidates = []
        needsIdentityStoreSyncOnUnlock = false
        cancelButton.isHidden = false
        configContainer.isHidden = true

        guard let itemId = credentialIdentity.recordIdentifier,
              let origin = Self.canonicalOrigin(from: [credentialIdentity.serviceIdentifier]) else {
            finishExtensionRequest { ctx in
                ctx.cancelRequest(
                    withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.credentialIdentityNotFound.rawValue
                    )
                )
            }
            return
        }
        activeOrigin = origin
        originLabel.text = origin
        pendingCredentialIdentity = credentialIdentity

        do {
            let stateDir = try KeychainSecureStore.resolveSharedStateDirectory()
            let handle = try CoyoteMobileVault(
                stateDir: stateDir.path,
                store: KeychainSecureStore.makeSharedStore()
            )
            let st = try handle.status()
            guard st.vaultExists else {
                cancelWithFailed()
                return
            }
            self.vault = handle
            self.availableProfiles = (try? handle.listProfiles()) ?? []
            self.refreshProfileSelectorUI()
            self.harvestLocked = st.lockedByHarvestGuard
            self.biometricAvailable = st.biometricEnrolled && !st.lockedByHarvestGuard

            if st.lockedByHarvestGuard {
                ExpiringPasteboard.clearNow()
                presentPasswordFallback(
                    message: "Velocity Guard cold-locked this vault. Enter your Master Password to fill.",
                    allowInputs: true
                )
                return
            }

            if self.biometricAvailable {
                do {
                    _ = try handle.unlockWithBiometricFast(prompt: "Fill with Coyote")
                    fulfillSingleCredential(origin: origin, itemId: itemId)
                } catch MobileVaultError.HarvestLocked {
                    ExpiringPasteboard.clearNow()
                    self.harvestLocked = true
                    self.biometricAvailable = false
                    presentPasswordFallback(
                        message: "Velocity Guard cold-locked this vault. Enter your Master Password.",
                        allowInputs: true
                    )
                } catch {
                    presentPasswordFallback(
                        message: "Biometric verification was canceled. Enter your Master Password to fill.",
                        allowInputs: true
                    )
                }
            } else {
                presentPasswordFallback(
                    message: "Enter your Master Password to fill this credential.",
                    allowInputs: true
                )
            }
        } catch {
            cancelWithFailed()
        }
    }

    private func attemptBiometricUnlock() {
        guard let handle = vault else { return }
        if let stepUpId = pendingStepUpItemId {
            do {
                try handle.authorizeItemStepUpWithBiometric(itemId: stepUpId)
                let stepUpOrigin = pendingStepUpOrigin ?? activeOrigin
                let stepUpPasskey = pendingStepUpPasskeyCandidate
                pendingStepUpItemId = nil
                pendingStepUpOrigin = nil
                pendingStepUpPasskeyCandidate = nil
                if #available(iOS 17.0, *),
                   let passkeyReq = pendingPasskeyRegistration as? ASPasskeyCredentialRequest {
                    fulfillPasskeyRegistration(passkeyReq)
                    return
                }
                if #available(iOS 17.0, *),
                   let passkeyReq = pendingPasskeyAssertion as? ASPasskeyCredentialRequest {
                    fulfillPasskeyAssertion(passkeyReq)
                    return
                }
                if #available(iOS 17.0, *),
                   let candidate = stepUpPasskey,
                   let params = pendingPasskeyListParams as? ASPasskeyCredentialRequestParameters {
                    fulfillPasskeyCandidateFromList(candidate, params: params)
                    return
                }
                if let origin = stepUpOrigin {
                    fulfillSingleCredential(origin: origin, itemId: stepUpId)
                    return
                }
            } catch MobileVaultError.HarvestLocked {
                ExpiringPasteboard.clearNow()
                pendingStepUpItemId = nil
                pendingStepUpOrigin = nil
                pendingStepUpPasskeyCandidate = nil
                harvestLocked = true
                biometricAvailable = false
                presentPasswordFallback(
                    message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                    allowInputs: true
                )
            } catch {
                presentPasswordFallback(
                    message: "Biometric verification was canceled. Enter your Master Password to continue.",
                    allowInputs: true
                )
            }
            return
        }
        do {
            _ = try handle.unlockWithBiometricFast(prompt: "Unlock Coyote AutoFill")
            syncPasskeyStoreAfterProfileSwitchIfNeeded(handle)
            if #available(iOS 17.0, *),
               let passkeyReq = pendingPasskeyRegistration as? ASPasskeyCredentialRequest {
                fulfillPasskeyRegistration(passkeyReq)
                return
            }
            if #available(iOS 17.0, *),
               let passkeyReq = pendingPasskeyAssertion as? ASPasskeyCredentialRequest {
                fulfillPasskeyAssertion(passkeyReq)
                return
            }
            if let identity = pendingCredentialIdentity,
               let itemId = identity.recordIdentifier,
               let origin = activeOrigin {
                fulfillSingleCredential(origin: origin, itemId: itemId)
                return
            }
            showUnlockedPickerAndReload(query: nil)
        } catch MobileVaultError.HarvestLocked {
            ExpiringPasteboard.clearNow()
            harvestLocked = true
            biometricAvailable = false
            presentPasswordFallback(
                message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                allowInputs: true
            )
        } catch {
            presentPasswordFallback(
                message: "Biometric unlock canceled or unavailable. Enter your Master Password.",
                allowInputs: true
            )
        }
    }

    @objc private func submitPasswordUnlock() {
        guard let handle = vault else { return }
        let submitted = passwordField.text ?? ""
        passwordField.text = ""
        guard !submitted.isEmpty else { return }

        if let stepUpId = pendingStepUpItemId {
            do {
                try handle.authorizeItemStepUpWithPassword(itemId: stepUpId, masterPassword: submitted)
                let stepUpOrigin = pendingStepUpOrigin ?? activeOrigin
                let stepUpPasskey = pendingStepUpPasskeyCandidate
                pendingStepUpItemId = nil
                pendingStepUpOrigin = nil
                pendingStepUpPasskeyCandidate = nil
                if #available(iOS 17.0, *),
                   let passkeyReq = pendingPasskeyRegistration as? ASPasskeyCredentialRequest {
                    fulfillPasskeyRegistration(passkeyReq)
                    return
                }
                if #available(iOS 17.0, *),
                   let passkeyReq = pendingPasskeyAssertion as? ASPasskeyCredentialRequest {
                    fulfillPasskeyAssertion(passkeyReq)
                    return
                }
                if #available(iOS 17.0, *),
                   let candidate = stepUpPasskey,
                   let params = pendingPasskeyListParams as? ASPasskeyCredentialRequestParameters {
                    fulfillPasskeyCandidateFromList(candidate, params: params)
                    return
                }
                if let origin = stepUpOrigin {
                    fulfillSingleCredential(origin: origin, itemId: stepUpId)
                    return
                }
            } catch MobileVaultError.HarvestLocked {
                ExpiringPasteboard.clearNow()
                pendingStepUpItemId = nil
                pendingStepUpOrigin = nil
                pendingStepUpPasskeyCandidate = nil
                harvestLocked = true
                biometricAvailable = false
                presentPasswordFallback(
                    message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                    allowInputs: true
                )
            } catch {
                unlockNoticeLabel.text = "Step-Up verification failed. Verify your Master Password."
                unlockNoticeLabel.textColor = .systemRed
            }
            return
        }

        do {
            _ = try handle.unlockWithPassword(masterPassword: submitted)
            harvestLocked = false
            syncPasskeyStoreAfterProfileSwitchIfNeeded(handle)
            if #available(iOS 17.0, *),
               let passkeyReq = pendingPasskeyRegistration as? ASPasskeyCredentialRequest {
                fulfillPasskeyRegistration(passkeyReq)
                return
            }
            if #available(iOS 17.0, *),
               let passkeyReq = pendingPasskeyAssertion as? ASPasskeyCredentialRequest {
                fulfillPasskeyAssertion(passkeyReq)
                return
            }
            if let identity = pendingCredentialIdentity,
               let itemId = identity.recordIdentifier,
               let origin = activeOrigin {
                fulfillSingleCredential(origin: origin, itemId: itemId)
                return
            }
            showUnlockedPickerAndReload(query: searchBar.text)
        } catch {
            // Preserve `retryBiometricButton` visibility unchanged on failed password submission
            // so pre-slot Distress PIN execution never leaks a visual coercion oracle!
            unlockNoticeLabel.text = "Authentication failed. Verify your Master Password."
            unlockNoticeLabel.textColor = .systemRed
        }
    }

    private func syncPasskeyStoreAfterProfileSwitchIfNeeded(_ handle: CoyoteMobileVault) {
        guard needsIdentityStoreSyncOnUnlock else { return }
        needsIdentityStoreSyncOnUnlock = false
        KeychainSecureStore.setActiveProfileId(
            availableProfiles.first(where: { $0.isActive })?.profileId
        )
        if #available(iOS 17.0, *) {
            KeychainSecureStore.syncPasskeyCredentialIdentityStore(from: handle)
        }
    }

    private func showUnlockedPickerAndReload(query: String?) {
        unlockContainer.isHidden = true
        configContainer.isHidden = true
        quickSyncButton.isHidden = false
        pickerContainer.isHidden = false
        reloadCandidates(searchText: query)
    }

    private func reloadCandidates(searchText: String?) {
        guard let handle = vault, let origin = activeOrigin else { return }
        let trimmed = searchText?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedQuery = (trimmed?.isEmpty == false) ? trimmed : nil
        reloadSequence &+= 1
        let seq = reloadSequence
        var rpOverride: String? = nil
        var allowIds: [String]? = nil
        if #available(iOS 17.0, *),
           let params = pendingPasskeyListParams as? ASPasskeyCredentialRequestParameters {
            let rpTrimmed = params.relyingPartyIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
            rpOverride = rpTrimmed.isEmpty ? nil : rpTrimmed
            allowIds = params.allowedCredentials.map { Self.base64UrlNoPad($0) }
        }
        let capturedRpOverride = rpOverride
        let capturedAllowIds = allowIds
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let loginMatches = try handle.autofillCandidatesForOrigin(
                    requestOrigin: origin,
                    searchQuery: normalizedQuery
                )
                var pkMatches: [MobilePasskeyCandidate] = []
                if let allowIds = capturedAllowIds {
                    var matchedPasskeys: [MobilePasskeyCandidate]
                    do {
                        matchedPasskeys = try handle.passkeyCandidatesForRp(
                            requestOrigin: origin,
                            rpId: capturedRpOverride,
                            allowCredentialIds: allowIds
                        )
                    } catch MobileVaultError.HarvestLocked {
                        throw MobileVaultError.HarvestLocked
                    } catch {
                        matchedPasskeys = []
                    }
                    if let queryLower = normalizedQuery?.lowercased() {
                        matchedPasskeys = matchedPasskeys.filter { pk in
                            pk.title.lowercased().contains(queryLower)
                                || pk.username.lowercased().contains(queryLower)
                                || pk.userName.lowercased().contains(queryLower)
                                || pk.rpId.lowercased().contains(queryLower)
                        }
                    }
                    pkMatches = matchedPasskeys
                }
                await MainActor.run {
                    guard let self,
                          self.reloadSequence == seq,
                          self.vault === handle,
                          (try? handle.status().unlocked) == true else {
                        return
                    }
                    self.candidates = loginMatches
                    self.passkeyCandidates = pkMatches
                    self.tableView.reloadData()
                    if self.passkeyCandidates.isEmpty && self.candidates.isEmpty {
                        self.emptyStateLabel.text = normalizedQuery == nil
                            ? "No matching credentials stored for \(origin)."
                            : "No credentials matching \"\(normalizedQuery ?? "")\" for \(origin)."
                        self.emptyStateLabel.isHidden = false
                    } else {
                        self.emptyStateLabel.isHidden = true
                    }
                }
            } catch MobileVaultError.HarvestLocked {
                await MainActor.run {
                    guard let self, self.reloadSequence == seq else { return }
                    ExpiringPasteboard.clearNow()
                    self.harvestLocked = true
                    self.biometricAvailable = false
                    self.presentPasswordFallback(
                        message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                        allowInputs: true
                    )
                }
            } catch {
                await MainActor.run {
                    guard let self, self.reloadSequence == seq else { return }
                    self.passkeyCandidates = []
                    self.candidates = []
                    self.tableView.reloadData()
                    self.emptyStateLabel.text = Self.describeError(error)
                    self.emptyStateLabel.isHidden = false
                }
            }
        }
    }

    private func presentPasswordFallback(message: String, allowInputs: Bool) {
        reloadSequence &+= 1
        pickerContainer.isHidden = true
        quickSyncButton.isHidden = true
        configContainer.isHidden = true
        unlockContainer.isHidden = false
        unlockNoticeLabel.text = message
        unlockNoticeLabel.textColor = harvestLocked ? .systemOrange : .secondaryLabel
        passwordField.isHidden = !allowInputs
        revealPasswordButton.isHidden = !allowInputs
        unlockPasswordButton.isHidden = !allowInputs
        retryBiometricButton.isHidden = !allowInputs || !biometricAvailable || harvestLocked
    }

    private func fulfillSingleCredential(origin: String, itemId: String) {
        guard let handle = vault else {
            cancelWithFailed()
            return
        }
        do {
            let filled = try handle.autofillFillCredential(requestOrigin: origin, itemId: itemId)
            handle.lock()
            self.vault = nil
            if let totp = filled.totpCode, !totp.isEmpty {
                ExpiringPasteboard.copySecret(totp)
            }
            let credential = ASPasswordCredential(user: filled.username, password: filled.password)
            finishExtensionRequest { ctx in
                ctx.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            }
        } catch MobileVaultError.StepUpRequired {
            pendingStepUpItemId = itemId
            pendingStepUpOrigin = origin
            if biometricAvailable && !harvestLocked {
                attemptBiometricUnlock()
            } else {
                presentPasswordFallback(
                    message: "Step-Up verification is required to fill this protected login.",
                    allowInputs: true
                )
            }
        } catch MobileVaultError.HarvestLocked {
            ExpiringPasteboard.clearNow()
            pendingStepUpItemId = nil
            pendingStepUpOrigin = nil
            handle.lock()
            harvestLocked = true
            biometricAvailable = false
            presentPasswordFallback(
                message: "Rapid secret reads tripped Velocity Guard and cold-locked the vault. Enter your Master Password.",
                allowInputs: true
            )
        } catch {
            handle.lock()
            self.vault = nil
            cancelWithFailed()
        }
    }

    @objc private func togglePasswordVisibility() {
        passwordField.isSecureTextEntry.toggle()
        let title = passwordField.isSecureTextEntry ? "Show" : "Hide"
        revealPasswordButton.setTitle(title, for: .normal)
    }

    @objc private func retryBiometricTapped() {
        attemptBiometricUnlock()
    }

    @objc private func cancelTapped() {
        vault?.lock()
        vault = nil
        finishExtensionRequest { ctx in
            ctx.cancelRequest(
                withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userCanceled.rawValue
                )
            )
        }
    }

    @objc private func configurationDoneTapped() {
        vault?.lock()
        vault = nil
        finishExtensionRequest { ctx in
            ctx.completeExtensionConfigurationRequest()
        }
    }

    private func cancelWithFailed() {
        vault?.lock()
        vault = nil
        finishExtensionRequest { ctx in
            ctx.cancelRequest(
                withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.failed.rawValue
                )
            )
        }
    }

    // MARK: - Programmatic AutoFill Layout

    private func buildHeaderUI() {
        headerBar.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(headerBar)

        titleLabel.translatesAutoresizingMaskIntoConstraints = false
        titleLabel.text = "Coyote AutoFill"
        titleLabel.font = .preferredFont(forTextStyle: .headline)
        titleLabel.textColor = .systemYellow

        originLabel.translatesAutoresizingMaskIntoConstraints = false
        originLabel.font = .preferredFont(forTextStyle: .caption1)
        originLabel.textColor = .secondaryLabel
        originLabel.lineBreakMode = .byTruncatingMiddle

        syncStatusLabel.translatesAutoresizingMaskIntoConstraints = false
        syncStatusLabel.font = .preferredFont(forTextStyle: .caption2)
        syncStatusLabel.textColor = .tertiaryLabel
        syncStatusLabel.isHidden = true

        cancelButton.translatesAutoresizingMaskIntoConstraints = false
        cancelButton.setTitle("Cancel", for: .normal)
        cancelButton.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)

        profileButton.translatesAutoresizingMaskIntoConstraints = false
        profileButton.setTitle("Vault", for: .normal)
        profileButton.showsMenuAsPrimaryAction = true
        profileButton.isHidden = true

        quickSyncButton.translatesAutoresizingMaskIntoConstraints = false
        quickSyncButton.setTitle("Sync Latest", for: .normal)
        quickSyncButton.addTarget(self, action: #selector(quickSyncTapped), for: .touchUpInside)
        quickSyncButton.isHidden = true

        headerBar.addSubview(titleLabel)
        headerBar.addSubview(originLabel)
        headerBar.addSubview(syncStatusLabel)
        headerBar.addSubview(profileButton)
        headerBar.addSubview(quickSyncButton)
        headerBar.addSubview(cancelButton)

        NSLayoutConstraint.activate([
            headerBar.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            headerBar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            headerBar.trailingAnchor.constraint(equalTo: view.trailingAnchor),

            titleLabel.topAnchor.constraint(equalTo: headerBar.topAnchor, constant: 10),
            titleLabel.leadingAnchor.constraint(equalTo: headerBar.leadingAnchor, constant: 16),
            titleLabel.trailingAnchor.constraint(lessThanOrEqualTo: profileButton.leadingAnchor, constant: -8),

            originLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 2),
            originLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            originLabel.trailingAnchor.constraint(lessThanOrEqualTo: cancelButton.leadingAnchor, constant: -8),

            syncStatusLabel.topAnchor.constraint(equalTo: originLabel.bottomAnchor, constant: 2),
            syncStatusLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            syncStatusLabel.trailingAnchor.constraint(lessThanOrEqualTo: cancelButton.leadingAnchor, constant: -8),
            syncStatusLabel.bottomAnchor.constraint(equalTo: headerBar.bottomAnchor, constant: -8),

            profileButton.centerYAnchor.constraint(equalTo: headerBar.centerYAnchor),
            profileButton.trailingAnchor.constraint(equalTo: quickSyncButton.leadingAnchor, constant: -8),

            quickSyncButton.centerYAnchor.constraint(equalTo: headerBar.centerYAnchor),
            quickSyncButton.trailingAnchor.constraint(equalTo: cancelButton.leadingAnchor, constant: -8),

            cancelButton.centerYAnchor.constraint(equalTo: headerBar.centerYAnchor),
            cancelButton.trailingAnchor.constraint(equalTo: headerBar.trailingAnchor, constant: -16),
        ])
    }

    private func refreshProfileSelectorUI() {
        KeychainSecureStore.setActiveProfileId(availableProfiles.first(where: { $0.isActive })?.profileId)
        let isUnlocked = !pickerContainer.isHidden
        let isPasskeyCeremony = pendingPasskeyRegistration != nil || pendingPasskeyAssertion != nil
        guard availableProfiles.count > 1, !isPasskeyCeremony else {
            profileButton.isHidden = true
            quickSyncButton.isHidden = !isUnlocked || availableProfiles.isEmpty || isPasskeyCeremony
            return
        }
        profileButton.isHidden = false
        quickSyncButton.isHidden = !isUnlocked
        let activeName = availableProfiles.first(where: { $0.isActive })?.displayName ?? "Vault"
        profileButton.setTitle(activeName, for: .normal)
        let actions = availableProfiles.map { entry in
            UIAction(
                title: entry.displayName,
                state: entry.isActive ? .on : .off
            ) { [weak self] _ in
                guard let self = self, let handle = self.vault else { return }
                self.reloadSequence &+= 1
                self.profileButton.isEnabled = false
                Task.detached(priority: .userInitiated) { [weak self] in
                    do {
                        let updated = try handle.switchProfile(profileId: entry.profileId)
                        KeychainSecureStore.wipeAllCredentialIdentitiesFromStore()
                        let refreshed = (try? handle.listProfiles()) ?? []
                        await MainActor.run {
                            guard let self = self, self.vault === handle else { return }
                            self.reloadSequence &+= 1
                            self.profileButton.isEnabled = true
                            self.availableProfiles = refreshed
                            self.needsIdentityStoreSyncOnUnlock = true
                            self.pendingCredentialIdentity = nil
                            self.pendingPasskeyRegistration = nil
                            self.pendingPasskeyAssertion = nil
                            self.pendingStepUpItemId = nil
                            self.pendingStepUpOrigin = nil
                            self.pendingStepUpPasskeyCandidate = nil
                            self.searchBar.text = ""
                            self.passwordField.text = ""
                            self.passkeyCandidates = []
                            self.candidates = []
                            self.tableView.reloadData()
                            self.syncStatusLabel.text = nil
                            self.syncStatusLabel.isHidden = true
                            self.harvestLocked = updated.lockedByHarvestGuard
                            self.biometricAvailable = updated.biometricEnrolled && !updated.lockedByHarvestGuard
                            self.presentPasswordFallback(
                                message: "Switched to \(entry.displayName). Unlock to continue.",
                                allowInputs: true
                            )
                            self.refreshProfileSelectorUI()
                        }
                    } catch {
                        await MainActor.run {
                            guard let self = self else { return }
                            self.profileButton.isEnabled = true
                            self.syncStatusLabel.text = Self.describeError(error)
                            self.syncStatusLabel.isHidden = false
                        }
                    }
                }
            }
        }
        profileButton.menu = UIMenu(title: "Switch Vault", children: actions)
    }

    @objc private func quickSyncTapped() {
        guard let handle = vault, (try? handle.status().unlocked) == true else { return }
        let activeId = availableProfiles.first(where: { $0.isActive })?.profileId
        quickSyncButton.isEnabled = false
        Task.detached(priority: .userInitiated) { [weak self] in
            guard let self = self else { return }
            do {
                let report = try self.folderStore.withScopedTransport(forProfileId: activeId) { transport in
                    try handle.autofillQuickSync(transport: transport, maxNewShards: 16)
                }
                await MainActor.run {
                    self.quickSyncButton.isEnabled = true
                    let currentActiveId = self.availableProfiles.first(where: { $0.isActive })?.profileId
                    guard self.vault === handle,
                          currentActiveId == activeId,
                          (try? handle.status().unlocked) == true else {
                        return
                    }
                    if #available(iOS 17.0, *), report.appliedItems > 0 {
                        KeychainSecureStore.setActiveProfileId(currentActiveId)
                        KeychainSecureStore.syncPasskeyCredentialIdentityStore(from: handle)
                    }
                    self.syncStatusLabel.text = "Synced \(report.pulledObjects) update(s)"
                    self.syncStatusLabel.isHidden = false
                    self.showUnlockedPickerAndReload(query: self.searchBar.text)
                }
            } catch {
                await MainActor.run {
                    self.quickSyncButton.isEnabled = true
                    let currentActiveId = self.availableProfiles.first(where: { $0.isActive })?.profileId
                    guard self.vault === handle, currentActiveId == activeId else { return }
                    self.syncStatusLabel.text = Self.describeError(error)
                    self.syncStatusLabel.isHidden = false
                }
            }
        }
    }

    private func buildPickerUI() {
        pickerContainer.translatesAutoresizingMaskIntoConstraints = false
        pickerContainer.isHidden = true
        view.addSubview(pickerContainer)

        searchBar.translatesAutoresizingMaskIntoConstraints = false
        searchBar.placeholder = "Search matching logins"
        searchBar.searchBarStyle = .minimal
        searchBar.autocapitalizationType = .none
        searchBar.autocorrectionType = .no
        searchBar.delegate = self

        tableView.translatesAutoresizingMaskIntoConstraints = false
        tableView.dataSource = self
        tableView.delegate = self

        emptyStateLabel.translatesAutoresizingMaskIntoConstraints = false
        emptyStateLabel.font = .preferredFont(forTextStyle: .subheadline)
        emptyStateLabel.textColor = .secondaryLabel
        emptyStateLabel.textAlignment = .center
        emptyStateLabel.numberOfLines = 0
        emptyStateLabel.isHidden = true

        pickerContainer.addSubview(searchBar)
        pickerContainer.addSubview(tableView)
        pickerContainer.addSubview(emptyStateLabel)

        NSLayoutConstraint.activate([
            pickerContainer.topAnchor.constraint(equalTo: headerBar.bottomAnchor),
            pickerContainer.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            pickerContainer.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            pickerContainer.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            searchBar.topAnchor.constraint(equalTo: pickerContainer.topAnchor),
            searchBar.leadingAnchor.constraint(equalTo: pickerContainer.leadingAnchor, constant: 8),
            searchBar.trailingAnchor.constraint(equalTo: pickerContainer.trailingAnchor, constant: -8),

            tableView.topAnchor.constraint(equalTo: searchBar.bottomAnchor),
            tableView.leadingAnchor.constraint(equalTo: pickerContainer.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: pickerContainer.trailingAnchor),
            tableView.bottomAnchor.constraint(equalTo: pickerContainer.bottomAnchor),

            emptyStateLabel.centerYAnchor.constraint(equalTo: tableView.centerYAnchor, constant: -24),
            emptyStateLabel.leadingAnchor.constraint(equalTo: pickerContainer.leadingAnchor, constant: 28),
            emptyStateLabel.trailingAnchor.constraint(equalTo: pickerContainer.trailingAnchor, constant: -28),
        ])
    }

    private func buildUnlockFallbackUI() {
        unlockContainer.translatesAutoresizingMaskIntoConstraints = false
        unlockContainer.isHidden = true
        view.addSubview(unlockContainer)

        unlockNoticeLabel.font = .preferredFont(forTextStyle: .subheadline)
        unlockNoticeLabel.textColor = .secondaryLabel
        unlockNoticeLabel.numberOfLines = 0

        passwordField.borderStyle = .roundedRect
        passwordField.placeholder = "Master Password"
        passwordField.isSecureTextEntry = true
        passwordField.autocapitalizationType = .none
        passwordField.autocorrectionType = .no
        passwordField.spellCheckingType = .no
        passwordField.returnKeyType = .go
        passwordField.delegate = self

        revealPasswordButton.setTitle("Show", for: .normal)
        revealPasswordButton.setContentHuggingPriority(.required, for: .horizontal)
        revealPasswordButton.addTarget(self, action: #selector(togglePasswordVisibility), for: .touchUpInside)

        let passwordRow = UIStackView(arrangedSubviews: [passwordField, revealPasswordButton])
        passwordRow.axis = .horizontal
        passwordRow.spacing = 8

        var primaryConfig = UIButton.Configuration.filled()
        primaryConfig.title = "Unlock with Master Password"
        primaryConfig.baseBackgroundColor = .systemYellow
        primaryConfig.baseForegroundColor = .black
        unlockPasswordButton.configuration = primaryConfig
        unlockPasswordButton.addTarget(self, action: #selector(submitPasswordUnlock), for: .touchUpInside)

        let bioPresentation = KeychainSecureStore.currentBiometryPresentation()
        var bioConfig = UIButton.Configuration.tinted()
        bioConfig.title = "Unlock with \(bioPresentation.label)"
        bioConfig.image = UIImage(systemName: bioPresentation.systemImage)
        bioConfig.imagePadding = 6
        retryBiometricButton.configuration = bioConfig
        retryBiometricButton.addTarget(self, action: #selector(retryBiometricTapped), for: .touchUpInside)

        let stack = UIStackView(arrangedSubviews: [
            unlockNoticeLabel,
            passwordRow,
            unlockPasswordButton,
            retryBiometricButton,
        ])
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.axis = .vertical
        stack.spacing = 14
        unlockContainer.addSubview(stack)

        NSLayoutConstraint.activate([
            unlockContainer.topAnchor.constraint(equalTo: headerBar.bottomAnchor),
            unlockContainer.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            unlockContainer.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            unlockContainer.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            stack.topAnchor.constraint(equalTo: unlockContainer.topAnchor, constant: 24),
            stack.leadingAnchor.constraint(equalTo: unlockContainer.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: unlockContainer.trailingAnchor, constant: -20),
        ])
    }

    private func buildConfigurationUI() {
        configContainer.translatesAutoresizingMaskIntoConstraints = false
        configContainer.isHidden = true
        view.addSubview(configContainer)

        let iconView = UIImageView(image: UIImage(systemName: "checkmark.shield.fill"))
        iconView.tintColor = .systemYellow
        iconView.contentMode = .scaleAspectFit
        iconView.heightAnchor.constraint(equalToConstant: 48).isActive = true

        let heading = UILabel()
        heading.text = "Coyote AutoFill Ready"
        heading.font = .preferredFont(forTextStyle: .title3)
        heading.textAlignment = .center

        let body = UILabel()
        body.text = "Coyote AutoFill is active. Matching credentials unlock on demand using your Secure-Enclave biometric split-secret slot or Master Password, and 2FA codes copy automatically with a 30-second local-only expiry."
        body.font = .preferredFont(forTextStyle: .footnote)
        body.textColor = .secondaryLabel
        body.textAlignment = .center
        body.numberOfLines = 0

        let doneBtn = UIButton(type: .system)
        var cfg = UIButton.Configuration.filled()
        cfg.title = "Done"
        cfg.baseBackgroundColor = .systemYellow
        cfg.baseForegroundColor = .black
        doneBtn.configuration = cfg
        doneBtn.addTarget(self, action: #selector(configurationDoneTapped), for: .touchUpInside)

        let stack = UIStackView(arrangedSubviews: [iconView, heading, body, doneBtn])
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.axis = .vertical
        stack.spacing = 16
        configContainer.addSubview(stack)

        NSLayoutConstraint.activate([
            configContainer.topAnchor.constraint(equalTo: headerBar.bottomAnchor),
            configContainer.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            configContainer.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            configContainer.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            stack.centerYAnchor.constraint(equalTo: configContainer.centerYAnchor, constant: -20),
            stack.leadingAnchor.constraint(equalTo: configContainer.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: configContainer.trailingAnchor, constant: -24),
        ])
    }

    private static func describeError(_ error: Error) -> String {
        if let mobileErr = error as? MobileVaultError {
            switch mobileErr {
            case .AuthenticationFailed:
                return "Authentication failed."
            case .HarvestLocked:
                return "Velocity Guard cold-locked the vault."
            case .StepUpRequired:
                return "Step-Up authentication is required for this item."
            case .InvalidInput(let reason):
                return reason
            case .NotFound:
                return "Requested login was not found."
            case .UpdateRequired(let bytes):
                return "Update Coyote to open \(bytes)-byte sync objects."
            case .Storage(let reason):
                return reason
            case .Network(let reason):
                return reason
            }
        }
        return error.localizedDescription
    }

    // MARK: - Authoritative Origin Canonicalization

    /// Evaluates `.URL` identifiers authoritatively before `.domain` identifiers:
    /// - If ANY `.URL` identifier is present, fails closed (`nil`) unless every `.URL` identifier
    ///   parses as a valid `https://` origin (or loopback `http://localhost`, `http://127.0.0.1`,
    ///   `http://[::1]`) and never falls back to `.domain` on cleartext `http://` sites.
    /// - Only when zero `.URL` identifiers are present, validates `.domain`-only identifiers by
    ///   rejecting `/`, `@`, `?`, `#`, `:`, `\`, `%`, control characters, or whitespace.
    public static func canonicalOrigin(
        from identifiers: [ASCredentialServiceIdentifier]
    ) -> String? {
        if identifiers.isEmpty {
            return nil
        }
        let urlItems = identifiers.filter { $0.type == .URL }
        if !urlItems.isEmpty {
            var resolvedOrigin: String?
            for item in urlItems {
                let raw = item.identifier
                guard !raw.isEmpty, raw.utf8.count <= 2048 else {
                    return nil
                }
                for scalar in raw.unicodeScalars {
                    if CharacterSet.whitespacesAndNewlines.contains(scalar)
                        || CharacterSet.controlCharacters.contains(scalar) {
                        return nil
                    }
                }
                guard let parsed = canonicalizeAutofillOrigin(rawOrigin: raw) else {
                    return nil
                }
                if let existing = resolvedOrigin, existing != parsed {
                    return nil
                }
                resolvedOrigin = parsed
            }
            return resolvedOrigin
        }

        let forbiddenDomainChars = CharacterSet(charactersIn: "/@?#:;\\%[]")
        var resolvedDomainOrigin: String?
        for item in identifiers {
            guard item.type == .domain else {
                return nil
            }
            let rawDomain = item.identifier
            guard !rawDomain.isEmpty, rawDomain.utf8.count <= 2048 else {
                return nil
            }
            for scalar in rawDomain.unicodeScalars {
                if CharacterSet.whitespacesAndNewlines.contains(scalar)
                    || CharacterSet.controlCharacters.contains(scalar)
                    || forbiddenDomainChars.contains(scalar) {
                    return nil
                }
            }
            if rawDomain.hasPrefix(".") || rawDomain.hasSuffix(".") || rawDomain.contains("..") {
                return nil
            }
            guard let candidate = canonicalizeAutofillOrigin(rawOrigin: "https://\(rawDomain)") else {
                return nil
            }
            if let existing = resolvedDomainOrigin, existing != candidate {
                return nil
            }
            resolvedDomainOrigin = candidate
        }
        return resolvedDomainOrigin
    }
}

extension CredentialProviderViewController: UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate, UITextFieldDelegate {
    private enum PickerSection {
        case passkeys
        case passwords
    }

    private func activePickerSections() -> [PickerSection] {
        var sections: [PickerSection] = []
        if !passkeyCandidates.isEmpty {
            sections.append(.passkeys)
        }
        if !candidates.isEmpty || sections.isEmpty {
            sections.append(.passwords)
        }
        return sections
    }

    public func numberOfSections(in tableView: UITableView) -> Int {
        activePickerSections().count
    }

    public func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        guard pendingPasskeyListParams != nil else { return nil }
        let sections = activePickerSections()
        guard section < sections.count else { return nil }
        switch sections[section] {
        case .passkeys:
            return "Passkeys"
        case .passwords:
            return candidates.isEmpty ? nil : "Passwords"
        }
    }

    public func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        let sections = activePickerSections()
        guard section < sections.count else { return 0 }
        switch sections[section] {
        case .passkeys:
            return passkeyCandidates.count
        case .passwords:
            return candidates.count
        }
    }

    public func tableView(
        _ tableView: UITableView,
        cellForRowAt indexPath: IndexPath
    ) -> UITableViewCell {
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        let sections = activePickerSections()
        guard indexPath.section < sections.count else { return cell }
        var content = cell.defaultContentConfiguration()
        switch sections[indexPath.section] {
        case .passkeys:
            let pk = passkeyCandidates[indexPath.row]
            content.text = "\(pk.title.isEmpty ? pk.rpId : pk.title)  [Passkey]"
            content.secondaryText = !pk.userName.isEmpty ? pk.userName : pk.username
            content.image = UIImage(systemName: "person.badge.key.fill")
        case .passwords:
            let candidate = candidates[indexPath.row]
            content.text = candidate.hasTotp ? "\(candidate.title)  [2FA]" : candidate.title
            content.secondaryText = candidate.username
        }
        cell.contentConfiguration = content
        return cell
    }

    public func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard let origin = activeOrigin else { return }
        let sections = activePickerSections()
        guard indexPath.section < sections.count else { return }
        switch sections[indexPath.section] {
        case .passkeys:
            guard indexPath.row < passkeyCandidates.count else { return }
            if #available(iOS 17.0, *),
               let params = pendingPasskeyListParams as? ASPasskeyCredentialRequestParameters {
                fulfillPasskeyCandidateFromList(passkeyCandidates[indexPath.row], params: params)
            }
        case .passwords:
            guard indexPath.row < candidates.count else { return }
            fulfillSingleCredential(origin: origin, itemId: candidates[indexPath.row].itemId)
        }
    }

    public func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
        reloadCandidates(searchText: searchText)
    }

    public func searchBarSearchButtonClicked(_ searchBar: UISearchBar) {
        searchBar.resignFirstResponder()
    }

    public func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        if textField === passwordField {
            submitPasswordUnlock()
        }
        return true
    }

    /// Handles iOS 17+ WebAuthn passkey registration ceremonies via `CoyoteMobileVault`, unlocking
    /// through the shared biometric/password UI before signing directly over `clientDataHash`.
    @available(iOS 17.0, *)
    public override func prepareInterface(
        forPasskeyRegistration registrationRequest: ASCredentialRequest
    ) {
        loadViewIfNeeded()
        didFinishExtensionRequest = false
        cancelButton.isEnabled = true
        vault?.lock()
        vault = nil
        pendingCredentialIdentity = nil
        pendingPasskeyAssertion = nil
        pendingPasskeyRegistration = nil
        pendingPasskeyListParams = nil
        pendingStepUpItemId = nil
        pendingStepUpOrigin = nil
        pendingStepUpPasskeyCandidate = nil
        passkeyCandidates = []
        needsIdentityStoreSyncOnUnlock = false
        cancelButton.isHidden = false
        configContainer.isHidden = true

        guard let passkeyReq = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity,
              let origin = canonicalizeAutofillOrigin(rawOrigin: "https://\(identity.relyingPartyIdentifier)"),
              passkeyReq.clientDataHash.count == 32 else {
            finishExtensionRequest { ctx in
                ctx.cancelRequest(
                    withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.failed.rawValue
                    )
                )
            }
            return
        }
        activeOrigin = origin
        originLabel.text = origin
        pendingPasskeyRegistration = passkeyReq
        beginPasskeyUnlock(prompt: "Save passkey for \(identity.relyingPartyIdentifier)")
    }

    /// Handles iOS 17+ interactive WebAuthn passkey assertion ceremonies via `CoyoteMobileVault`.
    @available(iOS 17.0, *)
    public override func prepareInterfaceToProvideCredential(
        for credentialRequest: ASCredentialRequest
    ) {
        loadViewIfNeeded()
        didFinishExtensionRequest = false
        cancelButton.isEnabled = true
        vault?.lock()
        vault = nil
        pendingCredentialIdentity = nil
        pendingPasskeyRegistration = nil
        pendingPasskeyAssertion = nil
        pendingPasskeyListParams = nil
        pendingStepUpItemId = nil
        pendingStepUpOrigin = nil
        pendingStepUpPasskeyCandidate = nil
        passkeyCandidates = []
        needsIdentityStoreSyncOnUnlock = false
        cancelButton.isHidden = false
        configContainer.isHidden = true

        guard let passkeyReq = credentialRequest as? ASPasskeyCredentialRequest,
              let identity = passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity,
              let origin = canonicalizeAutofillOrigin(rawOrigin: "https://\(identity.relyingPartyIdentifier)"),
              passkeyReq.clientDataHash.count == 32 else {
            finishExtensionRequest { ctx in
                ctx.cancelRequest(
                    withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.failed.rawValue
                    )
                )
            }
            return
        }
        activeOrigin = origin
        originLabel.text = origin
        pendingPasskeyAssertion = passkeyReq
        beginPasskeyUnlock(prompt: "Sign in to \(identity.relyingPartyIdentifier)")
    }

    /// Handles non-interactive iOS 17+ passkey requests by requesting interactive unlock when locked.
    @available(iOS 17.0, *)
    public override func provideCredentialWithoutUserInteraction(
        for credentialRequest: ASCredentialRequest
    ) {
        didFinishExtensionRequest = false
        // Fresh AutoFill extension processes hold zero unlocked RAM state; require interactive
        // biometric/password unlock via `prepareInterfaceToProvideCredential(for:)`.
        finishExtensionRequest { ctx in
            ctx.cancelRequest(
                withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userInteractionRequired.rawValue
                )
            )
        }
    }

    @available(iOS 17.0, *)
    private func beginPasskeyUnlock(prompt: String) {
        do {
            let stateDir = try KeychainSecureStore.resolveSharedStateDirectory()
            let handle = try CoyoteMobileVault(
                stateDir: stateDir.path,
                store: KeychainSecureStore.makeSharedStore()
            )
            let st = try handle.status()
            guard st.vaultExists else {
                presentPasswordFallback(
                    message: "Open Coyote Vault to create or pair your vault before using passkeys.",
                    allowInputs: false
                )
                return
            }
            self.vault = handle
            self.availableProfiles = (try? handle.listProfiles()) ?? []
            self.refreshProfileSelectorUI()
            self.harvestLocked = st.lockedByHarvestGuard
            self.biometricAvailable = st.biometricEnrolled && !st.lockedByHarvestGuard

            if st.lockedByHarvestGuard {
                ExpiringPasteboard.clearNow()
                presentPasswordFallback(
                    message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password to continue.",
                    allowInputs: true
                )
                return
            }
            if st.unlocked {
                if let reg = pendingPasskeyRegistration as? ASPasskeyCredentialRequest {
                    fulfillPasskeyRegistration(reg)
                } else if let getReq = pendingPasskeyAssertion as? ASPasskeyCredentialRequest {
                    fulfillPasskeyAssertion(getReq)
                }
                return
            }
            if self.biometricAvailable {
                attemptBiometricUnlock()
            } else {
                presentPasswordFallback(
                    message: prompt,
                    allowInputs: true
                )
            }
        } catch {
            cancelWithFailed()
        }
    }

    @available(iOS 17.0, *)
    private func fulfillPasskeyCandidateFromList(
        _ candidate: MobilePasskeyCandidate,
        params: ASPasskeyCredentialRequestParameters
    ) {
        guard let handle = vault, let origin = activeOrigin else {
            cancelWithFailed()
            return
        }
        let rpTrimmed = params.relyingPartyIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveRp = rpTrimmed.isEmpty ? candidate.rpId : rpTrimmed
        do {
            let assertion = try handle.assertPasskeyWithClientDataHash(
                itemId: candidate.itemId,
                requestOrigin: origin,
                rpId: effectiveRp,
                clientDataHash: params.clientDataHash
            )
            pendingPasskeyListParams = nil
            pendingStepUpPasskeyCandidate = nil
            handle.lock()
            self.vault = nil
            guard let credIdData = Self.decodeBase64UrlNoPad(assertion.credentialIdB64url),
                  let authData = Self.decodeBase64UrlNoPad(assertion.authenticatorDataB64url),
                  let sigData = Self.decodeBase64UrlNoPad(assertion.signatureB64url),
                  let userHandleData = Self.decodeBase64UrlNoPad(assertion.userHandleB64url) else {
                cancelWithFailed()
                return
            }
            let cred = ASPasskeyAssertionCredential(
                userHandle: userHandleData,
                relyingParty: effectiveRp,
                signature: sigData,
                clientDataHash: params.clientDataHash,
                authenticatorData: authData,
                credentialID: credIdData
            )
            finishExtensionRequest { ctx in
                ctx.completeAssertionRequest(using: cred)
            }
        } catch MobileVaultError.StepUpRequired {
            pendingStepUpItemId = candidate.itemId
            pendingStepUpOrigin = origin
            pendingStepUpPasskeyCandidate = candidate
            if biometricAvailable && !harvestLocked {
                attemptBiometricUnlock()
            } else {
                presentPasswordFallback(
                    message: "Step-Up verification is required to sign in with this protected passkey.",
                    allowInputs: true
                )
            }
        } catch MobileVaultError.HarvestLocked {
            ExpiringPasteboard.clearNow()
            pendingStepUpItemId = nil
            pendingStepUpOrigin = nil
            pendingStepUpPasskeyCandidate = nil
            handle.lock()
            harvestLocked = true
            biometricAvailable = false
            presentPasswordFallback(
                message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                allowInputs: true
            )
        } catch {
            pendingStepUpPasskeyCandidate = nil
            cancelWithFailed()
        }
    }

    @available(iOS 17.0, *)
    private func fulfillPasskeyRegistration(_ passkeyReq: ASPasskeyCredentialRequest) {
        guard let handle = vault,
              let identity = passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity,
              let origin = activeOrigin else {
            cancelWithFailed()
            return
        }
        let selectedAlgorithm: String
        if passkeyReq.supportedAlgorithms.isEmpty {
            selectedAlgorithm = "es256"
        } else {
            let rawAlgs = Set(passkeyReq.supportedAlgorithms.map(\.rawValue))
            if rawAlgs.contains(-7) {
                selectedAlgorithm = "es256"
            } else if rawAlgs.contains(-8) {
                selectedAlgorithm = "eddsa"
            } else {
                pendingPasskeyRegistration = nil
                cancelWithFailed()
                return
            }
        }
        var excludeCredentialIds: [String] = []
        if #available(iOS 18.0, *) {
            if let excluded = passkeyReq.excludedCredentials {
                excludeCredentialIds = excluded.map { Self.base64UrlNoPad($0.credentialID) }
            }
        }
        let userHandleB64 = Self.base64UrlNoPad(identity.userHandle)
        do {
            let created = try handle.createPasskeyWithClientDataHash(
                requestOrigin: origin,
                rpId: identity.relyingPartyIdentifier,
                rpName: identity.relyingPartyIdentifier,
                userHandleB64url: userHandleB64,
                userName: identity.userName,
                userDisplayName: identity.userName,
                clientDataHash: passkeyReq.clientDataHash,
                algorithm: selectedAlgorithm,
                excludeCredentialIds: excludeCredentialIds
            )
            pendingPasskeyRegistration = nil
            guard let credIdData = Self.decodeBase64UrlNoPad(created.credentialIdB64url),
                  let attObj = Self.decodeBase64UrlNoPad(created.attestationObjectB64url) else {
                handle.lock()
                self.vault = nil
                cancelWithFailed()
                return
            }
            let cred = ASPasskeyRegistrationCredential(
                relyingParty: identity.relyingPartyIdentifier,
                clientDataHash: passkeyReq.clientDataHash,
                credentialID: credIdData,
                attestationObject: attObj
            )
            handle.lock()
            self.vault = nil
            guard !didFinishExtensionRequest else { return }
            didFinishExtensionRequest = true
            cancelButton.isEnabled = false
            let completer = PasskeyRegistrationCompleter(
                context: self.extensionContext,
                credential: cred
            )
            KeychainSecureStore.saveSinglePasskeyCredentialIdentity(
                rpId: identity.relyingPartyIdentifier,
                userName: identity.userName,
                credentialId: credIdData,
                userHandle: identity.userHandle,
                recordIdentifier: created.itemId
            ) {
                Task { @MainActor in
                    completer.completeIfNeeded()
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(800)) {
                completer.completeIfNeeded()
            }
        } catch MobileVaultError.StepUpRequired {
            if let protectedId = try? handle.findPasskeyItemIdForUserHandle(
                requestOrigin: origin,
                rpId: identity.relyingPartyIdentifier,
                userHandleB64url: userHandleB64
            ) {
                pendingStepUpItemId = protectedId
                pendingStepUpOrigin = origin
                if biometricAvailable && !harvestLocked {
                    attemptBiometricUnlock()
                } else {
                    presentPasswordFallback(
                        message: "Step-Up verification is required to replace this protected passkey.",
                        allowInputs: true
                    )
                }
            } else {
                pendingPasskeyRegistration = nil
                cancelWithFailed()
            }
        } catch MobileVaultError.HarvestLocked {
            ExpiringPasteboard.clearNow()
            pendingStepUpItemId = nil
            pendingStepUpOrigin = nil
            handle.lock()
            harvestLocked = true
            biometricAvailable = false
            presentPasswordFallback(
                message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                allowInputs: true
            )
        } catch {
            pendingPasskeyRegistration = nil
            cancelWithFailed()
        }
    }

    @available(iOS 17.0, *)
    private func fulfillPasskeyAssertion(_ passkeyReq: ASPasskeyCredentialRequest) {
        guard let handle = vault,
              let identity = passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity,
              let recordId = identity.recordIdentifier,
              let origin = activeOrigin else {
            cancelWithFailed()
            return
        }
        do {
            let assertion = try handle.assertPasskeyWithClientDataHash(
                itemId: recordId,
                requestOrigin: origin,
                rpId: identity.relyingPartyIdentifier,
                clientDataHash: passkeyReq.clientDataHash
            )
            pendingPasskeyAssertion = nil
            handle.lock()
            self.vault = nil
            guard let credIdData = Self.decodeBase64UrlNoPad(assertion.credentialIdB64url),
                  let authData = Self.decodeBase64UrlNoPad(assertion.authenticatorDataB64url),
                  let sigData = Self.decodeBase64UrlNoPad(assertion.signatureB64url),
                  let userHandleData = Self.decodeBase64UrlNoPad(assertion.userHandleB64url) else {
                cancelWithFailed()
                return
            }
            let cred = ASPasskeyAssertionCredential(
                userHandle: userHandleData,
                relyingParty: identity.relyingPartyIdentifier,
                signature: sigData,
                clientDataHash: passkeyReq.clientDataHash,
                authenticatorData: authData,
                credentialID: credIdData
            )
            finishExtensionRequest { ctx in
                ctx.completeAssertionRequest(using: cred)
            }
        } catch MobileVaultError.StepUpRequired {
            pendingStepUpItemId = recordId
            pendingStepUpOrigin = origin
            if biometricAvailable && !harvestLocked {
                attemptBiometricUnlock()
            } else {
                presentPasswordFallback(
                    message: "Step-Up verification is required to sign in with this protected passkey.",
                    allowInputs: true
                )
            }
        } catch MobileVaultError.HarvestLocked {
            ExpiringPasteboard.clearNow()
            pendingStepUpItemId = nil
            pendingStepUpOrigin = nil
            handle.lock()
            harvestLocked = true
            biometricAvailable = false
            presentPasswordFallback(
                message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                allowInputs: true
            )
        } catch {
            pendingPasskeyAssertion = nil
            cancelWithFailed()
        }
    }

    private static func base64UrlNoPad(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func decodeBase64UrlNoPad(_ value: String) -> Data? {
        var b64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64 += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: b64)
    }
}

/// Main-actor-isolated single-fire helper completing `ASPasskeyRegistrationCredential` requests
/// cleanly under Swift 5.10/6 strict concurrency without capturing mutable `var` or non-`Sendable`
/// `NSExtensionContext` references inside `@Sendable` closures.
@available(iOS 17.0, *)
@MainActor
private final class PasskeyRegistrationCompleter {
    private var completed = false
    private let context: ASCredentialProviderExtensionContext
    private let credential: ASPasskeyRegistrationCredential

    init(
        context: ASCredentialProviderExtensionContext,
        credential: ASPasskeyRegistrationCredential
    ) {
        self.context = context
        self.credential = credential
    }

    func completeIfNeeded() {
        guard !completed else { return }
        completed = true
        context.completeRegistrationRequest(using: credential)
    }
}
