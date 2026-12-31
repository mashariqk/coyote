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
    private var candidates: [MobileAutofillCandidate] = []
    private var biometricAvailable: Bool = false
    private var harvestLocked: Bool = false

    private let headerBar = UIView()
    private let titleLabel = UILabel()
    private let originLabel = UILabel()
    private let cancelButton = UIButton(type: .system)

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

    /// Presents the iOS Settings -> Passwords -> AutoFill configuration confirmation screen.
    public override func prepareInterfaceForExtensionConfiguration() {
        loadViewIfNeeded()
        vault?.lock()
        vault = nil
        activeOrigin = nil
        pendingCredentialIdentity = nil
        originLabel.text = "Credential Provider Enabled"
        cancelButton.isHidden = true
        pickerContainer.isHidden = true
        unlockContainer.isHidden = true
        configContainer.isHidden = false
    }

    public override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        loadViewIfNeeded()
        vault?.lock()
        vault = nil
        activeOrigin = nil
        pendingCredentialIdentity = nil
        candidates = []
        searchBar.text = ""
        cancelButton.isHidden = false
        configContainer.isHidden = true

        guard let origin = Self.canonicalOrigin(from: serviceIdentifiers) else {
            extensionContext.cancelRequest(
                withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.credentialIdentityNotFound.rawValue
                )
            )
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
        vault?.lock()
        vault = nil
        pendingCredentialIdentity = nil
        cancelButton.isHidden = false
        configContainer.isHidden = true

        guard let itemId = credentialIdentity.recordIdentifier,
              let origin = Self.canonicalOrigin(from: [credentialIdentity.serviceIdentifier]) else {
            extensionContext.cancelRequest(
                withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.credentialIdentityNotFound.rawValue
                )
            )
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
        do {
            _ = try handle.unlockWithBiometricFast(prompt: "Unlock Coyote AutoFill")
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

        do {
            _ = try handle.unlockWithPassword(masterPassword: submitted)
            harvestLocked = false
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

    private func showUnlockedPickerAndReload(query: String?) {
        unlockContainer.isHidden = true
        configContainer.isHidden = true
        pickerContainer.isHidden = false
        reloadCandidates(searchText: query)
    }

    private func reloadCandidates(searchText: String?) {
        guard let handle = vault, let origin = activeOrigin else { return }
        let trimmed = searchText?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedQuery = (trimmed?.isEmpty == false) ? trimmed : nil
        do {
            candidates = try handle.autofillCandidatesForOrigin(
                requestOrigin: origin,
                searchQuery: normalizedQuery
            )
            tableView.reloadData()
            if candidates.isEmpty {
                emptyStateLabel.text = normalizedQuery == nil
                    ? "No matching logins stored for \(origin)."
                    : "No logins matching \"\(normalizedQuery ?? "")\" for \(origin)."
                emptyStateLabel.isHidden = false
            } else {
                emptyStateLabel.isHidden = true
            }
        } catch MobileVaultError.HarvestLocked {
            ExpiringPasteboard.clearNow()
            harvestLocked = true
            biometricAvailable = false
            presentPasswordFallback(
                message: "Rapid secret reads tripped Velocity Guard. Enter your Master Password.",
                allowInputs: true
            )
        } catch {
            candidates = []
            tableView.reloadData()
            emptyStateLabel.text = Self.describeError(error)
            emptyStateLabel.isHidden = false
        }
    }

    private func presentPasswordFallback(message: String, allowInputs: Bool) {
        pickerContainer.isHidden = true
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
            extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
        } catch MobileVaultError.HarvestLocked {
            ExpiringPasteboard.clearNow()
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
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.userCanceled.rawValue
            )
        )
    }

    @objc private func configurationDoneTapped() {
        vault?.lock()
        vault = nil
        extensionContext.completeExtensionConfigurationRequest()
    }

    private func cancelWithFailed() {
        vault?.lock()
        vault = nil
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.failed.rawValue
            )
        )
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

        cancelButton.translatesAutoresizingMaskIntoConstraints = false
        cancelButton.setTitle("Cancel", for: .normal)
        cancelButton.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)

        headerBar.addSubview(titleLabel)
        headerBar.addSubview(originLabel)
        headerBar.addSubview(cancelButton)

        NSLayoutConstraint.activate([
            headerBar.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            headerBar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            headerBar.trailingAnchor.constraint(equalTo: view.trailingAnchor),

            titleLabel.topAnchor.constraint(equalTo: headerBar.topAnchor, constant: 10),
            titleLabel.leadingAnchor.constraint(equalTo: headerBar.leadingAnchor, constant: 16),
            titleLabel.trailingAnchor.constraint(lessThanOrEqualTo: cancelButton.leadingAnchor, constant: -8),

            originLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 2),
            originLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            originLabel.trailingAnchor.constraint(lessThanOrEqualTo: cancelButton.leadingAnchor, constant: -8),
            originLabel.bottomAnchor.constraint(equalTo: headerBar.bottomAnchor, constant: -8),

            cancelButton.centerYAnchor.constraint(equalTo: headerBar.centerYAnchor),
            cancelButton.trailingAnchor.constraint(equalTo: headerBar.trailingAnchor, constant: -16),
        ])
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
                guard let parsed = canonicalizeWebUrlIdentifier(item.identifier) else {
                    return nil
                }
                if let existing = resolvedOrigin, existing != parsed {
                    return nil
                }
                resolvedOrigin = parsed
            }
            return resolvedOrigin
        }

        var resolvedDomainOrigin: String?
        for item in identifiers {
            guard item.type == .domain else {
                return nil
            }
            guard let sanitized = sanitizeBareDomain(item.identifier) else {
                return nil
            }
            let candidate = "https://\(sanitized)"
            if let existing = resolvedDomainOrigin, existing != candidate {
                return nil
            }
            resolvedDomainOrigin = candidate
        }
        return resolvedDomainOrigin
    }

    private static func canonicalizeWebUrlIdentifier(_ raw: String) -> String? {
        if raw.isEmpty || raw.utf8.count > 2048 {
            return nil
        }
        for scalar in raw.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar)
                || CharacterSet.controlCharacters.contains(scalar) {
                return nil
            }
        }
        guard let components = URLComponents(string: raw),
              components.user == nil,
              components.password == nil,
              let rawScheme = components.scheme?.lowercased(),
              let rawHost = components.host?.lowercased(),
              !rawHost.isEmpty else {
            return nil
        }
        if raw.contains("@") {
            return nil
        }

        let isBracketedLoopbackV6 = rawHost == "::1" || rawHost == "[::1]"
        let normalizedHost = isBracketedLoopbackV6 ? "[::1]" : rawHost

        switch rawScheme {
        case "https":
            if !isBracketedLoopbackV6 && sanitizeBareDomain(normalizedHost) == nil {
                return nil
            }
        case "http":
            let isLoopback = normalizedHost == "localhost"
                || normalizedHost == "127.0.0.1"
                || normalizedHost == "[::1]"
            if !isLoopback {
                return nil
            }
        default:
            return nil
        }

        if let port = components.port {
            guard (1...65535).contains(port) else {
                return nil
            }
            let isDefaultPort = (rawScheme == "https" && port == 443)
                || (rawScheme == "http" && port == 80)
            if !isDefaultPort {
                return "\(rawScheme)://\(normalizedHost):\(port)"
            }
        }
        return "\(rawScheme)://\(normalizedHost)"
    }

    private static func sanitizeBareDomain(_ raw: String) -> String? {
        if raw.isEmpty || raw.utf8.count > 253 {
            return nil
        }
        let forbiddenCharacters = CharacterSet(charactersIn: "/@?#:;\\%")
        for scalar in raw.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar)
                || CharacterSet.controlCharacters.contains(scalar)
                || forbiddenCharacters.contains(scalar) {
                return nil
            }
            let v = scalar.value
            let isValidAsciiDomainChar = (v >= 0x30 && v <= 0x39)
                || (v >= 0x41 && v <= 0x5A)
                || (v >= 0x61 && v <= 0x7A)
                || v == 0x2D
                || v == 0x2E
            if !isValidAsciiDomainChar {
                return nil
            }
        }
        let lower = raw.lowercased()
        if lower.hasPrefix(".") || lower.hasSuffix(".") || lower.contains("..") {
            return nil
        }
        return lower
    }
}

extension CredentialProviderViewController: UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate, UITextFieldDelegate {
    public func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        candidates.count
    }

    public func tableView(
        _ tableView: UITableView,
        cellForRowAt indexPath: IndexPath
    ) -> UITableViewCell {
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        let candidate = candidates[indexPath.row]
        var content = cell.defaultContentConfiguration()
        content.text = candidate.hasTotp ? "\(candidate.title)  [2FA]" : candidate.title
        content.secondaryText = candidate.username
        cell.contentConfiguration = content
        return cell
    }

    public func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard let origin = activeOrigin, indexPath.row < candidates.count else { return }
        fulfillSingleCredential(origin: origin, itemId: candidates[indexPath.row].itemId)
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
}
