// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// iOS AutoFill Credential Provider Extension (`ASCredentialProviderViewController`) unlocking
// `CoyoteMobileVault` in `< 20 MB` RAM via the split-secret biometric slot, ranking domains in
// `0` item decrypts, and releasing a single credential strictly after Rust origin verification.

import AuthenticationServices
import UIKit

public final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var vault: CoyoteMobileVault?
    private var activeOrigin: String?
    private var candidates: [MobileAutofillCandidate] = []
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)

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
        view.backgroundColor = .systemBackground
        tableView.translatesAutoresizingMaskIntoConstraints = false
        tableView.dataSource = self
        tableView.delegate = self
        view.addSubview(tableView)
        NSLayoutConstraint.activate([
            tableView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
    }

    public override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        self.vault?.lock()
        self.vault = nil
        self.activeOrigin = nil
        self.candidates = []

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

        do {
            let stateDir = try KeychainSecureStore.resolveSharedStateDirectory()
            let handle = try CoyoteMobileVault(stateDir: stateDir.path, store: KeychainSecureStore())
            _ = try handle.unlockWithBiometricFast(prompt: "Unlock Coyote AutoFill")
            self.vault = handle
            self.candidates = try handle.autofillCandidatesForOrigin(
                requestOrigin: origin,
                searchQuery: nil
            )
            tableView.reloadData()
        } catch {
            self.vault?.lock()
            self.vault = nil
            self.candidates = []
            extensionContext.cancelRequest(
                withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userCanceled.rawValue
                )
            )
        }
    }

    public override func prepareInterfaceToProvideCredential(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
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
        fulfillSingleCredential(origin: origin, itemId: itemId)
    }

    private func fulfillSingleCredential(origin: String, itemId: String) {
        defer {
            vault?.lock()
            vault = nil
        }
        do {
            let handle: CoyoteMobileVault
            if let existing = vault {
                handle = existing
            } else {
                let stateDir = try KeychainSecureStore.resolveSharedStateDirectory()
                let fresh = try CoyoteMobileVault(
                    stateDir: stateDir.path,
                    store: KeychainSecureStore()
                )
                _ = try fresh.unlockWithBiometricFast(prompt: "Fill with Coyote")
                handle = fresh
            }
            let filled = try handle.autofillFillCredential(requestOrigin: origin, itemId: itemId)
            let credential = ASPasswordCredential(user: filled.username, password: filled.password)
            extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
        } catch {
            extensionContext.cancelRequest(
                withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.failed.rawValue
                )
            )
        }
    }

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

extension CredentialProviderViewController: UITableViewDataSource, UITableViewDelegate {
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
        content.text = candidate.title
        content.secondaryText = candidate.username
        cell.contentConfiguration = content
        return cell
    }

    public func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard let origin = activeOrigin, indexPath.row < candidates.count else { return }
        fulfillSingleCredential(origin: origin, itemId: candidates[indexPath.row].itemId)
    }
}
