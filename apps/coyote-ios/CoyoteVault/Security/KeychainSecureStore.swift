// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Hardware-backed iOS Keychain implementation of `MobileSecureStore` shared by `CoyoteVault` and
// `CoyoteAutoFill`. Holds zero record cipher logic; seals Device Keys, Velocity Guard window keys,
// Distress peppers, and Secure-Enclave-gated (`biometryCurrentSet`) biometric split-secret halves
// this-device-only.

import Foundation
import LocalAuthentication
import Security

/// iOS Keychain bridge implementing the Rust `UniFFI` `MobileSecureStore` callback protocol.
public final class KeychainSecureStore: MobileSecureStore, @unchecked Sendable {
    public static let sharedAppGroupId = "group.com.coyote.vault"
    public static let sharedKeychainGroupSuffix = "security.coyote.vault.shared"

    private let accessGroup: String?

    public init(accessGroup: String? = nil) {
        self.accessGroup = accessGroup
    }

    /// Constructs a `KeychainSecureStore` bound to `<TeamIdentifierPrefix>security.coyote.vault.shared`
    /// whenever the running signed binary carries the shared keychain-access-group entitlement,
    /// falling back cleanly to `accessGroup = nil` in unsigned simulator test runs.
    public static func makeSharedStore() -> KeychainSecureStore {
        KeychainSecureStore(accessGroup: resolveAvailableSharedAccessGroup())
    }

    /// Queries `LAContext` to return the hardware biometry display name (`Face ID`, `Touch ID`,
    /// or `Optic ID`) and matching SF Symbol name for this iOS device.
    public static func currentBiometryPresentation() -> (label: String, systemImage: String) {
        let context = LAContext()
        var authError: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
        switch context.biometryType {
        case .faceID:
            return ("Face ID", "faceid")
        case .touchID:
            return ("Touch ID", "touchid")
        case .opticID:
            return ("Optic ID", "opticid")
        case .none:
            return ("Biometrics", "person.badge.key.fill")
        @unknown default:
            return ("Biometrics", "person.badge.key.fill")
        }
    }

    /// Probes the app's default Keychain attributes to discover `<AppIdentifierPrefix>` and
    /// verifies whether `<AppIdentifierPrefix>security.coyote.vault.shared` is entitled.
    private static func resolveAvailableSharedAccessGroup() -> String? {
        let probeService = "coyote.mobile.group-probe.v1"
        let probeAccount = "prefix-probe"
        let cleanup: ([String: Any]) -> Void = { query in
            _ = SecItemDelete(query as CFDictionary)
        }
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: probeService,
            kSecAttrAccount as String: probeAccount,
        ]
        cleanup(baseQuery)

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = Data([0x01])
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        addQuery[kSecReturnAttributes as String] = true

        var addedRef: CFTypeRef?
        let status = SecItemAdd(addQuery as CFDictionary, &addedRef)
        cleanup(baseQuery)
        guard status == errSecSuccess,
              let attrs = addedRef as? [String: Any],
              let currentGroup = attrs[kSecAttrAccessGroup as String] as? String else {
            return nil
        }

        let components = currentGroup.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        guard let teamPrefix = components.first, !teamPrefix.isEmpty else {
            return nil
        }
        let candidateGroup = "\(teamPrefix).\(sharedKeychainGroupSuffix)"

        let verifyQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: probeService,
            kSecAttrAccount as String: "shared-verify",
            kSecAttrAccessGroup as String: candidateGroup,
        ]
        var verifyAdd = verifyQuery
        verifyAdd[kSecValueData as String] = Data([0x01])
        verifyAdd[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let sharedStatus = SecItemAdd(verifyAdd as CFDictionary, nil)
        if sharedStatus == errSecSuccess || sharedStatus == errSecDuplicateItem {
            cleanup(verifyQuery)
            return candidateGroup
        }
        return nil
    }

    /// Resolves the shared App Group directory URL (falling back to `.applicationSupportDirectory`
    /// in unsigned simulator runs where App Group provisioning is absent), enforcing
    /// `FileProtectionType.complete` and `isExcludedFromBackup = true` on `CoyoteState`.
    public static func resolveSharedStateDirectory() throws -> URL {
        let baseURL: URL
        if let groupURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: sharedAppGroupId
        ) {
            baseURL = groupURL
        } else if let fallback = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first {
            baseURL = fallback
        } else {
            throw MobileVaultError.Storage(reason: "Unable to locate iOS container directory.")
        }

        var dir = baseURL.appendingPathComponent("CoyoteState", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: dir.path
        )
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try dir.setResourceValues(resourceValues)
        return dir
    }

    public func storeSecret(
        service: String,
        account: String,
        secretValue: String,
        requireBiometric: Bool
    ) throws {
        try deleteSecret(service: service, account: account)
        guard let secretData = secretValue.data(using: .utf8) else {
            throw MobileVaultError.InvalidInput(reason: "UTF-8 encoding failed for Keychain item.")
        }

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: secretData,
        ]
        if let group = accessGroup {
            query[kSecAttrAccessGroup as String] = group
        }

        if requireBiometric {
            var cfError: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.biometryCurrentSet],
                &cfError
            ) else {
                let reason = cfError?.takeRetainedValue().localizedDescription
                    ?? "Biometric access control unavailable."
                throw MobileVaultError.Storage(reason: reason)
            }
            let context = LAContext()
            context.interactionNotAllowed = false
            query[kSecAttrAccessControl as String] = accessControl
            query[kSecUseAuthenticationContext as String] = context
        } else {
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw MobileVaultError.Storage(reason: "iOS Keychain SecItemAdd failed (\(status)).")
        }
    }

    public func loadSecret(
        service: String,
        account: String,
        prompt: String
    ) throws -> String? {
        let context = LAContext()
        if !prompt.isEmpty {
            context.localizedReason = prompt
        }

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context,
        ]
        if let group = accessGroup {
            query[kSecAttrAccessGroup as String] = group
        }

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data,
                  let decoded = String(data: data, encoding: .utf8) else {
                throw MobileVaultError.AuthenticationFailed
            }
            return decoded
        case errSecItemNotFound:
            return nil
        case errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed:
            throw MobileVaultError.AuthenticationFailed
        default:
            throw MobileVaultError.Storage(reason: "iOS Keychain read failed (\(status)).")
        }
    }

    public func deleteSecret(service: String, account: String) throws {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group = accessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw MobileVaultError.Storage(reason: "iOS Keychain delete failed (\(status)).")
        }
    }
}
