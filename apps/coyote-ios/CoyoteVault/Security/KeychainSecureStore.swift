// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Hardware-backed iOS Keychain implementation of `MobileSecureStore` shared by `CoyoteVault` and
// `CoyoteAutoFill`. Holds zero record cipher logic; seals Device Keys, Distress peppers, and
// Secure-Enclave-gated (`biometryCurrentSet`) biometric split-secret halves this-device-only.

import Foundation
import LocalAuthentication
import Security

/// iOS Keychain bridge implementing the Rust `UniFFI` `MobileSecureStore` callback protocol.
public final class KeychainSecureStore: MobileSecureStore, @unchecked Sendable {
    public static let sharedAppGroupId = "group.com.coyote.vault"

    private let accessGroup: String?

    public init(accessGroup: String? = nil) {
        self.accessGroup = accessGroup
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
