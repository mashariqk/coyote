// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Hardware-backed iOS Keychain implementation of `MobileSecureStore` shared by `CoyoteVault` and
// `CoyoteAutoFill`. Holds zero record cipher logic; seals Device Keys, Velocity Guard window keys,
// Distress peppers, and Secure-Enclave-gated (`biometryCurrentSet`) biometric split-secret halves
// this-device-only.

import AuthenticationServices
import Foundation
import LocalAuthentication
import Security

/// iOS Keychain bridge implementing the Rust `UniFFI` `MobileSecureStore` callback protocol.
public final class KeychainSecureStore: MobileSecureStore, @unchecked Sendable {
    public static let sharedAppGroupId = "group.com.coyotevault.shared"
    public static let sharedKeychainGroupSuffix = "com.coyotevault.shared"
    private static let activeProfileLock = NSLock()
    private static var activeProfileId: String?
    private static var storeGeneration: UInt64 = 0

    private let accessGroup: String?

    public init(accessGroup: String? = nil) {
        self.accessGroup = accessGroup
    }

    /// Records the active profile UUID so deleting an inactive sibling profile's Device Key does
    /// not wipe the active profile's `ASCredentialIdentityStore` entries, while Emergency Distress
    /// PIN deletion of the active profile's Device Key still wipes immediately in both app and
    /// AutoFill extension processes. Bumps `storeGeneration` on profile switch so in-flight
    /// background store syncs from a previous profile cannot resurrect stale QuickType entries.
    public static func setActiveProfileId(_ profileId: String?) {
        activeProfileLock.lock()
        if activeProfileId != profileId {
            activeProfileId = profileId
            storeGeneration &+= 1
        }
        activeProfileLock.unlock()
    }

    private static func currentStoreGeneration() -> UInt64 {
        activeProfileLock.lock()
        let gen = storeGeneration
        activeProfileLock.unlock()
        return gen
    }

    private static func shouldWipeStoreOnSlotKeyDelete(account: String) -> Bool {
        activeProfileLock.lock()
        let current = activeProfileId
        activeProfileLock.unlock()
        guard let active = current, !active.isEmpty else {
            return true
        }
        if account.hasPrefix("device_key:") {
            return account == "device_key:\(active)"
        }
        return true
    }

    /// Constructs a `KeychainSecureStore` bound to `<TeamIdentifierPrefix>com.coyotevault.shared`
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
    /// verifies whether `<AppIdentifierPrefix>com.coyotevault.shared` is entitled.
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
        try deleteSecretDirect(service: service, account: account)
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

    private func deleteSecretDirect(service: String, account: String) throws {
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

    public func deleteSecret(service: String, account: String) throws {
        try deleteSecretDirect(service: service, account: account)
        if service == "coyote.mobile.slot-key.v1"
            && Self.shouldWipeStoreOnSlotKeyDelete(account: account) {
            // Wipe OS inline passkey identities whenever the active profile's slot Device Key is
            // destroyed (including Emergency Distress PIN execution in either the main app or AutoFill).
            Self.wipeAllCredentialIdentitiesFromStore()
        }
    }

    /// Synchronizes all active passkey identities from an unlocked `CoyoteMobileVault` into
    /// Apple's `ASCredentialIdentityStore` via a single non-reentrant FIFO worker queue,
    /// snapshotting `storeGeneration` atomically under `activeProfileLock` so profile switches,
    /// deletions, or Distress wipes can never be overwritten or reordered by an in-flight sync.
    @available(iOS 17.0, macOS 14.0, *)
    public static func syncPasskeyCredentialIdentityStore(
        from vault: CoyoteMobileVault,
        completion: (@Sendable () -> Void)? = nil
    ) {
        activeProfileLock.lock()
        let expectedGen = storeGeneration
        CredentialIdentityStoreQueue.shared.enqueue(
            .syncAll(
                expectedGeneration: expectedGen,
                vault: vault,
                currentGeneration: { currentStoreGeneration() },
                completion: completion
            )
        )
        activeProfileLock.unlock()
    }

    /// Incrementally saves a single newly registered passkey identity into Apple's
    /// `ASCredentialIdentityStore` in `O(1)` (`0` vault decrypts) via the non-reentrant FIFO queue.
    @available(iOS 17.0, macOS 14.0, *)
    public static func saveSinglePasskeyCredentialIdentity(
        rpId: String,
        userName: String,
        credentialId: Data,
        userHandle: Data,
        recordIdentifier: String,
        completion: (@Sendable () -> Void)? = nil
    ) {
        guard !credentialId.isEmpty, !userHandle.isEmpty else {
            completion?()
            return
        }
        activeProfileLock.lock()
        let expectedGen = storeGeneration
        CredentialIdentityStoreQueue.shared.enqueue(
            .saveSingle(
                expectedGeneration: expectedGen,
                rpId: rpId,
                userName: userName,
                credentialId: credentialId,
                userHandle: userHandle,
                recordIdentifier: recordIdentifier,
                currentGeneration: { currentStoreGeneration() },
                completion: completion
            )
        )
        activeProfileLock.unlock()
    }

    /// Removes all Coyote Vault identities from Apple's `ASCredentialIdentityStore`, atomically
    /// bumping `storeGeneration` and enqueuing `.wipeAll` onto the FIFO queue under
    /// `activeProfileLock` so every prior in-flight sync finishes strictly before `.wipeAll` and
    /// every subsequent profile's sync runs strictly after `.wipeAll`.
    public static func wipeAllCredentialIdentitiesFromStore() {
        activeProfileLock.lock()
        storeGeneration &+= 1
        CredentialIdentityStoreQueue.shared.enqueue(.wipeAll)
        activeProfileLock.unlock()
    }

    fileprivate static func decodeBase64UrlNoPad(_ value: String) -> Data? {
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

/// Non-reentrant FIFO queue draining every `ASCredentialIdentityStore` mutation (`syncAll`,
/// `saveSingle`, `wipeAll`) strictly in synchronous submission order, awaiting each XPC call to
/// completion before dequeuing the next so profile switches and Distress wipes cannot race.
private final class CredentialIdentityStoreQueue: @unchecked Sendable {
    enum Operation: @unchecked Sendable {
        case syncAll(
            expectedGeneration: UInt64,
            vault: CoyoteMobileVault,
            currentGeneration: @Sendable () -> UInt64,
            completion: (@Sendable () -> Void)?
        )
        case saveSingle(
            expectedGeneration: UInt64,
            rpId: String,
            userName: String,
            credentialId: Data,
            userHandle: Data,
            recordIdentifier: String,
            currentGeneration: @Sendable () -> UInt64,
            completion: (@Sendable () -> Void)?
        )
        case wipeAll
    }

    static let shared = CredentialIdentityStoreQueue()

    private let continuation: AsyncStream<Operation>.Continuation

    private init() {
        var captured: AsyncStream<Operation>.Continuation!
        let stream = AsyncStream<Operation> { cont in
            captured = cont
        }
        self.continuation = captured
        Task.detached(priority: .userInitiated) {
            for await op in stream {
                await Self.execute(op)
            }
        }
    }

    func enqueue(_ operation: Operation) {
        _ = continuation.yield(operation)
    }

    private static func execute(_ operation: Operation) async {
        switch operation {
        case .wipeAll:
            try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
        case let .syncAll(expectedGen, vault, currentGen, completion):
            defer { completion?() }
            if #available(iOS 17.0, macOS 14.0, *) {
                guard currentGen() == expectedGen else { return }
                guard let candidates = try? vault.listPasskeyIdentities() else { return }
                guard currentGen() == expectedGen else { return }
                let identities: [ASCredentialIdentity] = candidates.compactMap { item in
                    guard let credId = KeychainSecureStore.decodeBase64UrlNoPad(item.credentialIdB64url),
                          !credId.isEmpty,
                          let userHandle = KeychainSecureStore.decodeBase64UrlNoPad(item.userHandleB64url),
                          !userHandle.isEmpty else {
                        return nil
                    }
                    let displayUser = !item.userName.isEmpty
                        ? item.userName
                        : (!item.username.isEmpty ? item.username : item.title)
                    return ASPasskeyCredentialIdentity(
                        relyingPartyIdentifier: item.rpId,
                        userName: displayUser,
                        credentialID: credId,
                        userHandle: userHandle,
                        recordIdentifier: item.itemId
                    )
                }
                let store = ASCredentialIdentityStore.shared
                let state = await store.state()
                guard state.isEnabled, currentGen() == expectedGen else { return }
                if identities.isEmpty {
                    try? await store.removeAllCredentialIdentities()
                } else {
                    try? await store.replaceCredentialIdentities(identities)
                }
            }
        case let .saveSingle(
            expectedGen,
            rpId,
            userName,
            credentialId,
            userHandle,
            recordIdentifier,
            currentGen,
            completion
        ):
            defer { completion?() }
            if #available(iOS 17.0, macOS 14.0, *) {
                guard currentGen() == expectedGen else { return }
                let identity = ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: rpId,
                    userName: userName.isEmpty ? rpId : userName,
                    credentialID: credentialId,
                    userHandle: userHandle,
                    recordIdentifier: recordIdentifier
                )
                let store = ASCredentialIdentityStore.shared
                let state = await store.state()
                guard state.isEnabled, currentGen() == expectedGen else { return }
                try? await store.saveCredentialIdentities([identity])
            }
        }
    }
}
