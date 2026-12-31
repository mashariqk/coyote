// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Security-scoped iCloud Drive / Files folder bookmark manager and `NSFileCoordinator`-backed
// `MobileBlindPoolTransport` for Coyote's uniform 512 KiB blind sync pool on iOS.
// Parses evicted `.<32-hex>.bin.icloud` placeholders in `listChannelObjects` without eager cloud
// downloads, hydrating lazily on demand strictly inside `readChannelObject`.

import Foundation

/// Thread-safe manager for the user's selected Data Folder security-scoped bookmark on iOS.
public final class ICloudFolderBookmarkStore: @unchecked Sendable {
    private static let bookmarkDefaultsKey = "coyote.ios.vaultDataFolderBookmark.v1"
    private let defaults: UserDefaults
    private let lock = NSLock()

    public init() {
        self.defaults = UserDefaults(suiteName: KeychainSecureStore.sharedAppGroupId) ?? .standard
    }

    public var hasSavedFolder: Bool {
        lock.lock()
        defer { lock.unlock() }
        return defaults.data(forKey: Self.bookmarkDefaultsKey) != nil
    }

    public func savedFolderDisplayName() -> String? {
        guard let bookmark: Data = {
            lock.lock()
            defer { lock.unlock() }
            return defaults.data(forKey: Self.bookmarkDefaultsKey)
        }() else {
            return nil
        }
        var isStale = false
        guard let url = try? URL(
            resolvingBookmarkData: bookmark,
            options: [],
            relativeTo: nil,
            bookmarkDataIsStale: &isStale
        ) else {
            return nil
        }
        return url.lastPathComponent
    }

    public func saveSecurityScopedFolder(_ url: URL) throws {
        guard url.startAccessingSecurityScopedResource() else {
            throw MobileVaultError.Storage(
                reason: "iOS denied security-scoped access to the selected folder."
            )
        }
        defer {
            url.stopAccessingSecurityScopedResource()
        }
        let bookmark = try url.bookmarkData(
            options: [],
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        )
        lock.lock()
        defaults.set(bookmark, forKey: Self.bookmarkDefaultsKey)
        lock.unlock()
    }

    public func clearSavedFolder() {
        lock.lock()
        defaults.removeObject(forKey: Self.bookmarkDefaultsKey)
        lock.unlock()
    }

    public func withScopedTransport<T>(_ body: (ICloudBlindPoolTransport) throws -> T) throws -> T {
        try withScopedFolderURL { resolvedURL in
            let transport = ICloudBlindPoolTransport(rootURL: resolvedURL)
            return try body(transport)
        }
    }

    public func withScopedDirectoryPath<T>(_ body: (String) throws -> T) throws -> T {
        try withScopedFolderURL { resolvedURL in
            try body(resolvedURL.path)
        }
    }

    private func withScopedFolderURL<T>(_ body: (URL) throws -> T) throws -> T {
        let savedBookmark: Data? = {
            lock.lock()
            defer { lock.unlock() }
            return defaults.data(forKey: Self.bookmarkDefaultsKey)
        }()
        guard let bookmark = savedBookmark else {
            throw MobileVaultError.InvalidInput(
                reason: "Select a Synced Data Folder in iCloud Drive or Files first."
            )
        }
        var isStale = false
        let resolvedURL = try URL(
            resolvingBookmarkData: bookmark,
            options: [],
            relativeTo: nil,
            bookmarkDataIsStale: &isStale
        )
        guard resolvedURL.startAccessingSecurityScopedResource() else {
            throw MobileVaultError.Storage(
                reason: "iOS denied security-scoped access to the saved Data Folder."
            )
        }
        defer {
            resolvedURL.stopAccessingSecurityScopedResource()
        }
        if isStale {
            let refreshed = try resolvedURL.bookmarkData(
                options: [],
                includingResourceValuesForKeys: nil,
                relativeTo: nil
            )
            lock.lock()
            defaults.set(refreshed, forKey: Self.bookmarkDefaultsKey)
            lock.unlock()
        }
        return try body(resolvedURL)
    }
}

/// `NSFileCoordinator`-synchronized `MobileBlindPoolTransport` hydrating evicted `.icloud`
/// placeholders lazily inside `readChannelObject` and writing `524,288`-byte `.bin` objects
/// atomically inside a security-scoped folder.
public final class ICloudBlindPoolTransport: MobileBlindPoolTransport, @unchecked Sendable {
    private static let syncObjectBytes = 524_288
    private static let maxHydrationPolls = 40
    private static let hydrationSleepSeconds: TimeInterval = 0.15

    private let rootURL: URL

    public init(rootURL: URL) {
        self.rootURL = rootURL
    }

    public func listChannels() throws -> [String] {
        try coordinateRead(at: rootURL) { coordinatedRoot in
            let fm = FileManager.default
            guard fm.fileExists(atPath: coordinatedRoot.path) else {
                return []
            }
            let items = try fm.contentsOfDirectory(
                at: coordinatedRoot,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            )
            var channels = Set<String>()
            for url in items {
                let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                if values?.isSymbolicLink == true || values?.isDirectory != true {
                    continue
                }
                let name = url.lastPathComponent.lowercased()
                if Self.isLowerHex(name, length: 64) {
                    channels.insert(name)
                }
            }
            return channels.sorted()
        }
    }

    /// Lists 32-hex object stems inside `<channelHex>` in one directory pass **without** triggering
    /// eager iCloud downloads on evicted `.<32-hex>.bin.icloud` placeholders so known/ignored/chaff
    /// objects stay unhydrated at `100k` scale.
    public func listChannelObjects(channelHex: String) throws -> [String] {
        try Self.validateHex(channelHex, length: 64)
        let channelURL = rootURL.appendingPathComponent(channelHex, isDirectory: true)
        return try coordinateRead(at: channelURL) { coordinatedDir in
            let fm = FileManager.default
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: coordinatedDir.path, isDirectory: &isDir), isDir.boolValue else {
                return []
            }
            let entries = try fm.contentsOfDirectory(
                at: coordinatedDir,
                includingPropertiesForKeys: [
                    .isRegularFileKey,
                    .isSymbolicLinkKey,
                    .fileSizeKey,
                    .isUbiquitousItemKey,
                    .ubiquitousItemDownloadingStatusKey,
                ],
                options: []
            )
            var objectIds = Set<String>()
            for entry in entries {
                let name = entry.lastPathComponent
                let lower = name.lowercased()
                if lower.hasPrefix(".tmp-") || lower.hasSuffix(".part") {
                    continue
                }
                let values = try? entry.resourceValues(forKeys: [
                    .isRegularFileKey,
                    .isSymbolicLinkKey,
                    .fileSizeKey,
                    .isUbiquitousItemKey,
                    .ubiquitousItemDownloadingStatusKey,
                ])
                if values?.isSymbolicLink == true {
                    continue
                }
                if let evictedStem = Self.parseEvictedICloudStem(lower) {
                    objectIds.insert(evictedStem)
                    continue
                }
                guard lower.hasSuffix(".bin") else {
                    continue
                }
                let stem = String(lower.dropLast(4))
                guard Self.isLowerHex(stem, length: 32) else {
                    continue
                }
                let isUnfetchedUbiquitous = values?.isUbiquitousItem == true
                    && values?.ubiquitousItemDownloadingStatus != .current
                if isUnfetchedUbiquitous {
                    objectIds.insert(stem)
                } else if values?.isRegularFile == true && values?.fileSize == Self.syncObjectBytes {
                    objectIds.insert(stem)
                }
            }
            return objectIds.sorted()
        }
    }

    public func readChannelObject(channelHex: String, objectIdHex: String) throws -> Data {
        try Self.validateHex(channelHex, length: 64)
        try Self.validateHex(objectIdHex, length: 32)
        let channelURL = rootURL.appendingPathComponent(channelHex, isDirectory: true)
        let targetURL = channelURL.appendingPathComponent("\(objectIdHex).bin", isDirectory: false)
        let evictedURL = channelURL.appendingPathComponent(".\(objectIdHex).bin.icloud", isDirectory: false)

        if FileManager.default.fileExists(atPath: evictedURL.path) {
            try hydrateUbiquitousFile(placeholderOrTarget: evictedURL, targetURL: targetURL)
        } else if FileManager.default.fileExists(atPath: targetURL.path) {
            let values = try? targetURL.resourceValues(forKeys: [
                .isUbiquitousItemKey,
                .ubiquitousItemDownloadingStatusKey,
            ])
            if values?.isUbiquitousItem == true,
               values?.ubiquitousItemDownloadingStatus != .current {
                try hydrateUbiquitousFile(placeholderOrTarget: targetURL, targetURL: targetURL)
            }
        }

        return try coordinateRead(at: targetURL) { coordinatedTarget in
            let values = try coordinatedTarget.resourceValues(forKeys: [
                .isRegularFileKey,
                .isSymbolicLinkKey,
                .fileSizeKey,
            ])
            guard values.isSymbolicLink != true,
                  values.isRegularFile == true,
                  values.fileSize == Self.syncObjectBytes else {
                throw MobileVaultError.AuthenticationFailed
            }
            let data = try Data(contentsOf: coordinatedTarget, options: [.uncached])
            guard data.count == Self.syncObjectBytes else {
                throw MobileVaultError.AuthenticationFailed
            }
            return data
        }
    }

    public func writeChannelObject(channelHex: String, objectIdHex: String, bytes: Data) throws {
        try Self.validateHex(channelHex, length: 64)
        try Self.validateHex(objectIdHex, length: 32)
        guard bytes.count == Self.syncObjectBytes else {
            throw MobileVaultError.InvalidInput(
                reason: "Blind-pool sync objects must be exactly 524,288 bytes."
            )
        }
        let channelURL = rootURL.appendingPathComponent(channelHex, isDirectory: true)
        try coordinateWrite(at: channelURL, options: .forMerging) { coordinatedDir in
            try FileManager.default.createDirectory(
                at: coordinatedDir,
                withIntermediateDirectories: true
            )
        }
        let destURL = channelURL.appendingPathComponent("\(objectIdHex).bin", isDirectory: false)
        try coordinateWrite(at: destURL, options: .forReplacing) { coordinatedDest in
            let fm = FileManager.default
            if let existingValues = try? coordinatedDest.resourceValues(forKeys: [.isSymbolicLinkKey]),
               existingValues.isSymbolicLink == true {
                throw MobileVaultError.InvalidInput(
                    reason: "Refusing to overwrite symlink in blind sync pool."
                )
            }
            let tempURL = coordinatedDest
                .deletingLastPathComponent()
                .appendingPathComponent(".tmp-\(UUID().uuidString.lowercased()).part")
            do {
                guard fm.createFile(
                    atPath: tempURL.path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                ) else {
                    throw MobileVaultError.Storage(reason: "Failed to stage temporary sync object.")
                }
                let handle = try FileHandle(forWritingTo: tempURL)
                try handle.write(contentsOf: bytes)
                try handle.synchronize()
                try handle.close()
                if fm.fileExists(atPath: coordinatedDest.path) {
                    _ = try fm.replaceItemAt(coordinatedDest, withItemAt: tempURL)
                } else {
                    try fm.moveItem(at: tempURL, to: coordinatedDest)
                }
            } catch let mobileErr as MobileVaultError {
                try? fm.removeItem(at: tempURL)
                throw mobileErr
            } catch {
                try? fm.removeItem(at: tempURL)
                throw MobileVaultError.Storage(reason: error.localizedDescription)
            }
        }
    }

    public func deleteChannelObject(channelHex: String, objectIdHex: String) throws {
        try Self.validateHex(channelHex, length: 64)
        try Self.validateHex(objectIdHex, length: 32)
        let channelURL = rootURL.appendingPathComponent(channelHex, isDirectory: true)
        let targetURL = channelURL.appendingPathComponent("\(objectIdHex).bin", isDirectory: false)
        let evictedURL = channelURL.appendingPathComponent(".\(objectIdHex).bin.icloud", isDirectory: false)
        let fm = FileManager.default
        if fm.fileExists(atPath: targetURL.path) {
            try coordinateWrite(at: targetURL, options: .forDeleting) { coordinatedTarget in
                if fm.fileExists(atPath: coordinatedTarget.path) {
                    try fm.removeItem(at: coordinatedTarget)
                }
            }
        } else if fm.fileExists(atPath: evictedURL.path) {
            try coordinateWrite(at: evictedURL, options: .forDeleting) { coordinatedEvicted in
                if fm.fileExists(atPath: coordinatedEvicted.path) {
                    try fm.removeItem(at: coordinatedEvicted)
                }
            }
        }
    }

    private func hydrateUbiquitousFile(placeholderOrTarget: URL, targetURL: URL) throws {
        do {
            try FileManager.default.startDownloadingUbiquitousItem(at: placeholderOrTarget)
        } catch {
            throw MobileVaultError.Network(
                reason: "Failed to trigger iCloud Drive download for \(targetURL.lastPathComponent): \(error.localizedDescription)"
            )
        }
        let fm = FileManager.default
        for _ in 0..<Self.maxHydrationPolls {
            if fm.fileExists(atPath: targetURL.path) {
                let values = try? targetURL.resourceValues(forKeys: [
                    .isRegularFileKey,
                    .fileSizeKey,
                    .isUbiquitousItemKey,
                    .ubiquitousItemDownloadingStatusKey,
                ])
                let downloaded = values?.isUbiquitousItem != true
                    || values?.ubiquitousItemDownloadingStatus == .current
                if downloaded,
                   values?.isRegularFile == true,
                   values?.fileSize == Self.syncObjectBytes {
                    return
                }
            }
            Thread.sleep(forTimeInterval: Self.hydrationSleepSeconds)
        }
        throw MobileVaultError.Network(
            reason: "iCloud Drive sync object \(targetURL.lastPathComponent) is still downloading or offline. Connect to the internet and retry."
        )
    }

    private func coordinateRead<T>(at url: URL, _ body: (URL) throws -> T) throws -> T {
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordError: NSError?
        var blockResult: Result<T, Error>?
        coordinator.coordinate(readingItemAt: url, options: [], error: &coordError) { newURL in
            blockResult = Result { try body(newURL) }
        }
        if let err = coordError {
            throw MobileVaultError.Storage(reason: err.localizedDescription)
        }
        guard let result = blockResult else {
            throw MobileVaultError.Storage(reason: "iOS NSFileCoordinator read did not execute.")
        }
        do {
            return try result.get()
        } catch let mobileErr as MobileVaultError {
            throw mobileErr
        } catch {
            throw MobileVaultError.Storage(reason: error.localizedDescription)
        }
    }

    private func coordinateWrite<T>(
        at url: URL,
        options: NSFileCoordinator.WritingOptions,
        _ body: (URL) throws -> T
    ) throws -> T {
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordError: NSError?
        var blockResult: Result<T, Error>?
        coordinator.coordinate(writingItemAt: url, options: options, error: &coordError) { newURL in
            blockResult = Result { try body(newURL) }
        }
        if let err = coordError {
            throw MobileVaultError.Storage(reason: err.localizedDescription)
        }
        guard let result = blockResult else {
            throw MobileVaultError.Storage(reason: "iOS NSFileCoordinator write did not execute.")
        }
        do {
            return try result.get()
        } catch let mobileErr as MobileVaultError {
            throw mobileErr
        } catch {
            throw MobileVaultError.Storage(reason: error.localizedDescription)
        }
    }

    private static func parseEvictedICloudStem(_ lowerName: String) -> String? {
        guard lowerName.hasPrefix("."), lowerName.hasSuffix(".bin.icloud") else {
            return nil
        }
        let start = lowerName.index(after: lowerName.startIndex)
        let end = lowerName.index(lowerName.endIndex, offsetBy: -".bin.icloud".count)
        guard start < end else { return nil }
        let stem = String(lowerName[start..<end])
        return isLowerHex(stem, length: 32) ? stem : nil
    }

    private static func validateHex(_ value: String, length: Int) throws {
        guard isLowerHex(value, length: length) else {
            throw MobileVaultError.InvalidInput(reason: "Invalid hexadecimal blind-pool identifier.")
        }
    }

    private static func isLowerHex(_ value: String, length: Int) -> Bool {
        guard value.utf8.count == length else { return false }
        for b in value.utf8 {
            let isDigit = b >= 0x30 && b <= 0x39
            let isLowerHexAlpha = b >= 0x61 && b <= 0x66
            if !isDigit && !isLowerHexAlpha {
                return false
            }
        }
        return true
    }
}
