// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Android Storage Access Framework (`DocumentsContract` + `ContentResolver`) implementation of
// `MobileBlindPoolTransport` reading and atomically writing uniform `524,288`-byte
// `<channel>/<id>.bin` blind-pool objects across Google Drive, Nextcloud, Syncthing, or USB trees
// using single-pass child projections (`O(M)` per channel, zero `O(M^2)` `DocumentFile.findFile` scans).

package com.coyotevault.android.sync

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import uniffi.coyote_mobile.MobileBlindPoolTransport
import uniffi.coyote_mobile.MobileVaultException
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

class SafBlindPoolTransport(
    private val context: Context,
    private val rootTreeUri: Uri,
) : MobileBlindPoolTransport {

    private data class SafChildEntry(
        val documentId: String,
        val uri: Uri,
        val displayName: String,
        val mimeType: String,
        val sizeBytes: Long,
        val lastModified: Long = 0L,
        val flags: Int = 0,
        val shadowUris: List<Uri> = emptyList(),
    ) {
        val isDirectory: Boolean
            get() = mimeType == DocumentsContract.Document.MIME_TYPE_DIR
    }

    private val channelDirsCache = ConcurrentHashMap<String, SafChildEntry>()
    private val channelObjectsCache =
        ConcurrentHashMap<String, ConcurrentHashMap<String, SafChildEntry>>()

    override fun listChannels(): List<String> {
        val rootChildren = refreshRootChannelsMap()
        return rootChildren.keys
            .filter { isLowerHex(it, 64) }
            .sorted()
    }

    override fun listChannelObjects(channelHex: String): List<String> {
        validateHex(channelHex, 64)
        val channelMap = refreshChannelObjectsMap(channelHex) ?: return emptyList()
        return channelMap.values
            .asSequence()
            .mapNotNull { entry ->
                val name = entry.displayName.lowercase()
                if (entry.isDirectory || name.startsWith(".tmp-") || name.endsWith(".part")) {
                    return@mapNotNull null
                }
                if (entry.sizeBytes != SYNC_OBJECT_BYTES || !name.endsWith(".bin")) {
                    return@mapNotNull null
                }
                name.removeSuffix(".bin").takeIf { isLowerHex(it, 32) }
            }
            .distinct()
            .sorted()
            .toList()
    }

    override fun readChannelObject(channelHex: String, objectIdHex: String): ByteArray {
        validateHex(channelHex, 64)
        validateHex(objectIdHex, 32)
        val fileName = "$objectIdHex.bin"
        val target = getOrLoadChannelMap(channelHex)?.get(fileName)
            ?: refreshChannelObjectsMap(channelHex)?.get(fileName)
            ?: throw MobileVaultException.AuthenticationFailed()

        if (target.isDirectory || target.sizeBytes != SYNC_OBJECT_BYTES) {
            throw MobileVaultException.AuthenticationFailed()
        }
        val expectedSize = SYNC_OBJECT_BYTES.toInt()
        val bytes = try {
            context.contentResolver.openInputStream(target.uri)?.use { input ->
                val out = ByteArray(expectedSize)
                var offset = 0
                while (offset < expectedSize) {
                    val read = input.read(out, offset, expectedSize - offset)
                    if (read <= 0) {
                        throw MobileVaultException.AuthenticationFailed()
                    }
                    offset += read
                }
                if (input.read() != -1) {
                    throw MobileVaultException.AuthenticationFailed()
                }
                out
            }
        } catch (_: java.io.FileNotFoundException) {
            channelObjectsCache[channelHex]?.remove(fileName)
            throw MobileVaultException.AuthenticationFailed()
        } catch (err: Throwable) {
            if (err is MobileVaultException) throw err
            throw MobileVaultException.Storage(
                "Failed to read blind-pool object $objectIdHex: ${err.message}",
            )
        } ?: throw MobileVaultException.Storage("Failed to read blind-pool object $objectIdHex.")
        return bytes
    }

    override fun readChannelObjectPrefix(
        channelHex: String,
        objectIdHex: String,
        expectedBytes: UInt,
        prefixBytes: UInt,
    ): ByteArray {
        validateHex(channelHex, 64)
        validateHex(objectIdHex, 32)
        val expectedBytesLong = expectedBytes.toLong()
        val prefixLenLong = prefixBytes.toLong()
        if (!isValidObjectBytesShape(expectedBytesLong) ||
            prefixLenLong <= 0L ||
            prefixLenLong > SYNC_OBJECT_BYTES ||
            prefixLenLong > expectedBytesLong
        ) {
            throw MobileVaultException.InvalidInput("Invalid blind-pool prefix read bounds.")
        }
        val prefixLen = prefixLenLong.toInt()
        val fileName = "$objectIdHex.bin"
        val target = getOrLoadChannelMap(channelHex)?.get(fileName)
            ?: refreshChannelObjectsMap(channelHex)?.get(fileName)
            ?: throw MobileVaultException.AuthenticationFailed()

        if (target.isDirectory || target.sizeBytes != expectedBytesLong) {
            throw MobileVaultException.AuthenticationFailed()
        }
        val buf = ByteArray(prefixLen)
        try {
            val stream = context.contentResolver.openInputStream(target.uri)
                ?: throw MobileVaultException.Storage("Failed to read blind-pool prefix $objectIdHex.")
            stream.use { input ->
                var offset = 0
                while (offset < prefixLen) {
                    val readCount = input.read(buf, offset, prefixLen - offset)
                    if (readCount <= 0) {
                        throw MobileVaultException.AuthenticationFailed()
                    }
                    offset += readCount
                }
            }
        } catch (_: java.io.FileNotFoundException) {
            channelObjectsCache[channelHex]?.remove(fileName)
            throw MobileVaultException.AuthenticationFailed()
        } catch (err: Throwable) {
            if (err is MobileVaultException) throw err
            throw MobileVaultException.Storage(
                "Failed to read blind-pool prefix $objectIdHex: ${err.message}",
            )
        }
        return buf
    }

    override fun probeFutureObjectIds(
        channelHex: String,
        expectedBytes: UInt,
    ): List<String> {
        validateHex(channelHex, 64)
        val expectedBytesLong = expectedBytes.toLong()
        if (!isValidObjectBytesShape(expectedBytesLong)) {
            throw MobileVaultException.InvalidInput("Invalid blind-pool object byte size.")
        }
        val channelMap = refreshChannelObjectsMap(channelHex) ?: return emptyList()
        return channelMap.values
            .asSequence()
            .mapNotNull { entry ->
                val name = entry.displayName.lowercase()
                if (entry.isDirectory || name.startsWith(".tmp-") || name.endsWith(".part")) {
                    return@mapNotNull null
                }
                if (entry.sizeBytes != expectedBytesLong || !name.endsWith(".bin")) {
                    return@mapNotNull null
                }
                name.removeSuffix(".bin").takeIf { isLowerHex(it, 32) }
            }
            .distinct()
            .sorted()
            .toList()
    }

    override fun writeChannelObject(
        channelHex: String,
        objectIdHex: String,
        bytes: ByteArray,
    ) {
        validateHex(channelHex, 64)
        validateHex(objectIdHex, 32)
        if (bytes.size.toLong() != SYNC_OBJECT_BYTES) {
            throw MobileVaultException.InvalidInput("Blind-pool objects must be 524,288 bytes.")
        }

        val resolver = context.contentResolver
        val channelEntry = ensureChannelDirectory(channelHex)
        val channelMap = getOrLoadChannelMap(channelHex)
            ?: ConcurrentHashMap<String, SafChildEntry>().also {
                channelObjectsCache[channelHex] = it
            }

        val fileName = "$objectIdHex.bin"
        val existing = (channelMap[fileName] ?: refreshChannelObjectsMap(channelHex)?.get(fileName))
            ?.takeIf { !it.isDirectory }

        // Case A (`existing != null`): overwrite in-place via `"wt"` (falling back to `"w"`) so
        // `existing.uri` is NEVER deleted prior to replacement bytes being durably committed.
        if (existing != null) {
            val inPlacePfd = runCatching {
                openWritableDescriptor(resolver, existing.uri)
            }.getOrNull()
            if (inPlacePfd != null) {
                try {
                    writeAndFsyncDescriptor(inPlacePfd, bytes)
                } catch (err: Throwable) {
                    if (err is MobileVaultException) throw err
                    throw MobileVaultException.Storage("Failed to overwrite $fileName: ${err.message}")
                }
                for (shadowUri in existing.shadowUris) {
                    runCatching { DocumentsContract.deleteDocument(resolver, shadowUri) }
                }
                channelMap[fileName] = existing.copy(
                    displayName = fileName,
                    mimeType = "application/octet-stream",
                    sizeBytes = SYNC_OBJECT_BYTES,
                    lastModified = System.currentTimeMillis(),
                    shadowUris = emptyList(),
                )
                return
            }

            // Fallback when the SAF provider disallows in-place `"wt"`/`"w"` descriptor opens:
            // stage `.tmp-<uuid>.part` + `fsync`, commit replacement sibling BEFORE deleting
            // `existing.uri`, and normalize display name if the provider auto-suffixed it.
            val tempUri = createStagedTempDocument(resolver, channelEntry.uri)
            var tempToCleanup: Uri? = tempUri
            try {
                writeAndFsyncUri(resolver, tempUri, bytes)
                val renamedUri = try {
                    DocumentsContract.renameDocument(resolver, tempUri, fileName)
                } catch (_: Throwable) {
                    null
                }
                val committedUri = if (renamedUri != null) {
                    tempToCleanup = null
                    renamedUri
                } else {
                    val siblingUri = DocumentsContract.createDocument(
                        resolver,
                        channelEntry.uri,
                        "application/octet-stream",
                        fileName,
                    ) ?: throw MobileVaultException.Storage(
                        "Failed to create replacement $fileName in SAF folder."
                    )
                    try {
                        writeAndFsyncUri(resolver, siblingUri, bytes)
                    } catch (writeErr: Throwable) {
                        runCatching { DocumentsContract.deleteDocument(resolver, siblingUri) }
                        throw writeErr
                    }
                    siblingUri
                }

                // Replacement bytes are now durably fsynced on `committedUri`; safe to delete
                // superseded `existing.uri` and any shadow duplicates when distinct from `committedUri`
                // (guarding path-based SAF providers where `renameDocument` overwrites in-place
                // and returns `committedUri == existing.uri`).
                if (!sameSafDocument(existing.uri, committedUri)) {
                    runCatching { DocumentsContract.deleteDocument(resolver, existing.uri) }
                }
                for (shadowUri in existing.shadowUris) {
                    if (!sameSafDocument(shadowUri, committedUri)) {
                        runCatching { DocumentsContract.deleteDocument(resolver, shadowUri) }
                    }
                }

                val finalUri = normalizeDisplayNameIfSuffixed(
                    resolver = resolver,
                    parentUri = channelEntry.uri,
                    committedUri = committedUri,
                    expectedName = fileName,
                    bytes = bytes,
                )
                channelMap[fileName] = SafChildEntry(
                    documentId = DocumentsContract.getDocumentId(finalUri),
                    uri = finalUri,
                    displayName = fileName,
                    mimeType = "application/octet-stream",
                    sizeBytes = SYNC_OBJECT_BYTES,
                    lastModified = System.currentTimeMillis(),
                )
                return
            } catch (err: Throwable) {
                if (err is MobileVaultException) throw err
                throw MobileVaultException.Storage("Failed to replace $fileName: ${err.message}")
            } finally {
                tempToCleanup?.let { staged ->
                    runCatching { DocumentsContract.deleteDocument(resolver, staged) }
                }
            }
        }

        // Case B (`existing == null`): stage `.tmp-<uuid>.part` + `fsync` and `renameDocument`;
        // if the provider throws on rename or returns `null`, create `fileName` directly,
        // write + `fsync` all `524,288` bytes, and delete `tempUri` in `finally`.
        val tempUri = createStagedTempDocument(resolver, channelEntry.uri)
        var tempToCleanup: Uri? = tempUri
        try {
            writeAndFsyncUri(resolver, tempUri, bytes)
            val renamedUri = try {
                DocumentsContract.renameDocument(resolver, tempUri, fileName)
            } catch (_: Throwable) {
                null
            }
            val committedUri = if (renamedUri != null) {
                tempToCleanup = null
                renamedUri
            } else {
                val directUri = DocumentsContract.createDocument(
                    resolver,
                    channelEntry.uri,
                    "application/octet-stream",
                    fileName,
                ) ?: throw MobileVaultException.Storage("Failed to create $fileName in SAF folder.")
                try {
                    writeAndFsyncUri(resolver, directUri, bytes)
                } catch (writeErr: Throwable) {
                    runCatching { DocumentsContract.deleteDocument(resolver, directUri) }
                    throw writeErr
                }
                directUri
            }
            val finalUri = normalizeDisplayNameIfSuffixed(
                resolver = resolver,
                parentUri = channelEntry.uri,
                committedUri = committedUri,
                expectedName = fileName,
                bytes = bytes,
            )
            channelMap[fileName] = SafChildEntry(
                documentId = DocumentsContract.getDocumentId(finalUri),
                uri = finalUri,
                displayName = fileName,
                mimeType = "application/octet-stream",
                sizeBytes = SYNC_OBJECT_BYTES,
                lastModified = System.currentTimeMillis(),
            )
        } catch (err: Throwable) {
            if (err is MobileVaultException) throw err
            throw MobileVaultException.Storage("Failed to write $fileName: ${err.message}")
        } finally {
            tempToCleanup?.let { staged ->
                runCatching { DocumentsContract.deleteDocument(resolver, staged) }
            }
        }
    }

    override fun deleteChannelObject(channelHex: String, objectIdHex: String) {
        validateHex(channelHex, 64)
        validateHex(objectIdHex, 32)
        val fileName = "$objectIdHex.bin"
        val channelMap = getOrLoadChannelMap(channelHex) ?: return
        val target = channelMap[fileName]
            ?: refreshChannelObjectsMap(channelHex)?.get(fileName)
            ?: return

        var allDeleted = runCatching {
            DocumentsContract.deleteDocument(context.contentResolver, target.uri)
        }.getOrDefault(false)
        for (shadowUri in target.shadowUris) {
            val shadowDeleted = runCatching {
                DocumentsContract.deleteDocument(context.contentResolver, shadowUri)
            }.getOrDefault(false)
            if (!shadowDeleted) {
                allDeleted = false
            }
        }
        channelMap.remove(fileName)
        if (!allDeleted) {
            val stillPresent = refreshChannelObjectsMap(channelHex)?.containsKey(fileName) == true
            if (stillPresent) {
                throw MobileVaultException.Storage(
                    "Failed to delete blind-pool object $fileName from SAF folder."
                )
            }
        }
    }

    private fun createStagedTempDocument(
        resolver: ContentResolver,
        parentUri: Uri,
    ): Uri {
        val tempName = ".tmp-${UUID.randomUUID()}.part"
        return try {
            DocumentsContract.createDocument(
                resolver,
                parentUri,
                "application/octet-stream",
                tempName,
            )
        } catch (err: Exception) {
            throw MobileVaultException.Storage("Failed to stage $tempName in SAF folder: ${err.message}")
        } ?: throw MobileVaultException.Storage("Failed to stage $tempName in SAF folder.")
    }

    private fun openWritableDescriptor(
        resolver: ContentResolver,
        targetUri: Uri,
    ): ParcelFileDescriptor? {
        return try {
            resolver.openFileDescriptor(targetUri, "wt")
        } catch (_: Throwable) {
            resolver.openFileDescriptor(targetUri, "w")
        }
    }

    private fun writeAndFsyncUri(
        resolver: ContentResolver,
        targetUri: Uri,
        bytes: ByteArray,
    ) {
        val pfd = openWritableDescriptor(resolver, targetUri)
            ?: throw MobileVaultException.Storage("Failed to open SAF descriptor.")
        writeAndFsyncDescriptor(pfd, bytes)
    }

    private fun writeAndFsyncDescriptor(
        pfd: ParcelFileDescriptor,
        bytes: ByteArray,
    ) {
        pfd.use { descriptor ->
            FileOutputStream(descriptor.fileDescriptor).use { fos ->
                fos.write(bytes)
                runCatching { fos.channel.truncate(bytes.size.toLong()) }
                fos.flush()
                fos.fd.sync()
            }
        }
    }

    private fun sameSafDocument(
        a: Uri,
        b: Uri,
    ): Boolean {
        if (a == b) return true
        val idA = runCatching { DocumentsContract.getDocumentId(a) }.getOrNull()
        val idB = runCatching { DocumentsContract.getDocumentId(b) }.getOrNull()
        return idA != null && idA == idB
    }

    private fun normalizeDisplayNameIfSuffixed(
        resolver: ContentResolver,
        parentUri: Uri,
        committedUri: Uri,
        expectedName: String,
        bytes: ByteArray,
    ): Uri {
        val actualName = queryDisplayName(resolver, committedUri)
        if (actualName == null || actualName.equals(expectedName, ignoreCase = true)) {
            return committedUri
        }
        var candidateUri = committedUri
        val renamed = runCatching {
            DocumentsContract.renameDocument(resolver, committedUri, expectedName)
        }.getOrNull()
        if (renamed != null) {
            candidateUri = renamed
            val postRename = queryDisplayName(resolver, renamed)
            if (postRename == null || postRename.equals(expectedName, ignoreCase = true)) {
                return renamed
            }
        }
        val exactUri = runCatching {
            DocumentsContract.createDocument(
                resolver,
                parentUri,
                "application/octet-stream",
                expectedName,
            )
        }.getOrNull() ?: throw MobileVaultException.Storage(
            "Failed to normalize SAF object name to $expectedName.",
        )
        return try {
            writeAndFsyncUri(resolver, exactUri, bytes)
            val exactName = queryDisplayName(resolver, exactUri)
            if (exactName != null && !exactName.equals(expectedName, ignoreCase = true)) {
                throw MobileVaultException.Storage(
                    "SAF provider refused canonical object name $expectedName (got $exactName).",
                )
            }
            if (!sameSafDocument(candidateUri, exactUri)) {
                runCatching { DocumentsContract.deleteDocument(resolver, candidateUri) }
            }
            exactUri
        } catch (err: Throwable) {
            if (!sameSafDocument(candidateUri, exactUri)) {
                runCatching { DocumentsContract.deleteDocument(resolver, exactUri) }
            }
            if (err is MobileVaultException) throw err
            throw MobileVaultException.Storage(
                "Failed to normalize SAF object $expectedName: ${err.message}",
            )
        }
    }

    private fun queryDisplayName(
        resolver: ContentResolver,
        targetUri: Uri,
    ): String? {
        return runCatching {
            resolver.query(
                targetUri,
                arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { c ->
                val idx = c.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                if (idx >= 0 && c.moveToFirst() && !c.isNull(idx)) c.getString(idx) else null
            }
        }.getOrNull()
    }

    private fun ensureChannelDirectory(channelHex: String): SafChildEntry {
        channelDirsCache[channelHex]?.let { return it }
        refreshRootChannelsMap()[channelHex]?.let { return it }

        val rootDocId = rootDocumentId()
        val rootDocUri = DocumentsContract.buildDocumentUriUsingTree(rootTreeUri, rootDocId)
        val createdUri = try {
            DocumentsContract.createDocument(
                context.contentResolver,
                rootDocUri,
                DocumentsContract.Document.MIME_TYPE_DIR,
                channelHex,
            )
        } catch (err: Exception) {
            throw MobileVaultException.Storage(
                "Failed to create blind channel directory: ${err.message}"
            )
        } ?: throw MobileVaultException.Storage("Failed to create blind channel directory.")

        val createdDocId = DocumentsContract.getDocumentId(createdUri)
        val entry = SafChildEntry(
            documentId = createdDocId,
            uri = createdUri,
            displayName = channelHex,
            mimeType = DocumentsContract.Document.MIME_TYPE_DIR,
            sizeBytes = 0L,
        )
        channelDirsCache[channelHex] = entry
        channelObjectsCache.putIfAbsent(channelHex, ConcurrentHashMap())
        return entry
    }

    private fun getOrLoadChannelMap(channelHex: String): ConcurrentHashMap<String, SafChildEntry>? {
        channelObjectsCache[channelHex]?.let { return it }
        return refreshChannelObjectsMap(channelHex)
    }

    private fun refreshRootChannelsMap(): Map<String, SafChildEntry> {
        val children = queryChildrenSinglePass(rootDocumentId())
        val dirs = HashMap<String, SafChildEntry>()
        for ((lowerName, entry) in children) {
            if (entry.isDirectory && isLowerHex(lowerName, 64)) {
                dirs[lowerName] = entry
                channelDirsCache[lowerName] = entry
            }
        }
        val staleKeys = channelDirsCache.keys.filter { it !in dirs }
        for (stale in staleKeys) {
            channelDirsCache.remove(stale)
            channelObjectsCache.remove(stale)
        }
        return dirs
    }

    private fun refreshChannelObjectsMap(
        channelHex: String,
    ): ConcurrentHashMap<String, SafChildEntry>? {
        val channelDir = channelDirsCache[channelHex]
            ?: refreshRootChannelsMap()[channelHex]
            ?: return null
        if (!channelDir.isDirectory) return null
        val fresh = queryChildrenSinglePass(channelDir.documentId)
        channelObjectsCache[channelHex] = fresh
        return fresh
    }

    private fun queryChildrenSinglePass(parentDocId: String): ConcurrentHashMap<String, SafChildEntry> {
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(rootTreeUri, parentDocId)
        val result = ConcurrentHashMap<String, SafChildEntry>()
        val cursor = try {
            context.contentResolver.query(childrenUri, CHILD_PROJECTION, null, null, null)
        } catch (err: Exception) {
            throw MobileVaultException.Storage("Unable to query Data Folder SAF tree: ${err.message}")
        } ?: throw MobileVaultException.Storage("Unable to open Data Folder SAF tree.")

        cursor.use { c ->
            val idIdx = c.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
            val nameIdx = c.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
            val mimeIdx = c.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
            val sizeIdx = c.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)
            val lastModIdx = c.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
            val flagsIdx = c.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
            if (idIdx < 0 || nameIdx < 0) {
                return result
            }
            while (c.moveToNext()) {
                if (c.isNull(idIdx) || c.isNull(nameIdx)) continue
                val docId = c.getString(idIdx) ?: continue
                val displayName = c.getString(nameIdx) ?: continue
                val mimeType = if (mimeIdx >= 0 && !c.isNull(mimeIdx)) {
                    c.getString(mimeIdx).orEmpty()
                } else {
                    ""
                }
                val sizeBytes = if (sizeIdx >= 0 && !c.isNull(sizeIdx)) {
                    c.getLong(sizeIdx)
                } else {
                    0L
                }
                val lastModified = if (lastModIdx >= 0 && !c.isNull(lastModIdx)) {
                    c.getLong(lastModIdx)
                } else {
                    0L
                }
                val flags = if (flagsIdx >= 0 && !c.isNull(flagsIdx)) {
                    c.getInt(flagsIdx)
                } else {
                    0
                }
                val docUri = DocumentsContract.buildDocumentUriUsingTree(rootTreeUri, docId)
                val lowerKey = displayName.lowercase()
                val candidate = SafChildEntry(
                    documentId = docId,
                    uri = docUri,
                    displayName = displayName,
                    mimeType = mimeType,
                    sizeBytes = sizeBytes,
                    lastModified = lastModified,
                    flags = flags,
                )
                val prev = result[lowerKey]
                if (prev == null) {
                    result[lowerKey] = candidate
                } else if (prev.uri == candidate.uri) {
                    if (isPreferredDuplicate(lowerKey, candidate, prev)) {
                        result[lowerKey] = candidate.copy(shadowUris = prev.shadowUris)
                    }
                } else if (isPreferredDuplicate(lowerKey, candidate, prev)) {
                    result[lowerKey] = candidate.copy(shadowUris = prev.shadowUris + prev.uri)
                } else {
                    result[lowerKey] = prev.copy(shadowUris = prev.shadowUris + candidate.uri)
                }
            }
        }
        return result
    }

    private fun isPreferredDuplicate(
        lowerKey: String,
        candidate: SafChildEntry,
        existing: SafChildEntry,
    ): Boolean {
        val candidateRank = duplicateQualityRank(lowerKey, candidate)
        val existingRank = duplicateQualityRank(lowerKey, existing)
        if (candidateRank != existingRank) {
            return candidateRank > existingRank
        }
        if (candidate.lastModified != existing.lastModified) {
            return candidate.lastModified > existing.lastModified
        }
        return candidate.documentId > existing.documentId
    }

    private fun duplicateQualityRank(lowerKey: String, entry: SafChildEntry): Int {
        if (isLowerHex(lowerKey, 64)) {
            return if (entry.isDirectory) 2 else 0
        }
        if (entry.isDirectory) {
            return 0
        }
        if (entry.sizeBytes == SYNC_OBJECT_BYTES) {
            return 3
        }
        if (isValidObjectBytesShape(entry.sizeBytes)) {
            return 2
        }
        return if (entry.sizeBytes > 0L) 1 else 0
    }

    private fun rootDocumentId(): String =
        try {
            DocumentsContract.getTreeDocumentId(rootTreeUri)
        } catch (err: Exception) {
            throw MobileVaultException.Storage("Invalid Data Folder SAF tree URI: ${err.message}")
        }

    private fun validateHex(value: String, expectedLen: Int) {
        if (!isLowerHex(value, expectedLen)) {
            throw MobileVaultException.InvalidInput("Invalid hexadecimal blind-pool identifier.")
        }
    }

    private fun isLowerHex(value: String, expectedLen: Int): Boolean =
        value.length == expectedLen && value.all { it in '0'..'9' || it in 'a'..'f' }

    private fun isValidObjectBytesShape(bytes: Long): Boolean =
        bytes in SYNC_OBJECT_BYTES..MAX_REASONABLE_OBJECT_BYTES &&
            (bytes and (bytes - 1L)) == 0L

    companion object {
        private const val SYNC_OBJECT_BYTES = 524_288L
        private const val MAX_REASONABLE_OBJECT_BYTES = 64L * 1024L * 1024L
        private const val PREFS_NAME = "coyote_saf_prefs"
        private const val KEY_TREE_URI = "vault_data_folder_uri"
        private val CHILD_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
            DocumentsContract.Document.COLUMN_FLAGS,
        )

        @Volatile
        private var cachedUriString: String? = null

        @Volatile
        private var cachedTransport: SafBlindPoolTransport? = null

        private fun treeUriKey(profileId: String?): String =
            if (profileId.isNullOrBlank()) KEY_TREE_URI else "saf_uri:$profileId"

        fun persistTreeUri(context: Context, treeUri: Uri, profileId: String? = null) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            runCatching {
                context.contentResolver.takePersistableUriPermission(treeUri, flags)
            }
            val raw = treeUri.toString()
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(treeUriKey(profileId), raw)
                .apply()
            if (profileId.isNullOrBlank()) {
                synchronized(this) {
                    cachedUriString = raw
                    cachedTransport = SafBlindPoolTransport(context.applicationContext, treeUri)
                }
            }
        }

        fun clearSavedTransport(context: Context, profileId: String? = null) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .remove(treeUriKey(profileId))
                .apply()
            if (profileId.isNullOrBlank()) {
                synchronized(this) {
                    cachedUriString = null
                    cachedTransport = null
                }
            }
        }

        fun migrateSavedTransportIfNeeded(
            context: Context,
            fromProfileId: String?,
            toProfileId: String,
        ) {
            val srcKey = treeUriKey(fromProfileId)
            val dstKey = treeUriKey(toProfileId)
            if (srcKey == dstKey) return
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val existing = prefs.getString(srcKey, null) ?: return
            val editor = prefs.edit().putString(dstKey, existing).remove(srcKey)
            if (fromProfileId.isNullOrBlank()) {
                synchronized(this) {
                    cachedUriString = null
                    cachedTransport = null
                }
            }
            editor.apply()
        }

        fun loadSavedTransport(
            context: Context,
            profileId: String? = null,
        ): SafBlindPoolTransport? {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(treeUriKey(profileId), null)
                ?: return null
            if (!profileId.isNullOrBlank()) {
                return SafBlindPoolTransport(context.applicationContext, Uri.parse(raw))
            }
            synchronized(this) {
                if (cachedUriString == raw && cachedTransport != null) {
                    return cachedTransport
                }
                val created = SafBlindPoolTransport(context.applicationContext, Uri.parse(raw))
                cachedUriString = raw
                cachedTransport = created
                return created
            }
        }

        fun savedFolderDisplayName(context: Context, profileId: String? = null): String? {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(treeUriKey(profileId), null)
                ?: return null
            return formatTreeUriLabel(Uri.parse(raw))
        }

        fun formatTreeUriLabel(uri: Uri): String {
            val docId = runCatching { DocumentsContract.getTreeDocumentId(uri) }.getOrNull()
            val tail = (docId ?: uri.lastPathSegment ?: uri.toString())
                .substringAfterLast(':')
                .substringAfterLast('/')
                .trim()
            return tail.ifEmpty { "Synced SAF Folder" }
        }
    }
}
