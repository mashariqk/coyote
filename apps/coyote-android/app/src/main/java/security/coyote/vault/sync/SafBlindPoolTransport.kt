// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Android Storage Access Framework (`DocumentsContract` + `ContentResolver`) implementation of
// `MobileBlindPoolTransport` reading and atomically writing uniform `524,288`-byte
// `<channel>/<id>.bin` blind-pool objects across Google Drive, Nextcloud, Syncthing, or USB trees
// using single-pass child projections (`O(M)` per channel, zero `O(M^2)` `DocumentFile.findFile` scans).

package security.coyote.vault.sync

import android.content.Context
import android.content.Intent
import android.net.Uri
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
        val bytes = context.contentResolver.openInputStream(target.uri)?.use { it.readBytes() }
            ?: throw MobileVaultException.Storage("Failed to read blind-pool object $objectIdHex.")
        if (bytes.size.toLong() != SYNC_OBJECT_BYTES) {
            throw MobileVaultException.AuthenticationFailed()
        }
        return bytes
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
        val tempName = ".tmp-${UUID.randomUUID()}.part"
        val tempUri = try {
            DocumentsContract.createDocument(
                resolver,
                channelEntry.uri,
                "application/octet-stream",
                tempName,
            )
        } catch (err: Exception) {
            throw MobileVaultException.Storage("Failed to stage $tempName in SAF folder: ${err.message}")
        } ?: throw MobileVaultException.Storage("Failed to stage $tempName in SAF folder.")

        try {
            val pfd = resolver.openFileDescriptor(tempUri, "wt")
                ?: throw MobileVaultException.Storage("Failed to open SAF descriptor for $tempName.")
            pfd.use { descriptor ->
                FileOutputStream(descriptor.fileDescriptor).use { fos ->
                    fos.write(bytes)
                    fos.flush()
                    fos.fd.sync()
                }
            }

            val existing = channelMap[fileName] ?: refreshChannelObjectsMap(channelHex)?.get(fileName)
            if (existing != null) {
                val removed = runCatching {
                    DocumentsContract.deleteDocument(resolver, existing.uri)
                }.getOrDefault(false)
                if (!removed) {
                    val refreshed = refreshChannelObjectsMap(channelHex)?.get(fileName)
                    if (refreshed != null) {
                        throw MobileVaultException.Storage(
                            "Failed to replace existing $fileName in SAF folder."
                        )
                    }
                }
                channelMap.remove(fileName)
            }

            val renamedUri = DocumentsContract.renameDocument(resolver, tempUri, fileName)
                ?: throw MobileVaultException.Storage("SAF renameDocument returned null for $fileName.")
            val renamedDocId = DocumentsContract.getDocumentId(renamedUri)
            channelMap[fileName] = SafChildEntry(
                documentId = renamedDocId,
                uri = renamedUri,
                displayName = fileName,
                mimeType = "application/octet-stream",
                sizeBytes = SYNC_OBJECT_BYTES,
            )
        } catch (err: Throwable) {
            runCatching { DocumentsContract.deleteDocument(resolver, tempUri) }
            if (err is MobileVaultException) throw err
            throw MobileVaultException.Storage("Failed to write $fileName: ${err.message}")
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

        val deleted = runCatching {
            DocumentsContract.deleteDocument(context.contentResolver, target.uri)
        }.getOrDefault(false)
        channelMap.remove(fileName)
        if (!deleted) {
            val stillPresent = refreshChannelObjectsMap(channelHex)?.containsKey(fileName) == true
            if (stillPresent) {
                throw MobileVaultException.Storage(
                    "Failed to delete blind-pool object $fileName from SAF folder."
                )
            }
        }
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
                val docUri = DocumentsContract.buildDocumentUriUsingTree(rootTreeUri, docId)
                result[displayName.lowercase()] = SafChildEntry(
                    documentId = docId,
                    uri = docUri,
                    displayName = displayName,
                    mimeType = mimeType,
                    sizeBytes = sizeBytes,
                )
            }
        }
        return result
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

    companion object {
        private const val SYNC_OBJECT_BYTES = 524_288L
        private const val PREFS_NAME = "coyote_saf_prefs"
        private const val KEY_TREE_URI = "vault_data_folder_uri"
        private val CHILD_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
        )

        @Volatile
        private var cachedUriString: String? = null

        @Volatile
        private var cachedTransport: SafBlindPoolTransport? = null

        fun persistTreeUri(context: Context, treeUri: Uri) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            runCatching {
                context.contentResolver.takePersistableUriPermission(treeUri, flags)
            }
            val raw = treeUri.toString()
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_TREE_URI, raw)
                .apply()
            synchronized(this) {
                cachedUriString = raw
                cachedTransport = SafBlindPoolTransport(context.applicationContext, treeUri)
            }
        }

        fun clearSavedTransport(context: Context) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .remove(KEY_TREE_URI)
                .apply()
            synchronized(this) {
                cachedUriString = null
                cachedTransport = null
            }
        }

        fun loadSavedTransport(context: Context): SafBlindPoolTransport? {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_TREE_URI, null)
                ?: return null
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

        fun savedFolderDisplayName(context: Context): String? {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_TREE_URI, null)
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
