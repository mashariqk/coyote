// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Android Storage Access Framework (`DocumentFile` / `ContentResolver`) implementation of
// `MobileBlindPoolTransport` reading and atomically writing uniform `524,288`-byte
// `<channel>/<id>.bin` blind-pool objects across Google Drive, Nextcloud, Syncthing, or USB trees.

package security.coyote.vault.sync

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import androidx.documentfile.provider.DocumentFile
import uniffi.coyote_mobile.MobileBlindPoolTransport
import uniffi.coyote_mobile.MobileVaultException
import java.io.FileOutputStream
import java.util.UUID

class SafBlindPoolTransport(
    private val context: Context,
    private val rootTreeUri: Uri,
) : MobileBlindPoolTransport {

    override fun listChannels(): List<String> {
        val root = DocumentFile.fromTreeUri(context, rootTreeUri)
            ?: throw MobileVaultException.Storage("Unable to open Data Folder SAF tree.")
        return root.listFiles()
            .asSequence()
            .filter { it.isDirectory }
            .mapNotNull { dir ->
                dir.name?.lowercase()?.takeIf { isLowerHex(it, 64) }
            }
            .distinct()
            .sorted()
            .toList()
    }

    override fun listChannelObjects(channelHex: String): List<String> {
        validateHex(channelHex, 64)
        val root = DocumentFile.fromTreeUri(context, rootTreeUri)
            ?: throw MobileVaultException.Storage("Unable to open Data Folder SAF tree.")
        val channelDir = root.findFile(channelHex) ?: return emptyList()
        if (!channelDir.isDirectory) return emptyList()

        return channelDir.listFiles()
            .asSequence()
            .mapNotNull { doc ->
                val name = doc.name?.lowercase() ?: return@mapNotNull null
                if (name.startsWith(".tmp-") || name.endsWith(".part")) {
                    return@mapNotNull null
                }
                if (!doc.isFile || doc.length() != SYNC_OBJECT_BYTES || !name.endsWith(".bin")) {
                    return@mapNotNull null
                }
                val stem = name.removeSuffix(".bin")
                stem.takeIf { isLowerHex(it, 32) }
            }
            .distinct()
            .sorted()
            .toList()
    }

    override fun readChannelObject(channelHex: String, objectIdHex: String): ByteArray {
        validateHex(channelHex, 64)
        validateHex(objectIdHex, 32)
        val root = DocumentFile.fromTreeUri(context, rootTreeUri)
            ?: throw MobileVaultException.Storage("Unable to open Data Folder SAF tree.")
        val channelDir = root.findFile(channelHex)
            ?: throw MobileVaultException.AuthenticationFailed()
        val target = channelDir.findFile("$objectIdHex.bin")
            ?: throw MobileVaultException.AuthenticationFailed()
        if (!target.isFile || target.length() != SYNC_OBJECT_BYTES) {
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
        val root = DocumentFile.fromTreeUri(context, rootTreeUri)
            ?: throw MobileVaultException.Storage("Unable to open Data Folder SAF tree.")
        val channelDir = root.findFile(channelHex)
            ?: root.createDirectory(channelHex)
            ?: throw MobileVaultException.Storage("Failed to create blind channel directory.")

        val fileName = "$objectIdHex.bin"
        val tempName = ".tmp-${UUID.randomUUID()}.part"
        val tempDoc = channelDir.createFile("application/octet-stream", tempName)
            ?: throw MobileVaultException.Storage("Failed to stage $tempName in SAF folder.")

        try {
            val pfd = context.contentResolver.openFileDescriptor(tempDoc.uri, "wt")
                ?: throw MobileVaultException.Storage("Failed to open SAF descriptor for $tempName.")
            pfd.use { descriptor ->
                FileOutputStream(descriptor.fileDescriptor).use { fos ->
                    fos.write(bytes)
                    fos.flush()
                    fos.fd.sync()
                }
            }
            channelDir.findFile(fileName)?.let { existing ->
                val removed = existing.delete()
                if (!removed && existing.exists()) {
                    throw MobileVaultException.Storage(
                        "Failed to replace existing $fileName in SAF folder."
                    )
                }
            }
            val renamedUri = DocumentsContract.renameDocument(
                context.contentResolver,
                tempDoc.uri,
                fileName,
            )
            if (renamedUri == null) {
                throw MobileVaultException.Storage("SAF renameDocument returned null for $fileName.")
            }
        } catch (err: Throwable) {
            runCatching { tempDoc.delete() }
            if (err is MobileVaultException) throw err
            throw MobileVaultException.Storage("Failed to write $fileName: ${err.message}")
        }
    }

    override fun deleteChannelObject(channelHex: String, objectIdHex: String) {
        validateHex(channelHex, 64)
        validateHex(objectIdHex, 32)
        val root = DocumentFile.fromTreeUri(context, rootTreeUri)
            ?: throw MobileVaultException.Storage("Unable to open Data Folder SAF tree.")
        val channelDir = root.findFile(channelHex) ?: return
        val target = channelDir.findFile("$objectIdHex.bin") ?: return
        val deleted = target.delete()
        if (!deleted && target.exists()) {
            throw MobileVaultException.Storage(
                "Failed to delete blind-pool object $objectIdHex.bin from SAF folder."
            )
        }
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

        fun persistTreeUri(context: Context, treeUri: Uri) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            context.contentResolver.takePersistableUriPermission(treeUri, flags)
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_TREE_URI, treeUri.toString())
                .apply()
        }

        fun loadSavedTransport(context: Context): SafBlindPoolTransport? {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_TREE_URI, null)
                ?: return null
            return SafBlindPoolTransport(context.applicationContext, Uri.parse(raw))
        }
    }
}
