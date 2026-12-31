// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Hardware-backed Android Keystore (TEE / StrongBox) implementation of `MobileSecureStore`.
// Contains zero record cipher logic; seals OS-bound Device Keys, Distress peppers, and
// `BiometricPrompt.CryptoObject`-gated (`setInvalidatedByBiometricEnrollment(true)`) split-secret
// halves in hardware.

package com.coyotevault.android.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import uniffi.coyote_mobile.MobileSecureStore
import uniffi.coyote_mobile.MobileVaultException
import java.io.File
import java.io.FileOutputStream
import java.lang.ref.WeakReference
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

class AndroidKeystoreStore(private val appContext: Context) : MobileSecureStore {
    private val blobsDir: File = File(appContext.noBackupFilesDir, "keystore-sealed").apply {
        mkdirs()
    }

    override fun storeSecret(
        service: String,
        account: String,
        secretValue: String,
        requireBiometric: Boolean,
    ) {
        deleteSecret(service, account)
        try {
            val alias = keyAlias(service, account)
            val key = createHardwareKey(alias, requireBiometric)
            val cipher = Cipher.getInstance(KEYSTORE_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val activeCipher = if (requireBiometric) {
                authenticateCipherWithBiometricPrompt(cipher, "Enable Biometric AutoFill")
            } else {
                cipher
            }
            val iv = activeCipher.iv
            val plainBytes = secretValue.toByteArray(StandardCharsets.UTF_8)
            val sealed = try {
                activeCipher.doFinal(plainBytes)
            } finally {
                plainBytes.fill(0)
            }
            val frame = ByteBuffer.allocate(4 + iv.size + sealed.size)
                .putInt(iv.size)
                .put(iv)
                .put(sealed)
                .array()
            writeBlobAtomically(blobFile(alias), frame)
        } catch (err: MobileVaultException) {
            throw err
        } catch (err: Exception) {
            throw MobileVaultException.Storage("Android Keystore seal failed: ${err.message}")
        }
    }

    override fun loadSecret(
        service: String,
        account: String,
        prompt: String,
    ): String? {
        val alias = keyAlias(service, account)
        val file = blobFile(alias)
        if (!file.isFile) {
            return null
        }
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val secretKey = ks.getKey(alias, null) as? SecretKey ?: return null
            val raw = file.readBytes()
            val buf = ByteBuffer.wrap(raw)
            val ivLen = buf.int
            if (ivLen !in 12..16 || raw.size <= 4 + ivLen) {
                throw MobileVaultException.AuthenticationFailed()
            }
            val iv = ByteArray(ivLen).also { buf.get(it) }
            val body = ByteArray(buf.remaining()).also { buf.get(it) }
            val cipher = Cipher.getInstance(KEYSTORE_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            val activeCipher = if (requiresBiometricAuth(secretKey)) {
                authenticateCipherWithBiometricPrompt(cipher, prompt)
            } else {
                cipher
            }
            val plain = activeCipher.doFinal(body)
            try {
                String(plain, StandardCharsets.UTF_8)
            } finally {
                plain.fill(0)
            }
        } catch (err: MobileVaultException) {
            throw err
        } catch (_: Exception) {
            throw MobileVaultException.AuthenticationFailed()
        }
    }

    override fun deleteSecret(service: String, account: String) {
        val alias = keyAlias(service, account)
        val file = blobFile(alias)
        var wipeError: String? = null

        if (file.exists()) {
            try {
                if (file.isFile && file.length() > 0L) {
                    val zeroLen = file.length().coerceAtMost(65_536L).toInt()
                    val zeroes = ByteArray(zeroLen)
                    FileOutputStream(file, false).use { fos ->
                        fos.write(zeroes)
                        fos.flush()
                        fos.fd.sync()
                    }
                }
                if (!file.delete() && file.exists()) {
                    wipeError = "Failed to delete sealed keystore blob ${file.name}."
                }
            } catch (err: Exception) {
                runCatching { file.delete() }
                wipeError = "Failed to zero-overwrite sealed keystore blob: ${err.message}"
            }
        }

        val ks = try {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        } catch (err: Exception) {
            throw MobileVaultException.Storage("Android Keystore load failed: ${err.message}")
        }

        if (ks.containsAlias(alias)) {
            try {
                ks.deleteEntry(alias)
            } catch (err: Exception) {
                throw MobileVaultException.Storage(
                    "Android Keystore deleteEntry failed: ${err.message}"
                )
            }
        }

        if (wipeError != null) {
            throw MobileVaultException.Storage(wipeError)
        }
        if (ks.containsAlias(alias) || file.exists()) {
            throw MobileVaultException.Storage(
                "Android Keystore failed to verify removal of secret alias and sealed blob."
            )
        }
    }

    private fun writeBlobAtomically(destFile: File, frame: ByteArray) {
        if (!blobsDir.exists() && !blobsDir.mkdirs()) {
            throw MobileVaultException.Storage("Unable to create keystore-sealed directory.")
        }
        val tempFile = File(blobsDir, ".tmp-${UUID.randomUUID()}.part")
        try {
            FileOutputStream(tempFile, false).use { fos ->
                fos.write(frame)
                fos.flush()
                fos.fd.sync()
            }
            if (!tempFile.renameTo(destFile)) {
                throw MobileVaultException.Storage("Atomic rename failed for ${destFile.name}.")
            }
        } catch (err: Exception) {
            runCatching { tempFile.delete() }
            if (err is MobileVaultException) throw err
            throw MobileVaultException.Storage("Failed to persist sealed blob: ${err.message}")
        }
    }

    private fun requiresBiometricAuth(secretKey: SecretKey): Boolean {
        val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
        val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as? KeyInfo
        return keyInfo?.isUserAuthenticationRequired == true
    }

    private fun authenticateCipherWithBiometricPrompt(
        cipher: Cipher,
        promptTitle: String,
    ): Cipher {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw MobileVaultException.AuthenticationFailed()
        }
        val activity = foregroundActivityRef.get()?.get()
            ?.takeIf { !it.isFinishing && !it.isDestroyed }
            ?: throw MobileVaultException.AuthenticationFailed()

        val mainExecutor = ContextCompat.getMainExecutor(activity)
        val future = CompletableFuture<Cipher>()

        mainExecutor.execute {
            if (activity.isFinishing || activity.isDestroyed) {
                future.completeExceptionally(MobileVaultException.AuthenticationFailed())
                return@execute
            }
            try {
                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult,
                    ) {
                        future.complete(result.cryptoObject?.cipher ?: cipher)
                    }

                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence,
                    ) {
                        future.completeExceptionally(MobileVaultException.AuthenticationFailed())
                    }
                }
                val biometricPrompt = BiometricPrompt(activity, mainExecutor, callback)
                val promptInfo = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(promptTitle.ifBlank { "Unlock Coyote" })
                    .setSubtitle("Hardware biometric verification")
                    .setNegativeButtonText("Cancel")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setConfirmationRequired(false)
                    .build()
                biometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
            } catch (_: Exception) {
                future.completeExceptionally(MobileVaultException.AuthenticationFailed())
            }
        }

        return try {
            future.get(60, TimeUnit.SECONDS)
        } catch (_: Exception) {
            throw MobileVaultException.AuthenticationFailed()
        }
    }

    private fun createHardwareKey(alias: String, requireBiometric: Boolean): SecretKey {
        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            appContext.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        return try {
            generateKeyWithSpec(alias, requireBiometric, useStrongBox = hasStrongBox)
        } catch (_: Exception) {
            generateKeyWithSpec(alias, requireBiometric, useStrongBox = false)
        }
    }

    private fun generateKeyWithSpec(
        alias: String,
        requireBiometric: Boolean,
        useStrongBox: Boolean,
    ): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUnlockedDeviceRequired(true)
            .setKeySize(256)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        if (requireBiometric) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun blobFile(alias: String): File = File(blobsDir, "$alias.sealed")

    private fun keyAlias(service: String, account: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$service::$account".toByteArray(StandardCharsets.UTF_8))
        return "coyote_" + digest.joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEYSTORE_TRANSFORMATION = "AES/GCM/NoPadding"
        private val foregroundActivityRef =
            AtomicReference<WeakReference<FragmentActivity>?>(null)

        fun attachForegroundActivity(activity: FragmentActivity) {
            foregroundActivityRef.set(WeakReference(activity))
        }

        fun detachForegroundActivity(activity: FragmentActivity) {
            val current = foregroundActivityRef.get()
            if (current?.get() === activity) {
                foregroundActivityRef.compareAndSet(current, null)
            }
        }
    }
}
