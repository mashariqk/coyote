// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

package com.coyotevault.android.autofill

import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Android 14+ Credential Manager provider serving Coyote Vault synced WebAuthn passkeys.
 *
 * Security invariants:
 * - Verifies caller browser package names and APK signing certificates strictly against
 *   [CoyoteAutofillStructureParser.VERIFIED_BROWSER_SIGNERS] AND passes the colon-formatted
 *   uppercase SHA-256 `privilegedAllowlist` JSON generated from that exact same map to
 *   [CallingAppInfo.getOrigin].
 * - Fails closed on unverified callers or non-HTTPS origins (except exact `localhost`).
 * - Defers all vault decryption and signing to non-exported [PasskeyAuthActivity].
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class CoyoteCredentialProviderService : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val pkReq = request as? BeginCreatePublicKeyCredentialRequest
        if (pkReq == null) {
            callback.onResult(BeginCreateCredentialResponse())
            return
        }
        val origin = resolveVerifiedBrowserOrigin(this, request.callingAppInfo)
        if (origin == null) {
            callback.onError(CreateCredentialUnknownException("Caller origin is not verified."))
            return
        }
        val reqCode = nextRequestCode()
        val intent = Intent(this, PasskeyAuthActivity::class.java).apply {
            action = "com.coyotevault.android.PASSKEY_CREATE_$reqCode"
            putExtra(PasskeyAuthActivity.EXTRA_ACTION, PasskeyAuthActivity.ACTION_CREATE)
            putExtra(PasskeyAuthActivity.EXTRA_ORIGIN, origin)
        }
        val pending = PendingIntent.getActivity(
            this,
            reqCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
        )
        val entry = CreateEntry(
            accountName = "Coyote Vault",
            pendingIntent = pending,
            description = "Save synced passkey in Coyote Vault",
        )
        callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(entry)))
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val origin = resolveVerifiedBrowserOrigin(this, request.callingAppInfo)
        if (origin == null) {
            callback.onError(GetCredentialUnknownException("Caller origin is not verified."))
            return
        }
        val entries = mutableListOf<PublicKeyCredentialEntry>()
        for (option in request.beginGetCredentialOptions) {
            val pkOpt = option as? BeginGetPublicKeyCredentialOption ?: continue
            val rpId = runCatching {
                JSONObject(pkOpt.requestJson).optString("rpId")
            }.getOrNull().orEmpty()
            val reqCode = nextRequestCode()
            val intent = Intent(this, PasskeyAuthActivity::class.java).apply {
                action = "com.coyotevault.android.PASSKEY_GET_$reqCode"
                putExtra(PasskeyAuthActivity.EXTRA_ACTION, PasskeyAuthActivity.ACTION_GET)
                putExtra(PasskeyAuthActivity.EXTRA_ORIGIN, origin)
                putExtra(PasskeyAuthActivity.EXTRA_RP_ID, rpId)
            }
            val pending = PendingIntent.getActivity(
                this,
                reqCode,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            entries.add(
                PublicKeyCredentialEntry.Builder(
                    context = this,
                    username = rpId.ifBlank { "Coyote Vault Passkey" },
                    pendingIntent = pending,
                    beginGetPublicKeyCredentialOption = pkOpt,
                )
                    .setDisplayName("Sign in with Coyote Vault")
                    .build(),
            )
        }
        callback.onResult(BeginGetCredentialResponse(credentialEntries = entries))
    }

    override fun onClearCredentialStateRequest(
        request: androidx.credentials.provider.ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, androidx.credentials.exceptions.ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    companion object {
        private val requestRng = SecureRandom()

        private fun nextRequestCode(): Int = requestRng.nextInt(Int.MAX_VALUE - 1) + 1

        /**
         * Verifies a Credential Manager caller package and active APK signing certificate against
         * [CoyoteAutofillStructureParser.VERIFIED_BROWSER_SIGNERS] and derives the canonicalized
         * web origin via [CallingAppInfo.getOrigin] + Rust `canonicalizeAutofillOrigin`.
         */
        internal fun resolveVerifiedBrowserOrigin(
            context: android.content.Context,
            callingAppInfo: CallingAppInfo?,
        ): String? {
            callingAppInfo ?: return null
            val pkg = callingAppInfo.packageName
            val certHex = computeCallerSha256Hex(context.packageManager, pkg) ?: return null
            if (!CoyoteAutofillStructureParser.verifyPasskeyBrowserCaller(
                    pkg,
                    context.packageName,
                    certHex,
                )
            ) {
                return null
            }
            val allowlistJson =
                CoyoteAutofillStructureParser.buildVerifiedBrowserPrivilegedAllowlistJson()
            val rawOrigin = callingAppInfo.getOrigin(allowlistJson) ?: return null
            return uniffi.coyote_mobile.canonicalizeAutofillOrigin(rawOrigin)
        }

        private fun computeCallerSha256Hex(
            packageManager: PackageManager,
            pkg: String,
        ): String? = runCatching {
            val info = packageManager.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            val signing = info.signingInfo ?: return null
            if (signing.hasMultipleSigners()) return null
            val certBytes = signing.apkContentsSigners?.firstOrNull()?.toByteArray() ?: return null
            MessageDigest.getInstance("SHA-256").digest(certBytes)
                .joinToString("") { "%02x".format(it) }
        }.getOrNull()
    }
}
