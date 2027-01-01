// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

package com.coyotevault.android.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialOption
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.coyotevault.android.ui.CoyoteVaultRuntime
import org.json.JSONObject
import uniffi.coyote_mobile.CoyoteMobileVault
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors

/**
 * Android 14+ Credential Manager provider serving Coyote Vault synced WebAuthn passkeys.
 *
 * Security invariants:
 * - Verifies caller browser package names and APK signing certificates strictly against
 *   [CoyoteAutofillStructureParser.VERIFIED_BROWSER_SIGNERS] AND passes the colon-formatted
 *   uppercase SHA-256 `privilegedAllowlist` JSON generated from that exact same map to
 *   [CallingAppInfo.getOrigin].
 * - Fails closed on unverified callers or non-HTTPS origins (except exact `localhost`).
 * - Gates every response on `status.vaultExists`, emits concrete [PublicKeyCredentialEntry]
 *   rows strictly for matching passkeys when unlocked (`0` decrypts), and emits a single
 *   [AuthenticationAction] when locked strictly if `mayHavePasskeyForRp` confirms a matching
 *   Keystore-HMAC RP tag (returning an empty response otherwise so non-Coyote sites are never
 *   hijacked).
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
        ioExecutor.execute {
            if (cancellationSignal.isCanceled) return@execute
            // Any new Credential Manager ceremony immediately revokes any lingering single-origin
            // `ACTION_UNLOCK` handoff lease so dismissed sheets never leak unlocked state.
            PasskeyUnlockHandoffLease.revokeAndLock()
            val origin = resolveVerifiedBrowserOrigin(this, request.callingAppInfo)
            if (origin == null) {
                if (!cancellationSignal.isCanceled) {
                    callback.onError(
                        CreatePublicKeyCredentialDomException(
                            SecurityError(),
                            "Caller origin is not verified.",
                        ),
                    )
                }
                return@execute
            }
            val vault = CoyoteVaultRuntime.get(applicationContext)
            val status = runCatching { vault.status() }.getOrNull()
            if (cancellationSignal.isCanceled) return@execute
            if (status == null || !status.vaultExists) {
                callback.onResult(BeginCreateCredentialResponse())
                return@execute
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
            if (!cancellationSignal.isCanceled) {
                callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(entry)))
            }
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        ioExecutor.execute {
            if (cancellationSignal.isCanceled) return@execute
            // Any new `onBeginGetCredentialRequest` revokes any lingering `ACTION_UNLOCK` handoff
            // lease so switching tabs/origins after dismissing a sheet never exposes unlocked items.
            PasskeyUnlockHandoffLease.revokeAndLock()
            val pkOptions = request.beginGetCredentialOptions
                .filterIsInstance<BeginGetPublicKeyCredentialOption>()
            if (pkOptions.isEmpty()) {
                callback.onResult(BeginGetCredentialResponse())
                return@execute
            }
            val origin = resolveVerifiedBrowserOrigin(this, request.callingAppInfo)
            if (origin == null) {
                if (!cancellationSignal.isCanceled) {
                    callback.onError(
                        GetPublicKeyCredentialDomException(
                            SecurityError(),
                            "Caller origin is not verified.",
                        ),
                    )
                }
                return@execute
            }
            val vault = CoyoteVaultRuntime.get(applicationContext)
            val status = runCatching { vault.status() }.getOrNull()
            if (cancellationSignal.isCanceled) return@execute
            if (status == null || !status.vaultExists) {
                callback.onResult(BeginGetCredentialResponse())
                return@execute
            }

            val unlockedEntries = if (status.unlocked && !status.lockedByHarvestGuard) {
                buildPublicKeyCredentialEntries(
                    context = this,
                    origin = origin,
                    options = pkOptions,
                    vault = vault,
                ).first
            } else {
                emptyList()
            }
            val hasMatchingRpTag = if (!status.unlocked || status.lockedByHarvestGuard) {
                pkOptions.any { pkOpt ->
                    if (cancellationSignal.isCanceled) return@any false
                    val rpId = extractRpIdFromRequestJson(pkOpt.requestJson) ?: return@any false
                    extractAllowCredentialIdsFromRequestJson(pkOpt.requestJson) ?: return@any false
                    runCatching {
                        vault.mayHavePasskeyForRp(origin, rpId.ifBlank { null })
                    }.getOrDefault(false)
                }
            } else {
                false
            }
            if (cancellationSignal.isCanceled) return@execute

            when (
                decideBeginGetStrategy(
                    vaultExists = status.vaultExists,
                    unlocked = status.unlocked,
                    lockedByHarvestGuard = status.lockedByHarvestGuard,
                    hasMatchingUnlockedCandidates = unlockedEntries.isNotEmpty(),
                    mayHaveLockedPasskeyForRp = hasMatchingRpTag,
                )
            ) {
                BeginGetStrategy.EMPTY -> {
                    callback.onResult(BeginGetCredentialResponse())
                }
                BeginGetStrategy.UNLOCKED_ENTRIES -> {
                    callback.onResult(BeginGetCredentialResponse(credentialEntries = unlockedEntries))
                }
                BeginGetStrategy.LOCKED_AUTH_ACTION -> {
                    val reqCode = nextRequestCode()
                    val intent = Intent(this, PasskeyAuthActivity::class.java).apply {
                        action = "com.coyotevault.android.PASSKEY_UNLOCK_$reqCode"
                        putExtra(PasskeyAuthActivity.EXTRA_ACTION, PasskeyAuthActivity.ACTION_UNLOCK)
                        putExtra(PasskeyAuthActivity.EXTRA_ORIGIN, origin)
                    }
                    val pending = PendingIntent.getActivity(
                        this,
                        reqCode,
                        intent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                    )
                    val authAction = AuthenticationAction(
                        title = "Coyote Vault",
                        pendingIntent = pending,
                    )
                    callback.onResult(
                        BeginGetCredentialResponse(authenticationActions = listOf(authAction)),
                    )
                }
            }
        }
    }

    override fun onClearCredentialStateRequest(
        request: androidx.credentials.provider.ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, androidx.credentials.exceptions.ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    internal enum class BeginGetStrategy {
        EMPTY,
        UNLOCKED_ENTRIES,
        LOCKED_AUTH_ACTION,
    }

    companion object {
        private val requestRng = SecureRandom()
        private val ioExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "coyote-cred-provider-io").apply { isDaemon = true }
        }

        internal fun decideBeginGetStrategy(
            vaultExists: Boolean,
            unlocked: Boolean,
            lockedByHarvestGuard: Boolean,
            hasMatchingUnlockedCandidates: Boolean,
            mayHaveLockedPasskeyForRp: Boolean,
        ): BeginGetStrategy {
            if (!vaultExists) return BeginGetStrategy.EMPTY
            if (unlocked && !lockedByHarvestGuard) {
                return if (hasMatchingUnlockedCandidates) {
                    BeginGetStrategy.UNLOCKED_ENTRIES
                } else {
                    BeginGetStrategy.EMPTY
                }
            }
            return if (mayHaveLockedPasskeyForRp) {
                BeginGetStrategy.LOCKED_AUTH_ACTION
            } else {
                BeginGetStrategy.EMPTY
            }
        }

        internal fun nextRequestCode(): Int = requestRng.nextInt(Int.MAX_VALUE - 1) + 1

        internal fun sha256HexUtf8(value: String): String =
            MessageDigest.getInstance("SHA-256")
                .digest(value.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }

        /**
         * Parses optional `rpId` from WebAuthn request JSON, returning `null` on malformed JSON
         * so callers fail closed instead of probing fallback hosts on corrupt inputs.
         */
        internal fun extractRpIdFromRequestJson(rawJson: String): String? =
            runCatching {
                JSONObject(rawJson).optString("rpId").trim()
            }.getOrNull()

        /**
         * Validates and filters a list of candidate `allowCredentials` IDs, failing closed (`null`)
         * when `hadNonEmptyArray` is true yet zero Coyote-compatible IDs (`1..=128` chars, no `,`
         * or NUL) survive, or when `totalCount > 64` — preventing a non-empty `allowCredentials`
         * list from silently widening into a discoverable match-all query.
         */
        internal fun validateAllowCredentialIds(
            hadNonEmptyArray: Boolean,
            totalCount: Int,
            rawIds: List<String?>,
        ): List<String>? {
            if (!hadNonEmptyArray || totalCount == 0) return emptyList()
            if (totalCount > 64) return null
            val out = mutableListOf<String>()
            for (raw in rawIds) {
                val id = raw?.trim() ?: return null
                if (id.isEmpty() || id.length > 128 || id.contains(',') || id.contains('\u0000')) {
                    continue
                }
                out.add(id)
            }
            return if (out.isEmpty()) null else out
        }

        /**
         * Validates and filters `excludeCredentials` IDs, failing closed (`null`) on `> 64`
         * entries or malformed/blank/comma/NUL IDs while skipping `> 128`-char external/hardware
         * credential IDs (returning `emptyList()` when all entries are external so registration
         * on accounts with existing hardware keys still succeeds).
         */
        internal fun validateExcludeCredentialIds(
            totalCount: Int,
            rawIds: List<String?>,
        ): List<String>? {
            if (totalCount == 0) return emptyList()
            if (totalCount > 64) return null
            val out = mutableListOf<String>()
            for (raw in rawIds) {
                val id = raw?.trim() ?: return null
                if (id.isEmpty() || id.contains(',') || id.contains('\u0000')) {
                    return null
                }
                if (id.length <= 128) {
                    out.add(id)
                }
            }
            return out
        }

        /**
         * Extracts `excludeCredentials` IDs from WebAuthn registration JSON, failing closed
         * (`null`) on malformed JSON, non-array values, `> 64` entries, or malformed elements
         * while filtering external `> 128`-char hardware-key IDs cleanly.
         */
        internal fun extractExcludeCredentialIdsFromRequestJson(rawJson: String): List<String>? =
            runCatching {
                val parsed = JSONObject(rawJson)
                if (!parsed.has("excludeCredentials") || parsed.isNull("excludeCredentials")) {
                    return emptyList()
                }
                val arr = parsed.optJSONArray("excludeCredentials") ?: return null
                val rawIds = mutableListOf<String?>()
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: return null
                    rawIds.add(obj.optString("id"))
                }
                validateExcludeCredentialIds(totalCount = arr.length(), rawIds = rawIds)
            }.getOrNull()

        /**
         * Extracts `allowCredentials` IDs from WebAuthn request JSON, failing closed (`null`) on
         * malformed JSON, `> 64` entries, invalid descriptor objects, or when a non-empty
         * `allowCredentials` array contains zero Coyote-sized IDs (`1..=128` chars).
         */
        internal fun extractAllowCredentialIdsFromRequestJson(rawJson: String): List<String>? =
            runCatching {
                val parsed = JSONObject(rawJson)
                if (!parsed.has("allowCredentials") || parsed.isNull("allowCredentials")) {
                    return emptyList()
                }
                val arr = parsed.optJSONArray("allowCredentials") ?: return null
                val rawIds = mutableListOf<String?>()
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: return null
                    rawIds.add(obj.optString("id"))
                }
                validateAllowCredentialIds(
                    hadNonEmptyArray = arr.length() > 0,
                    totalCount = arr.length(),
                    rawIds = rawIds,
                )
            }.getOrNull()

        internal fun buildPublicKeyCredentialEntries(
            context: Context,
            origin: String,
            options: List<BeginGetCredentialOption>,
            vault: CoyoteMobileVault,
        ): Pair<List<PublicKeyCredentialEntry>, Set<String>> {
            val entries = mutableListOf<PublicKeyCredentialEntry>()
            val matchedItemIds = mutableSetOf<String>()
            val seenKeys = mutableSetOf<Pair<String, String>>()
            var pkOptionIndex = -1
            for (option in options) {
                val pkOpt = option as? BeginGetPublicKeyCredentialOption ?: continue
                pkOptionIndex += 1
                val rpId = extractRpIdFromRequestJson(pkOpt.requestJson) ?: continue
                val allowIds = extractAllowCredentialIdsFromRequestJson(pkOpt.requestJson) ?: continue
                val reqSha256 = sha256HexUtf8(pkOpt.requestJson)
                val matched = runCatching {
                    vault.passkeyCandidatesForRp(origin, rpId.ifBlank { null }, allowIds)
                }.getOrDefault(emptyList())
                for (candidate in matched) {
                    val dedupeKey = pkOpt.id to candidate.itemId
                    if (!seenKeys.add(dedupeKey)) continue
                    matchedItemIds.add(candidate.itemId)
                    val reqCode = nextRequestCode()
                    val intent = Intent(context, PasskeyAuthActivity::class.java).apply {
                        action = "com.coyotevault.android.PASSKEY_GET_$reqCode"
                        putExtra(PasskeyAuthActivity.EXTRA_ACTION, PasskeyAuthActivity.ACTION_GET)
                        putExtra(PasskeyAuthActivity.EXTRA_ORIGIN, origin)
                        putExtra(PasskeyAuthActivity.EXTRA_RP_ID, rpId.ifBlank { candidate.rpId })
                        putExtra(PasskeyAuthActivity.EXTRA_ITEM_ID, candidate.itemId)
                        putExtra(PasskeyAuthActivity.EXTRA_OPTION_ID, pkOpt.id)
                        putExtra(PasskeyAuthActivity.EXTRA_OPTION_REQUEST_SHA256, reqSha256)
                        putExtra(PasskeyAuthActivity.EXTRA_OPTION_INDEX, pkOptionIndex)
                    }
                    val pending = PendingIntent.getActivity(
                        context,
                        reqCode,
                        intent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                    )
                    val displayUser = candidate.userName
                        .ifBlank { candidate.username }
                        .ifBlank { candidate.title }
                        .ifBlank { candidate.rpId }
                    val displayTitle = candidate.title.ifBlank { candidate.rpId }
                    entries.add(
                        PublicKeyCredentialEntry.Builder(
                            context = context,
                            username = displayUser,
                            pendingIntent = pending,
                            beginGetPublicKeyCredentialOption = pkOpt,
                        )
                            .setDisplayName(displayTitle)
                            .build(),
                    )
                }
            }
            return entries to matchedItemIds
        }

        /**
         * Verifies a Credential Manager caller package and active APK signing certificate against
         * [CoyoteAutofillStructureParser.VERIFIED_BROWSER_SIGNERS] and derives the canonicalized
         * web origin via [CallingAppInfo.getOrigin] + Rust `canonicalizeAutofillOrigin`.
         */
        internal fun resolveVerifiedBrowserOrigin(
            context: Context,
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
            val info = packageManager.getPackageInfo(
                pkg,
                PackageManager.PackageInfoFlags.of(
                    PackageManager.GET_SIGNING_CERTIFICATES.toLong(),
                ),
            )
            val signing = info.signingInfo ?: return null
            if (signing.hasMultipleSigners()) return null
            val certBytes = signing.apkContentsSigners?.firstOrNull()?.toByteArray() ?: return null
            MessageDigest.getInstance("SHA-256").digest(certBytes)
                .joinToString("") { "%02x".format(it) }
        }.getOrNull()
    }
}
