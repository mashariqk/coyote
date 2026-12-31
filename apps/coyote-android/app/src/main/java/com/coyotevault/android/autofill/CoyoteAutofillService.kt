// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Android `AutofillService` resolving either a verified HTTPS (or loopback `http://`) browser
// subtree origin from an allowlisted browser package or a cryptographic APK signing-certificate
// origin (`android://<64-hex-sha256>@<package>`) when zero `webDomain` nodes exist, delegating all
// authentication, single-item decryption, and locked credential saves to `AutofillAuthActivity`
// and Rust (`crates/vault-uniffi`).

package com.coyotevault.android.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import com.coyotevault.android.ui.CoyoteVaultRuntime
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class CoyoteAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null || cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }
        val resolved = CoyoteAutofillStructureParser.parseAndResolve(this, structure)
        if (resolved == null) {
            callback.onSuccess(null)
            return
        }

        val vault = CoyoteVaultRuntime.get(applicationContext)
        try {
            val st = vault.status()
            if (!st.vaultExists) {
                callback.onSuccess(null)
                return
            }

            if (!st.unlocked) {
                val autofillIds = listOfNotNull(resolved.usernameId, resolved.passwordId)
                    .toTypedArray()
                if (autofillIds.isEmpty()) {
                    callback.onSuccess(null)
                    return
                }
                val ticketId = AutofillPendingTicketStore.mintFill(
                    AutofillPendingTicket(
                        origin = resolved.origin,
                        usernameId = resolved.usernameId,
                        passwordId = resolved.passwordId,
                        candidateItemId = null,
                        createdElapsedMs = SystemClock.elapsedRealtime(),
                    )
                )
                val pendingIntent = buildAuthPendingIntent(ticketId)
                val label = if (st.biometricEnrolled && !st.lockedByHarvestGuard) {
                    "Unlock Coyote Vault with Biometrics"
                } else {
                    "Unlock Coyote Vault"
                }
                val authPresentation = RemoteViews(
                    packageName,
                    android.R.layout.simple_list_item_1,
                ).apply {
                    setTextViewText(android.R.id.text1, label)
                }
                val responseBuilder = FillResponse.Builder()
                    .setAuthentication(autofillIds, pendingIntent.intentSender, authPresentation)
                attachSaveInfo(responseBuilder, resolved)
                callback.onSuccess(responseBuilder.build())
                return
            }

            // Unlocked session: rank non-secret candidates (`0` decrypts!) and attach per-dataset
            // `PendingIntent` authentication so ONLY the single user-tapped item is decrypted!
            val candidates = vault.autofillCandidatesForOrigin(resolved.origin, null)
            if (candidates.isEmpty()) {
                callback.onSuccess(buildSaveOnlyResponse(resolved))
                return
            }

            val responseBuilder = FillResponse.Builder()
            var addedDatasets = 0
            for (candidate in candidates.take(8)) {
                if (cancellationSignal.isCanceled) break
                val ticketId = AutofillPendingTicketStore.mintFill(
                    AutofillPendingTicket(
                        origin = resolved.origin,
                        usernameId = resolved.usernameId,
                        passwordId = resolved.passwordId,
                        candidateItemId = candidate.itemId,
                        createdElapsedMs = SystemClock.elapsedRealtime(),
                    )
                )
                val datasetPendingIntent = buildAuthPendingIntent(ticketId)
                val subtitle = if (candidate.username.isNotBlank()) {
                    "${candidate.title} (${candidate.username})"
                } else {
                    candidate.title
                }
                val presentation = RemoteViews(
                    packageName,
                    android.R.layout.simple_list_item_1,
                ).apply {
                    setTextViewText(android.R.id.text1, subtitle)
                }
                val datasetBuilder = Dataset.Builder()
                    .setAuthentication(datasetPendingIntent.intentSender)
                resolved.usernameId?.let { uid ->
                    datasetBuilder.setValue(uid, null, presentation)
                }
                resolved.passwordId?.let { pid ->
                    datasetBuilder.setValue(pid, null, presentation)
                }
                responseBuilder.addDataset(datasetBuilder.build())
                addedDatasets += 1
            }

            if (addedDatasets == 0) {
                callback.onSuccess(null)
                return
            }
            attachSaveInfo(responseBuilder, resolved)
            callback.onSuccess(responseBuilder.build())
        } catch (_: Exception) {
            callback.onSuccess(null)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onFailure("Unable to inspect fields to save credentials.")
            return
        }
        val resolved = CoyoteAutofillStructureParser.parseAndResolve(this, structure)
        val password = resolved?.passwordValue?.trim().orEmpty()
        if (resolved == null || password.isEmpty()) {
            callback.onFailure("Unable to verify app or origin to save credentials.")
            return
        }
        val username = resolved.usernameValue.orEmpty().trim()

        val vault = CoyoteVaultRuntime.get(applicationContext)
        try {
            val st = vault.status()
            if (!st.vaultExists) {
                callback.onFailure("Create or pair a Coyote Vault before saving credentials.")
                return
            }
            if (!st.unlocked) {
                val passwordChars = password.toCharArray()
                val saveTicketId = try {
                    AutofillPendingTicketStore.mintSave(
                        AutofillPendingSaveTicket(
                            origin = resolved.origin,
                            displayTitle = resolved.displayTitle,
                            username = username,
                            passwordChars = passwordChars,
                            createdElapsedMs = SystemClock.elapsedRealtime(),
                        )
                    )
                } finally {
                    passwordChars.fill('\u0000')
                }
                val savePendingIntent = buildSavePendingIntent(saveTicketId)
                callback.onSuccess(savePendingIntent.intentSender)
                return
            }
            vault.saveLogin(
                itemId = null,
                title = resolved.displayTitle,
                username = username,
                password = password,
                url = resolved.origin,
                totpUri = null,
                preserveExistingTotp = false,
                notes = null,
                favorite = false,
                tags = emptyList(),
            )
            callback.onSuccess()
        } catch (_: Exception) {
            callback.onFailure("Unable to save credentials to Coyote Vault.")
        }
    }

    private fun buildAuthPendingIntent(ticketId: String): PendingIntent {
        val intent = Intent(this, AutofillAuthActivity::class.java).apply {
            action = "com.coyotevault.android.AUTOFILL_AUTH_$ticketId"
            putExtra(AutofillPendingTicketStore.EXTRA_TICKET_ID, ticketId)
        }
        val mutableFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE
        } else {
            0
        }
        return PendingIntent.getActivity(
            this,
            requestCodeSeq.incrementAndGet(),
            intent,
            mutableFlag or PendingIntent.FLAG_CANCEL_CURRENT,
        )
    }

    private fun buildSavePendingIntent(saveTicketId: String): PendingIntent {
        val intent = Intent(this, AutofillAuthActivity::class.java).apply {
            action = "com.coyotevault.android.AUTOFILL_SAVE_$saveTicketId"
            putExtra(AutofillPendingTicketStore.EXTRA_SAVE_TICKET_ID, saveTicketId)
        }
        val immutableFlag = PendingIntent.FLAG_IMMUTABLE
        return PendingIntent.getActivity(
            this,
            requestCodeSeq.incrementAndGet(),
            intent,
            immutableFlag or PendingIntent.FLAG_CANCEL_CURRENT,
        )
    }

    private fun buildSaveOnlyResponse(resolved: ResolvedAutofillStructure): FillResponse? {
        val builder = FillResponse.Builder()
        if (!attachSaveInfo(builder, resolved)) return null
        return builder.build()
    }

    private fun attachSaveInfo(
        builder: FillResponse.Builder,
        resolved: ResolvedAutofillStructure,
    ): Boolean {
        val uid = resolved.usernameId
        val pid = resolved.passwordId ?: return false
        val ids = if (uid != null) arrayOf(uid, pid) else arrayOf(pid)
        val type = if (uid != null) {
            SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
        } else {
            SaveInfo.SAVE_DATA_TYPE_PASSWORD
        }
        builder.setSaveInfo(SaveInfo.Builder(type, ids).build())
        return true
    }

    companion object {
        private val requestCodeSeq = AtomicInteger(1000)
    }
}

internal data class ResolvedAutofillStructure(
    val origin: String,
    val displayTitle: String,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val usernameValue: String?,
    val passwordValue: String?,
)

internal data class AutofillPendingTicket(
    val origin: String,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val candidateItemId: String?,
    val createdElapsedMs: Long,
)

internal class AutofillPendingSaveTicket(
    val origin: String,
    val displayTitle: String,
    val username: String,
    passwordChars: CharArray,
    val createdElapsedMs: Long,
) {
    private var passwordBuf: CharArray? = passwordChars.copyOf()

    @Synchronized
    fun takePassword(): String? {
        val buf = passwordBuf ?: return null
        passwordBuf = null
        return try {
            String(buf)
        } finally {
            buf.fill('\u0000')
        }
    }

    @Synchronized
    fun scrub() {
        passwordBuf?.fill('\u0000')
        passwordBuf = null
    }
}

internal object AutofillPendingTicketStore {
    const val EXTRA_TICKET_ID = "com.coyotevault.android.extra.AUTOFILL_TICKET_ID"
    const val EXTRA_SAVE_TICKET_ID = "com.coyotevault.android.extra.AUTOFILL_SAVE_TICKET_ID"
    private const val TICKET_TTL_MS = 120_000L
    private const val MAX_ACTIVE_TICKETS = 64
    private val csprng = SecureRandom()
    private val fillTickets = ConcurrentHashMap<String, AutofillPendingTicket>()
    private val saveTickets = ConcurrentHashMap<String, AutofillPendingSaveTicket>()

    fun mintFill(ticket: AutofillPendingTicket): String {
        pruneExpired()
        if (fillTickets.size >= MAX_ACTIVE_TICKETS) {
            val oldestKey = fillTickets.entries.minByOrNull { it.value.createdElapsedMs }?.key
            if (oldestKey != null) {
                fillTickets.remove(oldestKey)
            }
        }
        val id = generateRandomHexId()
        fillTickets[id] = ticket
        return id
    }

    fun peekFill(ticketId: String?): AutofillPendingTicket? {
        if (ticketId.isNullOrBlank()) return null
        pruneExpired()
        val current = fillTickets[ticketId] ?: return null
        val age = SystemClock.elapsedRealtime() - current.createdElapsedMs
        return if (age in 0..TICKET_TTL_MS) {
            current
        } else {
            fillTickets.remove(ticketId)
            null
        }
    }

    fun consumeFill(ticketId: String?): AutofillPendingTicket? {
        if (ticketId.isNullOrBlank()) return null
        pruneExpired()
        val removed = fillTickets.remove(ticketId) ?: return null
        val age = SystemClock.elapsedRealtime() - removed.createdElapsedMs
        return removed.takeIf { age in 0..TICKET_TTL_MS }
    }

    fun mintSave(ticket: AutofillPendingSaveTicket): String {
        pruneExpired()
        if (saveTickets.size >= MAX_ACTIVE_TICKETS) {
            val oldestKey = saveTickets.entries.minByOrNull { it.value.createdElapsedMs }?.key
            if (oldestKey != null) {
                saveTickets.remove(oldestKey)?.scrub()
            }
        }
        val id = generateRandomHexId()
        saveTickets[id] = ticket
        return id
    }

    fun peekSave(ticketId: String?): AutofillPendingSaveTicket? {
        if (ticketId.isNullOrBlank()) return null
        pruneExpired()
        val current = saveTickets[ticketId] ?: return null
        val age = SystemClock.elapsedRealtime() - current.createdElapsedMs
        return if (age in 0..TICKET_TTL_MS) {
            current
        } else {
            saveTickets.remove(ticketId)?.scrub()
            null
        }
    }

    fun consumeSave(ticketId: String?): AutofillPendingSaveTicket? {
        if (ticketId.isNullOrBlank()) return null
        pruneExpired()
        val removed = saveTickets.remove(ticketId) ?: return null
        val age = SystemClock.elapsedRealtime() - removed.createdElapsedMs
        return if (age in 0..TICKET_TTL_MS) {
            removed
        } else {
            removed.scrub()
            null
        }
    }

    private fun generateRandomHexId(): String {
        val randomBytes = ByteArray(16).also { csprng.nextBytes(it) }
        return randomBytes.joinToString("") { "%02x".format(it) }
    }

    private fun pruneExpired() {
        val now = SystemClock.elapsedRealtime()
        val expiredFillKeys = fillTickets.entries
            .filter { now - it.value.createdElapsedMs > TICKET_TTL_MS }
            .map { it.key }
        for (key in expiredFillKeys) {
            fillTickets.remove(key)
        }
        val expiredSaveKeys = saveTickets.entries
            .filter { now - it.value.createdElapsedMs > TICKET_TTL_MS }
            .map { it.key }
        for (key in expiredSaveKeys) {
            saveTickets.remove(key)?.scrub()
        }
    }
}

internal sealed interface CallerPackageTrust {
    data object Rejected : CallerPackageTrust
    data object VerifiedBrowser : CallerPackageTrust
    data class NativeApp(val origin: String) : CallerPackageTrust
}

internal object CoyoteAutofillStructureParser {
    internal val VERIFIED_BROWSER_SIGNERS: Map<String, Set<String>> = mapOf(
        "com.android.chrome" to setOf(
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83",
        ),
        "com.chrome.beta" to setOf(
            "da633d34b69e63ae2103b49d53ce052fc5f7f3c53aab94fdc2a208bdfd14249c",
            "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a",
        ),
        "com.chrome.dev" to setOf(
            "9044ee5fee4bbc5e21dd44665431c4eb1f1f71a32716a0bc927bcbb39233cabf",
            "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a",
        ),
        "com.chrome.canary" to setOf(
            "2019dfa1fb23efbf70c5bcd1443c5beab04f3f2ff4366e9ac1e3457639a24cfc",
        ),
        "org.mozilla.firefox" to setOf(
            "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04",
        ),
        "org.mozilla.firefox_beta" to setOf(
            "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04",
        ),
        "org.mozilla.fenix" to setOf(
            "5004779088e7f988d5bc5cc5f8798febf4f8cd084a1b2a46efd4c8ee4aeaf211",
        ),
        "org.mozilla.fennec_aurora" to setOf(
            "bc0488838d06f4ca6bf32386daab0dd8ebcf3e7730787459f62fb3cd14a1baaa",
        ),
        "org.mozilla.focus" to setOf(
            "6203a473be36d64ee37f87fa500edbc79eab930610ab9b9fa4ca7d5c1f1b4ffc",
        ),
        "org.mozilla.klar" to setOf(
            "6203a473be36d64ee37f87fa500edbc79eab930610ab9b9fa4ca7d5c1f1b4ffc",
        ),
        "com.brave.browser" to setOf(
            "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac",
        ),
        "com.brave.browser_beta" to setOf(
            "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac",
        ),
        "com.brave.browser_nightly" to setOf(
            "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac",
        ),
        "com.microsoft.emmx" to setOf(
            "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9",
        ),
        "com.microsoft.emmx.beta" to setOf(
            "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9",
        ),
        "com.microsoft.emmx.dev" to setOf(
            "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9",
        ),
        "com.microsoft.emmx.canary" to setOf(
            "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9",
        ),
        "com.sec.android.app.sbrowser" to setOf(
            "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42",
        ),
        "com.sec.android.app.sbrowser.beta" to setOf(
            "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42",
        ),
        "com.duckduckgo.mobile.android" to setOf(
            "bb7bb31c573c46a1da7fc5c528a6acf432108456feec50810c7f33694eb3d2d4",
        ),
        "com.vivaldi.browser" to setOf(
            "e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e",
        ),
        "com.vivaldi.browser.snapshot" to setOf(
            "e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e",
        ),
        "com.opera.browser" to setOf(
            "5d6afbf87f652af04647ada0df634cf22370900b164b09d50bd23aa2cb5285b8",
        ),
        "com.opera.browser.beta" to setOf(
            "5d6afbf87f652af04647ada0df634cf22370900b164b09d50bd23aa2cb5285b8",
        ),
        "com.opera.mini.native" to setOf(
            "57acbc525f1b2ebd19196cd6f014397cc910fd18841e0ae850febc3e1e593ff2",
        ),
        "app.vanadium.browser" to setOf(
            "c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3",
        ),
    )

    internal fun classifyCallerPackageTrust(
        callerPackage: String,
        selfPackage: String,
        certSha256Hex: String?,
    ): CallerPackageTrust {
        val normalizedDigest = certSha256Hex?.trim()?.lowercase()
        if (callerPackage.isBlank() ||
            callerPackage == selfPackage ||
            normalizedDigest == null ||
            !isLowerHex64(normalizedDigest)
        ) {
            return CallerPackageTrust.Rejected
        }
        val pinnedSigners = VERIFIED_BROWSER_SIGNERS[callerPackage]
        if (pinnedSigners != null) {
            return if (normalizedDigest in pinnedSigners) {
                CallerPackageTrust.VerifiedBrowser
            } else {
                CallerPackageTrust.Rejected
            }
        }
        return CallerPackageTrust.NativeApp(origin = "android://$normalizedDigest@$callerPackage")
    }

    private fun isLowerHex64(value: String): Boolean =
        value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }

    fun parseAndResolve(
        context: Context,
        structure: AssistStructure,
    ): ResolvedAutofillStructure? {
        val callerPackage = structure.activityComponent?.packageName ?: return null
        if (callerPackage == context.packageName) {
            return null
        }
        val certSha256Hex = computeSingleSignerSha256Hex(context, callerPackage)
        val callerTrust = classifyCallerPackageTrust(
            callerPackage = callerPackage,
            selfPackage = context.packageName,
            certSha256Hex = certSha256Hex,
        )
        val isVerifiedBrowser = when (callerTrust) {
            is CallerPackageTrust.Rejected -> return null
            is CallerPackageTrust.VerifiedBrowser -> true
            is CallerPackageTrust.NativeApp -> false
        }
        val acc = TraversalAccumulator()

        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            traverseNode(
                node = root,
                inheritedDomain = null,
                inheritedScheme = null,
                isVerifiedBrowser = isVerifiedBrowser,
                acc = acc,
            )
        }

        if (acc.sawUntrustedWebDomain || acc.sawInsecureWebScheme || acc.sawInvalidBrowserField) {
            return null
        }
        if (acc.usernameId == null && acc.passwordId == null) {
            return null
        }

        return when (callerTrust) {
            is CallerPackageTrust.Rejected -> null
            is CallerPackageTrust.VerifiedBrowser -> {
                // Browser packages MUST NEVER fall back to APK autofill; every captured field must
                // share one verified `https://` (or loopback `http://`) origin.
                val uOrigin = acc.usernameOrigin
                val pOrigin = acc.passwordOrigin
                if (acc.usernameId != null && uOrigin == null) return null
                if (acc.passwordId != null && pOrigin == null) return null
                if (uOrigin != null && pOrigin != null && uOrigin != pOrigin) return null
                val verifiedOrigin = pOrigin ?: uOrigin ?: return null
                val verifiedDomain = acc.passwordDomain ?: acc.usernameDomain ?: return null
                if (!isSanitizedWebDomain(verifiedDomain)) return null
                ResolvedAutofillStructure(
                    origin = verifiedOrigin,
                    displayTitle = verifiedDomain,
                    usernameId = acc.usernameId,
                    passwordId = acc.passwordId,
                    usernameValue = acc.usernameValue,
                    passwordValue = acc.passwordValue,
                )
            }
            is CallerPackageTrust.NativeApp -> {
                // Non-browser native Android app with zero `webDomain` nodes anywhere in the
                // hierarchy: bind cryptographically to single-signer APK SHA-256 certificate digest!
                ResolvedAutofillStructure(
                    origin = callerTrust.origin,
                    displayTitle = callerPackage,
                    usernameId = acc.usernameId,
                    passwordId = acc.passwordId,
                    usernameValue = acc.usernameValue,
                    passwordValue = acc.passwordValue,
                )
            }
        }
    }

    private fun traverseNode(
        node: AssistStructure.ViewNode,
        inheritedDomain: String?,
        inheritedScheme: String?,
        isVerifiedBrowser: Boolean,
        acc: TraversalAccumulator,
    ) {
        val rawDomain = node.webDomain
        val rawScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) node.webScheme else null

        var effectiveDomain = inheritedDomain
        var effectiveScheme = inheritedScheme

        if (rawDomain != null) {
            if (!isVerifiedBrowser) {
                // Any non-browser package setting `webDomain` fails closed immediately (neither
                // trusting `webDomain` nor falling back to APK autofill!).
                acc.sawUntrustedWebDomain = true
                return
            }
            if (rawDomain.isNotBlank()) {
                val cleaned = rawDomain.trim().lowercase()
                val normalizedScheme = normalizeAllowedWebScheme(rawScheme, cleaned)
                if (normalizedScheme == null) {
                    acc.sawInsecureWebScheme = true
                    effectiveDomain = cleaned
                    effectiveScheme = rawScheme.orEmpty()
                } else {
                    effectiveDomain = cleaned
                    effectiveScheme = normalizedScheme
                }
            }
        } else if (!rawScheme.isNullOrBlank()) {
            if (!isVerifiedBrowser) {
                acc.sawUntrustedWebDomain = true
                return
            }
            val normalizedScheme = if (!effectiveDomain.isNullOrBlank()) {
                normalizeAllowedWebScheme(rawScheme, effectiveDomain)
            } else if (rawScheme.equals("https", ignoreCase = true)) {
                "https"
            } else {
                null
            }
            if (normalizedScheme == null) {
                acc.sawInsecureWebScheme = true
                effectiveScheme = rawScheme
            } else {
                effectiveScheme = normalizedScheme
            }
        }

        if (node.visibility == View.VISIBLE && node.autofillId != null) {
            val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
            val idEntry = node.idEntry?.lowercase().orEmpty()
            val hintText = node.hint?.toString()?.lowercase().orEmpty()
            val textVal = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()

            val isPassword = hints.any { it.contains("password") } ||
                idEntry.contains("password") ||
                hintText.contains("password")
            val isUsername = !isPassword && (
                hints.any { it.contains("username") || it.contains("email") } ||
                    idEntry.contains("user") || idEntry.contains("email") ||
                    hintText.contains("email") || hintText.contains("username")
                )

            val verifiedScheme = if (!effectiveDomain.isNullOrBlank()) {
                normalizeAllowedWebScheme(effectiveScheme, effectiveDomain)
            } else {
                null
            }
            val verifiedSubtreeDomain = if (verifiedScheme != null) effectiveDomain else null
            val verifiedSubtreeOrigin = if (verifiedScheme != null && verifiedSubtreeDomain != null) {
                "$verifiedScheme://$verifiedSubtreeDomain"
            } else {
                null
            }

            if (isPassword) {
                if (isVerifiedBrowser && verifiedSubtreeOrigin == null) {
                    acc.sawInvalidBrowserField = true
                } else if (acc.passwordId == null) {
                    acc.passwordId = node.autofillId
                    acc.passwordValue = textVal
                    acc.passwordDomain = verifiedSubtreeDomain
                    acc.passwordOrigin = verifiedSubtreeOrigin
                } else if (isVerifiedBrowser && acc.passwordOrigin != verifiedSubtreeOrigin) {
                    acc.sawInvalidBrowserField = true
                }
            } else if (isUsername) {
                if (isVerifiedBrowser && verifiedSubtreeOrigin == null) {
                    acc.sawInvalidBrowserField = true
                } else if (acc.usernameId == null) {
                    acc.usernameId = node.autofillId
                    acc.usernameValue = textVal
                    acc.usernameDomain = verifiedSubtreeDomain
                    acc.usernameOrigin = verifiedSubtreeOrigin
                } else if (isVerifiedBrowser && acc.usernameOrigin != verifiedSubtreeOrigin) {
                    acc.sawInvalidBrowserField = true
                }
            }
        }

        for (i in 0 until node.childCount) {
            traverseNode(
                node = node.getChildAt(i),
                inheritedDomain = effectiveDomain,
                inheritedScheme = effectiveScheme,
                isVerifiedBrowser = isVerifiedBrowser,
                acc = acc,
            )
            if (acc.sawUntrustedWebDomain) return
        }
    }

    private fun normalizeAllowedWebScheme(rawScheme: String?, cleanedDomain: String): String? {
        if (rawScheme.equals("https", ignoreCase = true)) {
            return "https"
        }
        if (rawScheme.equals("http", ignoreCase = true) && isLoopbackWebDomain(cleanedDomain)) {
            return "http"
        }
        return null
    }

    private fun isLoopbackWebDomain(domain: String): Boolean {
        if (!isSanitizedWebDomain(domain)) return false
        val host: String
        val portPart: String?
        if (domain.startsWith("[")) {
            val closeIdx = domain.indexOf(']')
            if (closeIdx <= 1) return false
            host = domain.substring(0, closeIdx + 1)
            val rest = domain.substring(closeIdx + 1)
            portPart = when {
                rest.isEmpty() -> null
                rest.startsWith(":") -> rest.substring(1)
                else -> return false
            }
        } else {
            val colonIdx = domain.indexOf(':')
            if (colonIdx == -1) {
                host = domain
                portPart = null
            } else {
                if (domain.indexOf(':', colonIdx + 1) != -1) return false
                host = domain.substring(0, colonIdx)
                portPart = domain.substring(colonIdx + 1)
            }
        }
        if (portPart != null) {
            val port = portPart.toIntOrNull() ?: return false
            if (port !in 1..65535) return false
        }
        return host == "localhost" || host == "127.0.0.1" || host == "[::1]"
    }

    private fun isSanitizedWebDomain(domain: String): Boolean {
        if (domain.isEmpty() || domain.length > 253) return false
        if (domain.startsWith('.') || domain.endsWith('.') || domain.contains("..")) return false
        for (ch in domain) {
            val isAllowed = (ch in 'a'..'z') ||
                (ch in '0'..'9') ||
                ch == '-' ||
                ch == '.' ||
                ch == ':' ||
                ch == '[' ||
                ch == ']'
            if (!isAllowed || ch == '/' || ch == '@' || ch == '?' || ch == '#' || ch.isWhitespace()) {
                return false
            }
        }
        return true
    }

    private fun computeSingleSignerSha256Hex(
        context: Context,
        targetPackage: String,
    ): String? {
        return try {
            val pm = context.packageManager
            val signingInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    targetPackage,
                    PackageManager.PackageInfoFlags.of(
                        PackageManager.GET_SIGNING_CERTIFICATES.toLong()
                    ),
                ).signingInfo
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(
                    targetPackage,
                    PackageManager.GET_SIGNING_CERTIFICATES,
                ).signingInfo
            } ?: return null

            if (signingInfo.hasMultipleSigners()) {
                return null
            }
            val certBytes = signingInfo.apkContentsSigners?.firstOrNull()?.toByteArray()
                ?: return null
            val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
            digest.joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }

    private class TraversalAccumulator {
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var usernameValue: String? = null
        var passwordValue: String? = null
        var usernameDomain: String? = null
        var passwordDomain: String? = null
        var usernameOrigin: String? = null
        var passwordOrigin: String? = null
        var sawUntrustedWebDomain: Boolean = false
        var sawInsecureWebScheme: Boolean = false
        var sawInvalidBrowserField: Boolean = false
    }
}
