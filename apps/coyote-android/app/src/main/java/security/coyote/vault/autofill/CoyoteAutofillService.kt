// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Android `AutofillService` resolving either a verified HTTPS browser subtree origin from an
// allowlisted browser package or a cryptographic APK signing-certificate origin
// (`android://<64-hex-sha256>@<package>`) when zero `webDomain` nodes exist, delegating all
// authentication and single-item decryption to `AutofillAuthActivity` and Rust.

package security.coyote.vault.autofill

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
import security.coyote.vault.ui.CoyoteVaultRuntime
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
                val ticketId = AutofillPendingTicketStore.mint(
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
                val ticketId = AutofillPendingTicketStore.mint(
                    AutofillPendingTicket(
                        origin = resolved.origin,
                        usernameId = resolved.usernameId,
                        passwordId = resolved.passwordId,
                        candidateItemId = candidate.itemId,
                        createdElapsedMs = SystemClock.elapsedRealtime(),
                    )
                )
                val datasetPendingIntent = buildAuthPendingIntent(ticketId)
                val presentation = RemoteViews(
                    packageName,
                    android.R.layout.simple_list_item_1,
                ).apply {
                    setTextViewText(
                        android.R.id.text1,
                        "${candidate.title} (${candidate.username})",
                    )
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
            callback.onFailure("Unable to verify app or HTTPS origin to save credentials.")
            return
        }

        val vault = CoyoteVaultRuntime.get(applicationContext)
        try {
            if (!vault.status().unlocked) {
                callback.onFailure("Unlock Coyote Vault to save new credentials.")
                return
            }
            vault.saveLogin(
                itemId = null,
                title = resolved.displayTitle,
                username = resolved.usernameValue.orEmpty().trim(),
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
            callback.onFailure("Unlock Coyote Vault to save new credentials.")
        }
    }

    private fun buildAuthPendingIntent(ticketId: String): PendingIntent {
        val intent = Intent(this, AutofillAuthActivity::class.java).apply {
            action = "security.coyote.vault.AUTOFILL_AUTH_$ticketId"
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

internal object AutofillPendingTicketStore {
    const val EXTRA_TICKET_ID = "security.coyote.vault.extra.AUTOFILL_TICKET_ID"
    private const val TICKET_TTL_MS = 120_000L
    private const val MAX_ACTIVE_TICKETS = 64
    private val csprng = SecureRandom()
    private val tickets = ConcurrentHashMap<String, AutofillPendingTicket>()

    fun mint(ticket: AutofillPendingTicket): String {
        pruneExpired()
        if (tickets.size >= MAX_ACTIVE_TICKETS) {
            val oldestKey = tickets.entries.minByOrNull { it.value.createdElapsedMs }?.key
            if (oldestKey != null) {
                tickets.remove(oldestKey)
            }
        }
        val randomBytes = ByteArray(16).also { csprng.nextBytes(it) }
        val id = randomBytes.joinToString("") { "%02x".format(it) }
        tickets[id] = ticket
        return id
    }

    fun consume(ticketId: String?): AutofillPendingTicket? {
        if (ticketId.isNullOrBlank()) return null
        pruneExpired()
        val removed = tickets.remove(ticketId) ?: return null
        val age = SystemClock.elapsedRealtime() - removed.createdElapsedMs
        return removed.takeIf { age in 0..TICKET_TTL_MS }
    }

    private fun pruneExpired() {
        val now = SystemClock.elapsedRealtime()
        val expiredKeys = tickets.entries
            .filter { now - it.value.createdElapsedMs > TICKET_TTL_MS }
            .map { it.key }
        for (key in expiredKeys) {
            tickets.remove(key)
        }
    }
}

internal object CoyoteAutofillStructureParser {
    private val VERIFIED_BROWSER_PACKAGES: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "org.mozilla.firefox",
        "org.mozilla.fenix",
        "org.mozilla.focus",
        "com.brave.browser",
        "com.microsoft.emmx",
        "com.sec.android.app.sbrowser",
        "com.duckduckgo.mobile.android",
        "com.vivaldi.browser",
        "org.chromium.chrome",
    )

    fun parseAndResolve(
        context: Context,
        structure: AssistStructure,
    ): ResolvedAutofillStructure? {
        val callerPackage = structure.activityComponent?.packageName ?: return null
        if (callerPackage == context.packageName) {
            return null
        }
        val isVerifiedBrowser = callerPackage in VERIFIED_BROWSER_PACKAGES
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

        if (isVerifiedBrowser) {
            // Browser packages MUST NEVER fall back to APK autofill; every captured field must
            // share one verified HTTPS `effectiveDomain`.
            val uDom = acc.usernameDomain
            val pDom = acc.passwordDomain
            if (acc.usernameId != null && uDom == null) return null
            if (acc.passwordId != null && pDom == null) return null
            if (uDom != null && pDom != null && uDom != pDom) return null
            val verifiedDomain = pDom ?: uDom ?: return null
            if (!isSanitizedWebDomain(verifiedDomain)) return null
            return ResolvedAutofillStructure(
                origin = "https://$verifiedDomain",
                displayTitle = verifiedDomain,
                usernameId = acc.usernameId,
                passwordId = acc.passwordId,
                usernameValue = acc.usernameValue,
                passwordValue = acc.passwordValue,
            )
        }

        // Non-browser native Android app with zero `webDomain` nodes anywhere in the hierarchy:
        // bind cryptographically to single-signer APK SHA-256 certificate digest!
        val certSha256Hex = computeSingleSignerSha256Hex(context, callerPackage) ?: return null
        return ResolvedAutofillStructure(
            origin = "android://$certSha256Hex@$callerPackage",
            displayTitle = callerPackage,
            usernameId = acc.usernameId,
            passwordId = acc.passwordId,
            usernameValue = acc.usernameValue,
            passwordValue = acc.passwordValue,
        )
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
                if (!rawScheme.equals("https", ignoreCase = true)) {
                    // Explicit `https` scheme is required; `null`, blank, or `http` fails closed!
                    acc.sawInsecureWebScheme = true
                    effectiveDomain = cleaned
                    effectiveScheme = rawScheme.orEmpty()
                } else {
                    effectiveDomain = cleaned
                    effectiveScheme = "https"
                }
            }
        } else if (!rawScheme.isNullOrBlank()) {
            if (!isVerifiedBrowser) {
                acc.sawUntrustedWebDomain = true
                return
            }
            if (!rawScheme.equals("https", ignoreCase = true)) {
                acc.sawInsecureWebScheme = true
                effectiveScheme = rawScheme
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

            val verifiedSubtreeDomain = if (
                !effectiveDomain.isNullOrBlank() &&
                effectiveScheme.equals("https", ignoreCase = true)
            ) {
                effectiveDomain
            } else {
                null
            }

            if (isPassword) {
                if (isVerifiedBrowser && verifiedSubtreeDomain == null) {
                    acc.sawInvalidBrowserField = true
                } else if (acc.passwordId == null) {
                    acc.passwordId = node.autofillId
                    acc.passwordValue = textVal
                    acc.passwordDomain = verifiedSubtreeDomain
                } else if (isVerifiedBrowser && acc.passwordDomain != verifiedSubtreeDomain) {
                    acc.sawInvalidBrowserField = true
                }
            } else if (isUsername) {
                if (isVerifiedBrowser && verifiedSubtreeDomain == null) {
                    acc.sawInvalidBrowserField = true
                } else if (acc.usernameId == null) {
                    acc.usernameId = node.autofillId
                    acc.usernameValue = textVal
                    acc.usernameDomain = verifiedSubtreeDomain
                } else if (isVerifiedBrowser && acc.usernameDomain != verifiedSubtreeDomain) {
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
        var sawUntrustedWebDomain: Boolean = false
        var sawInsecureWebScheme: Boolean = false
        var sawInvalidBrowserField: Boolean = false
    }
}
