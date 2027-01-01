// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

package com.coyotevault.android.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BrowserSignerVerificationTest {
    private val selfPkg = "com.coyotevault.android"
    private val attackerSha256 =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val nativeBankingSha256 =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

    @Test
    fun android_browser_allowlist_rejects_unpinned_or_mismatched_apk_certificates() {
        assertEquals(26, CoyoteAutofillStructureParser.VERIFIED_BROWSER_SIGNERS.size)
        for ((pkg, digests) in CoyoteAutofillStructureParser.VERIFIED_BROWSER_SIGNERS) {
            assertFalse("Pinned browser $pkg must have at least one SHA-256 digest", digests.isEmpty())
            for (digest in digests) {
                assertEquals("Digest for $pkg must be 64 lowercase hex chars", 64, digest.length)
                assertTrue(
                    "Digest for $pkg must be lowercase hex",
                    digest.all { it in '0'..'9' || it in 'a'..'f' },
                )
            }
        }

        // 1. Official pinned browsers with matching production SHA-256 certificate digests -> VERIFIED_BROWSER.
        assertEquals(
            CallerPackageTrust.VerifiedBrowser,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.android.chrome",
                selfPackage = selfPkg,
                certSha256Hex = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83",
            ),
        )
        assertEquals(
            CallerPackageTrust.VerifiedBrowser,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.chrome.beta",
                selfPackage = selfPkg,
                certSha256Hex = "DA633D34B69E63AE2103B49D53CE052FC5F7F3C53AAB94FDC2A208BDFD14249C",
            ),
        )
        assertEquals(
            CallerPackageTrust.VerifiedBrowser,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.chrome.beta",
                selfPackage = selfPkg,
                certSha256Hex = "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a",
            ),
        )
        assertEquals(
            CallerPackageTrust.VerifiedBrowser,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "org.mozilla.firefox",
                selfPackage = selfPkg,
                certSha256Hex = "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04",
            ),
        )
        assertEquals(
            CallerPackageTrust.VerifiedBrowser,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.brave.browser",
                selfPackage = selfPkg,
                certSha256Hex = "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac",
            ),
        )
        assertEquals(
            CallerPackageTrust.VerifiedBrowser,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.microsoft.emmx",
                selfPackage = selfPkg,
                certSha256Hex = "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9",
            ),
        )

        // 2. Spoofed / repackaged browser packages with attacker SHA-256 -> REJECTED
        //    (NEVER falling back to `android://` native APK autofill!).
        assertEquals(
            CallerPackageTrust.Rejected,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.android.chrome",
                selfPackage = selfPkg,
                certSha256Hex = attackerSha256,
            ),
        )
        assertEquals(
            CallerPackageTrust.Rejected,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "org.mozilla.firefox",
                selfPackage = selfPkg,
                certSha256Hex = attackerSha256,
            ),
        )
        assertEquals(
            CallerPackageTrust.Rejected,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "app.vanadium.browser",
                selfPackage = selfPkg,
                certSha256Hex = attackerSha256,
            ),
        )

        // 3. Unpinned packages (`org.cromite.cromite`, `com.example.banking`) with a valid single
        //    signer -> NATIVE_APP("android://<sha256>@<package>"), where `traverseNode` separately
        //    fails closed if any `AssistStructure` node sets `webDomain` or `webScheme`.
        assertEquals(
            CallerPackageTrust.NativeApp("android://$nativeBankingSha256@org.cromite.cromite"),
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "org.cromite.cromite",
                selfPackage = selfPkg,
                certSha256Hex = nativeBankingSha256,
            ),
        )
        assertEquals(
            CallerPackageTrust.NativeApp("android://$nativeBankingSha256@com.example.banking"),
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.example.banking",
                selfPackage = selfPkg,
                certSha256Hex = nativeBankingSha256.uppercase(),
            ),
        )

        // 4. `callerPackage == selfPackage`, `null` signer, or malformed digest -> REJECTED.
        assertEquals(
            CallerPackageTrust.Rejected,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = selfPkg,
                selfPackage = selfPkg,
                certSha256Hex = nativeBankingSha256,
            ),
        )
        assertEquals(
            CallerPackageTrust.Rejected,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.example.banking",
                selfPackage = selfPkg,
                certSha256Hex = null,
            ),
        )
        assertEquals(
            CallerPackageTrust.Rejected,
            CoyoteAutofillStructureParser.classifyCallerPackageTrust(
                callerPackage = "com.example.banking",
                selfPackage = selfPkg,
                certSha256Hex = "not-64-hex",
            ),
        )
    }

    @Test
    fun canonicalize_browser_web_origin_supports_idn_and_blocks_insecure_or_malformed_hosts() {
        CoyoteAutofillStructureParser.allowJvmOriginFallbackForTesting = true
        try {
            assertEquals(
                "https://xn--mnchen-3ya.de",
                CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "münchen.de"),
            )
            assertEquals(
                "https://xn--r8jz45g.jp:8443",
                CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("HTTPS", "例え.jp:8443"),
            )
            assertEquals(
                "https://example.com",
                CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "Example.COM:443"),
            )
            assertEquals(
                "http://[::1]:8080",
                CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("http", "[::1]:8080"),
            )
            assertEquals(
                "http://localhost",
                CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("http", "localhost:80"),
            )
            assertEquals(
                "https://[2001:db8:0:0:0:0:0:1]",
                CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "[2001:db8::1]"),
            )
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("http", "münchen.de"))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "evil.com@bank.com"))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "example.com/login"))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "example.com."))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("android", "com.android.chrome"))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "127.1"))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "0x7f000001"))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "2130706433"))
            assertEquals(null, CoyoteAutofillStructureParser.canonicalizeBrowserWebOrigin("https", "evil.123"))
        } finally {
            CoyoteAutofillStructureParser.allowJvmOriginFallbackForTesting = false
        }
    }

    @Test
    fun privileged_allowlist_json_is_generated_from_verified_browser_signers() {
        val allowlist = CoyoteAutofillStructureParser.buildVerifiedBrowserPrivilegedAllowlistJson()
        val chromeDigest =
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"
        val expectedColon = CoyoteAutofillStructureParser.formatColonSha256(chromeDigest)
        assertEquals(95, expectedColon.length)
        assertEquals(
            "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83",
            expectedColon,
        )
        assertTrue(allowlist.contains("\"package_name\":\"com.android.chrome\""))
        assertTrue(allowlist.contains(expectedColon))
        assertTrue(
            CoyoteAutofillStructureParser.verifyPasskeyBrowserCaller(
                callerPackage = "com.android.chrome",
                selfPackage = "com.coyotevault.android",
                certSha256Hex = chromeDigest,
            ),
        )
        assertFalse(
            CoyoteAutofillStructureParser.verifyPasskeyBrowserCaller(
                callerPackage = "com.android.chrome",
                selfPackage = "com.coyotevault.android",
                certSha256Hex = "0".repeat(64),
            ),
        )
        assertFalse(
            CoyoteAutofillStructureParser.verifyPasskeyBrowserCaller(
                callerPackage = "com.evil.browser",
                selfPackage = "com.coyotevault.android",
                certSha256Hex = chromeDigest,
            ),
        )
    }

    @Test
    fun credential_provider_begin_get_strategy_prevents_hijacking_unmatched_and_uninitialized_sites() {
        // 1. No vault configured -> EMPTY (never advertise passkeys before setup).
        assertEquals(
            CoyoteCredentialProviderService.BeginGetStrategy.EMPTY,
            CoyoteCredentialProviderService.decideBeginGetStrategy(
                vaultExists = false,
                unlocked = false,
                lockedByHarvestGuard = false,
                hasMatchingUnlockedCandidates = true,
                mayHaveLockedPasskeyForRp = true,
            ),
        )
        // 2. Locked with no Keystore-HMAC RP tag match -> EMPTY (zero hijacking).
        assertEquals(
            CoyoteCredentialProviderService.BeginGetStrategy.EMPTY,
            CoyoteCredentialProviderService.decideBeginGetStrategy(
                vaultExists = true,
                unlocked = false,
                lockedByHarvestGuard = false,
                hasMatchingUnlockedCandidates = false,
                mayHaveLockedPasskeyForRp = false,
            ),
        )
        // 3. Locked with Keystore-HMAC RP tag match -> LOCKED_AUTH_ACTION.
        assertEquals(
            CoyoteCredentialProviderService.BeginGetStrategy.LOCKED_AUTH_ACTION,
            CoyoteCredentialProviderService.decideBeginGetStrategy(
                vaultExists = true,
                unlocked = false,
                lockedByHarvestGuard = false,
                hasMatchingUnlockedCandidates = false,
                mayHaveLockedPasskeyForRp = true,
            ),
        )
        // 4. Unlocked with matching passkeys -> UNLOCKED_ENTRIES.
        assertEquals(
            CoyoteCredentialProviderService.BeginGetStrategy.UNLOCKED_ENTRIES,
            CoyoteCredentialProviderService.decideBeginGetStrategy(
                vaultExists = true,
                unlocked = true,
                lockedByHarvestGuard = false,
                hasMatchingUnlockedCandidates = true,
                mayHaveLockedPasskeyForRp = false,
            ),
        )
        // 5. Unlocked with zero matching passkeys -> EMPTY.
        assertEquals(
            CoyoteCredentialProviderService.BeginGetStrategy.EMPTY,
            CoyoteCredentialProviderService.decideBeginGetStrategy(
                vaultExists = true,
                unlocked = true,
                lockedByHarvestGuard = false,
                hasMatchingUnlockedCandidates = false,
                mayHaveLockedPasskeyForRp = true,
            ),
        )
        // 6. Harvest-locked with RP tag match -> LOCKED_AUTH_ACTION (forces Master Password unlock).
        assertEquals(
            CoyoteCredentialProviderService.BeginGetStrategy.LOCKED_AUTH_ACTION,
            CoyoteCredentialProviderService.decideBeginGetStrategy(
                vaultExists = true,
                unlocked = true,
                lockedByHarvestGuard = true,
                hasMatchingUnlockedCandidates = true,
                mayHaveLockedPasskeyForRp = true,
            ),
        )
    }

    @Test
    fun credential_provider_allow_credentials_validator_fails_closed_on_oversized_or_unusable_lists() {
        // Discoverable request (absent or empty allowCredentials) -> emptyList().
        assertEquals(
            emptyList<String>(),
            CoyoteCredentialProviderService.validateAllowCredentialIds(
                hadNonEmptyArray = false,
                totalCount = 0,
                rawIds = emptyList(),
            ),
        )
        // Normal valid Coyote-sized credential IDs -> retained verbatim.
        assertEquals(
            listOf("cred-1", "cred-2"),
            CoyoteCredentialProviderService.validateAllowCredentialIds(
                hadNonEmptyArray = true,
                totalCount = 2,
                rawIds = listOf("cred-1", "cred-2"),
            ),
        )
        // Non-empty allowCredentials containing ONLY > 128-char external/hardware IDs MUST fail
        // closed (`null`), NEVER widening to `emptyList()` (discoverable match-all).
        assertEquals(
            null,
            CoyoteCredentialProviderService.validateAllowCredentialIds(
                hadNonEmptyArray = true,
                totalCount = 1,
                rawIds = listOf("a".repeat(256)),
            ),
        )
        // > 64 allowCredentials entries -> fail closed (`null`).
        assertEquals(
            null,
            CoyoteCredentialProviderService.validateAllowCredentialIds(
                hadNonEmptyArray = true,
                totalCount = 65,
                rawIds = List(65) { "cred-$it" },
            ),
        )
        // Mixed list (one external 256-char ID + one valid Coyote ID) -> retains only valid Coyote ID.
        assertEquals(
            listOf("coyote-id"),
            CoyoteCredentialProviderService.validateAllowCredentialIds(
                hadNonEmptyArray = true,
                totalCount = 2,
                rawIds = listOf("x".repeat(256), "coyote-id"),
            ),
        )
        // `excludeCredentials` skips external >128-char hardware-key IDs (returning emptyList()
        // when all excluded IDs are external) while still failing closed on >64 or blank/NUL IDs.
        assertEquals(
            emptyList<String>(),
            CoyoteCredentialProviderService.validateExcludeCredentialIds(
                totalCount = 1,
                rawIds = listOf("y".repeat(200)),
            ),
        )
        assertEquals(
            listOf("coyote-id"),
            CoyoteCredentialProviderService.validateExcludeCredentialIds(
                totalCount = 2,
                rawIds = listOf("y".repeat(200), "coyote-id"),
            ),
        )
        assertEquals(
            null,
            CoyoteCredentialProviderService.validateExcludeCredentialIds(
                totalCount = 65,
                rawIds = List(65) { "cred-$it" },
            ),
        )
        assertEquals(
            null,
            CoyoteCredentialProviderService.validateExcludeCredentialIds(
                totalCount = 1,
                rawIds = listOf("bad,id"),
            ),
        )
    }

    @Test
    fun multi_option_passkey_selector_matches_exact_request_json_digest_index_and_rp_fallback() {
        val opt0 = """{"rpId":"sub.example.com","challenge":"Y2hhbGxlbmdlLTAwMDAwMQ"}"""
        val opt1 = """{"rpId":"example.com","challenge":"Y2hhbGxlbmdlLTAwMDAwMg"}"""
        val rpMap = mapOf(opt0 to "sub.example.com", opt1 to "example.com")
        val options = listOf(opt0, opt1)

        // 1. Exact SHA-256 requestJson digest selects the matching second option even if indices differ.
        assertEquals(
            opt1,
            PasskeyAuthActivity.selectMatchingOption(
                options = options,
                requestJsonOf = { it },
                requestedJsonSha256 = CoyoteCredentialProviderService.sha256HexUtf8(opt1),
                requestedPkOptionIndex = 0,
                fallbackRpId = "sub.example.com",
                rpIdOf = { rpMap[it] },
            ),
        )

        // 2. When JSON digest is absent/unmatched, exact PK option index selects the target option.
        assertEquals(
            opt1,
            PasskeyAuthActivity.selectMatchingOption(
                options = options,
                requestJsonOf = { it },
                requestedJsonSha256 = null,
                requestedPkOptionIndex = 1,
                fallbackRpId = "",
                rpIdOf = { rpMap[it] },
            ),
        )

        // 3. Mixed [PasswordOption, PK_0(sub.example.com), PK_1(example.com)]:
        //    unfiltered option ID "1" maps to PK_0 (`opt0`), NOT `pkOpts[1]` (`opt1`), and
        //    `fallbackRpId` resolves before unfiltered ID fallback.
        val allMixedOpts: List<Any> = listOf("PasswordOptionPlaceholder", opt0, opt1)
        assertEquals(
            opt0,
            PasskeyAuthActivity.selectMatchingOption(
                options = options,
                requestJsonOf = { it },
                requestedJsonSha256 = null,
                requestedPkOptionIndex = -1,
                fallbackRpId = "",
                unfilteredOptionById = allMixedOpts.getOrNull(1) as? String,
                rpIdOf = { rpMap[it] },
            ),
        )
        assertEquals(
            opt1,
            PasskeyAuthActivity.selectMatchingOption(
                options = options,
                requestJsonOf = { it },
                requestedJsonSha256 = null,
                requestedPkOptionIndex = -1,
                fallbackRpId = "example.com",
                unfilteredOptionById = allMixedOpts.getOrNull(1) as? String,
                rpIdOf = { rpMap[it] },
            ),
        )

        // 4. Multi-option request with explicit hints that match ZERO options fails closed (`null`)
        //    instead of silently signing `options[0]`.
        assertEquals(
            null,
            PasskeyAuthActivity.selectMatchingOption(
                options = options,
                requestJsonOf = { it },
                requestedJsonSha256 = "0".repeat(64),
                requestedPkOptionIndex = -1,
                fallbackRpId = "other.example.org",
                rpIdOf = { rpMap[it] },
            ),
        )

        // 5. Single-option request returns the sole option cleanly; empty list returns null.
        assertEquals(
            opt0,
            PasskeyAuthActivity.selectMatchingOption(
                options = listOf(opt0),
                requestJsonOf = { it },
                requestedJsonSha256 = "0".repeat(64),
                requestedPkOptionIndex = -1,
                fallbackRpId = "other.example.org",
                rpIdOf = { rpMap[it] },
            ),
        )
        assertEquals(
            null,
            PasskeyAuthActivity.selectMatchingOption(
                options = emptyList<String>(),
                requestJsonOf = { it },
                requestedJsonSha256 = null,
                requestedPkOptionIndex = 0,
                fallbackRpId = "example.com",
                rpIdOf = { rpMap[it] },
            ),
        )
    }
}
