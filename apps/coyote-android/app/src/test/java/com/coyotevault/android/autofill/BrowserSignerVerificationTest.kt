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
}
