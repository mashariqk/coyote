// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Sensitive clipboard helper flagging secrets with `EXTRA_IS_SENSITIVE` (hiding Android 13+ visual
// clipboard previews), tracking clip ownership/generation so public copies are never clobbered by
// stale timers, and scrubbing immediately on Velocity Guard lock.

package com.coyotevault.android.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.util.concurrent.atomic.AtomicLong

object SensitiveClipboard {
    private const val CLEAR_DELAY_MS = 30_000L
    private val mainHandler = Handler(Looper.getMainLooper())
    private val clipGeneration = AtomicLong(0L)
    @Volatile
    private var ownsSensitiveClip: Boolean = false
    private var pendingClear: Runnable? = null

    fun copySecret(context: Context, label: String, secret: String) {
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return
        val generation = clipGeneration.incrementAndGet()
        ownsSensitiveClip = true
        pendingClear?.let { mainHandler.removeCallbacks(it) }
        pendingClear = null

        val clip = ClipData.newPlainText(label, secret)
        clip.description.extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        manager.setPrimaryClip(clip)

        val clearTask = Runnable {
            if (clipGeneration.get() == generation && ownsSensitiveClip) {
                ownsSensitiveClip = false
                pendingClear = null
                scrubManagerClip(manager)
            }
        }
        pendingClear = clearTask
        mainHandler.postDelayed(clearTask, CLEAR_DELAY_MS)
    }

    fun copyPublicText(context: Context, label: String, value: String) {
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return
        clipGeneration.incrementAndGet()
        ownsSensitiveClip = false
        pendingClear?.let { mainHandler.removeCallbacks(it) }
        pendingClear = null
        manager.setPrimaryClip(ClipData.newPlainText(label, value))
    }

    fun clearNow(context: Context) {
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return
        clipGeneration.incrementAndGet()
        ownsSensitiveClip = false
        pendingClear?.let { mainHandler.removeCallbacks(it) }
        pendingClear = null
        scrubManagerClip(manager)
    }

    private fun scrubManagerClip(manager: ClipboardManager) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            manager.clearPrimaryClip()
        } else {
            manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}
