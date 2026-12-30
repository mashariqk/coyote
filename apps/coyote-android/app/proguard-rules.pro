# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Keep JNA and Mozilla UniFFI FFI callback entry points intact under R8 minification.

-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.** { *; }
