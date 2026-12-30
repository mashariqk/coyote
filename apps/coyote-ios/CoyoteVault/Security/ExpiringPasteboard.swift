// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Concealed, local-only expiring pasteboard helper blocking Universal Clipboard Continuity sync.

import Foundation
import UIKit
import UniformTypeIdentifiers

/// Writes secrets to `UIPasteboard.general` marked `localOnly` with an automatic 30-second expiry.
public enum ExpiringPasteboard {
    public static let defaultTtlSeconds: TimeInterval = 30

    public static func copySecret(_ secret: String, ttlSeconds: TimeInterval = defaultTtlSeconds) {
        let expiration = Date().addingTimeInterval(max(5, ttlSeconds))
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: secret]],
            options: [
                .localOnly: true,
                .expirationDate: expiration,
            ]
        )
    }

    public static func copyPublicText(_ value: String) {
        UIPasteboard.general.string = value
    }

    public static func clearNow() {
        UIPasteboard.general.items = []
    }
}
