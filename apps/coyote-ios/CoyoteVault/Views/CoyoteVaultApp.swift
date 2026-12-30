// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// SwiftUI application entry point enforcing immediate App Switcher privacy shielding and
// background session locking.

import SwiftUI

@main
struct CoyoteVaultApp: App {
    @StateObject private var viewModel = CoyoteMobileViewModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ZStack {
                Group {
                    if let created = viewModel.createdKit {
                        RecoveryKitPresentationView(created: created) {
                            viewModel.acknowledgeRecoveryKit()
                        }
                    } else if viewModel.status.unlocked {
                        VaultWorkspaceView(viewModel: viewModel)
                    } else {
                        OnboardingAndUnlockView(viewModel: viewModel)
                    }
                }

                if scenePhase != .active {
                    PrivacyShieldOverlay()
                        .transition(.opacity)
                }
            }
            .preferredColorScheme(.dark)
            .onChange(of: scenePhase) { _, nextPhase in
                if nextPhase == .background {
                    viewModel.lockImmediately()
                }
            }
        }
    }
}

/// Opaque App Switcher shield hiding vault titles and secrets whenever the app leaves `.active`.
private struct PrivacyShieldOverlay: View {
    var body: some View {
        ZStack {
            Color(red: 0.04, green: 0.06, blue: 0.10)
                .ignoresSafeArea()
            VStack(spacing: 12) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 44, weight: .semibold))
                    .foregroundStyle(Color.yellow)
                Text("Coyote Vault")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.white)
                Text("Protected while inactive")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }
}
