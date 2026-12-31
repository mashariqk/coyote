// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// SwiftUI application entry point enforcing immediate App Switcher & screen-recording privacy
// shielding (`scenePhase != .active || UIScreen.main.isCaptured`) and background session locking
// while preserving any unacknowledged `createdKit` behind the privacy shield.

import SwiftUI
import UIKit

@main
struct CoyoteVaultApp: App {
    @StateObject private var viewModel = CoyoteMobileViewModel()
    @Environment(\.scenePhase) private var scenePhase
    @State private var isScreenCaptured: Bool = UIScreen.main.isCaptured

    var body: some Scene {
        WindowGroup {
            ZStack {
                Group {
                    if !viewModel.isContainerReady {
                        ContainerLockedFallbackView(viewModel: viewModel)
                    } else if let created = viewModel.createdKit {
                        RecoveryKitPresentationView(
                            title: "Save Your CYQ1 Recovery Kit",
                            blindChannelId: created.blindChannelId,
                            groupedCode: created.recoveryGroupedCode,
                            qrSize: Int(created.recoveryQrSize),
                            qrModules: created.recoveryQrModules,
                            requireConfirmation: true
                        ) {
                            viewModel.acknowledgeRecoveryKit()
                        }
                    } else if viewModel.status.unlocked {
                        VaultWorkspaceView(viewModel: viewModel)
                    } else {
                        OnboardingAndUnlockView(viewModel: viewModel)
                    }
                }

                if scenePhase != .active || isScreenCaptured {
                    PrivacyShieldOverlay(isScreenCaptured: isScreenCaptured)
                        .transition(.opacity)
                }
            }
            .preferredColorScheme(.dark)
            .onAppear {
                isScreenCaptured = UIScreen.main.isCaptured
                viewModel.refreshBiometryPresentation()
            }
            .onReceive(
                NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)
            ) { _ in
                isScreenCaptured = UIScreen.main.isCaptured
            }
            .onChange(of: scenePhase) { _, nextPhase in
                if nextPhase == .active {
                    viewModel.refreshBiometryPresentation()
                } else if nextPhase == .background {
                    viewModel.lockImmediately()
                }
            }
        }
    }
}

/// Graceful recovery screen shown if iOS `FileProtectionType.complete` storage is still locked.
private struct ContainerLockedFallbackView: View {
    @ObservedObject var viewModel: CoyoteMobileViewModel

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.iphone")
                .font(.system(size: 46, weight: .semibold))
                .foregroundStyle(.yellow)
            Text("Coyote Container Locked")
                .font(.title3.weight(.bold))
            Text(viewModel.errorMessage ?? "Unlock your device to access hardware-protected storage.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
            Button("Retry Initialization") {
                viewModel.retryContainerInitialization()
            }
            .buttonStyle(.borderedProminent)
            .tint(.yellow)
            .foregroundStyle(.black)
        }
        .padding(24)
    }
}

/// Opaque privacy shield hiding vault titles, secrets, and `CYQ1` QR codes during App Switcher
/// transitions, screen recording, or AirPlay mirroring.
private struct PrivacyShieldOverlay: View {
    let isScreenCaptured: Bool

    var body: some View {
        ZStack {
            Color(red: 0.04, green: 0.06, blue: 0.10)
                .ignoresSafeArea()
            VStack(spacing: 12) {
                Image(systemName: isScreenCaptured ? "eye.slash.circle.fill" : "lock.shield.fill")
                    .font(.system(size: 44, weight: .semibold))
                    .foregroundStyle(Color.yellow)
                Text("Coyote Vault")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.white)
                Text(
                    isScreenCaptured
                        ? "Protected while screen recording or mirroring is active"
                        : "Protected while inactive"
                )
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)
            }
        }
    }
}
