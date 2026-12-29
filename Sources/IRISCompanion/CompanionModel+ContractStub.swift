// DELETE THIS FILE WHEN MERGING BUILDER 5A.
//
// A stand-in for the CompanionModel members named in the shared contract (specs/05-mac.md), so the 0.5.0 screens
// build before the engine lands. 5A's branch provides the real members with the same names; this file then clashes
// with them on purpose, so it cannot be left behind by accident. Nothing here reads files or keeps a secret.
//
// Assumed, to be checked at the merge: the three actions take the `SecretFinding` itself (not its id), and
// `secretResult` and `walletApps` are published like `secretScan`, so the window redraws when they change.
import AppKit
import IRISCore

extension CompanionModel {
    var secretScan: SecretScanProgress? { nil }
    var secretResult: SecretScanResult? { nil }
    var walletApps: [WalletAppResult] { [] }
    func startSecretScan(folders: [URL]) { problem = "The recovery-phrase search is not part of this development copy yet." }
    func cancelSecretScan() {}
    func ignoreSecret(_ finding: SecretFinding) {}
    func deleteSecretFile(_ finding: SecretFinding) {}
    func revealSecret(_ finding: SecretFinding) { NSWorkspace.shared.activateFileViewerSelecting([finding.url]) }
    func recheckWalletApps() {}
}
