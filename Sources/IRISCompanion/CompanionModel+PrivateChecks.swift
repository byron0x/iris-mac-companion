import Foundation
import AppKit
import CryptoKit
import IRISCore
import IRISChecks

/// State of the private checks that is not shown directly. Secret results never leave memory:
/// they are not saved with the review, not part of the shared report and never logged.
final class PrivateCheckState {
    var control: SecretSearchControl?
    var fingerprints: [UUID: SecretFileFingerprint] = [:]
    var watching: SecretSearchControl?
    var walletCheck: Task<Void, Never>?
}

extension CompanionModel {
    static let ignoreAccount = "secret-ignore-key"
    static let ignoredTagsKey = "ignoredSecretTags"

    // MARK: Recovery-phrase search

    func startSecretScan(folders: [URL]) {
        guard secretScan == nil else { return }
        let control = SecretSearchControl()
        secretState.control = control
        secretScan = SecretScanProgress()
        let key = (try? Keychain.load(Self.ignoreAccount)).flatMap { $0 }.flatMap { $0.count == 32 ? SymmetricKey(data: $0) : nil }
        let ignored = Set(UserDefaults.standard.stringArray(forKey: Self.ignoredTagsKey) ?? [])
        let photos = PhotosScreenshots.enabled
        let update: @Sendable (SecretScanProgress) -> Void = { [weak self] value in
            Task { @MainActor in if let self, self.secretState.control === control { self.secretScan = value } }
        }
        Task { [weak self] in
            if photos { _ = await PhotosScreenshots.requestAccess() }
            let outcome = await Self.runOnSearchThread {
                let reader = CompanionMediaReader()
                var outcome = SecretSearch(roots: folders, reader: reader, control: control, ignoreKey: key, ignored: ignored, progress: update).run()
                if photos && !control.isCancelled {
                    let files = outcome.result.filesChecked + outcome.result.picturesChecked, found = Set(outcome.result.findings.map(\.url)).count
                    let pictures = PhotosScreenshots.search(reader: reader, control: control) { checked, total, more in
                        var value = SecretScanProgress()
                        value.checked = files + checked; value.total = files + total; value.found = found + more; value.current = "Photos"
                        update(value)
                    }
                    outcome.result.findings += pictures.findings
                    outcome.result.picturesChecked += pictures.checked
                    outcome.result.picturesNotReadClosely += pictures.notReadClosely
                    outcome.result.skipped += pictures.unreadable
                    outcome.result.cancelled = control.isCancelled
                }
                return outcome
            }
            guard let self, self.secretState.control === control else { return }
            self.secretState.control = nil
            self.secretState.fingerprints = outcome.fingerprints
            self.secretResult = outcome.result
            self.secretScan = nil
        }
    }

    func cancelSecretScan() { secretState.control?.cancel() }

    func revealSecret(_ finding: SecretFinding) {
        if finding.url.scheme == PhotosScreenshots.scheme {
            NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/Photos.app")); return
        }
        guard FileManager.default.fileExists(atPath: finding.url.path) else { removeSecretFindings(at: finding.url); return }
        NSWorkspace.shared.activateFileViewerSelecting([finding.url])
    }

    /// Hides this file's results until its contents change. Remembered as a keyed hash of the path
    /// and the contents; the key stays in the Keychain.
    func ignoreSecret(_ finding: SecretFinding) {
        guard let fingerprint = secretState.fingerprints[finding.id] else { removeSecretFindings(at: finding.url); return }
        do {
            let key: SymmetricKey
            if let stored = try Keychain.load(Self.ignoreAccount), stored.count == 32 { key = SymmetricKey(data: stored) }
            else { key = SymmetricKey(size: .bits256); try Keychain.save(Self.ignoreAccount, data: key.withUnsafeBytes { Data($0) }) }
            var tags = UserDefaults.standard.stringArray(forKey: Self.ignoredTagsKey) ?? []
            let tag = SecretIgnore.tag(key: key, path: fingerprint.path, contentSHA256: fingerprint.contentSHA256)
            if !tags.contains(tag) { tags.append(tag) }
            UserDefaults.standard.set(Array(tags.suffix(2_000)), forKey: Self.ignoredTagsKey)
            removeSecretFindings(at: finding.url)
        } catch {
            alert("IRIS could not remember this choice", "Unlock IRIS’s saved keys and try again. Nothing was changed.")
        }
    }

    /// Deletes the file straight away (not to the Trash) after a confirmation whose default is Cancel.
    func deleteSecretFile(_ finding: SecretFinding) {
        guard SecretRemoval.offered(for: finding), let fingerprint = secretState.fingerprints[finding.id] else { return }
        if let failure = SecretRemoval.verify(fingerprint, kind: finding.kind) { alert("IRIS has not deleted this file", failure.localizedDescription); return }
        let inCloud = finding.url.path.contains("/Library/Mobile Documents/") || (try? finding.url.resourceValues(forKeys: [.isUbiquitousItemKey]).isUbiquitousItem) == true
        let confirm = NSAlert()
        confirm.alertStyle = .critical
        confirm.messageText = "Delete “\(finding.url.lastPathComponent)” for good?"
        confirm.informativeText = "If this is your only copy, the wallet is gone for good. Write the \(finding.kind == .privateKey ? "key" : "words") down first.\n\nIRIS deletes the file straight away. It does not go to the Trash."
            + (inCloud ? " iCloud Drive keeps deleted files in Recently Deleted for 30 days." : "")
            + " Copies in Time Machine or other backups are not deleted."
        confirm.addButton(withTitle: "Cancel")
        let delete = confirm.addButton(withTitle: "Delete File")
        delete.hasDestructiveAction = true
        confirm.buttons[0].keyEquivalent = "\r"
        delete.keyEquivalent = ""
        guard confirm.runModal() == .alertSecondButtonReturn else { return }
        do {
            try SecretRemoval.delete(fingerprint, kind: finding.kind)
            removeSecretFindings(at: finding.url)
        } catch {
            alert("IRIS has not deleted this file", error.localizedDescription)
        }
    }

    func removeSecretFindings(at url: URL) {
        guard var result = secretResult else { return }
        let gone = result.findings.filter { $0.url == url }.map(\.id)
        result.findings.removeAll { $0.url == url }
        gone.forEach { secretState.fingerprints[$0] = nil }
        secretResult = result
    }

    /// Monitoring: new or changed files in Downloads and Desktop, screenshots included. A match is
    /// shown in this window only; it is never sent to the dashboard.
    func watchForSecrets(_ paths: [String]) {
        let home = NSHomeDirectory()
        let files = paths.filter { $0.hasPrefix(home + "/Downloads/") || $0.hasPrefix(home + "/Desktop/") }.prefix(200).map { URL(fileURLWithPath: $0) }
        guard !files.isEmpty, secretState.watching == nil else { return }
        let control = SecretSearchControl()
        secretState.watching = control
        let key = (try? Keychain.load(Self.ignoreAccount)).flatMap { $0 }.flatMap { $0.count == 32 ? SymmetricKey(data: $0) : nil }
        let ignored = Set(UserDefaults.standard.stringArray(forKey: Self.ignoredTagsKey) ?? [])
        Task { [weak self] in
            let outcome = await Self.runOnSearchThread { SecretSearch(roots: [], reader: CompanionMediaReader(), control: control, ignoreKey: key, ignored: ignored).check(files: Array(files)) }
            guard let self else { return }
            self.secretState.watching = nil
            guard !outcome.result.findings.isEmpty else { return }
            var result = self.secretResult ?? SecretScanResult()
            for finding in outcome.result.findings {
                result.findings.removeAll { $0.url == finding.url && $0.kind == finding.kind }
                result.findings.insert(finding, at: 0)
                self.secretState.fingerprints[finding.id] = outcome.fingerprints[finding.id]
            }
            self.secretResult = result
            NSApp.requestUserAttention(.informationalRequest)
        }
    }

    /// Runs the search on a dedicated low-priority thread, which may be barred from iCloud downloads
    /// without affecting other work.
    static func runOnSearchThread<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { done in
            let thread = Thread { done.resume(returning: body()) }
            thread.qualityOfService = .utility
            thread.stackSize = 8 << 20
            thread.start()
        }
    }

    // MARK: Wallet apps

    func recheckWalletApps() {
        guard secretState.walletCheck == nil else { return }
        secretState.walletCheck = Task { [weak self] in
            let results = await Task.detached(priority: .utility) { WalletAppCheck.run() }.value
            guard let self else { return }
            self.secretState.walletCheck = nil
            self.applyWalletApps(results)
            if self.report != nil { self.saveScan(); await self.publish() }
        }
    }

    /// Puts wallet-app results in the list and, for the two that need action, in the review.
    func applyWalletApps(_ results: [WalletAppResult]) {
        walletApps = results
        guard var value = report else { return }
        value.findings.removeAll { $0.category == WalletApps.category }
        let findings = results.compactMap { WalletApps.finding(for: $0) }
        value.findings.insert(contentsOf: findings, at: 0)
        value.coverage.walletApps = WalletApps.redacted(results)
        for (finding, result) in zip(findings, results.filter { $0.verdict == .wrongSigner || $0.verdict == .altered }) { localItems[finding.id] = LocalItem(path: result.path, sha256: nil) }
        report = value
    }

    /// The verdict behind a wallet-app finding, for its label ("Wrong signer", "Changed after
    /// signing": `WalletAppVerdict.label`). Nil for every other finding.
    func walletVerdict(for finding: Finding) -> WalletAppVerdict? {
        guard finding.category == WalletApps.category else { return nil }
        return walletApps.first { WalletApps.finding(for: $0)?.id == finding.id }?.verdict
    }

    /// After loading a saved review, shows its wallet-app list again.
    func restoreWalletApps() {
        let home = NSHomeDirectory()
        walletApps = (report?.coverage.walletApps ?? []).map { r in
            WalletAppResult(name: r.name, maker: r.maker, path: r.path.hasPrefix("~/") ? home + r.path.dropFirst() : r.path, version: r.version, verdict: r.verdict, signedBy: r.signedBy)
        }
    }

    private func alert(_ title: String, _ detail: String) {
        let alert = NSAlert(); alert.messageText = title; alert.informativeText = detail; alert.addButton(withTitle: "OK"); alert.runModal()
    }
}
