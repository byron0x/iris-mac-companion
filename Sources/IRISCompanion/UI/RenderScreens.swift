#if DEBUG
import SwiftUI
import AppKit
import IRISCore
import UniformTypeIdentifiers

/// `--render-screens <folder>`, development builds only: draws every state with example data, light and dark,
/// at 1000x780, at the smallest window and as a full page, to PNG files. Nothing here reads the person's files.
@MainActor enum RenderScreens {
    struct State {
        let name: String
        var section: AppSection
        var configure: (CompanionModel, AppRouter) -> Void = { _, _ in }
        var checks = PrivateChecks()
        var expanded: Set<String> = []
        var folds: Set<String> = []
        var toast: String?
        var scanBand: Double?
    }

    static func run(folder: String) -> Int32 {
        // AppKit views need the application object; no Dock icon, no window, nothing left running.
        NSApplication.shared.setActivationPolicy(.prohibited)
        Fonts.register()
        let out = URL(fileURLWithPath: folder, isDirectory: true)
        try? FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let light = LightRenderer()
        var written = 0
        // IRIS_RENDER_ONLY=scan-start,secrets draws only the states whose names start with one of these.
        let only = ProcessInfo.processInfo.environment["IRIS_RENDER_ONLY"].map { $0.split(separator: ",").map(String.init) } ?? []
        for state in Examples.states where only.isEmpty || only.contains(where: state.name.hasPrefix) {
            for scheme in [ColorScheme.light, .dark] {
                for (label, size, full) in [("1000x780", Metrics.preferred, false), ("min", Metrics.minimum, false), ("full", Metrics.preferred, true)] {
                    let name = "\(state.name)-\(scheme == .dark ? "dark" : "light")-\(label).png"
                    if render(state, scheme: scheme, size: size, full: full, light: light, to: out.appendingPathComponent(name)) { written += 1 }
                    else { FileHandle.standardError.write(Data("Could not draw \(name)\n".utf8)) }
                }
            }
        }
        print("Drew \(written) pictures into \(out.path)")
        return written > 0 ? 0 : 1
    }

    private static func render(_ state: State, scheme: ColorScheme, size: CGSize, full: Bool, light: LightRenderer?, to url: URL) -> Bool {
        let model = CompanionModel(initialize: false)
        let router = AppRouter(persist: false)
        router.folders = Examples.folders
        router.section = state.section
        state.configure(model, router)
        let updater = CompanionUpdater(model: model)

        func view(_ metrics: Metrics, picture: CGImage?, measuring: Bool = false, onScene: ((CGRect) -> Void)? = nil) -> some View {
            GuardianWindow(model: model, updater: updater, router: router, stage: nil,
                           render: RenderInput(checks: state.checks, light: picture, metrics: metrics, scanExpanded: state.expanded, scanFolds: state.folds,
                                               toast: state.toast, measuring: measuring, onScene: onScene))
                .environment(\.colorScheme, scheme)
        }
        var metrics = Metrics(size: size)
        // Lay the words out once, as the live window would, to learn the page's height and where the scene is.
        var scene: CGRect?
        let probe = NSHostingView(rootView: view(metrics, picture: nil, measuring: true, onScene: { scene = $0 }))
        let natural = ceil(probe.fittingSize.height)
        probe.frame = CGRect(origin: .zero, size: CGSize(width: size.width, height: natural))
        probe.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.02))
        if full { metrics = Metrics(size: CGSize(width: size.width, height: max(size.height, natural)), viewport: size.height) }
        let choice = StageChoice.make(state.section, model: model, checks: state.checks, cleared: router.secretsCleared)
        let stageSize = CGSize(width: metrics.size.width, height: metrics.size.height - metrics.strip)
        let slot = metrics.slot(for: scene.flatMap { $0 == .zero ? nil : $0 } ?? metrics.restingScene)
        let picture = light?.picture(of: choice.shape, size: stageSize, scale: 2, slot: slot, scanBand: choice.scanning ? (state.scanBand ?? 0.15) : nil)
        let renderer = ImageRenderer(content: view(metrics, picture: picture))
        renderer.scale = 2
        guard let image = renderer.cgImage, let destination = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else { return false }
        CGImageDestinationAddImage(destination, image, nil)
        return CGImageDestinationFinalize(destination)
    }
}

/// Example data, invented for pictures. No real person's files, names or wallets.
@MainActor enum Examples {
    static let home = FileManager.default.homeDirectoryForCurrentUser.path
    static var folders: [SecretFolder] {
        ["Desktop", "Documents", "Downloads", "Pictures"].map { SecretFolder(path: home + "/" + $0, on: true, standard: true) }
            + [SecretFolder(path: home + "/Library/Mobile Documents/com~apple~CloudDocs", on: false, standard: true),
               SecretFolder(path: home + "/Old laptop", on: true, standard: false)]
    }
    static let now = Date()
    static func iso(_ minutesAgo: Double) -> String { ISO8601DateFormatter().string(from: now.addingTimeInterval(-minutesAgo * 60)) }

    static func keyboard(_ status: String = "checked", apps: Int = 2) -> KeyboardCoverage {
        let json = #"{"status":"\#(status)","checkedAt":"\#(iso(4))","activeApps":\#(apps),"limitations":["IRIS lists apps that can read keys right now. It cannot see what they do with them."]}"#
        return try! JSONDecoder().decode(KeyboardCoverage.self, from: Data(json.utf8))
    }
    static func receipt(_ name: String, from folder: String, daysAgo: Double) -> QuarantineReceipt {
        let date = now.addingTimeInterval(-daysAgo * 86_400).timeIntervalSinceReferenceDate
        let json = #"{"id":"\#(UUID().uuidString)","originalPath":"\#(home)/\#(folder)/\#(name)","sha256":"\#(String(repeating: "a", count: 64))","originalMode":493,"date":\#(date)}"#
        return try! JSONDecoder().decode(QuarantineReceipt.self, from: Data(json.utf8))
    }

    static let threat: Finding = {
        var f = Finding(path: home + "/Downloads/PDF Converter Plus.dmg", title: "PDF Converter Plus.dmg", category: "Malware scan", level: .threat,
                        explanation: "This file matches a known threat in the ClamAV database.", evidence: ["Match: Osx.Trojan.Generic-1234"], action: .quarantine)
        f.assessment = FindingAssessment(verdict: "Known threat", summary: "The file matches a signature of known malware.", signals: ["Downloaded 2 days ago", "Not opened yet"], nextStep: "Quarantine it. You can restore it later if you are sure.")
        return f
    }()
    static let fakeWallet: Finding = Finding(path: home + "/Downloads/Ledger Live 2.app", title: "Ledger Live 2", category: "Wallet app", level: .threat,
                                             explanation: "This app uses the name of a known wallet but is signed by someone else.", evidence: ["Signed by: Team 9QX2LK4B7N", "Expected: Ledger SAS (X6LFS5BQKN)"], action: .reveal)
    static let startup: Finding = {
        var f = Finding(path: home + "/Library/LaunchAgents/com.helper.autoupdate.plist", title: "com.helper.autoupdate", category: "Launch agent", level: .review,
                        explanation: "Starts a program each time you log in.", evidence: ["Runs: ~/Library/Application Support/.helper/update"], action: .disableStartup)
        f.canTrust = true
        f.assessment = FindingAssessment(verdict: "Investigate before trusting", summary: "The program it starts has no identified developer.", signals: ["Starts at every login", "Hidden folder", "Added 3 days ago"], nextStep: "If you did not install this, turn it off.")
        return f
    }()
    static let keys: Finding = Finding(path: "/Applications/Quick Keys.app", title: "Quick Keys", category: KeyboardReview.category, level: .review,
                                       explanation: "This app can read every key you press.", evidence: ["Listening to the whole system"], action: .settings)
    static let info: [Finding] = ["Google Updater", "Zoom Launcher", "Backup Helper"].map {
        Finding(path: "/Library/LaunchAgents/com.example.\($0.lowercased().replacingOccurrences(of: " ", with: "")).plist", title: $0, category: "Launch agent", level: .information,
                explanation: "Signed by an identified developer.", evidence: [], action: .reveal)
    }
    static let wallets = [
        WalletAppResult(name: "Ledger Live", maker: "Ledger", path: "/Applications/Ledger Live.app", version: "2.89.1", verdict: .genuine, signedBy: "Ledger SAS"),
        WalletAppResult(name: "Exodus", maker: "Exodus", path: "/Applications/Exodus.app", version: "25.1.2", verdict: .unconfirmed, signedBy: nil),
        WalletAppResult(name: "Ledger Live 2", maker: "Ledger", path: home + "/Downloads/Ledger Live 2.app", version: nil, verdict: .wrongSigner, signedBy: "9QX2LK4B7N"),
    ]

    static func report(findings: [Finding], inventory: String = "available locations checked", malware: String = "complete", firewall: String = "enabled", files: Int = 3_310) -> ScanReport {
        var coverage = Coverage(inventory: inventory, malware: malware, signaturesUpdatedAt: iso(240), limitations: ["Files over 100 MB are skipped in the quick scan.", "Apps’ private storage is not read."])
        coverage.keyboard = keyboard()
        coverage.safeguards = [Safeguard(id: "filevault", title: "Disk encryption", status: "enabled", detail: "FileVault protects your files if this Mac is lost."),
                               Safeguard(id: "firewall", title: "Mac firewall", status: firewall, detail: "Blocks connections you did not allow."),
                               Safeguard(id: "gatekeeper", title: "App download protection", status: "enabled", detail: "Checks apps before they open.")]
        coverage.filesChecked = files; coverage.filesSelected = files; coverage.skippedFiles = 0; coverage.inaccessibleLocations = 0
        var report = ScanReport(scannedItems: inventory == "needsPermission" ? 0 : 42, coverage: coverage, findings: findings)
        report.createdAt = iso(6)
        return report
    }
    static func access(pro: Bool) -> CompanionAccess {
        let ms = now.timeIntervalSince1970 * 1000
        return CompanionAccess(version: 1, plan: pro ? "pro" : "free", unlimited: pro, monitoring: pro, remaining: pro ? nil : 1, resetsAt: ms + 9e8, checkedAt: ms, validUntil: ms + 300_000)
    }
    static func connected(_ model: CompanionModel, pro: Bool = false) {
        model.connected = true; model.access = access(pro: pro)
        if pro { model.watchState = WatchState(enabled: true, status: "watching", message: "Watching Downloads, Desktop and your user LaunchAgents folder while IRIS is running.", checkedAt: now.timeIntervalSince1970 * 1000 - 600_000, filesChecked: 12, matches: 0) }
    }
    static func secret(_ path: String, _ kind: SecretKind, _ confidence: SecretConfidence, _ hint: String, picture: Bool = false) -> SecretFinding {
        SecretFinding(url: URL(fileURLWithPath: home + "/" + path), kind: kind, confidence: confidence, hint: hint, inPicture: picture, modified: now, size: 2_048)
    }
    static var foundResult: SecretScanResult {
        var r = SecretScanResult()
        r.findings = [secret("Documents/Old laptop/seed backup.txt", .recoveryPhrase, .certain, "24 words"),
                      secret("Pictures/Screenshots/IMG_2041.PNG", .recoveryPhrase, .certain, "12 words", picture: true),
                      secret("Desktop/notes.rtf", .recoveryPhrase, .likely, "12 words"),
                      secret("Downloads/keystore-2021.json", .walletBackup, .certain, "Ethereum keystore"),
                      SecretFinding(url: URL(string: "iris-photos://asset/EXAMPLE-0001")!, kind: .recoveryPhrase, confidence: .certain, hint: "12 words",
                                    inPicture: true, modified: now.addingTimeInterval(-86_400 * 40), size: 0)]
        r.filesChecked = 3_310; r.picturesChecked = 212; r.skipped = 14
        return r
    }
    /// Only a wallet backup: no advice to move money.
    static var backupOnlyResult: SecretScanResult {
        var r = SecretScanResult()
        r.findings = [secret("Downloads/keystore-2021.json", .walletBackup, .certain, "Ethereum keystore")]
        r.filesChecked = 3_310; r.picturesChecked = 212
        return r
    }
    static var noneResult: SecretScanResult { var r = SecretScanResult(); r.filesChecked = 3_310; r.picturesChecked = 212; r.picturesNotReadClosely = 3; r.skipped = 14; r.unreadableFolders = [home + "/Old laptop/Locked"]; return r }

    static var states: [RenderScreens.State] {
        typealias S = RenderScreens.State
        var progress = ScanProgress("malware", step: 6, message: "Checking 3310 files for known threats…", filesChecked: 1_204, filesTotal: 3_310)
        progress.total = 6
        var secretProgress = SecretScanProgress(); secretProgress.checked = 1_204; secretProgress.total = 3_310; secretProgress.pictures = 38; secretProgress.found = 2; secretProgress.current = "Documents"
        return [
            S(name: "scan-start", section: .scan),
            S(name: "scan-start-connected", section: .scan, configure: { m, _ in connected(m) }),
            S(name: "scan-running", section: .scan, configure: { m, _ in connected(m); m.busy = true; m.progress = progress }, scanBand: 0.1),
            S(name: "scan-running-definitions", section: .scan, configure: { m, _ in connected(m); m.busy = true; m.progress = ScanProgress("definitions", step: 5, message: "Updating threat definitions…") }, scanBand: -0.35),
            S(name: "scan-done-issues", section: .scan, configure: { m, _ in connected(m); m.report = report(findings: [threat, fakeWallet, startup, keys] + info, firewall: "disabled") },
              checks: PrivateChecks(walletApps: wallets), expanded: [startup.id]),
            S(name: "scan-done-clean", section: .scan, configure: { m, _ in connected(m, pro: true); m.report = report(findings: info) },
              checks: PrivateChecks(walletApps: Array(wallets.prefix(2))), toast: "Item quarantined. You can restore it in Quarantine."),
            S(name: "scan-done-access", section: .scan, configure: { m, _ in connected(m); m.report = report(findings: [], inventory: "needsPermission", malware: "partial", files: 1_877) }),
            S(name: "secrets-start", section: .secrets),
            S(name: "secrets-running", section: .secrets, checks: PrivateChecks(secretScan: secretProgress), scanBand: 0.25),
            S(name: "secrets-found", section: .secrets, checks: PrivateChecks(secretResult: foundResult)),
            S(name: "secrets-found-backup", section: .secrets, checks: PrivateChecks(secretResult: backupOnlyResult)),
            S(name: "secrets-none", section: .secrets, checks: PrivateChecks(secretResult: noneResult)),
            S(name: "secrets-cleared", section: .secrets, configure: { _, r in r.secretsCleared = true }, checks: PrivateChecks(secretResult: noneResult)),
            S(name: "quarantine-empty", section: .quarantine),
            S(name: "quarantine-files", section: .quarantine, configure: { m, _ in m.receipts = [receipt("PDF Converter Plus.dmg", from: "Downloads", daysAgo: 0), receipt("com.helper.autoupdate.plist", from: "Library/LaunchAgents", daysAgo: 6)] }),
            S(name: "settings", section: .settings, configure: { m, _ in connected(m, pro: true); m.report = report(findings: []) }),
            S(name: "settings-problem", section: .settings, configure: { m, _ in m.problem = "IRIS could not remove the saved review. Please try again." }),
        ]
    }
}
#endif
