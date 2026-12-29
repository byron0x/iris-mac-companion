import SwiftUI
import AppKit
import IRISCore

/// What the new private checks hand the screens. Live it comes from the model; in pictures from examples.
struct PrivateChecks {
    var secretScan: SecretScanProgress?
    var secretResult: SecretScanResult?
    var walletApps: [WalletAppResult]
    @MainActor init(_ model: CompanionModel) { secretScan = model.secretScan; secretResult = model.secretResult; walletApps = model.walletApps }
    init(secretScan: SecretScanProgress? = nil, secretResult: SecretScanResult? = nil, walletApps: [WalletAppResult] = []) {
        self.secretScan = secretScan; self.secretResult = secretResult; self.walletApps = walletApps
    }
}

enum ScanPhase {
    case start, running(ScanProgress), done(ScanReport)
    @MainActor init(_ model: CompanionModel) {
        if model.busy { self = .running(model.progress ?? ScanProgress("prepare", step: 1, message: "")) }
        else if let report = model.report { self = .done(report) }
        else { self = .start }
    }
    var key: String { switch self { case .start: return "start"; case .running: return "running"; case .done(let r): return "done-" + r.id } }
}

/// One thing that needs the person, in the order of danger.
enum Attention: Identifiable {
    case finding(Finding), protection(Safeguard), walletApp(WalletAppResult)
    var id: String {
        switch self { case .finding(let f): return "f-" + f.id; case .protection(let s): return "p-" + s.id; case .walletApp(let w): return "w-" + w.id }
    }
    var rank: Int {
        switch self {
        case .finding(let f): return f.level == .threat ? 0 : 2
        case .walletApp: return 0
        case .protection(let s): return s.status == "disabled" ? 1 : 3
        }
    }
}

/// The result of a scan, worked out once for the headline, the rows and the light.
struct ScanResult {
    let report: ScanReport
    let attention: [Attention]
    let information: [Finding]
    let protectionsOn: [Safeguard]
    let needsAccess: Bool
    let gaps: Bool
    @MainActor init(_ report: ScanReport, model: CompanionModel, walletApps: [WalletAppResult]) {
        self.report = report
        let open = model.unresolved
        var list: [Attention] = open.filter { $0.level != .information }.map { .finding($0) }
        let walletFindings = Set(open.filter { $0.category == "Wallet app" }.map(\.location))
        list += walletApps.filter { ($0.verdict == .wrongSigner || $0.verdict == .altered) && !walletFindings.contains(Words.path($0.path)) }.map { .walletApp($0) }
        let safeguards = report.coverage.safeguards ?? []
        list += safeguards.filter { $0.status != "enabled" }.map { .protection($0) }
        attention = list.enumerated().sorted { ($0.element.rank, $0.offset) < ($1.element.rank, $1.offset) }.map(\.element)
        information = open.filter { $0.level == .information }
        protectionsOn = safeguards.filter { $0.status == "enabled" }
        needsAccess = report.coverage.inventory == "needsPermission" || report.coverage.inventory == "incomplete"
        let coverage = report.coverage
        gaps = !ScanAssessment.checked(coverage.inventory) || !ScanAssessment.checked(coverage.malware) || (coverage.keyboard.map { $0.status != "checked" } ?? true)
    }
    var count: Int { attention.count + (needsAccess ? 1 : 0) }
    var headline: String {
        if count > 0 { return Words.count(count) + (count == 1 ? " thing needs you." : " things need you.") }
        return gaps ? "Done, with gaps." : "Nothing needs you."
    }
    var date: Date? { Words.reportDate(report.createdAt) }
    var topIsWalletApp: Bool {
        guard let first = attention.first else { return false }
        if case .walletApp = first { return true }
        if case .finding(let f) = first { return f.category == "Wallet app" }
        return false
    }
}

struct ScanScreen: View {
    @Environment(\.palette) private var palette
    @ObservedObject var model: CompanionModel
    @ObservedObject var router: AppRouter
    let checks: PrivateChecks
    let metrics: Metrics
    @State private var expanded: Set<String>
    @State private var folds: Set<String>
    @State private var stopping = false

    init(model: CompanionModel, router: AppRouter, checks: PrivateChecks, metrics: Metrics, expanded: Set<String> = [], folds: Set<String> = []) {
        self.model = model; self.router = router; self.checks = checks; self.metrics = metrics
        _expanded = State(initialValue: expanded); _folds = State(initialValue: folds)
    }

    var body: some View {
        let phase = ScanPhase(model)
        Scaffold(metrics, key: phase.key) {
            switch phase {
            case .start: startScene
            case .running(let progress): runningScene(progress)
            case .done(let report): doneScene(ScanResult(report, model: model, walletApps: checks.walletApps))
            }
        } sheet: {
            VStack(alignment: .leading, spacing: 0) {
                if let problem = model.problem { Note(text: problem) { model.problem = nil }.padding(.bottom, 28) }
                if model.keychainLocked { LockedRow(unlock: model.unlockSavedReview).padding(.bottom, 28) }
                switch phase {
                case .start, .running: whatScanChecks.padding(.bottom, 52)
                case .done(let report): doneSheet(ScanResult(report, model: model, walletApps: checks.walletApps))
                }
                AccountRows(model: model)
            }
        }
        .onChange(of: model.busy) { _ in stopping = false }
    }

    // MARK: Scenes

    private var startScene: some View {
        Group {
            Headline("Find what’s hiding on your Mac.", size: metrics.headline).arrive(0)
            Lead("Startup software, keyboard access, protections, wallet apps and downloads, checked on this Mac.").arrive(1)
            VStack(alignment: .leading, spacing: 12) {
                Button("Scan my Mac") { router.section = .scan; model.startScan() }.irisButton(.white, .big)
                    .keyboardShortcut(.defaultAction)
                if !model.connected { Text("You’ll connect your free IRIS account first.").iris(.body, 15).foregroundStyle(palette.lav) }
            }.padding(.top, 6).arrive(2)
        }
    }

    private func runningScene(_ progress: ScanProgress) -> some View {
        Group {
            Headline("Checking your Mac.", size: metrics.headline).arrive(0)
            ScanSteps(progress: progress).arrive(1)
            HStack(spacing: 18) {
                Button(stopping ? "Stopping…" : "Stop") { stopping = true; model.cancelScan() }.irisButton(.line).disabled(stopping)
                Text("You can close this window. IRIS keeps going in the menu bar.").iris(.body, 15).foregroundStyle(palette.lav)
                    .fixedSize(horizontal: false, vertical: true)
            }.arrive(2)
        }
    }

    private func doneScene(_ result: ScanResult) -> some View {
        Group {
            Headline(result.headline, size: metrics.headline).arrive(0)
            Lead(doneLead(result), tip: result.gaps ? ("gaps", "Some checks could not finish or had to skip files. See What was checked below; scanning again does not always fix it.") : nil).arrive(1)
            Button("Scan again") { model.startScan() }.irisButton(.line).padding(.top, 4).arrive(2)
        }
    }

    private func doneLead(_ result: ScanResult) -> String {
        var parts: [String] = []
        if let files = result.report.coverage.filesChecked { parts.append(Words.amount(files, "file", "files")) }
        if result.report.scannedItems > 0 { parts.append(Words.amount(result.report.scannedItems, "startup item", "startup items")) }
        let when = result.date.map { Words.when($0) } ?? "in your last scan"
        let checked = parts.isEmpty ? "Checked " + when + "." : Words.list(parts) + " checked " + when + "."
        return checked + (result.gaps && result.count > 0 ? " Some checks had gaps." : "")
    }

    // MARK: Sheets

    private var whatScanChecks: some View {
        VStack(alignment: .leading, spacing: 18) {
            SheetTitle("What a scan checks", tip: ("the scan", "Everything is checked on this Mac. If you connect your account, your web dashboard gets an encrypted summary, never your files."))
            RowList {
                CheckRow(symbol: "power", title: "Startup software", detail: "What opens by itself when your Mac starts.")
                CheckRow(symbol: "keyboard", title: "Keyboard access", detail: "Apps that can read what you type.")
                CheckRow(symbol: "lock.shield", title: "Mac protections", detail: "Disk encryption, firewall and app download checks.")
                CheckRow(symbol: "wallet.pass", title: "Wallet apps", detail: "Whether each wallet app is signed by its real maker.")
                CheckRow(symbol: "arrow.down.doc", title: "Downloads and Desktop", detail: "Files compared with known threats.")
            }
        }
    }

    @ViewBuilder private func doneSheet(_ result: ScanResult) -> some View {
        if result.needsAccess {
            FullDiskAccessGuide(model: model).padding(.bottom, 48)
        }
        if !result.attention.isEmpty {
            RowList {
                ForEach(result.attention) { item in
                    switch item {
                    case .finding(let finding):
                        FindingRow(finding: finding, wallet: wallet(for: finding), busy: model.busy, open: binding(finding.id), act: { model.act(finding) },
                                   trust: { model.trust(finding) }, reveal: { model.reveal(finding) })
                    case .protection(let check):
                        ProtectionRow(check: check) { model.openSafeguard(check.id) }
                    case .walletApp(let app):
                        WalletAttentionRow(app: app)
                    }
                }
            }.padding(.bottom, 48)
        } else if !result.needsAccess {
            HStack(spacing: 10) {
                Image(systemName: "checkmark").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.green)
                Text(result.gaps ? "No known threats in what IRIS could check." : "No known threats in what IRIS checked.").iris(.body, 17, .semibold).foregroundStyle(palette.ink)
            }.padding(.bottom, 44)
        }
        CheckedColumns(result: result, model: model, walletApps: checks.walletApps, metrics: metrics).padding(.bottom, 40)
        VStack(alignment: .leading, spacing: 2) {
            Fold("What was checked", open: fold("coverage", default: result.gaps)) { CoverageDetails(report: result.report, walletApps: checks.walletApps) }
            if !result.information.isEmpty {
                Fold("Other items · \(result.information.count)", open: fold("other")) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Information only. Nothing here was flagged.").iris(.body, 15.5).foregroundStyle(palette.soft)
                        RowList {
                            ForEach(result.information) { finding in
                                FindingRow(finding: finding, wallet: wallet(for: finding), busy: model.busy, open: binding(finding.id), act: { model.act(finding) },
                                           trust: { model.trust(finding) }, reveal: { model.reveal(finding) })
                            }
                        }
                    }
                }
            }
            if !model.trusted.isEmpty {
                Fold("Trusted by you · \(model.trusted.count)", open: fold("trusted")) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Saved on this Mac. A changed file comes back for review. Known threats always stay.").iris(.body, 15.5).foregroundStyle(palette.soft)
                            .fixedSize(horizontal: false, vertical: true)
                        RowList {
                            ForEach(model.trusted) { finding in
                                InfoRow(finding.title, detail: finding.location) {
                                    Button("Review again") { model.trust(finding, remove: true) }.irisLink().disabled(model.busy)
                                }
                            }
                        }
                    }
                }
            }
            if let keyboard = result.report.coverage.keyboard {
                Fold("Keyboard check details", open: fold("keyboard")) { KeyboardDetails(coverage: keyboard, model: model) }
            }
        }.padding(.bottom, 48)
    }

    private func wallet(for finding: Finding) -> WalletAppResult? {
        guard finding.category == "Wallet app" else { return nil }
        return checks.walletApps.first { Words.path($0.path) == finding.location }
    }
    private func binding(_ id: String) -> Binding<Bool> {
        Binding(get: { expanded.contains(id) }, set: { value in if value { _ = expanded.insert(id) } else { _ = expanded.remove(id) } })
    }
    private func fold(_ id: String, default open: Bool = false) -> Binding<Bool> {
        Binding(get: { folds.contains(id) != open }, set: { value in if value != open { _ = folds.insert(id) } else { _ = folds.remove(id) } })
    }
}

// MARK: - The running steps

struct ScanSteps: View {
    @Environment(\.palette) private var palette
    let progress: ScanProgress
    static func names(total: Int) -> [String] {
        var names = ["Getting ready", "Keyboard access", "Mac protections", "Startup software", "Threat definitions", "Downloads and Desktop"]
        if total >= 7 { names.append("Wallet apps") }
        return names
    }
    var body: some View {
        let names = Self.names(total: progress.total)
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(names.enumerated()), id: \.offset) { index, name in
                let step = index + 1
                let state: StepState = step < progress.step ? .done : step == progress.step ? .running : .waiting
                VStack(alignment: .leading, spacing: 7) {
                    HStack(spacing: 12) {
                        StepMark(state: state)
                        Text(name).iris(.body, 16.5, state == .waiting ? .regular : .semibold)
                            .foregroundStyle(state == .waiting ? palette.lav.opacity(0.75) : .white)
                        Spacer(minLength: 8)
                        if state == .running, let detail = detail(step) {
                            Text(detail).iris(.code, 13.5).foregroundStyle(palette.lav).lineLimit(1)
                        }
                    }
                    if state == .running {
                        Visor(fraction: fraction, height: 7, stroke: 2).environment(\.surface, .scene)
                    }
                }
                .padding(.vertical, state == .running ? 9 : 7)
                .overlay(alignment: .bottom) { if state != .running { Rectangle().fill(palette.line).frame(height: 1) } }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(spoken(name, state, step))
            }
        }
        .frame(maxWidth: 460)
    }
    private func spoken(_ name: String, _ state: StepState, _ step: Int) -> String {
        switch state {
        case .done: return name + ", done"
        case .waiting: return name + ", waiting"
        case .running: return name + ", in progress" + (detail(step).map { ", " + $0 } ?? "")
        }
    }
    private var fraction: Double? {
        guard let checked = progress.filesChecked, let total = progress.filesTotal, total > 0 else { return nil }
        return Double(checked) / Double(total)
    }
    private func detail(_ step: Int) -> String? {
        if let checked = progress.filesChecked, let total = progress.filesTotal, total > 0 { return Words.number(checked) + " of " + Words.number(total) }
        if progress.stage == "definitions" { return "First time takes a few minutes" }
        return nil
    }
}

enum StepState { case done, running, waiting }

private struct StepMark: View {
    @Environment(\.palette) private var palette
    let state: StepState
    var body: some View {
        ZStack {
            switch state {
            case .done: Image(systemName: "checkmark").font(.system(size: 12, weight: .bold)).foregroundStyle(.white)
            case .running: Circle().fill(.white).frame(width: 8, height: 8).shadow(color: .white, radius: 5)
            case .waiting: Circle().strokeBorder(palette.lav.opacity(0.5), lineWidth: 1.5).frame(width: 9, height: 9)
            }
        }.frame(width: 18, height: 18).accessibilityHidden(true)
    }
}

// MARK: - Rows of a result

struct CheckRow: View {
    @Environment(\.palette) private var palette
    let symbol: String, title: String, detail: String
    var body: some View {
        HStack(spacing: 16) {
            Ico(symbol)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).iris(.body, 17, .semibold).foregroundStyle(palette.ink)
                Text(detail).iris(.body, 15.5).foregroundStyle(palette.soft)
            }.fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 12).frame(minHeight: 70)
        .overlay(alignment: .bottom) { Rectangle().fill(palette.rule).frame(height: 1) }
        .accessibilityElement(children: .combine)
    }
}

/// A finding: icon, name, where, a word for the danger, its one action, and the details behind a disclosure.
struct FindingRow: View {
    @Environment(\.palette) private var palette
    @Environment(\.irisReduceMotion) private var still
    let finding: Finding
    /// For a wallet-app finding: the same app in the wallet table, so both places use the same words.
    var wallet: WalletAppResult? = nil
    let busy: Bool
    @Binding var open: Bool
    let act: () -> Void, trust: () -> Void, reveal: () -> Void

    private var tone: Tone { finding.level == .threat ? .bad : finding.level == .review ? .warn : .quiet }
    private var symbol: String {
        if finding.category == "Wallet app" { return "wallet.pass" }
        if finding.category == KeyboardReview.category { return "keyboard" }
        if finding.action == .disableStartup { return "power" }
        return finding.level == .threat ? "exclamationmark.shield" : finding.level == .review ? "eye" : "doc"
    }
    private var tag: String {
        if let wallet { return WalletTag.label(wallet).text }
        if finding.category == "Wallet app" { return "Not genuine" }
        return finding.level == .threat ? "Known threat" : finding.level == .review ? "Review" : "Information"
    }
    private var actionTitle: String {
        switch finding.action {
        case .quarantine: return "Quarantine…"
        case .disableStartup: return "Turn off…"
        case .settings: return "Review access"
        case .reveal: return "Show in Finder"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 16) {
                Button { withAnimation(still ? nil : .iris(0.32)) { open.toggle() } } label: {
                    HStack(spacing: 16) {
                        Ico(symbol, tone)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(finding.title).iris(.display, 19, .medium, tracking: -0.015).foregroundStyle(palette.ink)
                                .lineLimit(2).fixedSize(horizontal: false, vertical: true)
                            Text(finding.category + " · " + finding.location).iris(.body, 15).foregroundStyle(palette.soft)
                                .lineLimit(1).truncationMode(.middle)
                        }
                        Spacer(minLength: 8)
                        Tag(tag, tone)
                    }.contentShape(Rectangle())
                }
                .quietButton(10)
                .accessibilityLabel("\(finding.title), \(tag), \(finding.location)")
                .accessibilityValue(open ? "Details shown" : "Details hidden")
                .accessibilityHint("Shows the details")
                if finding.level != .information || finding.action != .reveal {
                    Button(actionTitle, action: act).irisButton(.line, .small).disabled(busy)
                }
                Image(systemName: "chevron.down").font(.system(size: 13, weight: .semibold)).foregroundStyle(palette.soft)
                    .rotationEffect(.degrees(open ? 180 : 0)).frame(width: 20).accessibilityHidden(true)
                    .onTapGesture { withAnimation(still ? nil : .iris(0.32)) { open.toggle() } }
            }
            .padding(.vertical, 12).frame(minHeight: 80)
            if open { details.padding(.leading, 60).padding(.bottom, 26).transition(.opacity) }
        }
        .overlay(alignment: .bottom) { Rectangle().fill(palette.rule).frame(height: 1) }
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(finding.explanation).iris(.body, 16).foregroundStyle(palette.ink).fixedSize(horizontal: false, vertical: true)
            if let assessment = finding.assessment {
                VStack(alignment: .leading, spacing: 8) {
                    Text(assessment.verdict).iris(.body, 16.5, .semibold).foregroundStyle(finding.level == .threat ? palette.red : palette.ink)
                    Text(assessment.summary).iris(.body, 16).foregroundStyle(palette.soft).fixedSize(horizontal: false, vertical: true)
                    BulletList(items: assessment.signals)
                    Text("Your next step").iris(.body, 16.5, .semibold).foregroundStyle(palette.ink).padding(.top, 6)
                    Text(assessment.nextStep).iris(.body, 16).foregroundStyle(palette.soft).fixedSize(horizontal: false, vertical: true)
                }
            }
            if !finding.evidence.isEmpty { BulletList(items: finding.evidence) }
            Text(finding.location).iris(.code, 14).foregroundStyle(palette.ink)
                .textSelection(.enabled)
                .padding(.horizontal, 13).padding(.vertical, 9)
                .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(palette.wash))
            HStack(spacing: 22) {
                if finding.canTrust == true {
                    Button("I trust this item", action: trust).irisLink().disabled(busy)
                    InfoTip("trusting an item", "IRIS remembers this exact version on this Mac. If the file or its access changes, it comes back for review.")
                }
                if finding.action != .reveal { Button("Show file location", action: reveal).irisLink(.soft).disabled(busy) }
            }
        }
        .frame(maxWidth: 760, alignment: .leading)
    }
}

struct BulletList: View {
    @Environment(\.palette) private var palette
    let items: [String]
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    BarBullet().alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + 5 }
                    Text(item).iris(.body, 15.5).foregroundStyle(palette.soft).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

struct ProtectionRow: View {
    @Environment(\.palette) private var palette
    let check: Safeguard
    let open: () -> Void
    var body: some View {
        HStack(spacing: 16) {
            Ico(check.id == "filevault" ? "lock.open" : check.id == "firewall" ? "flame" : "checkmark.shield", check.status == "disabled" ? .bad : .warn)
            VStack(alignment: .leading, spacing: 3) {
                Text(check.status == "disabled" ? check.title + " is off" : check.title).iris(.display, 19, .medium, tracking: -0.015).foregroundStyle(palette.ink)
                Text(check.detail).iris(.body, 15).foregroundStyle(palette.soft).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Tag(check.status == "disabled" ? "Off" : "Not confirmed", check.status == "disabled" ? .bad : .warn)
            Button("Open Settings", action: open).irisButton(.line, .small)
            Color.clear.frame(width: 20)
        }
        .padding(.vertical, 12).frame(minHeight: 80)
        .overlay(alignment: .bottom) { Rectangle().fill(palette.rule).frame(height: 1) }
        .accessibilityElement(children: .contain)
    }
}

struct WalletAttentionRow: View {
    @Environment(\.palette) private var palette
    let app: WalletAppResult
    var body: some View {
        HStack(spacing: 16) {
            Ico("wallet.pass", .bad)
            VStack(alignment: .leading, spacing: 3) {
                Text(app.name).iris(.display, 19, .medium, tracking: -0.015).foregroundStyle(palette.ink)
                Text("Wallet app · " + Words.path(app.path)).iris(.body, 15).foregroundStyle(palette.soft).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 8)
            WalletTag(app: app)
            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: app.path)]) }.irisButton(.line, .small)
            Color.clear.frame(width: 20)
        }
        .padding(.vertical, 12).frame(minHeight: 80)
        .overlay(alignment: .bottom) { Rectangle().fill(palette.rule).frame(height: 1) }
        .accessibilityElement(children: .contain)
    }
}

struct WalletTag: View {
    let app: WalletAppResult
    static func label(_ app: WalletAppResult) -> (text: String, tone: Tone) {
        switch app.verdict {
        case .genuine: return ("Signed by " + app.maker, .ok)
        case .wrongSigner: return ("Wrong signer", .bad)
        case .altered: return ("Changed after signing", .bad)
        case .unconfirmed: return ("Not confirmed", .quiet)
        }
    }
    var body: some View { let label = Self.label(app); Tag(label.text, label.tone) }
}

/// What came back fine, side by side: protections that are on, and the wallet apps on this Mac.
struct CheckedColumns: View {
    @Environment(\.palette) private var palette
    let result: ScanResult
    @ObservedObject var model: CompanionModel
    let walletApps: [WalletAppResult]
    let metrics: Metrics
    var body: some View {
        let two = !walletApps.isEmpty && metrics.size.width >= 900
        let layout = two ? AnyLayout(HStackLayout(alignment: .top, spacing: 56)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 40))
        layout {
            VStack(alignment: .leading, spacing: 16) {
                SheetTitle("Your Mac’s protections", tip: ("protections", "IRIS never changes these settings for you. After you change one, scan again to confirm."))
                    .frame(minHeight: 44, alignment: .leading)
                RowList {
                    ForEach(result.protectionsOn) { check in InfoRow(check.title) { Tag("On", .ok) } }
                    if let keyboard = result.report.coverage.keyboard {
                        InfoRow("Keyboard access", detail: keyboard.activeApps == 0 ? "No app is listening" : Words.amount(keyboard.activeApps, "app can read keys", "apps can read keys")) {
                            Tag(keyboard.status == "checked" ? "Checked" : keyboard.status == "partial" ? "Partial" : "Not checked", keyboard.status == "checked" ? .ok : .warn)
                        }
                    }
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
            if !walletApps.isEmpty {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        SheetTitle("Wallet apps", tip: ("wallet apps", "IRIS checks who signed each wallet app and that nothing changed after signing. Not confirmed means IRIS has no confirmed maker record yet; it is not a warning."))
                        Spacer()
                        Button("Check again") { model.recheckWalletApps() }.irisLink(.soft).disabled(model.busy)
                    }.frame(minHeight: 44)
                    RowList {
                        ForEach(walletApps) { app in
                            InfoRow(app.name, detail: [app.maker, app.version].compactMap { $0 }.joined(separator: " · ")) { WalletTag(app: app) }
                        }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

struct CoverageDetails: View {
    @Environment(\.palette) private var palette
    let report: ScanReport
    let walletApps: [WalletAppResult]
    var body: some View {
        let c = report.coverage
        VStack(alignment: .leading, spacing: 14) {
            RowList {
                InfoRow("Startup software", detail: report.scannedItems > 0 ? Words.amount(report.scannedItems, "item", "items") : nil) { status(c.inventory) }
                InfoRow("Known threats", detail: c.filesChecked.map { Words.amount($0, "file", "files") + (c.filesSelected.map { " of " + Words.number($0) } ?? "") }) { status(c.malware) }
                InfoRow("Keyboard access") { status(c.keyboard?.status ?? "notStarted") }
                if let safeguards = c.safeguards {
                    InfoRow("Mac protections", detail: "\(safeguards.filter { $0.status == "enabled" }.count) of \(safeguards.count) on")
                }
                if !walletApps.isEmpty { InfoRow("Wallet apps", detail: Words.amount(walletApps.count, "app", "apps")) }
                if let updated = c.signaturesUpdatedAt.flatMap(Words.reportDate) { InfoRow("Threat definitions", detail: "Updated " + Words.day(updated)) }
                if let skipped = c.skippedFiles, skipped > 0 { InfoRow("Skipped", detail: Words.amount(skipped, "file", "files") + ", too large or outside the quick scan") }
                if let closed = c.inaccessibleLocations, closed > 0 { InfoRow("Could not open", detail: Words.amount(closed, "place", "places")) }
            }
            BulletList(items: c.limitations)
        }
        .frame(maxWidth: 820, alignment: .leading)
    }
    @ViewBuilder private func status(_ value: String) -> some View {
        switch value {
        case "complete", "checked", "available locations checked": Tag("Checked", .ok)
        case "needsPermission": Tag("Needs Full Disk Access", .warn)
        case "partial": Tag("Partial", .warn)
        case "notStarted": Tag("Not checked", .quiet)
        default: Tag("Could not finish", .warn)
        }
    }
}

struct KeyboardDetails: View {
    @Environment(\.palette) private var palette
    let coverage: KeyboardCoverage
    @ObservedObject var model: CompanionModel
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(summary).iris(.body, 16).foregroundStyle(palette.ink)
            Text("Shortcut and accessibility apps can need this. Look at anything you don’t recognise. IRIS never records what you type.")
                .iris(.body, 15.5).foregroundStyle(palette.soft).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 12) {
                Button("Recheck keyboard access") { model.checkKeyboard() }.irisButton(.line, .small).disabled(model.busy)
                Button("Accessibility Settings") { model.openAccessibilitySettings() }.irisLink(.soft)
            }
            if let date = Words.reportDate(coverage.checkedAt) {
                Text("Checked " + Words.when(date) + (coverage.status == "partial" ? " · Partial" : "")).iris(.body, 14).foregroundStyle(palette.soft)
            }
            BulletList(items: coverage.limitations)
        }.frame(maxWidth: 760, alignment: .leading)
    }
    private var summary: String {
        if coverage.status == "unavailable" { return "This check could not finish. Try again." }
        if coverage.activeApps == 0 && coverage.status == "checked" { return "No app is listening to your keyboard right now." }
        let listening = Words.amount(coverage.activeApps, "app is", "apps are") + " listening to your keyboard"
        return listening + (coverage.status == "partial" ? ", in a partial check." : ".")
    }
}

/// Full Disk Access, only when the scan needed it: three calm steps with their bars of light on top.
struct FullDiskAccessGuide: View {
    @Environment(\.palette) private var palette
    @Environment(\.isRendering) private var rendering
    @ObservedObject var model: CompanionModel
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            SheetTitle("Let IRIS see startup items", tip: ("Full Disk Access", "macOS keeps startup items private. IRIS reads them on this Mac only. You grant this once for this copy of IRIS."))
            let three = HStack(alignment: .top, spacing: 18) {
                step(1, "Drag IRIS into the list") {
                    HStack(spacing: 12) {
                        appIcon
                        Button("Show in Finder") { model.showAppInFinder() }.irisLink(.soft)
                    }
                }
                step(2, "Switch it on") { Button("Open Settings") { model.openFullDiskAccess() }.irisButton(.solid, .small) }
                step(3, "Reopen IRIS") { Button("Reopen IRIS") { model.reopenForPermissions() }.irisButton(.line, .small).disabled(model.busy) }
            }
            three
            if !model.installedInApplications {
                Text("IRIS is running outside Applications. Move it there first, then open that copy.").iris(.body, 15).foregroundStyle(palette.soft)
            }
        }
    }
    @ViewBuilder private var appIcon: some View {
        let icon = iconImage.resizable().interpolation(.high).frame(width: 48, height: 48)
        // Pictures show the icon alone: no drag source or tooltip outside a live window.
        if rendering { icon }
        else {
            icon.onDrag { NSItemProvider(object: model.appURL as NSURL) }
                .help("Drag into the Full Disk Access list")
                .accessibilityLabel("IRIS app. Drag it into the Full Disk Access list, or use Show in Finder.")
        }
    }
    /// The bundle's own icon file. Finder's live icon (`NSWorkspace.icon(forFile:)`) greys the whole page when drawn into a picture.
    private var iconImage: Image { Image(nsImage: BrandImages.appIcon ?? NSApp.applicationIconImage) }
    private func step<Content: View>(_ number: Int, _ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Visor(fraction: 0, height: 7, stroke: 2)
            Text("\(number). " + title).iris(.body, 17, .semibold).foregroundStyle(palette.ink)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .accessibilityElement(children: .contain)
    }
}

/// Account, plan and watching: one row each, at the end of the sheet.
struct AccountRows: View {
    @Environment(\.palette) private var palette
    @ObservedObject var model: CompanionModel
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SheetTitle("Your account")
            RowList {
                InfoRow("IRIS account", detail: model.connected ? "Connected. Your dashboard gets encrypted results." : "Connect once to scan. Your files stay on this Mac.") {
                    if model.connected { Button("Open dashboard ↗") { model.openWeb() }.irisLink() }
                    else { Button("Connect") { model.openWeb() }.irisButton(.line, .small) }
                }
                InfoRow("Plan", detail: planDetail) {
                    if model.connected && model.access?.unlimited != true {
                        Button("Get Pro ↗") { NSWorkspace.shared.open(URL(string: "https://app.undercoveriris.io/upgrade")!) }.irisLink()
                            .accessibilityAddTraits(.isLink)
                    }
                }
                InfoRow("Watch for changes", detail: watchDetail) {
                    HStack(spacing: 10) {
                        InfoTip("watching for changes", model.watchState.message + " Keep IRIS open in the menu bar. It does not inspect every folder or block a file from running.")
                        IrisToggle(label: "Watch for changes", isOn: Binding(get: { model.watchState.enabled }, set: model.setMonitoring))
                    }
                }
            }
        }
    }
    private var planDetail: String {
        guard model.connected, let access = model.access else { return "Free has one Mac scan a month. Pro is unlimited." }
        if access.unlimited { return "Pro · Unlimited scans and watching" }
        return "Free · One scan a month" + (access.remaining == 0 ? " · Used this month" : "")
    }
    private var watchDetail: String {
        let state = model.watchState
        var text: String
        switch state.status {
        case "watching": text = "Watching Downloads, Desktop and startup items"
        case "paused": text = "Paused until IRIS can confirm Pro"
        case "partial": text = "Some changes were missed. Scan to catch up."
        case "unavailable": text = "macOS could not start watching"
        default: text = "Pro checks new files while IRIS runs"
        }
        if let checked = state.checkedAt {
            text += " · " + Words.amount(state.filesChecked, "file", "files") + ", " + Words.amount(state.matches, "match", "matches") + ", last " + Words.when(Date(timeIntervalSince1970: checked / 1000))
        }
        return text
    }
}

struct LockedRow: View {
    @Environment(\.palette) private var palette
    let unlock: () -> Void
    var body: some View {
        HStack(spacing: 16) {
            Ico("lock", .warn)
            VStack(alignment: .leading, spacing: 2) {
                Text("Your saved review is locked").iris(.body, 17, .semibold).foregroundStyle(palette.ink)
                Text("macOS asks for your password to open it.").iris(.body, 15.5).foregroundStyle(palette.soft)
            }
            Spacer()
            Button("Unlock", action: unlock).irisButton(.solid, .small)
        }
        .padding(.horizontal, 20).padding(.vertical, 16)
        .background(RoundedRectangle(cornerRadius: 20, style: .continuous).fill(palette.amberbg))
    }
}
