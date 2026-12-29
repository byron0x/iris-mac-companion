import SwiftUI
import AppKit
import IRISCore
import IRISChecks

/// The recovery-phrase finder. Never shows the words, never a thumbnail: only the file, its folder and a safe hint.
enum SecretsPhase {
    case start, running(SecretScanProgress), found(SecretScanResult), empty(SecretScanResult), cleared(SecretScanResult)
    init(_ checks: PrivateChecks, cleared: Bool) {
        if let progress = checks.secretScan { self = .running(progress) }
        else if let result = checks.secretResult {
            if !result.findings.isEmpty { self = .found(result) }
            else { self = cleared ? .cleared(result) : .empty(result) }
        } else { self = .start }
    }
    var key: String {
        switch self { case .start: return "start"; case .running: return "running"; case .found(let r): return "found-\(r.findings.count)"; case .empty: return "empty"; case .cleared: return "cleared" }
    }
}

struct SecretsScreen: View {
    @Environment(\.palette) private var palette
    @ObservedObject var model: CompanionModel
    @ObservedObject var router: AppRouter
    let checks: PrivateChecks
    let metrics: Metrics
    @State private var stopping = false

    var body: some View {
        let phase = SecretsPhase(checks, cleared: router.secretsCleared)
        Scaffold(metrics, key: phase.key) {
            switch phase {
            case .start: startScene
            case .running(let progress): runningScene(progress)
            case .found(let result): foundScene(result)
            case .empty(let result): emptyScene(result)
            case .cleared(let result): clearedScene(result)
            }
        } sheet: {
            VStack(alignment: .leading, spacing: 0) {
                if let problem = model.problem { Note(text: problem) { model.problem = nil }.padding(.bottom, 28) }
                switch phase {
                case .start, .running: whatIRISLooksFor
                case .found(let result): findings(result)
                case .empty(let result), .cleared(let result): searched(result)
                }
            }
        }
        .onChange(of: checks.secretScan == nil) { _ in stopping = false }
    }

    private func search() {
        router.secretsCleared = false
        model.startSecretScan(folders: router.chosenFolders)
    }

    // MARK: Scenes

    private var startScene: some View {
        Group {
            Headline("Find recovery phrases before a thief does.", size: metrics.headline).arrive(0)
            Lead("Everything stays on this Mac.", tip: ("the search", "IRIS reads your files and pictures on this Mac, with no account and no internet. It knows recovery phrases in English only. What it finds is kept in memory only and is gone when you quit IRIS.")).arrive(1)
            FolderChips(router: router).arrive(2)
            Button("Search my files", action: search).irisButton(.white, .big)
                .disabled(!router.canSearch)
                .keyboardShortcut(.defaultAction)
                .padding(.top, 4).arrive(3)
        }
    }

    private func runningScene(_ progress: SecretScanProgress) -> some View {
        Group {
            Headline("Searching your files.", size: metrics.headline).arrive(0)
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .firstTextBaseline, spacing: 14) {
                    Text(progress.total > 0 ? Words.number(progress.checked) + " of " + Words.number(progress.total) + " files" : Words.amount(progress.checked, "file", "files"))
                        .iris(.code, 15, .medium).foregroundStyle(.white)
                    if progress.pictures > 0 { Text(Words.amount(progress.pictures, "picture", "pictures")).iris(.code, 15).foregroundStyle(palette.lav) }
                }
                Visor(fraction: progress.total > 0 ? Double(progress.checked) / Double(progress.total) : nil)
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    // macOS prepares its text recognition once after an install or update; say what the wait is.
                    if CompanionMediaReader.isPreparing {
                        Text("Getting ready to read pictures. This takes a few minutes the first time.")
                            .iris(.body, 15).foregroundStyle(palette.lav).fixedSize(horizontal: false, vertical: true)
                    } else if !progress.current.isEmpty {
                        Text("In " + progress.current).iris(.body, 15).foregroundStyle(palette.lav).lineLimit(1).truncationMode(.middle)
                    }
                }
                if progress.found > 0 {
                    Text(Words.amount(progress.found, "file", "files") + " found so far").iris(.body, 15, .semibold).foregroundStyle(.white)
                }
            }.frame(maxWidth: 460).arrive(1)
            Button(stopping ? "Stopping…" : progress.found > 0 ? "Stop and show results" : "Stop") { stopping = true; model.cancelSecretScan() }.irisButton(.line).disabled(stopping).arrive(2)
        }
    }

    private func foundScene(_ result: SecretScanResult) -> some View {
        let count = result.findings.count
        return Group {
            Headline(Words.count(count) + (count == 1 ? " file needs you." : " files need you."), size: metrics.headline).arrive(0)
            Lead(result.cancelled ? "Found before you stopped the search. Only you can see this." : "Searched " + searchedLine(result) + ". " + (closely(result) ?? "Only you can see this.")).arrive(1)
            Button("Search again", action: search).irisButton(.line).padding(.top, 4).arrive(2)
        }
    }

    private func emptyScene(_ result: SecretScanResult) -> some View {
        Group {
            Headline(result.cancelled ? "Search stopped." : "No recovery phrases found.", size: metrics.headline).arrive(0)
            Lead((result.cancelled ? "Nothing found in " : "Searched ") + searchedLine(result) + "." + (closely(result).map { " " + $0 } ?? ""),
                 tip: ("what this means", "IRIS only finds what it can read: words on paper, other drives and apps’ private storage are not searched. No match does not mean a wallet is safe.")).arrive(1)
            FolderChips(router: router).arrive(2)
            Button(result.cancelled ? "Search my files" : "Search again", action: search).irisButton(result.cancelled ? .white : .line, result.cancelled ? .big : .regular)
                .disabled(!router.canSearch).arrive(3)
        }
    }

    private func clearedScene(_ result: SecretScanResult) -> some View {
        Group {
            Headline("Nothing left to fix.", size: metrics.headline).arrive(0)
            Lead("You dealt with every file IRIS found.").arrive(1)
            Button("Search again", action: search).irisButton(.line).padding(.top, 4).arrive(2)
        }
    }

    /// Said next to the result, because it changes how much the result is worth.
    private func closely(_ result: SecretScanResult) -> String? {
        guard result.picturesNotReadClosely > 0 else { return nil }
        return Words.amount(result.picturesNotReadClosely, "picture", "pictures") + " could not be read closely. Restart your Mac, then search again."
    }

    private func searchedLine(_ result: SecretScanResult) -> String {
        var parts = [Words.amount(result.filesChecked, "file", "files")]
        if result.picturesChecked > 0 { parts.append(Words.amount(result.picturesChecked, "picture", "pictures")) }
        return Words.list(parts)
    }

    // MARK: Sheets

    private var whatIRISLooksFor: some View {
        VStack(alignment: .leading, spacing: 18) {
            SheetTitle("What IRIS looks for")
            RowList {
                CheckRow(symbol: "list.number", title: "Recovery phrases", detail: "12 to 24 English words, also inside screenshots and scans.")
                CheckRow(symbol: "key", title: "Private keys", detail: "Bitcoin, Ethereum and Solana keys.")
                CheckRow(symbol: "externaldrive", title: "Wallet backups", detail: "Keystore files, wallet.dat and Electrum wallets.")
            }
            Text("No account and no internet needed. Results are gone when you quit IRIS.").iris(.body, 15.5).foregroundStyle(palette.soft)
                .padding(.top, 4)
        }
    }

    private func findings(_ result: SecretScanResult) -> some View {
        VStack(alignment: .leading, spacing: 28) {
            // Only for words or a key, which open a wallet by themselves; not for a wallet backup file alone.
            if let advice = moveAdvice(result) {
                HStack(alignment: .top, spacing: 16) {
                    Ico("arrow.right.arrow.left")
                    Text(advice)
                        .iris(.body, 17, .semibold).foregroundStyle(palette.ink).fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 10)
                }
                .padding(.horizontal, 18).padding(.vertical, 16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 18, style: .continuous).fill(palette.wash))
            }
            RowList {
                ForEach(result.findings) { finding in
                    SecretRow(finding: finding,
                              reveal: { model.revealSecret(finding) },
                              delete: { model.deleteSecretFile(finding) },
                              ignore: { model.ignoreSecret(finding) })
                }
            }
            Text("Results stay on this Mac and are gone when you quit IRIS.").iris(.body, 15.5).foregroundStyle(palette.soft)
            if result.skipped > 0 || result.picturesNotReadClosely > 0 || !result.unreadableFolders.isEmpty { searched(result).padding(.top, 20) }
        }
    }

    private func moveAdvice(_ result: SecretScanResult) -> String? {
        if result.findings.contains(where: { $0.kind == .recoveryPhrase && $0.confidence == .certain }) {
            return "If this wallet holds money, move it to a new wallet. These words may already be copied."
        }
        if result.findings.contains(where: { $0.kind == .privateKey }) {
            return "If this wallet holds money, move it to a new wallet. This key may already be copied."
        }
        return nil
    }

    private func searched(_ result: SecretScanResult) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            SheetTitle("What was searched")
            searchedRows(result)
        }
    }

    private func searchedRows(_ result: SecretScanResult) -> some View {
        RowList {
            InfoRow("Folders", detail: Words.list(router.folders.filter(\.on).map(\.name)))
            InfoRow("Files read", detail: Words.number(result.filesChecked))
            if result.picturesChecked > 0 { InfoRow("Pictures read", detail: Words.number(result.picturesChecked)) }
            if result.picturesNotReadClosely > 0 {
                InfoRow("Not read closely", detail: Words.amount(result.picturesNotReadClosely, "picture", "pictures")) {
                    InfoTip("pictures not read closely", "Your Mac’s text recognition did not answer, so small or unclear words may be missed. Restart your Mac, then search again.")
                }
            }
            if result.skipped > 0 {
                InfoRow("Skipped", detail: Words.amount(result.skipped, "file", "files")) {
                    InfoTip("skipped files", "Files that are too large, locked, or of a kind IRIS cannot read. iCloud files that are not on this Mac are never downloaded.")
                }
            }
            if !result.unreadableFolders.isEmpty {
                InfoRow("Could not open", detail: Words.list(result.unreadableFolders.map { Words.path($0) }))
            }
        }
    }
}

/// One file: its name, its folder, a safe hint like "12 words, in a picture", and three actions.
struct SecretRow: View {
    @Environment(\.palette) private var palette
    let finding: SecretFinding
    let reveal: () -> Void, delete: () -> Void, ignore: () -> Void

    private var tag: (String, Tone) {
        switch finding.kind {
        case .recoveryPhrase: return finding.confidence == .certain ? ("Recovery phrase", .bad) : ("Looks like a phrase", .warn)
        case .privateKey: return ("Private key", .bad)
        case .walletBackup: return ("Wallet backup", .warn)
        }
    }
    /// A screenshot found in the Photos library, not a file on disk.
    private var inPhotos: Bool { finding.url.scheme == PhotosScreenshots.scheme }
    private var name: String {
        guard inPhotos else { return finding.url.lastPathComponent }
        return finding.modified.map { "Screenshot from " + Words.day($0) } ?? "Screenshot"
    }
    private var place: String { inPhotos ? "Photos" : Words.folder(of: finding.url) }
    var body: some View {
        HStack(spacing: 16) {
            Ico(finding.inPicture ? "photo" : finding.kind == .walletBackup ? "externaldrive" : "doc.text", tag.1)
            VStack(alignment: .leading, spacing: 3) {
                Text(name).iris(.display, 19, .medium, tracking: -0.015).foregroundStyle(palette.ink)
                    .lineLimit(1).truncationMode(.middle)
                Text(place + " · " + finding.hint + (finding.inPicture ? ", in a picture" : ""))
                    .iris(.body, 15).foregroundStyle(palette.soft).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 8)
            Tag(tag.0, tag.1)
            HStack(spacing: 10) {
                Button(inPhotos ? "Open Photos" : "Show in Finder", action: reveal).irisButton(.line, .small)
                if SecretRemoval.offered(for: finding) { Button("Delete file…", action: delete).irisButton(.line, .small) }
                Button("Ignore", action: ignore).irisLink(.soft)
                    .help("Don’t show this file again while it stays the same")
            }
        }
        .padding(.vertical, 12).frame(minHeight: 80)
        .overlay(alignment: .bottom) { Rectangle().fill(palette.rule).frame(height: 1) }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("\(name), \(tag.0), in \(place), \(finding.hint)")
    }
}

/// The folders to search, as chips that switch off, and Add folder.
struct FolderChips: View {
    @Environment(\.palette) private var palette
    @ObservedObject var router: AppRouter
    var body: some View {
        FlowLayout(spacing: 8) {
            ForEach(router.folders) { folder in
                Chip(title: folder.name, on: folder.on, removable: !folder.standard) { router.toggle(folder) }
            }
            Chip(title: "Screenshots in Photos", on: router.photos, removable: false) { router.photos.toggle() }
            Button(action: router.addFolder) {
                HStack(spacing: 6) { Image(systemName: "plus").font(.system(size: 12, weight: .bold)); Text("Add folder") }
            }
            .buttonStyle(ChipStyle(on: false, dashed: true)).ownFocusRing()
            .help("Choose another folder to search")
        }
        .frame(maxWidth: 560, alignment: .leading)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Folders to search")
    }
}

private struct Chip: View {
    let title: String
    let on: Bool
    let removable: Bool
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            HStack(spacing: 7) {
                Image(systemName: removable ? "xmark" : on ? "checkmark" : "circle").font(.system(size: 11, weight: .bold))
                    .opacity(on || removable ? 1 : 0.6)
                Text(title)
            }
        }
        .buttonStyle(ChipStyle(on: on, dashed: false)).ownFocusRing()
        .accessibilityLabel(title)
        .accessibilityValue(removable ? "Added" : on ? "On" : "Off")
        .accessibilityHint(removable ? "Removes this folder" : on ? "Leaves this folder out" : "Searches this folder")
    }
}

private struct ChipStyle: ButtonStyle {
    let on: Bool
    let dashed: Bool
    func makeBody(configuration: Configuration) -> some View { ChipBody(configuration: configuration, on: on, dashed: dashed) }
}
private struct ChipBody: View {
    @Environment(\.palette) private var palette
    let configuration: ButtonStyleConfiguration
    let on: Bool, dashed: Bool
    @State private var hovering = false
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        configuration.label
            .iris(.body, 15, .semibold)
            .foregroundStyle(on ? palette.night : hovering ? .white : palette.lav)
            .padding(.horizontal, 13).frame(minHeight: 36)
            .background(shape.fill(on ? Color.white : hovering ? palette.glass : .clear))
            .overlay(on ? nil : shape.strokeBorder(palette.line, style: StrokeStyle(lineWidth: 1.5, dash: dashed ? [4, 3] : [])))
            .contentShape(shape)
            .scaleEffect(configuration.isPressed ? 0.975 : 1)
            .focusRing(11)
            .onHover { hovering = $0 }
    }
}

/// Lines of chips that wrap.
struct FlowLayout: Layout {
    var spacing: CGFloat = 8
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let rows = arrange(proposal.width ?? .infinity, subviews)
        let width = rows.map { $0.width }.max() ?? 0
        let height = rows.reduce(0) { $0 + $1.height } + spacing * CGFloat(max(0, rows.count - 1))
        return CGSize(width: width, height: height)
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in arrange(bounds.width, subviews) {
            var x = bounds.minX
            for index in row.items {
                let size = subviews[index].sizeThatFits(.unspecified)
                subviews[index].place(at: CGPoint(x: x, y: y + (row.height - size.height) / 2), proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }
    private struct Row { var items: [Int] = []; var width: CGFloat = 0; var height: CGFloat = 0 }
    private func arrange(_ limit: CGFloat, _ subviews: Subviews) -> [Row] {
        var rows: [Row] = [], row = Row()
        for index in subviews.indices {
            let size = subviews[index].sizeThatFits(.unspecified)
            let next = row.items.isEmpty ? size.width : row.width + spacing + size.width
            if !row.items.isEmpty && next > limit { rows.append(row); row = Row() }
            row.width = row.items.isEmpty ? size.width : row.width + spacing + size.width
            row.height = max(row.height, size.height)
            row.items.append(index)
        }
        if !row.items.isEmpty { rows.append(row) }
        return rows
    }
}
