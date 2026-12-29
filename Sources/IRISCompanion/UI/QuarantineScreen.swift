import SwiftUI
import IRISCore

struct QuarantineScreen: View {
    @Environment(\.palette) private var palette
    @ObservedObject var model: CompanionModel
    let metrics: Metrics

    var body: some View {
        let count = model.receipts.count
        Scaffold(metrics, key: "quarantine-\(count == 0)") {
            Group {
                Headline(count == 0 ? "Nothing set aside." : Words.count(count) + (count == 1 ? " file set aside." : " files set aside."), size: metrics.headline).arrive(0)
                Lead(count == 0 ? "Files you quarantine from a scan wait here." : "Files here can’t run. Restore only what you trust.",
                     tip: ("quarantine", "IRIS moved these files into a private folder on this Mac and took away their permission to run. Programs that were already running may keep running until you restart them.")).arrive(1)
            }
        } sheet: {
            VStack(alignment: .leading, spacing: 0) {
                if let problem = model.problem { Note(text: problem) { model.problem = nil }.padding(.bottom, 28) }
                if count == 0 {
                    RowList {
                        CheckRow(symbol: "archivebox", title: "Nothing in quarantine", detail: "When a scan finds a file you want gone, Quarantine… moves it here first.")
                    }
                } else {
                    RowList {
                        ForEach(model.receipts.sorted { $0.date > $1.date }) { receipt in
                            QuarantineRow(receipt: receipt, busy: model.busy, restore: { model.restore(receipt) }, delete: { model.deleteQuarantined(receipt) })
                        }
                    }
                    Text("Restoring puts a file back where it was. Deleting removes the quarantined copy for good.")
                        .iris(.body, 15.5).foregroundStyle(palette.soft).padding(.top, 18)
                }
            }
        }
    }
}

struct QuarantineRow: View {
    @Environment(\.palette) private var palette
    let receipt: QuarantineReceipt
    let busy: Bool
    let restore: () -> Void, delete: () -> Void
    var body: some View {
        let url = URL(fileURLWithPath: receipt.originalPath)
        HStack(spacing: 16) {
            Ico("archivebox")
            VStack(alignment: .leading, spacing: 3) {
                Text(url.lastPathComponent).iris(.display, 19, .medium, tracking: -0.015).foregroundStyle(palette.ink).lineLimit(1).truncationMode(.middle)
                Text("From " + Words.path(url.deletingLastPathComponent().path) + " · " + Words.day(receipt.date))
                    .iris(.body, 15).foregroundStyle(palette.soft).lineLimit(1).truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 8)
            Button("Restore…", action: restore).irisButton(.line, .small).disabled(busy)
            Button("Delete…", action: delete).irisLink(.danger).disabled(busy)
        }
        .padding(.vertical, 12).frame(minHeight: 80)
        .overlay(alignment: .bottom) { Rectangle().fill(palette.rule).frame(height: 1) }
        .accessibilityElement(children: .contain)
    }
}
