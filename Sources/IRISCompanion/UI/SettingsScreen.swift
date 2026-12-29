import SwiftUI
import AppKit
import IRISCore

struct SettingsScreen: View {
    @Environment(\.palette) private var palette
    @ObservedObject var model: CompanionModel
    @ObservedObject var updater: CompanionUpdater
    @ObservedObject var router: AppRouter
    let metrics: Metrics

    var body: some View {
        Scaffold(metrics, key: "settings") {
            Group {
                Headline("Settings", size: metrics.headline).arrive(0)
                Lead("IRIS Mac Companion " + updater.version + ". Open source, made by HANS Society Foundation.").arrive(1)
            }
        } sheet: {
            VStack(alignment: .leading, spacing: 52) {
                if let problem = model.problem { Note(text: problem) { model.problem = nil } }
                columns {
                    group("Updates", tip: ("updates", "Updates are verified before they install. IRIS waits for a scan to finish before it restarts. Checking contacts GitHub; your results are never sent.")) {
                        InfoRow("Check automatically") {
                            IrisToggle(label: "Check for updates automatically", isOn: Binding(get: { updater.automaticChecks }, set: updater.setAutomaticChecks))
                        }
                        InfoRow("Download automatically") {
                            IrisToggle(label: "Download updates automatically", isOn: Binding(get: { updater.automaticDownloads }, set: updater.setAutomaticDownloads))
                                .disabled(!updater.automaticChecks)
                        }
                        InfoRow("Version " + updater.version, detail: updater.lastCheck.map { "Last checked " + Words.when($0) }) {
                            Button("Check for Updates…") { updater.check() }.irisButton(.line, .small).disabled(!updater.canCheck)
                        }
                    }
                } right: {
                    group("Appearance") {
                        InfoRow("Colours") { AppearancePicker(selection: $router.appearance) }
                        InfoRow("Text size", detail: router.textScale == 1 ? "Actual size" : "\(Int((router.textScale * 100).rounded())) percent") {
                            HStack(spacing: 8) {
                                Button { router.smallerText() } label: { Image(systemName: "textformat.size.smaller") }
                                    .irisButton(.line, .small).accessibilityLabel("Make text smaller").disabled(router.textScale <= 0.9)
                                Button { router.biggerText() } label: { Image(systemName: "textformat.size.larger") }
                                    .irisButton(.line, .small).accessibilityLabel("Make text bigger").disabled(router.textScale >= 1.6)
                            }
                        }
                    }
                }
                columns {
                    group("Account") {
                        InfoRow("IRIS account", detail: model.connected ? "Connected to your web dashboard" : "Not connected") {
                            if model.connected {
                                Button("Disconnect…") {
                                    if Confirm.ask("Disconnect this Mac?", "Your dashboard stops getting results from this Mac. Your saved review and quarantine stay here.", action: "Disconnect") { model.disconnect() }
                                }.irisLink(.danger)
                            } else { Button("Connect") { model.openWeb() }.irisButton(.line, .small) }
                        }
                        InfoRow("Web dashboard") { Button("Open ↗") { model.openWeb() }.irisLink() }
                    }
                } right: {
                    group("Your choices", tip: ("your choices", "Kept on this Mac only, encrypted with a key in your keychain.")) {
                        InfoRow("Trusted items", detail: model.trusted.isEmpty ? "None" : Words.amount(model.trusted.count, "item", "items")) {
                            Button("Forget all…") {
                                if Confirm.ask("Forget all trusted items?", "Everything you trusted comes back for review in your next scan.", action: "Forget all") { model.clearTrust() }
                            }.irisLink(.danger).disabled(model.busy)
                        }
                        InfoRow("Saved review", detail: model.keychainLocked ? "Locked" : model.report == nil ? "None" : "Your last scan") {
                            if model.keychainLocked { Button("Unlock") { model.unlockSavedReview() }.irisButton(.line, .small) }
                            else if model.report != nil {
                                Button("Remove…") {
                                    if Confirm.ask("Remove the saved review?", "Your last scan’s results are removed from this Mac. Quarantined files stay, ready to restore.", action: "Remove", destructive: true) { model.clearReview() }
                                }.irisLink(.danger).disabled(model.busy)
                            }
                        }
                    }
                }
                columns {
                    group("Credits and licences", tip: ("credits", "These independent projects do not endorse IRIS. KnockKnock is downloaded unchanged; ClamAV is bundled with adjusted library paths and its source comes with each release. IRIS adapts ReiKey’s event-tap listing into a local keyboard review. VirusTotal is never contacted.")) {
                        CreditRow("Startup check", by: "KnockKnock, Objective-See", url: "https://objective-see.org/products/knockknock.html")
                        CreditRow("Keyboard check", by: "adapted from ReiKey, Objective-See", url: "https://objective-see.org/products/reikey.html")
                        CreditRow("Known threats", by: "ClamAV, Cisco Talos", url: "https://www.clamav.net/")
                        CreditRow("Updates", by: "Sparkle", url: "https://sparkle-project.org/")
                        CreditRow("Type", by: "Funnel by Dicotype, IBM Plex Mono by IBM, SIL Open Font License", url: "https://openfontlicense.org")
                        CreditRow("IRIS itself", by: "GPLv3, source code and licences", url: "https://github.com/byron0x/iris-mac-companion")
                    }
                } right: {
                    group("Help") {
                        CreditRow("Privacy", by: "How the connection works", url: "https://app.undercoveriris.io/device-privacy")
                        CreditRow("Write to us", by: "support@joinhans.io", url: "mailto:support@joinhans.io")
                        InfoRow("HANS Society") { PoweredByHANS(onSheet: true) }
                    }
                }
            }
        }
    }

    private func columns<Left: View, Right: View>(@ViewBuilder _ left: () -> Left, @ViewBuilder right: () -> Right) -> some View {
        let layout = metrics.size.width >= 940 ? AnyLayout(HStackLayout(alignment: .top, spacing: 56)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 52))
        return layout { left().frame(maxWidth: .infinity, alignment: .topLeading); right().frame(maxWidth: .infinity, alignment: .topLeading) }
    }
    private func group<Content: View>(_ title: String, tip: (String, String)? = nil, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            SheetTitle(title, tip: tip)
            RowList { content() }
        }
    }
}

struct CreditRow: View {
    let title: String, by: String, url: String
    init(_ title: String, by: String, url: String) { self.title = title; self.by = by; self.url = url }
    var body: some View {
        InfoRow(title, detail: by) {
            if let link = URL(string: url) {
                Button { NSWorkspace.shared.open(link) } label: { Image(systemName: "arrow.up.right").font(.system(size: 14, weight: .semibold)).frame(width: 30, height: 30) }
                    .irisLink().accessibilityLabel("Open " + title).accessibilityAddTraits(.isLink).help(url.hasPrefix("mailto:") ? by : url)
            }
        }
    }
}

/// Light, Dark, Automatic, as the web's two-part switch (`.companion-tabs`): a violet piece slides under the choice.
struct AppearancePicker: View {
    @Environment(\.palette) private var palette
    @Environment(\.irisReduceMotion) private var still
    @Binding var selection: Appearance
    @Namespace private var piece
    var body: some View {
        HStack(spacing: 0) {
            ForEach([Appearance.light, .dark, .automatic]) { option in
                Button { withAnimation(still ? nil : .iris(0.38)) { selection = option } } label: {
                    Text(option.title).iris(.body, 14.5, .semibold)
                        .foregroundStyle(selection == option ? .white : palette.soft)
                        .padding(.horizontal, 13).frame(minHeight: 36)
                        .background {
                            if selection == option {
                                RoundedRectangle(cornerRadius: 10, style: .continuous).fill(palette.violet).matchedGeometryEffect(id: "piece", in: piece)
                            }
                        }
                        .contentShape(Rectangle())
                }
                .quietButton(10)
                .accessibilityAddTraits(selection == option ? [.isSelected] : [])
            }
        }
        .padding(4)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(palette.wash))
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Appearance")
    }
}
