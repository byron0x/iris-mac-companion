import SwiftUI
import AppKit
import IRISCore

@main struct IRISCompanionApp: App {
    @NSApplicationDelegateAdaptor(CompanionDelegate.self) private var delegate
    @StateObject private var model: CompanionModel
    @StateObject private var updater: CompanionUpdater
    @StateObject private var router: AppRouter
    @StateObject private var stage: StageController
    private let secondary: Bool
    init() {
        if CommandLine.arguments.contains("--verify-review-fixtures") {
            do { try FindingInspector.verifyFixtures(); exit(0) }
            catch { print("Local review fixture verification failed."); exit(1) }
        }
        #if DEBUG
        if let index = CommandLine.arguments.firstIndex(of: "--render-screens"), index + 1 < CommandLine.arguments.count {
            exit(RenderScreens.run(folder: CommandLine.arguments[index + 1]))
        }
        #endif
        Fonts.register()
        secondary = CompanionDelegate.existingInstance() != nil
        let value = CompanionModel(initialize: !secondary); _model = StateObject(wrappedValue: value); CompanionDelegate.model = value
        _updater = StateObject(wrappedValue: CompanionUpdater(model: value))
        _router = StateObject(wrappedValue: AppRouter())
        _stage = StateObject(wrappedValue: StageController())
    }
    var body: some Scene {
        Window("IRIS · Your Mac guardian companion", id: "guardian") {
            if secondary { ProgressView("Opening your running IRIS companion…").padding(40) }
            else {
                GuardianWindow(model: model, updater: updater, router: router, stage: stage)
                    .frame(minWidth: Metrics.minimum.width, minHeight: Metrics.minimum.height)
                    .onAppear { updater.start(); router.appearance.apply() }
                    .modifier(WindowOpener())
            }
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentMinSize)
        .defaultSize(width: Metrics.preferred.width, height: Metrics.preferred.height)
        .commands { IRISCommands(model: model, updater: updater, router: router) }

        MenuBarExtra("IRIS", systemImage: "shield.lefthalf.filled") {
            Button("Open IRIS") { openWindow() }
            Button("Scan my Mac") { router.section = .scan; openWindow(); model.startScan() }.disabled(model.busy)
            Button("Search for recovery phrases") {
                router.section = .secrets; router.secretsCleared = false; openWindow()
                model.startSecretScan(folders: router.chosenFolders)
            }.disabled(model.secretScan != nil || !router.canSearch)
            Button("Open web dashboard") { model.openWeb() }
            Divider()
            Button("Check for Updates…") { updater.check() }.disabled(!updater.canCheck)
            Button("Quit IRIS") { NSApp.terminate(nil) }
        }
    }
    private func openWindow() { CompanionDelegate.showWindow?(); NSApp.activate(ignoringOtherApps: true) }
}

/// Lets the delegate and the menu bar bring the window back after it was closed.
private struct WindowOpener: ViewModifier {
    @Environment(\.openWindow) private var openWindow
    func body(content: Content) -> some View { content.onAppear { CompanionDelegate.showWindow = { openWindow(id: "guardian") } } }
}

/// The menus: a real Mac app is fully usable from the keyboard.
struct IRISCommands: Commands {
    @ObservedObject var model: CompanionModel
    @ObservedObject var updater: CompanionUpdater
    @ObservedObject var router: AppRouter
    var body: some Commands {
        CommandGroup(after: .appInfo) {
            Button("Check for Updates…") { updater.check() }.disabled(!updater.canCheck)
        }
        CommandGroup(replacing: .appSettings) {
            Button("Settings…") { show(.settings) }.keyboardShortcut(",", modifiers: .command)
        }
        CommandGroup(replacing: .newItem) {
            Button("Scan my Mac") { show(.scan); model.startScan() }.keyboardShortcut("r", modifiers: .command).disabled(model.busy)
            Button("Search for Recovery Phrases") {
                show(.secrets); router.secretsCleared = false
                model.startSecretScan(folders: router.chosenFolders)
            }
            .keyboardShortcut("r", modifiers: [.command, .shift])
            .disabled(model.secretScan != nil || !router.canSearch)
            Divider()
            Button("Stop") {
                if model.busy { model.cancelScan() }
                if model.secretScan != nil { model.cancelSecretScan() }
            }
            .keyboardShortcut(".", modifiers: .command)
            .disabled(!model.busy && model.secretScan == nil)
        }
        CommandGroup(before: .toolbar) {
            ForEach(AppSection.allCases) { section in
                Button(section.title) { show(section) }.keyboardShortcut(section.shortcut, modifiers: .command)
            }
            Divider()
            Button("Make Text Bigger") { router.biggerText() }.keyboardShortcut("+", modifiers: .command)
            Button("Make Text Smaller") { router.smallerText() }.keyboardShortcut("-", modifiers: .command)
            Button("Actual Size") { router.actualSize() }.keyboardShortcut("0", modifiers: .command)
            Divider()
        }
        CommandGroup(replacing: .help) {
            Button("IRIS Help") { NSWorkspace.shared.open(URL(string: "mailto:support@joinhans.io")!) }
            Button("Privacy and Connection Details") { NSWorkspace.shared.open(URL(string: "https://app.undercoveriris.io/device-privacy")!) }
        }
    }
    private func show(_ section: AppSection) {
        withAnimation(.iris()) { router.section = section }
        CompanionDelegate.showWindow?(); NSApp.activate(ignoringOtherApps: true)
    }
}
