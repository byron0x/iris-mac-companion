import AppKit
import Security

/// Keeps one IRIS running: forwards a second launch, or a pairing link opened in another copy, to the running one.
@MainActor final class CompanionDelegate: NSObject, NSApplicationDelegate {
    static var model: CompanionModel?
    static var showWindow: (() -> Void)?
    private var forwardingURLs = false
    static func existingInstance() -> NSRunningApplication? {
        guard let id = Bundle.main.bundleIdentifier else { return nil }
        let current = NSRunningApplication.current
        return NSRunningApplication.runningApplications(withBundleIdentifier: id)
            .filter { app in
                guard app.processIdentifier != getpid(), !app.isTerminated, samePublisher(app) else { return false }
                let earlier = app.launchDate ?? .distantFuture
                let ours = current.launchDate ?? .distantPast
                return earlier < ours || (earlier == ours && app.processIdentifier < getpid())
            }.min { lhs, rhs in
                let a = lhs.launchDate ?? .distantFuture, b = rhs.launchDate ?? .distantFuture
                return a == b ? lhs.processIdentifier < rhs.processIdentifier : a < b
            }
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Launch Services and an updater can reopen the app at the same time.
        // Allow the initial URL event to arrive before treating this as a plain reopen.
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
            guard self?.forwardingURLs == false, let existing = Self.existingInstance(), let target = existing.bundleURL else { return }
            let configuration = NSWorkspace.OpenConfiguration(); configuration.createsNewApplicationInstance = false
            NSWorkspace.shared.openApplication(at: target, configuration: configuration) { _, error in
                DispatchQueue.main.async { if error == nil { NSApp.terminate(nil) } }
            }
        }
    }
    func application(_ application: NSApplication, open urls: [URL]) {
        // A signed release in Downloads can also be registered for the URL scheme.
        // Forward directly to the already running, same-team app; never broadcast pairing secrets.
        if let existing = Self.existingInstance(),
           let target = existing.bundleURL {
            forwardingURLs = true
            let configuration = NSWorkspace.OpenConfiguration(); configuration.createsNewApplicationInstance = false
            NSWorkspace.shared.open(urls, withApplicationAt: target, configuration: configuration) { _, error in
                DispatchQueue.main.async { if error == nil { NSApp.terminate(nil) } }
            }
            return
        }
        Self.showWindow?(); application.activate(ignoringOtherApps: true)
        for url in urls { Self.model?.connect(url) }
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Self.showWindow?(); return true
    }
    private static func samePublisher(_ app: NSRunningApplication) -> Bool {
        var code: SecCode?, requirement: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: app.processIdentifier] as CFDictionary, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString("anchor apple generic and certificate leaf[subject.OU] = CDA39J55GH and identifier io.undercoveriris.companion" as CFString, [], &requirement) == errSecSuccess, let requirement else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }
}
