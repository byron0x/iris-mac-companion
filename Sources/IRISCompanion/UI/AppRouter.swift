import SwiftUI
import AppKit

enum AppSection: String, CaseIterable, Identifiable {
    case scan, secrets, quarantine, settings
    var id: String { rawValue }
    var title: String {
        switch self { case .scan: return "Scan"; case .secrets: return "Secrets"; case .quarantine: return "Quarantine"; case .settings: return "Settings" }
    }
    var shortcut: KeyEquivalent { KeyEquivalent(Character(String(AppSection.allCases.firstIndex(of: self)! + 1))) }
}

enum Appearance: String, CaseIterable, Identifiable {
    case automatic, light, dark
    var id: String { rawValue }
    var title: String { self == .automatic ? "Automatic" : self == .light ? "Light" : "Dark" }
    @MainActor func apply() { NSApp.appearance = self == .light ? NSAppearance(named: .aqua) : self == .dark ? NSAppearance(named: .darkAqua) : nil }
}

/// A folder the recovery-phrase search can look in. The standard ones can be switched off, added ones removed.
struct SecretFolder: Identifiable, Codable, Equatable {
    var path: String
    var on: Bool
    var standard: Bool
    var id: String { path }
    var url: URL { URL(fileURLWithPath: path, isDirectory: true) }
    var name: String {
        if path.hasSuffix(AppRouter.iCloudSuffix) { return "iCloud Drive" }
        return FileManager.default.displayName(atPath: path)
    }
}

/// What the window shows and the person's choices about it. Kept apart from the engine's model on purpose.
@MainActor final class AppRouter: ObservableObject {
    @Published var section: AppSection = .scan
    @Published var folders: [SecretFolder] { didSet { saveFolders() } }
    @Published var appearance: Appearance { didSet { UserDefaults.standard.set(appearance.rawValue, forKey: "appearance"); appearance.apply() } }
    @Published var textScale: CGFloat { didSet { UserDefaults.standard.set(Double(textScale), forKey: "textScale") } }
    /// Also read screenshots in the Photos library. Off until the person turns it on; macOS then asks for Photos access.
    @Published var photos: Bool { didSet { if persist { UserDefaults.standard.set(photos, forKey: Self.photosKey) } } }
    /// The engine reads the same setting (`PhotosScreenshots.settingKey`).
    static let photosKey = "IRISPhotosScreenshotSearch"
    @Published var toast: String?
    /// True once every finding of a search has been dealt with, so the screen can say so instead of "nothing found".
    @Published var secretsCleared = false
    private var toastTask: Task<Void, Never>?
    private let persist: Bool

    init(persist: Bool = true) {
        self.persist = persist
        let defaults = UserDefaults.standard
        appearance = persist ? Appearance(rawValue: defaults.string(forKey: "appearance") ?? "") ?? .automatic : .automatic
        photos = persist && defaults.bool(forKey: Self.photosKey)
        let scale = persist ? defaults.double(forKey: "textScale") : 0
        textScale = scale >= 0.85 && scale <= 1.6 ? CGFloat(scale) : 1
        folders = Self.standardFolders()
        if persist, let data = defaults.data(forKey: "secretFolders"), let saved = try? JSONDecoder().decode([SecretFolder].self, from: data) {
            folders = Self.merge(saved: saved)
        }
    }

    static func standardFolders() -> [SecretFolder] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var list = ["Desktop", "Documents", "Downloads", "Pictures"].map { SecretFolder(path: home + "/" + $0, on: true, standard: true) }
        let iCloud = home + "/Library/Mobile Documents/com~apple~CloudDocs"
        if FileManager.default.fileExists(atPath: iCloud) { list.append(SecretFolder(path: iCloud, on: true, standard: true)) }
        return list
    }
    private static func merge(saved: [SecretFolder]) -> [SecretFolder] {
        var list = standardFolders().map { folder in saved.first { $0.path == folder.path }.map { SecretFolder(path: folder.path, on: $0.on, standard: true) } ?? folder }
        list += saved.filter { !$0.standard && !list.map(\.path).contains($0.path) && FileManager.default.fileExists(atPath: $0.path) }
        return list
    }
    private func saveFolders() {
        guard persist, let data = try? JSONEncoder().encode(folders) else { return }
        UserDefaults.standard.set(data, forKey: "secretFolders")
    }

    /// The folders that are on. iCloud Drive brings the folders its apps show in it (Pages, Numbers, TextEdit and others).
    var chosenFolders: [URL] {
        folders.filter(\.on).flatMap { folder -> [URL] in
            guard folder.path.hasSuffix(Self.iCloudSuffix) else { return [folder.url] }
            let mobile = folder.url.deletingLastPathComponent()
            let apps = ((try? FileManager.default.contentsOfDirectory(at: mobile, includingPropertiesForKeys: nil)) ?? [])
                .filter { $0.lastPathComponent != "com~apple~CloudDocs" }
                .map { $0.appendingPathComponent("Documents", isDirectory: true) }
                .filter { FileManager.default.fileExists(atPath: $0.path) }
            return [folder.url] + apps
        }
    }
    /// Something to search: a folder that is on, or the Photos screenshots.
    var canSearch: Bool { photos || folders.contains(where: \.on) }
    static let iCloudSuffix = "/Library/Mobile Documents/com~apple~CloudDocs"

    func toggle(_ folder: SecretFolder) {
        guard let index = folders.firstIndex(of: folder) else { return }
        if folders[index].standard { folders[index].on.toggle() } else { folders.remove(at: index) }
    }
    func addFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.allowsMultipleSelection = true
        panel.prompt = "Add"; panel.message = "Choose folders for IRIS to search."
        guard panel.runModal() == .OK else { return }
        for url in panel.urls where !folders.contains(where: { $0.path == url.path }) {
            folders.append(SecretFolder(path: url.path, on: true, standard: false))
        }
    }

    func show(_ text: String) {
        toast = text
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [.announcement: text, .priority: NSAccessibilityPriorityLevel.high.rawValue])
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 4_500_000_000)
            guard !Task.isCancelled else { return }
            await MainActor.run { withAnimation(.iris(0.35)) { self?.toast = nil } }
        }
    }
    func biggerText() { textScale = min(1.6, (textScale + 0.1).rounded(toPlaces: 2)) }
    func smallerText() { textScale = max(0.9, (textScale - 0.1).rounded(toPlaces: 2)) }
    func actualSize() { textScale = 1 }
}

private extension CGFloat {
    func rounded(toPlaces places: Int) -> CGFloat { let factor = pow(10, CGFloat(places)); return (self * factor).rounded() / factor }
}

/// Asks before anything that cannot be undone. Default button Cancel when the action deletes.
@MainActor enum Confirm {
    static func ask(_ title: String, _ text: String, action: String, destructive: Bool = false) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title; alert.informativeText = text
        alert.alertStyle = destructive ? .warning : .informational
        let confirm = alert.addButton(withTitle: action)
        let cancel = alert.addButton(withTitle: "Cancel")
        if destructive {
            confirm.hasDestructiveAction = true
            confirm.keyEquivalent = ""; cancel.keyEquivalent = "\r"
        }
        return alert.runModal() == .alertFirstButtonReturn
    }
}
