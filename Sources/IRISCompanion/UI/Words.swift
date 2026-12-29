import Foundation

/// Plain, short words. Numbers under eleven are spelled out at the start of a headline.
enum Words {
    static func count(_ n: Int, capitalised: Bool = true) -> String {
        let names = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"]
        guard n >= 0 && n < names.count else { return number(n) }
        return capitalised ? names[n] : names[n].lowercased()
    }
    static func number(_ n: Int) -> String { NumberFormatter.localizedString(from: NSNumber(value: n), number: .decimal) }
    static func plural(_ n: Int, _ one: String, _ many: String) -> String { n == 1 ? one : many }
    /// "3,310 files", "1 picture".
    static func amount(_ n: Int, _ one: String, _ many: String) -> String { number(n) + " " + plural(n, one, many) }

    static func when(_ date: Date, now: Date = Date()) -> String {
        let calendar = Calendar.current
        let time = date.formatted(date: .omitted, time: .shortened)
        if calendar.isDate(date, inSameDayAs: now) { return "today at " + time }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(date, inSameDayAs: yesterday) { return "yesterday at " + time }
        return date.formatted(.dateTime.day().month(.abbreviated)) + " at " + time
    }
    static func day(_ date: Date) -> String { date.formatted(.dateTime.day().month(.abbreviated).year()) }
    static func reportDate(_ report: ISO8601String) -> Date? { ISO8601DateFormatter().date(from: report) }
    typealias ISO8601String = String

    /// A folder as people say it: "Desktop › Notes" inside the home folder, the full path elsewhere.
    static func folder(of url: URL) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let parent = url.deletingLastPathComponent().path
        let iCloud = home + "/Library/Mobile Documents/com~apple~CloudDocs"
        if parent == iCloud || parent.hasPrefix(iCloud + "/") {
            return (["iCloud Drive"] + parent.dropFirst(iCloud.count).split(separator: "/").map(String.init)).joined(separator: " › ")
        }
        guard parent.hasPrefix(home) else { return parent }
        let parts = parent.dropFirst(home.count).split(separator: "/").map(String.init)
        return parts.isEmpty ? "Home" : parts.joined(separator: " › ")
    }
    static func path(_ path: String) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
    }
    /// "Desktop, Documents and Downloads".
    static func list(_ items: [String]) -> String {
        guard items.count > 1 else { return items.first ?? "" }
        return items.dropLast().joined(separator: ", ") + " and " + items.last!
    }
}
