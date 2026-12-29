import Foundation
import IRISCore
import IRISChecks

/// `swift run IRISCoreChecks --measure <empty folder>`: false alarms on a corpus with no secrets in it,
/// and speed on 5,000 files and 300 pictures. Only file names and counts are printed, never contents.
enum Measure {
    static func run(_ folder: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        let checks = PrivateChecks()

        // 1. False alarms. System text (the word list, Python's library, licences and headers' docs)
        //    plus generated near misses. Nothing in it is a secret, so every result is a false alarm.
        let corpus = folder.appendingPathComponent("corpus")
        try fm.createDirectory(at: corpus, withIntermediateDirectories: true)
        var generator = SeededGenerator(seed: 4242)
        func hex(_ n: Int) -> String { (0..<n).map { _ in String(format: "%02x", UInt8(truncatingIfNeeded: generator.next())) }.joined() }
        let list = SecretWordLists.bip39English
        for index in 0..<2_000 {
            var text = ""
            for _ in 0..<40 {
                switch generator.next() % 8 {
                case 0: text += "commit \(hex(20))\nAuthor: Someone\n\n    Fix the build\n"
                case 1: text += "tx 0x\(hex(32)) block \(generator.next() % 20_000_000) from 0x\(hex(20))\n"
                case 2: text += "\(UUID().uuidString),\(generator.next() % 1000),\(hex(16))\n"
                case 3: text += "sha256 \(hex(32))  file\(index).zip\n"
                case 4: text += checks.base58((0..<32).map { _ in UInt8(truncatingIfNeeded: generator.next()) }) + "\n"
                case 5:
                    // Sentences built from list words with ordinary glue words.
                    let words = (0..<14).map { _ in list[Int(generator.next() % 2048)] }
                    text += "The " + words[0..<7].joined(separator: " ") + " and the " + words[7...].joined(separator: " ") + ".\n"
                case 6: text += "- [ ] " + (0..<5).map { _ in list[Int(generator.next() % 2048)] }.joined(separator: " ") + "\n"
                default: text += "{\"id\": \"\(hex(8))\", \"hash\": \"\(hex(32))\", \"amount\": \(generator.next() % 100000)}\n"
                }
            }
            try Data(text.utf8).write(to: corpus.appendingPathComponent("generated\(index).txt"))
        }
        let systemRoots = ["/usr/share/dict", "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions", "/usr/share/doc", "/Library/Developer/CommandLineTools/usr/share/doc"].map { URL(fileURLWithPath: $0) }.filter { fm.fileExists(atPath: $0.path) }
        var start = Date()
        let alarms = SecretSearch(roots: [corpus] + systemRoots, reader: CompanionMediaReader(), control: SecretSearchControl()).run().result
        print("MEASURE false alarms: \(alarms.findings.count) results in \(alarms.filesChecked) files and \(alarms.picturesChecked) pictures (\(String(format: "%.1f", Date().timeIntervalSince(start))) s, \(alarms.skipped) skipped)")
        for finding in alarms.findings { print("  flagged: \(finding.url.lastPathComponent) \(finding.kind.rawValue) \(finding.confidence.rawValue) \(finding.hint)") }

        // 2. Speed: 5,000 files (50 with a published phrase) and 300 pictures (30 with one).
        let speed = folder.appendingPathComponent("speed")
        for sub in ["docs/a", "docs/b", "pictures"] { try fm.createDirectory(at: speed.appendingPathComponent(sub), withIntermediateDirectories: true) }
        for index in 0..<5_000 {
            let size = 1 + Int(generator.next() % 20)
            var text = (0..<size * 12).map { _ in list[Int(generator.next() % 2048)] + (generator.next() % 5 == 0 ? ". The" : " of") }.joined(separator: " ")
            if index % 100 == 0 { text += "\n\nwallet words:\n" + PublishedVectors.bip39[12 + index / 100 % 12] + "\n" }
            try Data(text.utf8).write(to: speed.appendingPathComponent("docs/\(index % 2 == 0 ? "a" : "b")/note\(index).\(["txt", "md", "csv", "json"][index % 4])"))
        }
        for index in 0..<300 {
            let lines = index % 10 == 0 ? PublishedVectors.bip39[12 + index / 10 % 12].split(separator: " ").enumerated().map { "\($0.offset + 1). \($0.element)" }
                                         : ["Screenshot of a chat", "See you at 7 tomorrow", "Order \(generator.next() % 99999) shipped", "Total: \(generator.next() % 500).00"]
            try checks.drawPicture(lines, font: ["Helvetica", "Avenir-Medium", "Menlo-Regular"][index % 3], dark: index % 2 == 1).write(to: speed.appendingPathComponent("pictures/Screenshot \(index).png"))
        }
        start = Date()
        let outcome = SecretSearch(roots: [speed], reader: CompanionMediaReader(), control: SecretSearchControl()).run().result
        let seconds = Date().timeIntervalSince(start)
        let inPictures = outcome.findings.filter { $0.inPicture }.count
        print("MEASURE speed: \(outcome.filesChecked) files and \(outcome.picturesChecked) pictures in \(String(format: "%.1f", seconds)) s; found \(outcome.findings.count - inPictures) of 50 phrases in files and \(inPictures) of 30 in pictures; \(outcome.skipped) skipped")
    }
}
