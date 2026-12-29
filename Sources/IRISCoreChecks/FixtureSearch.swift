import Foundation
import IRISCore
import IRISChecks

/// `IRISCoreChecks --search-fixtures <empty folder>`: fills the folder with published test-vector
/// phrases and keys made here (text, PDF, Word, a screenshot and a wallet backup), then runs the
/// search exactly as the app does. It prints file names, kinds and counts, never a phrase or key.
enum FixtureSearch {
    static func run(_ folder: URL) throws {
        let fm = FileManager.default
        guard (try? fm.contentsOfDirectory(atPath: folder.path))?.isEmpty == true else { throw CheckFailure(description: "Give an empty folder you made for this.") }
        let helpers = PrivateChecks()
        let vector = PublishedVectors.bip39[13].split(separator: " ").map(String.init)
        let other = PublishedVectors.bip39[16].split(separator: " ").map(String.init)
        let twelve = PublishedVectors.bip39[15].split(separator: " ").map(String.init)
        var generator = SeededGenerator(seed: 2026)
        let secret = (0..<32).map { _ in UInt8(truncatingIfNeeded: generator.next()) }
        let files: [(String, Data)] = [
            ("notes.txt", Data(("My wallet\n" + vector.joined(separator: " ") + "\n").utf8)),
            ("backup.pdf", try helpers.makePDF(lines: other.enumerated().map { "\($0.offset + 1). \($0.element)" }, asPicture: false)),
            ("seed.docx", helpers.zip(["[Content_Types].xml": Data("<Types/>".utf8), "word/document.xml": Data("<w:document><w:body><w:p><w:r><w:t>\(vector.joined(separator: " "))</w:t></w:r></w:p></w:body></w:document>".utf8)], deflate: true)),
            ("Screenshot 2026-12-29 at 10.00.00.png", try helpers.drawPicture(stride(from: 0, to: 12, by: 3).map { r in (r..<r + 3).map { "\($0 + 1). \(twelve[$0])" }.joined(separator: "      ") }, font: "Helvetica", dark: false)),
            ("keys.txt", Data(("bitcoin key: " + helpers.base58Check([0x80] + secret + [0x01]) + "\n").utf8)),
            ("default_wallet", Data(#"{"seed_version": 59, "wallet_type": "standard", "use_encryption": false}"#.utf8)),
            ("shopping.txt", Data("apple banana bread butter cheese coffee cream egg flour garlic honey lemon milk\n".utf8))
        ]
        for (name, data) in files { try data.write(to: folder.appendingPathComponent(name)) }
        let started = Date()
        let outcome = SecretSearch(roots: [folder], reader: CompanionMediaReader(), control: SecretSearchControl()).run()
        let seconds = Date().timeIntervalSince(started)
        for finding in outcome.result.findings.sorted(by: { $0.url.lastPathComponent < $1.url.lastPathComponent }) {
            print("FOUND: \(finding.url.lastPathComponent): \(finding.kind.rawValue), \(finding.confidence.rawValue), \(finding.hint)")
        }
        let r = outcome.result
        print(String(format: "SEARCH: %d files read, %d pictures, %d skipped, %d results in %.1f s", r.filesChecked, r.picturesChecked, r.skipped, r.findings.count, seconds))
        let expected: Set<String> = Set(files.map(\.0)).subtracting(["shopping.txt"])
        let found = Set(r.findings.map(\.url.lastPathComponent))
        guard found == expected else { throw CheckFailure(description: "Missed: \(expected.subtracting(found).sorted()); extra: \(found.subtracting(expected).sorted())") }
        print("All \(expected.count) planted files were found and the shopping list stayed quiet.")
    }
}
