import Foundation
import CryptoKit
import CoreGraphics
import CoreText
import ImageIO
import Compression
import Security
import IRISCore
import IRISChecks

/// Checks for the 0.5.0 private checks. Only published test vectors and keys generated here are
/// used, all fixtures live in temporary folders, and no phrase or key is ever printed.
final class PrivateChecks {
    var folders: [URL] = []
    deinit { folders.forEach { try? FileManager.default.removeItem(at: $0) } }

    func scratch(_ name: String) throws -> URL {
        let base = URL(fileURLWithPath: (NSTemporaryDirectory() as NSString).resolvingSymlinksInPath).appendingPathComponent("iris-private-\(name)-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        folders.append(base)
        return URL(fileURLWithPath: realpath(base.path, nil).map { String(cString: $0) } ?? base.path)
    }
    func find(_ text: String, file: String = "notes.txt") -> [SecretMatch] { SecretFinder.summarize(SecretFinder.matches(in: text, fileName: file)) }
    func phrase(_ text: String, file: String = "notes.txt") -> SecretMatch? { find(text, file: file).first { $0.kind == .recoveryPhrase } }
    /// The rules the search uses for text read from a picture or a PDF.
    func recognizedPhrase(_ text: String) -> SecretMatch? {
        SecretFinder.summarize(SecretFinder.matches(in: text, fileName: "Screenshot.png", recognized: true)).first { $0.kind == .recoveryPhrase }
    }
    func key(_ text: String, file: String = "notes.txt") -> SecretMatch? { find(text, file: file).first { $0.kind == .privateKey } }

    // MARK: Word lists

    func testWordListsMatchTheirPublishedHashes() throws {
        try checkEqual(SecretWordLists.bip39English.count, 2048)
        try checkEqual(SecretWordLists.slip39.count, 1024)
        try checkEqual(SHA256.hash(data: Data((SecretWordLists.bip39English.joined(separator: "\n") + "\n").utf8)).map { String(format: "%02x", $0) }.joined(), SecretWordLists.bip39EnglishSHA256)
        try checkEqual(SHA256.hash(data: Data((SecretWordLists.slip39.joined(separator: "\n") + "\n").utf8)).map { String(format: "%02x", $0) }.joined(), SecretWordLists.slip39SHA256)
    }

    // MARK: Phrases

    func testPublishedPhrasesInEveryLayout() throws {
        let publicExamples = ["abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"]
        var misses: [String] = []
        for (number, vector) in PublishedVectors.bip39.enumerated() {
            let words = vector.split(separator: " ").map(String.init)
            let isPublic = words.dropLast().allSatisfy { $0 == "abandon" }
            let numbered: String = words.enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n")
            let quoted: String = "[" + words.map { "\"\($0)\"" }.joined(separator: ",") + "]"
            // Numbered in three columns, read across rows.
            let rows: [String] = stride(from: 0, to: words.count, by: 3).map { (row: Int) -> String in
                (row..<min(row + 3, words.count)).map { "\($0 + 1)) \(words[$0])" }.joined(separator: "    ")
            }
            var layouts: [String] = [vector, "My wallet seed: " + vector + "\nKeep this safe", numbered]
            layouts.append(words.joined(separator: ", "))
            layouts.append(words.joined(separator: "\n"))
            layouts.append(words.map { $0.uppercased() }.joined(separator: " "))
            layouts.append(quoted)
            layouts.append(rows.joined(separator: "\n"))
            // Unnumbered grid written down each column, the way recovery cards are filled in.
            layouts.append(columnGrid(words, columns: 3))
            // Printed backup cards: "Word 1: abandon  Word 2: ability …", "word1 abandon …", one per line.
            layouts.append(words.enumerated().map { "Word \($0.offset + 1): \($0.element)" }.joined(separator: "  "))
            layouts.append(words.enumerated().map { "word\($0.offset + 1) \($0.element)" }.joined(separator: " "))
            layouts.append(words.enumerated().map { "WORD \($0.offset + 1) \($0.element)" }.joined(separator: "\n"))
            for (index, layout) in layouts.enumerated() {
                let found = phrase(layout)
                let expected = isPublic ? nil : SecretMatch(kind: .recoveryPhrase, confidence: .certain, hint: "\(words.count) words")
                if found != expected { misses.append("vector \(number) layout \(index): \(found.map { "\($0.confidence.rawValue) \($0.hint)" } ?? "nothing")") }
            }
        }
        if !misses.isEmpty { throw CheckFailure(description: misses.joined(separator: "; ")) }
        try checkTrue(phrase(publicExamples[0]) == nil)
        // Developer defaults (Hardhat, Truffle, Ganache) are public too.
        try checkTrue(phrase("test test test test test test test test test test test junk") == nil)
        try checkTrue(phrase("candy maple cake sugar pudding cream honey rich smooth crumble sweet treat") == nil)
        // Two phrases in one file are one finding that says so.
        let two = phrase(PublishedVectors.bip39[1] + "\n\n" + PublishedVectors.bip39[2])
        if two?.hint != "2 phrases" { throw CheckFailure(description: "two phrases read as \(two.map { "\($0.confidence.rawValue) \($0.hint)" } ?? "nothing")") }
    }
    func columnGrid(_ words: [String], columns: Int) -> String {
        let rows = words.count / columns
        return (0..<rows).map { r in (0..<columns).map { c in words[c * rows + r] }.joined(separator: "   ") }.joined(separator: "\n")
    }

    func testFailedChecksumIsLikelyOnlyWhenItIsNotProse() throws {
        var words = PublishedVectors.bip39[12].split(separator: " ").map(String.init)
        // Swap two words: same shape, checksum now fails (checked below by the certain test failing).
        words.swapAt(0, 5)
        let swapped = words.joined(separator: " ")
        try checkEqual(phrase(swapped)?.confidence, .likely)
        // A single recognition slip in one word of a picture's text still counts as likely.
        var slipped = PublishedVectors.bip39[13].split(separator: " ").map(String.init)
        slipped[4] = String(slipped[4].dropLast()) + "q"
        let recognized = SecretFinder.summarize(SecretFinder.matches(in: slipped.joined(separator: " "), fileName: "Screenshot.png", recognized: true))
        try checkEqual(recognized.first { $0.kind == .recoveryPhrase }?.hint, "18 words")
        // Typed text gets no such slack, so "the" (one letter from "they") does not glue sentences
        // and checklists into a phrase, and a full stop ends a run. From the measured corpus:
        try checkTrue(phrase("- [ ] total omit cradle pyramid rabbit\nThe olive hobby foot bamboo neither purchase private and the foster change remember tiny inch night endorse.\n- [ ] always demise speak civil time") == nil)
        try checkTrue(phrase("The jump sand news reopen lady stairs input and the account old stock real title code three.\n- [ ] trash fit hard avoid actress") == nil)
        // Prose made of list words, alphabetical lists and repeated words stay quiet.
        let prose = [
            "We need to talk about the budget before the meeting. I think we should cancel the dinner and save money for the trip to the coast next month, because the hotel is already paid.",
            "Please review the draft and add a comment where the story feels slow. The second chapter has a great idea, but the ending needs more work before we share it with the team.",
            "Bitcoin uses a list of 2048 words. The first ones are abandon, ability, able, about, above, absent, absorb, abstract, absurd, abuse, access and accident.",
            "Abandon Ability Able About Above Absent Absorb Abstract Absurd Abuse Access Accident",
            "abandon ability able about above absent absorb abstract absurd abuse access accident acoustic acquire across act action actor actress actual",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo",
            "Shopping list: apple banana bread butter cheese coffee cream egg flour garlic honey lemon milk",
            "The Quick Brown Fox Jumps Over The Lazy Dog While The Cat Sleeps On The Warm Sofa In The Living Room"
        ]
        for text in prose { try checkTrue(phrase(text) == nil) }
    }

    func testElectrumAndShamirPhrases() throws {
        // An Electrum seed generated here: 12 list words whose HMAC starts with the standard version.
        var generator = SeededGenerator(seed: 2026)
        var electrum: String?
        for _ in 0..<20_000 {
            let candidate = (0..<12).map { _ in SecretWordLists.bip39English[Int(generator.next() % 2048)] }.joined(separator: " ")
            let mac = Array(HMAC<SHA512>.authenticationCode(for: Data(candidate.utf8), using: SymmetricKey(data: Data("Seed version".utf8))))
            if mac[0] == 0x01 { electrum = candidate; break }
        }
        try checkEqual(phrase(try unwrap(electrum))?.confidence, .certain)
        for share in PublishedVectors.slip39Valid {
            let found = phrase(share)
            try checkEqual(found?.confidence, .certain)
            try checkEqual(found?.hint, "\(share.split(separator: " ").count) words")
        }
        for share in PublishedVectors.slip39BadChecksum { try checkTrue(phrase(share)?.confidence != .certain) }
    }

    // MARK: Keys

    func testPrivateKeysGeneratedHere() throws {
        var generator = SeededGenerator(seed: 7)
        func random32() -> [UInt8] { (0..<32).map { _ in UInt8(truncatingIfNeeded: generator.next()) } }
        let secret = random32()
        // WIF, compressed and not, for Bitcoin and Litecoin.
        let wif = base58Check([0x80] + secret + [0x01]), wifOld = base58Check([0x80] + secret), litecoin = base58Check([0xB0] + secret + [0x01])
        try checkEqual(key("key: " + wif)?.hint, "Bitcoin private key")
        try checkEqual(key(wifOld)?.hint, "Bitcoin private key")
        try checkEqual(key(litecoin)?.hint, "Litecoin private key")
        try checkTrue(key(base58Check([0xEF] + secret + [0x01])) == nil) // test network
        var broken = Array(wif); broken[10] = broken[10] == "a" ? "b" : "a"
        try checkTrue(key(String(broken)) == nil)
        // Extended keys: xprv and zprv count, xpub does not.
        let chain = random32()
        let xprv = base58Check([0x04, 0x88, 0xAD, 0xE4, 0, 0, 0, 0, 0, 0, 0, 0, 0] + chain + [0] + secret)
        let zprv = base58Check([0x04, 0xB2, 0x43, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0] + chain + [0] + secret)
        let xpub = base58Check([0x04, 0x88, 0xB2, 0x1E, 0, 0, 0, 0, 0, 0, 0, 0, 0] + chain + [0x02] + secret)
        try checkEqual(key(xprv)?.hint, "Extended private key")
        try checkEqual(key(zprv)?.hint, "Extended private key")
        try checkTrue(key(xpub) == nil)
        // Solana: base58 and the CLI's JSON array; the public half must match.
        let solana = Curve25519.Signing.PrivateKey()
        let pair = Array(solana.rawRepresentation) + Array(solana.publicKey.rawRepresentation)
        try checkEqual(key(base58(pair))?.hint, "Solana private key")
        try checkEqual(key("[" + pair.map(String.init).joined(separator: ",") + "]", file: "id.json")?.hint, "Solana private key")
        try checkTrue(key(base58(Array(pair[0..<32]) + random32())) == nil)
        try checkTrue(key("[" + (Array(pair[0..<32]) + random32()).map(String.init).joined(separator: ", ") + "]") == nil)
        // Hex: only with a private-key label or as a key file.
        let hex = secret.map { String(format: "%02x", $0) }.joined()
        try checkEqual(key("PRIVATE_KEY=0x" + hex, file: ".env")?.hint, "Private key, 64 hex characters")
        try checkEqual(key("Private key: " + hex)?.hint, "Private key, 64 hex characters")
        try checkEqual(key(hex + "\n", file: "deployer.key")?.hint, "Private key, 64 hex characters")
        for quiet in ["sha256: " + hex, "Transaction 0x" + hex + " confirmed", "commit " + String(hex.prefix(40)), "SECRET_KEY=" + hex, hex, "API_KEY=" + hex] {
            try checkTrue(key(quiet) == nil)
        }
        // Placeholders such as 0x00…01 stay quiet.
        try checkTrue(key("PRIVATE_KEY=0x" + String(repeating: "0", count: 63) + "1") == nil)
    }

    func testNearMissesStayQuiet() throws {
        var generator = SeededGenerator(seed: 99)
        var text = ""
        for _ in 0..<300 {
            let bytes = (0..<32).map { _ in UInt8(truncatingIfNeeded: generator.next()) }
            let hex = bytes.map { String(format: "%02x", $0) }.joined()
            text += "hash \(hex)\ntx 0x\(hex)\ncommit \(hex.prefix(40))\n\(UUID().uuidString)\n"
            text += "address 0x\(hex.prefix(40)) block \(generator.next() % 20_000_000)\n"
            text += base58(bytes) + " " + base58(bytes + bytes) + "\n"
            text += "https://example.com/item/" + base58(Array(bytes.prefix(20))) + "?ref=" + hex.prefix(12) + "\n"
        }
        try checkTrue(find(text).isEmpty)
    }

    // MARK: Documents

    func testDocumentFormats() throws {
        let vector = PublishedVectors.bip39[13]
        let words = vector.split(separator: " ").map(String.init)
        // Word splits one word across two runs, as editors do.
        let runs = words.map { w in "<w:r><w:t>\(w.prefix(2))</w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>\(w.dropFirst(2))</w:t></w:r><w:r><w:t xml:space=\"preserve\"> </w:t></w:r>" }.joined()
        let docx = zip(["[Content_Types].xml": Data("<Types/>".utf8), "word/document.xml": Data("<w:document><w:body><w:p>\(runs)</w:p></w:body></w:document>".utf8)], deflate: true)
        try checkEqual(docx.withUnsafeBytes { SecretDocuments.officeText($0.bindMemory(to: UInt8.self)) }.flatMap { phraseIn($0) }, .certain)
        let html = "<html><head><style>.x{}</style><script>var a = 1</script></head><body><ol>" + words.map { "<li>\($0)</li>" }.joined() + "</ol></body></html>"
        try checkEqual(phraseIn(Array(Data(html.utf8)).withUnsafeBufferPointer { SecretDocuments.markupText($0, html: true) }), .certain)
        // Pages: zip of .iwa parts, Snappy-framed protobuf.
        let text = Array(vector.utf8)
        let message = [0x1A, UInt8(text.count)] + text
        let block = snappyLiteral(message)
        let iwa = [0x00] + le24(block.count) + block
        let pages = zip(["Index/Document.iwa": Data(iwa)], deflate: false)
        try checkEqual(pages.withUnsafeBytes { SecretDocuments.iWorkText($0.bindMemory(to: UInt8.self)) }.flatMap { phraseIn($0) }, .certain)
        // UTF-16 text with a byte-order mark.
        let utf16 = [UInt8(0xFF), 0xFE] + Array(vector.data(using: .utf16LittleEndian)!)
        try checkEqual(utf16.withUnsafeBufferPointer { SecretDocuments.plainText($0) }.flatMap { phraseIn($0) }, .certain)
        // RTF and PDF go through the Mac readers.
        let reader = CompanionMediaReader()
        let rtf = "{\\rtf1\\ansi{\\fonttbl\\f0 Helvetica;}\\f0\\fs24 Backup\\par " + words.joined(separator: " ") + "\\par}"
        try checkEqual(phrase(try unwrap(reader.richText(Data(rtf.utf8), type: "rtf")))?.confidence, .certain)
        let pdf = try makePDF(lines: ["Recovery words"] + words.enumerated().map { "\($0.offset + 1). \($0.element)" }, asPicture: false)
        try checkEqual(phrase(try unwrap(reader.pdfText(pdf, control: SecretSearchControl())).text)?.confidence, .certain)
        let scanned = try makePDF(lines: words.enumerated().map { "\($0.offset + 1). \($0.element)" }, asPicture: true)
        // Text recognition reads a small "l" as a capital "I" in many fonts; list words are put right.
        try checkEqual(CompanionMediaReader.repairListWords("6. sIush 7) spelI, Ice IRIS I Iemon s1ush word1 I|ama ƒemale café"), "6. slush 7) spell, Ice IRIS I lemon slush word1 I|ama female café")
        let scannedText = try unwrap(reader.pdfText(scanned, control: SecretSearchControl()))
        if scannedText.unreadPages > 0 && exactReadingIsDown("the scanned page") { return }
        try checkEqual(scannedText.unreadPages, 0, note: CompanionMediaReader.lastRecognitionFailure)
        // Certain when every word is read right; likely when text recognition misreads a letter
        // (this Mac reads one Helvetica word with a wrong first letter). Either way the page is reported.
        let scannedMatch = recognizedPhrase(scannedText.text)
        if scannedMatch?.confidence == .likely { print("NOTE: the scanned page was found as likely: text recognition misread a word.") }
        if scannedMatch?.hint != "18 words" {
            // Shapes only, never the recognised words.
            let read = scannedText.text.lowercased().split { !$0.isLetter }.map(String.init)
            let lines = scannedText.text.split(separator: "\n").map(String.init)
            // Positions of the words read wrongly and which known recognition slip explains each, never the words.
            let slips: [(String, String, String)] = [("rn for m", "rn", "m"), ("m for rn", "m", "rn"), ("cl for d", "cl", "d"), ("vv for w", "vv", "w"), ("li for h", "li", "h"), ("ii for u", "ii", "u"), ("I for l", "I", "l"), ("i for l", "i", "l"), ("l for i", "l", "i"), ("0 for o", "0", "o"), ("1 for l", "1", "l"), ("5 for s", "5", "s"), ("e for c", "e", "c"), ("c for e", "c", "e")]
            let wrong = words.enumerated().filter { !read.contains($0.element) }.map { item -> String in
                let line = lines.first { $0.hasPrefix("\(item.offset + 1).") || $0.hasPrefix("\(item.offset + 1) ") } ?? ""
                let token = line.drop { !$0.isLetter }.split(separator: " ").first.map(String.init) ?? ""
                let slip = slips.first { token.replacingOccurrences(of: $0.1, with: $0.2).lowercased() == item.element }?.0 ?? "no known slip, differs at letters \(Swift.zip(token, item.element).enumerated().filter { $0.element.0 != $0.element.1 }.map { "\($0.offset + 1) (\($0.element.0.isUppercase ? "a capital" : !$0.element.0.isASCII ? "a letter outside ASCII" : $0.element.0.isLetter ? "another small letter" : "not a letter"))" }.joined(separator: ", "))"
                return "\(item.offset + 1) (\(item.element.count) letters: \(slip))"
            }
            let found = recognizedPhrase(scannedText.text).map { "\($0.confidence.rawValue) \($0.hint)" } ?? "nothing"
            throw CheckFailure(description: "scanned page: \(found), \(scannedText.text.split(separator: "\n").count) lines, misread words at \(wrong.joined(separator: ", "))")
        }
    }
    func phraseIn(_ bytes: [UInt8]) -> SecretConfidence? {
        bytes.withUnsafeBufferPointer { SecretFinder.summarize(SecretFinder.matches(in: $0, fileName: "x")).first { $0.kind == .recoveryPhrase }?.confidence }
    }

    func testFoldersAndChoicesTheScreensRelyOn() throws {
        // The default folders include iCloud Drive and the iCloud folders of apps (Pages, TextEdit…).
        let home = try scratch("home")
        for folder in ["Library/Mobile Documents/com~apple~CloudDocs", "Library/Mobile Documents/com~apple~Pages/Documents", "Library/Mobile Documents/com~apple~TextEdit/Documents", "Library/Mobile Documents/com~apple~Empty"] {
            try FileManager.default.createDirectory(at: home.appendingPathComponent(folder), withIntermediateDirectories: true)
        }
        let folders = SecretFolders.defaults(home: home).map { String($0.path.dropFirst(home.path.count + 1)) }
        try checkEqual(folders, ["Desktop", "Documents", "Downloads", "Pictures", "Library/Mobile Documents/com~apple~CloudDocs",
                                 "Library/Mobile Documents/com~apple~Pages/Documents", "Library/Mobile Documents/com~apple~TextEdit/Documents"])
        // The Photos switch and Photos results use these names; the screens use the same.
        try checkEqual(PhotosScreenshots.settingKey, "IRISPhotosScreenshotSearch")
        try checkEqual(PhotosScreenshots.scheme, "iris-photos")
        if UserDefaults.standard.object(forKey: PhotosScreenshots.settingKey) == nil { try checkFalse(PhotosScreenshots.enabled) } // off until the person turns it on
        // Delete is offered for phrases and keys in files, never for wallet backups or pictures in Photos.
        try checkEqual(SecretKind.allCases.filter { SecretRemoval.offered(for: $0) }, [.recoveryPhrase, .privateKey])
        func finding(_ url: URL, _ kind: SecretKind) -> SecretFinding {
            SecretFinding(url: url, kind: kind, confidence: .certain, hint: "12 words", inPicture: false, modified: nil, size: 1)
        }
        let file = home.appendingPathComponent("Desktop/notes.txt")
        let photo = try unwrap(URL(string: PhotosScreenshots.scheme + "://asset/EXAMPLE-0001"))
        try checkTrue(SecretRemoval.offered(for: finding(file, .recoveryPhrase)))
        try checkTrue(SecretRemoval.offered(for: finding(file, .privateKey)))
        try checkFalse(SecretRemoval.offered(for: finding(file, .walletBackup)))
        try checkFalse(SecretRemoval.offered(for: finding(photo, .recoveryPhrase)))
        // The iCloud Drive chip brings its app folders.
        let drive = home.appendingPathComponent(SecretFolders.iCloudDrivePath)
        try checkEqual(SecretFolders.iCloudDrive(drive).count, 3)
    }

    func testWalletBackupFiles() throws {
        func backup(_ data: Data, _ name: String) -> SecretMatch? { data.withUnsafeBytes { SecretFinder.backup(in: $0.bindMemory(to: UInt8.self), fileName: name) } }
        let keystore = #"{"address":"0000000000000000000000000000000000000000","crypto":{"cipher":"aes-128-ctr","ciphertext":"00","cipherparams":{"iv":"00"},"kdf":"scrypt","kdfparams":{"n":2},"mac":"00"},"id":"x","version":3}"#
        try checkEqual(backup(Data(keystore.utf8), "UTC--2026-12-29T00-00-00.0Z--0000")?.hint, "Ethereum keystore file")
        try checkEqual(backup(Data(#"{"seed_version": 59, "wallet_type": "standard", "use_encryption": false}"#.utf8), "default_wallet")?.hint, "Electrum wallet file")
        try checkEqual(backup(Data(("QklFMQ" + String(repeating: "A", count: 80)).utf8), "default_wallet")?.hint, "Electrum wallet file")
        var berkeley = Data(repeating: 0, count: 64); berkeley[12] = 0x62; berkeley[13] = 0x31; berkeley[14] = 0x05; berkeley[15] = 0x00
        try checkEqual(backup(berkeley, "wallet.dat")?.hint, "Bitcoin Core wallet file")
        try checkEqual(backup(Data("SQLite format 3\u{0}".utf8) + Data(repeating: 0, count: 48), "wallet.dat")?.hint, "Bitcoin Core wallet file")
        try checkTrue(backup(berkeley, "photos.dat") == nil)
        try checkTrue(backup(Data(#"{"crypto":"not a keystore","name":"x"}"#.utf8), "settings.json") == nil)
        try checkTrue(!SecretRemoval.offered(for: .walletBackup))
    }

    // MARK: Pictures

    /// macOS's own text recognition can be out of order on a Mac that is short of memory. That is no fault
    /// of IRIS, so it is said and not failed here. On the test servers it must work.
    func exactReadingIsDown(_ what: String) -> Bool {
        guard let failure = CompanionMediaReader.lastRecognitionFailure, ProcessInfo.processInfo.environment["CI"] == nil else { return false }
        print("NOT CHECKED HERE: \(what). This Mac's text recognition does not answer (\(failure.prefix(60))). The test servers check it.")
        return true
    }

    func testPicturesInSeveralFontsAndDarkMode() throws {
        let reader = CompanionMediaReader()
        let words = PublishedVectors.bip39[15].split(separator: " ").map(String.init)
        let numbered = stride(from: 0, to: 12, by: 3).map { r in (r..<r + 3).map { "\($0 + 1). \(words[$0])" }.joined(separator: "      ") }
        let cases: [(String, Bool, [String])] = [("Helvetica", false, numbered), ("Menlo-Regular", false, [words[0..<6].joined(separator: " "), words[6..<12].joined(separator: " ")]), ("Times-Roman", true, numbered), ("Avenir-Medium", true, words.enumerated().map { "\($0.offset + 1)  \($0.element)" })]
        for (font, dark, lines) in cases {
            let png = try drawPicture(lines, font: font, dark: dark)
            guard let text = reader.pictureText(png, control: SecretSearchControl()) else {
                if exactReadingIsDown("pictures in several fonts") { return }
                throw CheckFailure(description: "\(font) picture not read: \(CompanionMediaReader.lastRecognitionFailure ?? "no error")")
            }
            try checkEqual(recognizedPhrase(text)?.confidence, .certain)
        }
        // A screenshot of ordinary text stays quiet.
        let plain = try drawPicture(["Meeting notes", "Ship the update on Friday", "Call the bank about the card"], font: "Helvetica", dark: false)
        try checkTrue(recognizedPhrase(try unwrap(reader.pictureText(plain, control: SecretSearchControl()))) == nil)
    }

    // MARK: The search

    func testSearchCountsSkipsAndNeverLeaks() throws {
        let root = try scratch("search")
        let vector = PublishedVectors.bip39[18]
        let fm = FileManager.default
        try fm.createDirectory(at: root.appendingPathComponent("Notes/deep"), withIntermediateDirectories: true)
        try Data(("Seed\n" + vector).utf8).write(to: root.appendingPathComponent("Notes/deep/backup.txt"))
        try Data(("PRIVATE_KEY=0x" + (0..<32).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()).utf8).write(to: root.appendingPathComponent(".env"))
        try fm.createDirectory(at: root.appendingPathComponent("project/node_modules/bip39"), withIntermediateDirectories: true)
        try Data(vector.utf8).write(to: root.appendingPathComponent("project/node_modules/bip39/test.txt"))
        try fm.createDirectory(at: root.appendingPathComponent("Tool.app/Contents"), withIntermediateDirectories: true)
        try Data(vector.utf8).write(to: root.appendingPathComponent("Tool.app/Contents/words.txt"))
        try fm.createSymbolicLink(at: root.appendingPathComponent("link.txt"), withDestinationURL: root.appendingPathComponent("Notes/deep/backup.txt"))
        try Data(repeating: 0x61, count: 17_000_000).write(to: root.appendingPathComponent("huge.txt"))
        try Data("nothing here".utf8).write(to: root.appendingPathComponent("plain.md"))
        try drawPicture(PublishedVectors.bip39[19].split(separator: " ").enumerated().map { "\($0.offset + 1). \($0.element)" }, font: "Helvetica", dark: true).write(to: root.appendingPathComponent("Screenshot 2026-12-29 at 10.00.00.png"))
        let seen = ProgressLog()
        let outcome = SecretSearch(roots: [root], reader: CompanionMediaReader(), control: SecretSearchControl(), progress: { seen.add($0) }).run()
        let result = outcome.result
        try checkEqual(Set(result.findings.map { $0.url.lastPathComponent }), ["backup.txt", ".env", "Screenshot 2026-12-29 at 10.00.00.png"])
        try checkTrue(result.findings.first { $0.inPicture }?.hint == "18 words")
        try checkEqual(result.skipped, 2) // node_modules (one folder) and the 17 MB text file
        try checkEqual(outcome.toolFolders, 1)
        try checkEqual(result.picturesChecked, 1)
        try checkEqual(result.filesChecked, 3) // backup.txt, .env, plain.md; the skipped file is not counted as checked
        try checkFalse(result.cancelled)
        try checkTrue(!seen.items.isEmpty)
        // Nothing that describes the results may contain a word of the phrases.
        let words = Set(vector.split(separator: " ").map(String.init) + PublishedVectors.bip39[19].split(separator: " ").map(String.init))
        var dumped = ""
        dump(outcome, to: &dumped)
        for text in [dumped, String(describing: outcome), String(reflecting: result), String(describing: seen.items), result.findings.map { "\($0)" }.joined()] {
            let tokens = Set(text.lowercased().split { !$0.isLetter }.map(String.init))
            try checkTrue(tokens.isDisjoint(with: words.subtracting(["backup", "screenshot"])))
        }
        // Ignore: hidden by a keyed hash of path and contents, back when the contents change.
        let key = SymmetricKey(size: .bits256)
        let finding = try unwrap(result.findings.first { $0.url.lastPathComponent == "backup.txt" })
        let fingerprint = try unwrap(outcome.fingerprints[finding.id])
        let tag = SecretIgnore.tag(key: key, path: fingerprint.path, contentSHA256: fingerprint.contentSHA256)
        try checkFalse(tag.contains(fingerprint.contentSHA256))
        let again = SecretSearch(roots: [root.appendingPathComponent("Notes")], reader: nil, control: SecretSearchControl(), ignoreKey: key, ignored: [tag]).run()
        try checkTrue(again.result.findings.isEmpty)
        try Data(("Seed (new)\n" + vector).utf8).write(to: root.appendingPathComponent("Notes/deep/backup.txt"))
        try checkEqual(SecretSearch(roots: [root.appendingPathComponent("Notes")], reader: nil, control: SecretSearchControl(), ignoreKey: key, ignored: [tag]).run().result.findings.count, 1)
        // An unreadable folder is named, not silently passed over.
        let missing = SecretSearch(roots: [URL(fileURLWithPath: "/private/var/root")], reader: nil, control: SecretSearchControl()).run()
        try checkEqual(missing.result.unreadableFolders.count, 1)
    }

    /// The first exact reading can wait minutes for macOS, or fail. What is plain to see must not wait for it.
    func testQuickReadingComesFirstAndSurvivesAFailure() throws {
        final class SlowReader: SecretMediaReader, @unchecked Sendable {
            let release = DispatchSemaphore(value: 0), quick: [Data: String], exact: [Data: String]
            private let lock = NSLock()
            private var asked: [Data] = []
            init(quick: [Data: String], exact: [Data: String]) { self.quick = quick; self.exact = exact }
            var exactly: [Data] { lock.lock(); defer { lock.unlock() }; return asked }
            func quickPictureText(_ data: Data, enlarged: Bool) -> String? { quick[data] }
            func pictureText(_ data: Data, control: SecretSearchControl) -> String? {
                lock.lock(); asked.append(data); lock.unlock()
                release.wait(); release.signal()
                return exact[data]
            }
            func pdfText(_ data: Data, control: SecretSearchControl) -> (text: String, unreadPages: Int)? { nil }
            func richText(_ data: Data, type: String) -> String? { nil }
        }
        let root = try scratch("quick")
        let words = PublishedVectors.bip39[15].split(separator: " ").map(String.init), phrase = words.joined(separator: " ")
        var slipped = words; slipped[3] = words[4]
        let pictures: [String: Data] = Dictionary(uniqueKeysWithValues: ["clear.png", "faint.png", "failed.png", "holiday.png"].map { ($0, Data($0.utf8)) })
        for (name, data) in pictures { try data.write(to: root.appendingPathComponent(name)) }
        for index in 0..<5 { try Data("note \(index): \(index == 0 ? phrase : "milk")".utf8).write(to: root.appendingPathComponent("note\(index).txt")) }
        let reader = SlowReader(
            quick: [pictures["clear.png"]!: phrase, pictures["faint.png"]!: "", pictures["failed.png"]!: slipped.joined(separator: " "), pictures["holiday.png"]!: "beach"],
            exact: [pictures["faint.png"]!: phrase, pictures["holiday.png"]!: "beach"])
        let seen = ProgressLog(), finished = DispatchSemaphore(value: 0)
        var outcome = SecretSearchOutcome()
        DispatchQueue.global().async {
            outcome = SecretSearch(roots: [root], reader: reader, control: SecretSearchControl(), progress: { seen.add($0) }).run()
            finished.signal()
        }
        // While the exact reading waits: all five notes and the clear picture are counted, both finds reported.
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline, !(seen.items.last.map { $0.checked == 6 && $0.found == 2 } ?? false) { Thread.sleep(forTimeInterval: 0.02) }
        try checkEqual(seen.items.last?.checked, 6)
        try checkEqual(seen.items.last?.total, 9)
        try checkEqual(seen.items.last?.found, 2)
        try checkTrue(finished.wait(timeout: .now()) == .timedOut)
        reader.release.signal()
        try checkTrue(finished.wait(timeout: .now() + 5) == .success)
        let found = Dictionary(uniqueKeysWithValues: outcome.result.findings.map { ($0.url.lastPathComponent, $0.confidence) })
        try checkEqual(found, ["note0.txt": .certain, "clear.png": .certain, "faint.png": .certain, "failed.png": .likely])
        try checkFalse(reader.exactly.contains(pictures["clear.png"]!))
        // The picture that could not be read exactly is reported as not read closely.
        try checkEqual(outcome.result.picturesChecked, 4)
        try checkEqual(outcome.result.picturesNotReadClosely, 1)
        try checkEqual(outcome.result.skipped, 0)
        try checkEqual(seen.items.last?.checked, 9)
    }

    func testCancelStopsWithinASecond() throws {
        let root = try scratch("cancel")
        let filler = String(repeating: "Ordinary words about the weather and the garden. ", count: 1_000)
        for index in 0..<1_500 { try Data((filler + "\(index)").utf8).write(to: root.appendingPathComponent("file\(index).txt")) }
        let control = SecretSearchControl()
        let start = Date()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { control.cancel() }
        let outcome = SecretSearch(roots: [root], reader: CompanionMediaReader(), control: control).run()
        try checkTrue(outcome.result.cancelled)
        try checkTrue(Date().timeIntervalSince(start) < 1.3)
        try checkTrue(outcome.result.filesChecked < 1_500)
    }

    func testDeleteOnlyTheCheckedFile() throws {
        let root = try scratch("delete")
        let file = root.appendingPathComponent("words.txt")
        try Data(PublishedVectors.bip39[20].utf8).write(to: file)
        func fingerprint() throws -> (SecretFinding, SecretFileFingerprint) {
            let outcome = SecretSearch(roots: [root], reader: nil, control: SecretSearchControl()).run()
            let finding = try unwrap(outcome.result.findings.first { $0.url.lastPathComponent == "words.txt" })
            return (finding, try unwrap(outcome.fingerprints[finding.id]))
        }
        var (finding, print_) = try fingerprint()
        // Changed after the check: refused.
        try Data((PublishedVectors.bip39[20] + " ").utf8).write(to: file)
        try checkEqual(SecretRemoval.verify(print_, kind: finding.kind), .changed)
        // A second name (hard link): refused.
        (finding, print_) = try fingerprint()
        try FileManager.default.linkItem(at: file, to: root.appendingPathComponent("other.txt"))
        try checkEqual(SecretRemoval.verify(print_, kind: finding.kind), .otherNames)
        try FileManager.default.removeItem(at: root.appendingPathComponent("other.txt"))
        (finding, print_) = try fingerprint()
        try checkEqual(SecretRemoval.verify(print_, kind: .walletBackup), .notAllowed)
        try SecretRemoval.delete(print_, kind: finding.kind)
        try checkFalse(FileManager.default.fileExists(atPath: file.path))
        try checkTrue((try FileManager.default.contentsOfDirectory(atPath: root.path)).isEmpty)
        try checkThrows(try SecretRemoval.delete(print_, kind: finding.kind))
    }

    // MARK: Wallet apps

    func testWalletVerdicts() throws {
        typealias Signature = WalletApps.Signature
        let ledger = try unwrap(WalletApps.match(name: "Ledger Wallet", bundleID: "com.ledger.live"))
        try checkTrue(ledger.strong)
        func verdict(_ match: WalletApps.Match, _ signature: Signature, _ id: String? = nil) -> WalletAppVerdict { WalletApps.verdict(match, signature: signature, bundleID: id) }
        // Genuine only when a requirement proved the maker's Developer ID team.
        let real = Signature(state: .valid, teamID: "X6LFS5BQKN", authority: "Developer ID Application: Ledger SAS (X6LFS5BQKN)", anchored: true, verifiedTeam: "X6LFS5BQKN")
        try checkEqual(verdict(ledger, real), .genuine)
        // A home-made certificate may claim the team and the name: never genuine, and its name is not shown.
        let homeMade = Signature(state: .untrusted)
        try checkEqual(verdict(ledger, homeMade), .wrongSigner)
        try checkEqual(WalletApps.signerDescription(homeMade), "Not signed by a developer Apple knows")
        let stranger = Signature(state: .valid, teamID: "ABCDE12345", authority: "Developer ID Application: Quick Tools LLC (ABCDE12345)", anchored: true)
        try checkEqual(verdict(ledger, stranger), .wrongSigner)
        try checkEqual(verdict(ledger, Signature(state: .adHoc)), .wrongSigner)
        try checkEqual(verdict(ledger, Signature(state: .unknown)), .unconfirmed)
        // Changed after signing only when the damaged signature is the maker's.
        try checkEqual(verdict(ledger, Signature(state: .broken, teamID: "X6LFS5BQKN", anchored: true, verifiedTeam: "X6LFS5BQKN")), .altered)
        try checkEqual(verdict(ledger, Signature(state: .broken, teamID: "ABCDE12345", authority: "Developer ID Application: Quick Tools LLC (ABCDE12345)", anchored: true)), .wrongSigner)
        try checkEqual(verdict(ledger, Signature(state: .broken)), .wrongSigner)
        let electrum = try unwrap(WalletApps.match(name: "Electrum", bundleID: "Electrum"))
        try checkEqual(verdict(electrum, Signature(state: .broken, anchored: true, verifiedTeam: nil), "Electrum"), .unconfirmed)
        try checkEqual(verdict(electrum, Signature(state: .broken)), .unconfirmed)
        try checkEqual(verdict(electrum, Signature(state: .adHoc), "Electrum"), .unconfirmed)
        let metamask = try unwrap(WalletApps.match(name: "MetaMask", bundleID: "io.example.metamask"))
        try checkEqual(verdict(metamask, Signature(state: .broken)), .unconfirmed)
        try checkEqual(verdict(metamask, stranger), .unconfirmed)
        // The maker under another name is not confirmed, not fake.
        try checkEqual(verdict(ledger, Signature(state: .valid, teamID: "ZZZZZ99999", authority: "Developer ID Application: Ledger Technologies (ZZZZZ99999)", anchored: true)), .unconfirmed)
        // App Store: Apple's signature plus a confirmed bundle id.
        let onekey = try unwrap(WalletApps.match(name: "OneKey", bundleID: "so.onekey.wallet"))
        try checkEqual(verdict(onekey, Signature(state: .valid, teamID: "QQQQQ11111", authority: "Apple Mac OS Application Signing", anchored: true, appStore: true, verifiedAppStoreID: "so.onekey.wallet"), "so.onekey.wallet"), .genuine)
        try checkEqual(verdict(onekey, stranger), .unconfirmed)
        try checkEqual(verdict(ledger, Signature(state: .valid, teamID: "ABCDE12345", authority: "Apple Mac OS Application Signing", anchored: true, appStore: true)), .wrongSigner)
        try checkEqual(verdict(ledger, Signature(state: .valid, teamID: "X6LFS5BQKN", authority: "Apple Mac OS Application Signing", anchored: true, appStore: true)), .unconfirmed)
        // Requirements are built only from well-formed values.
        try checkTrue(WalletApps.developerIDRequirement(team: "X6LFS5BQKN\" or anchor trusted") == nil)
        try checkTrue(WalletApps.appStoreRequirement(bundleID: "a\" or true") == nil)
        // Look-alike letters still match: Cyrillic е in "Lеdger".
        try checkTrue(WalletApps.match(name: "L\u{0435}dger Live", bundleID: "com.example.update")?.maker.maker == "Ledger")
        try checkTrue(WalletApps.match(name: "Ledger Live 2", bundleID: nil)?.maker.maker == "Ledger")
        // Forks and other apps with a similar name are not matched.
        try checkTrue(WalletApps.match(name: "Electrum-LTC", bundleID: "org.electrum-ltc.Electrum-LTC") == nil)
        try checkTrue(WalletApps.match(name: "Ledgerly", bundleID: "com.ledgerly.app") == nil)
        // A common name alone is weak: another app called Sparrow is never called fake.
        let sparrow = try unwrap(WalletApps.match(name: "Sparrow", bundleID: "com.sparrowmailapp.sparrow"))
        try checkFalse(sparrow.strong)
        try checkEqual(verdict(sparrow, stranger, "com.sparrowmailapp.sparrow"), .unconfirmed)
        try checkEqual(verdict(sparrow, homeMade), .unconfirmed)
        // Every confirmed team is ten capitals or digits and names its source.
        for maker in WalletApps.makers {
            try checkTrue(maker.teams.allSatisfy { WalletApps.developerIDRequirement(team: $0) != nil })
            try checkFalse(maker.source.isEmpty)
        }
        // Report findings: only the two verdicts that need action, threat level, Show in Finder, and a label for the row.
        let fake = WalletAppResult(name: "Ledger Wallet", maker: "Ledger", path: NSHomeDirectory() + "/Downloads/Ledger Wallet.app", version: "1.0", verdict: .wrongSigner, signedBy: "Not signed by a developer Apple knows")
        let finding = try unwrap(WalletApps.finding(for: fake))
        try checkEqual(finding.level, .threat); try checkEqual(finding.action, .reveal); try checkEqual(finding.category, WalletApps.category)
        try checkEqual(WalletAppVerdict.wrongSigner.label, "Wrong signer")
        try checkEqual(WalletAppVerdict.altered.label, "Changed after signing")
        try checkTrue(finding.location.hasPrefix("~/Downloads/"))
        try checkFalse(finding.explanation.contains("—"))
        try checkTrue(WalletApps.finding(for: WalletAppResult(name: "x", maker: "Ledger", path: "/Applications/x.app", version: nil, verdict: .unconfirmed, signedBy: nil)) == nil)
        try checkTrue(WalletApps.redacted([fake]).first?.path.hasPrefix("~/") == true)
        // Older saved reviews without the list still load; new ones keep it.
        var report = ScanReport(scannedItems: 1, coverage: Coverage(), findings: [])
        let old = try JSONDecoder().decode(ScanReport.self, from: JSONEncoder().encode(report))
        try checkTrue(old.coverage.walletApps == nil)
        report.coverage.walletApps = [fake]
        try checkEqual(try JSONDecoder().decode(ScanReport.self, from: JSONEncoder().encode(report)).coverage.walletApps?.first?.verdict, .wrongSigner)
        // The dashboard gets the count and the problem apps, never the list of wallets someone uses.
        let harmless = WalletAppResult(name: "Exodus", maker: "Exodus", path: "/Applications/Exodus.app", version: "2.0", verdict: .genuine, signedBy: "Exodus Movement Inc")
        report.coverage.walletApps = [fake, harmless]; report.findings = [finding]
        let sent = String(decoding: try JSONEncoder().encode(report.forDashboard()), as: UTF8.self)
        try checkFalse(sent.contains("Exodus")); try checkFalse(sent.contains("walletApps")); try checkTrue(sent.contains("Ledger Wallet"))
        try checkEqual(report.forDashboard().coverage.walletCheck?.checked, 2)
        try checkEqual(report.forDashboard().coverage.walletCheck?.status, "checked")
        try checkTrue(ScanReport(scannedItems: 1, coverage: Coverage(), findings: []).forDashboard().coverage.walletCheck == nil)
    }

    func testRealSignaturesAreReadCorrectly() throws {
        let root = try scratch("apps")
        // 1. A fake "Ledger Wallet" signed with a home-made certificate that claims Ledger's name and team.
        //    The key is made here, lives in this temporary folder and never enters a keychain.
        if let fake = try makeSelfSignedApp(in: root, name: "Ledger Wallet", bundleID: "com.ledger.live", team: "X6LFS5BQKN") {
            // Newer macOS calls this signature intact, older macOS may refuse it. IRIS must see a fake either way.
            let accepted = try run("/usr/bin/codesign", ["--verify", "--strict", fake.path]) == 0
            var code: SecStaticCode?
            _ = SecStaticCodeCreateWithPath(fake as CFURL, [], &code)
            let status = code.map { SecStaticCodeCheckValidity($0, SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate), nil) }
            let signature = WalletAppCheck.signature(of: fake, teams: ["X6LFS5BQKN"])
            print("NOTE: this macOS \(accepted ? "accepts" : "refuses") the home-made signature (status \(status ?? 0)); IRIS reads it as \(signature.state).")
            // Never "valid" and never "could not be checked": both would hide the fake.
            let fakes: [WalletApps.Signature.State] = accepted ? [.untrusted] : [.untrusted, .adHoc, .broken]
            try checkTrue(fakes.contains(signature.state))
            try checkTrue(signature.verifiedTeam == nil && signature.teamID == nil && signature.authority == nil)
            let result = try unwrap(WalletAppCheck.check(fake))
            try checkEqual(result.verdict, .wrongSigner)
            try checkEqual(result.signedBy, WalletApps.signerDescription(.init(state: signature.state)))
            // A custom Finder icon or another extra file in the app's top folder never makes a fake look better.
            for extra in ["Icon\r", "notes.txt"] {
                let file = fake.appendingPathComponent(extra)
                try Data().write(to: file)
                try checkTrue(fakes.contains(WalletAppCheck.signature(of: fake, teams: ["X6LFS5BQKN"]).state))
                try checkEqual(try unwrap(WalletAppCheck.check(fake)).verdict, .wrongSigner)
                try FileManager.default.removeItem(at: file)
            }
            // A swapped app.asar breaks the seal; the home-made signature still proves nothing.
            let handle = try FileHandle(forWritingTo: fake.appendingPathComponent("Contents/Resources/app.asar")); handle.seekToEndOfFile(); handle.write(Data([0])); try handle.close()
            try checkEqual(WalletAppCheck.signature(of: fake, teams: ["X6LFS5BQKN"]).state, .broken)
            try checkEqual(try unwrap(WalletAppCheck.check(fake)).verdict, .wrongSigner)
        } else { print("NOTE: openssl or codesign unavailable; the home-made certificate case was not run.") }
        // 2. An app with no signature at all.
        let bare = root.appendingPathComponent("Unsigned/Ledger Wallet.app/Contents/MacOS")
        try FileManager.default.createDirectory(at: bare, withIntermediateDirectories: true)
        try Data("#!/bin/sh\n".utf8).write(to: bare.appendingPathComponent("Ledger Wallet"))
        let plist: [String: Any] = ["CFBundleIdentifier": "com.ledger.live", "CFBundleExecutable": "Ledger Wallet", "CFBundleName": "Ledger Wallet", "CFBundleShortVersionString": "9.9.9"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: root.appendingPathComponent("Unsigned/Ledger Wallet.app/Contents/Info.plist"))
        try checkEqual(try unwrap(WalletAppCheck.check(root.appendingPathComponent("Unsigned/Ledger Wallet.app"))).verdict, .wrongSigner)
        try checkEqual(WalletAppCheck.run(locations: [(root.appendingPathComponent("Unsigned"), 1)]).count, 1)
        // 3. A copy of a real Developer ID app from /Applications: proven team, custom icon, changed resource.
        if let (app, team) = smallDeveloperIDApp() {
            let copy = root.appendingPathComponent("Copy/" + app.lastPathComponent)
            try FileManager.default.createDirectory(at: copy.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.copyItem(at: app, to: copy)
            let intact = WalletAppCheck.signature(of: copy, teams: ["AAAAAAAAAA", team])
            try checkEqual(intact.state, .valid); try checkTrue(intact.anchored); try checkEqual(intact.verifiedTeam, team)
            try checkTrue(WalletAppCheck.signature(of: copy, teams: ["AAAAAAAAAA"]).verifiedTeam == nil)
            // A custom Finder icon is not tampering: this macOS accepts it, older ones make it "not confirmed".
            try Data().write(to: copy.appendingPathComponent("Icon\r"))
            let withIcon = WalletAppCheck.signature(of: copy, teams: [team]).state
            try checkTrue(withIcon == .valid || withIcon == .unknown)
            try FileManager.default.removeItem(at: copy.appendingPathComponent("Icon\r"))
            // Another extra file in the top folder: not confirmed, never "changed after signing".
            try Data().write(to: copy.appendingPathComponent("notes.txt"))
            try checkEqual(WalletAppCheck.signature(of: copy, teams: [team]).state, .unknown)
            try FileManager.default.removeItem(at: copy.appendingPathComponent("notes.txt"))
            let resource = try unwrap(FileManager.default.enumerator(at: copy.appendingPathComponent("Contents/Resources"), includingPropertiesForKeys: [.isRegularFileKey])?
                .compactMap { $0 as? URL }.first { (try? $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true })
            let handle = try FileHandle(forWritingTo: resource); handle.seekToEndOfFile(); handle.write(Data([0])); try handle.close()
            let broken = WalletAppCheck.signature(of: copy, teams: [team])
            try checkEqual(broken.state, .broken); try checkEqual(broken.verifiedTeam, team) // still traced to its team: "changed after signing"
            print("NOTE: a Developer ID app from /Applications was copied to a temporary folder and read.")
        } else { print("NOTE: no small Developer ID app in /Applications; the Apple-signed copy case was not run.") }
        // On a test server: well-known apps must read as properly signed, or false alarms would follow.
        if ProcessInfo.processInfo.environment["CI"] != nil {
            for name in ["Google Chrome", "Firefox", "Microsoft Edge"] {
                let app = URL(fileURLWithPath: "/Applications/\(name).app")
                guard FileManager.default.fileExists(atPath: app.path) else { continue }
                let start = Date(), state = WalletAppCheck.signature(of: app).state
                print("NOTE: \(name) reads as \(state) (\(Int(Date().timeIntervalSince(start))) s).")
                try checkEqual(state, .valid)
            }
        }
        // 4. The real Ledger Wallet on this Mac, when it is installed (read-only).
        let ledger = URL(fileURLWithPath: "/Applications/Ledger Wallet.app")
        if FileManager.default.fileExists(atPath: ledger.path) {
            let result = try unwrap(WalletAppCheck.check(ledger))
            try checkEqual(result.verdict, .genuine)
            print("NOTE: the installed Ledger Wallet was read and is genuine (signed by \(result.signedBy ?? "?")).")
        }
    }

    /// Runs a command and returns its exit status, discarding its output.
    @discardableResult func run(_ tool: String, _ arguments: [String]) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        try process.run(); process.waitUntilExit()
        return process.terminationStatus
    }

    /// An app bundle with a script as its program, signed with a certificate made here that claims
    /// `team`. codesign signs it ad hoc; the code directory then gets the team and loses the
    /// ad-hoc flag, and openssl signs it with the home-made key. No keychain is used.
    func makeSelfSignedApp(in root: URL, name: String, bundleID: String, team: String) throws -> URL? {
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: "/usr/bin/openssl"), fm.isExecutableFile(atPath: "/usr/bin/codesign") else { return nil }
        let work = root.appendingPathComponent("selfsigned"), app = work.appendingPathComponent(name + ".app")
        try fm.createDirectory(at: app.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try fm.createDirectory(at: app.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        let program = app.appendingPathComponent("Contents/MacOS/" + name)
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: program)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: program.path)
        try Data("harmless fixture".utf8).write(to: app.appendingPathComponent("Contents/Resources/app.asar"))
        let info: [String: Any] = ["CFBundleIdentifier": bundleID, "CFBundleExecutable": name, "CFBundleName": name, "CFBundlePackageType": "APPL", "CFBundleShortVersionString": "1.0"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        let config = """
        [req]
        distinguished_name = dn
        prompt = no
        [dn]
        CN = Developer ID Application: Ledger SAS (\(team))
        OU = \(team)
        O = Ledger SAS
        [ext]
        basicConstraints = critical,CA:false
        keyUsage = critical,digitalSignature
        extendedKeyUsage = critical,codeSigning
        """
        try Data(config.utf8).write(to: work.appendingPathComponent("cert.cnf"))
        let key = work.appendingPathComponent("key.pem").path, cert = work.appendingPathComponent("cert.pem").path
        guard try run("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-config", work.appendingPathComponent("cert.cnf").path, "-extensions", "ext"]) == 0,
              try run("/usr/bin/codesign", ["--sign", "-", "--force", app.path]) == 0 else { return nil }
        let directory = app.appendingPathComponent("Contents/_CodeSignature/CodeDirectory")
        guard var cd = try? Data(contentsOf: directory), cd.count > 0x34 else { return nil }
        func get(_ offset: Int) -> UInt32 { cd[offset..<offset + 4].reduce(0) { $0 << 8 | UInt32($1) } }
        func put(_ offset: Int, _ value: UInt32) { for i in 0..<4 { cd[offset + i] = UInt8(value >> (24 - 8 * UInt32(i)) & 0xff) } }
        guard get(0) == 0xFADE0C02 else { return nil }
        if get(8) < 0x20200 {
            // Make room for the team offset field (version 0x20200) right after the 0x30-byte header.
            cd.insert(contentsOf: [0, 0, 0, 0], at: 0x30)
            put(8, 0x20200); put(16, get(16) + 4); put(20, get(20) + 4)
        }
        put(12, get(12) & ~0x0002) // no longer ad hoc
        put(0x30, UInt32(cd.count)); cd.append(contentsOf: Array(team.utf8) + [0])
        put(4, UInt32(cd.count))
        try cd.write(to: directory)
        guard try run("/usr/bin/openssl", ["cms", "-sign", "-binary", "-nosmimecap", "-md", "sha256", "-signer", cert, "-inkey", key, "-in", directory.path, "-outform", "DER",
                                            "-out", app.appendingPathComponent("Contents/_CodeSignature/CodeSignature").path]) == 0 else { return nil }
        try fm.removeItem(atPath: key)
        return app
    }

    /// The smallest Developer ID app in /Applications under 40 MB, with its team, if there is one.
    func smallDeveloperIDApp() -> (URL, String)? {
        let fm = FileManager.default
        let apps = ((try? fm.contentsOfDirectory(at: URL(fileURLWithPath: "/Applications"), includingPropertiesForKeys: nil)) ?? [])
            // A shortcut counts as empty but would have the whole app behind it checked (Xcode: 20 minutes).
            .filter { $0.pathExtension == "app" && (try? $0.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true }
        func size(_ app: URL) -> Int {
            var total = 0
            guard let walker = fm.enumerator(at: app, includingPropertiesForKeys: [.fileSizeKey]) else { return Int.max }
            for case let file as URL in walker {
                total += (try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                if total > 40_000_000 { return total }
            }
            return total
        }
        for (app, _) in apps.map({ ($0, size($0)) }).filter({ $0.1 < 40_000_000 }).sorted(by: { $0.1 < $1.1 }) {
            let signature = WalletAppCheck.signature(of: app)
            guard signature.state == .valid, !signature.appStore, let team = signature.teamID,
                  WalletAppCheck.signature(of: app, teams: [team]).verifiedTeam == team,
                  FileManager.default.fileExists(atPath: app.appendingPathComponent("Contents/Resources").path) else { continue }
            return (app, team)
        }
        return nil
    }

    // MARK: Malware selection

    func testMalwareSelectionIncludesHiddenFilesAndAppsAndCountsTheRest() throws {
        let root = try scratch("selection")
        let fm = FileManager.default
        try Data("x".utf8).write(to: root.appendingPathComponent(".hidden-script.sh"))
        try Data().write(to: root.appendingPathComponent(".localized"))
        let app = root.appendingPathComponent("Thing.app/Contents")
        try fm.createDirectory(at: app.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        try fm.createDirectory(at: app.appendingPathComponent("Resources/en.lproj"), withIntermediateDirectories: true)
        try Data("bin".utf8).write(to: app.appendingPathComponent("MacOS/Thing"))
        try Data("asar".utf8).write(to: app.appendingPathComponent("Resources/app.asar"))
        for index in 0..<40 { try Data("s".utf8).write(to: app.appendingPathComponent("Resources/en.lproj/s\(index).strings")) }
        try Data(repeating: 1, count: 3_000).write(to: root.appendingPathComponent("big.bin"))
        var limits = MalwareSelection.Limits()
        let everything = MalwareSelection.select(startup: [], folders: [root], limits: limits)
        try checkTrue(everything.complete)
        try checkEqual(everything.paths.count, 45)
        try checkTrue(everything.paths.contains(root.appendingPathComponent(".hidden-script.sh").path))
        limits.maxPerBundle = 5; limits.maxFileSize = 2_000
        let limited = MalwareSelection.select(startup: [], folders: [root], limits: limits)
        try checkFalse(limited.complete)
        try checkEqual(limited.skipped, 37 + 1)
        try checkTrue(limited.paths.contains(app.appendingPathComponent("MacOS/Thing").path))
        try checkTrue(limited.paths.contains(app.appendingPathComponent("Resources/app.asar").path))
        // A startup item reported as an app stands for its executable.
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleExecutable": "Thing", "CFBundleIdentifier": "io.example.thing"], format: .xml, options: 0).write(to: app.appendingPathComponent("Info.plist"))
        let startup = MalwareSelection.select(startup: [root.appendingPathComponent("Thing.app").path], folders: [], limits: MalwareSelection.Limits())
        try checkEqual(startup.paths, [app.appendingPathComponent("MacOS/Thing").path])
        try checkTrue(MalwareSelection.completeMeaning.contains("hidden files"))
    }

    // MARK: Fixture helpers

    func drawPicture(_ lines: [String], font name: String, dark: Bool, size: CGFloat = 30) throws -> Data {
        let step = Int(size * 64 / 30), width = max(400, Int(size * 48)), height = 120 + lines.count * step
        guard let context = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { throw CheckFailure(description: "No drawing context") }
        context.setFillColor(dark ? CGColor(red: 0.08, green: 0.09, blue: 0.11, alpha: 1) : CGColor(gray: 1, alpha: 1))
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let font = CTFontCreateWithName(name as CFString, size, nil)
        let color = dark ? CGColor(gray: 0.93, alpha: 1) : CGColor(gray: 0.1, alpha: 1)
        for (index, line) in lines.enumerated() {
            let text = NSAttributedString(string: line, attributes: [NSAttributedString.Key(kCTFontAttributeName as String): font, NSAttributedString.Key(kCTForegroundColorAttributeName as String): color])
            context.textPosition = CGPoint(x: 60, y: CGFloat(height - 90 - index * step))
            CTLineDraw(CTLineCreateWithAttributedString(text), context)
        }
        let image = try unwrap(context.makeImage())
        let data = NSMutableData()
        let destination = try unwrap(CGImageDestinationCreateWithData(data, "public.png" as CFString, 1, nil))
        CGImageDestinationAddImage(destination, image, nil)
        guard CGImageDestinationFinalize(destination) else { throw CheckFailure(description: "PNG failed") }
        return data as Data
    }

    func makePDF(lines: [String], asPicture: Bool) throws -> Data {
        let data = NSMutableData()
        var box = CGRect(x: 0, y: 0, width: 612, height: 792)
        let consumer = try unwrap(CGDataConsumer(data: data as CFMutableData))
        let context = try unwrap(CGContext(consumer: consumer, mediaBox: &box, nil))
        context.beginPDFPage(nil)
        if asPicture {
            let png = try drawPicture(lines, font: "Helvetica", dark: false)
            let source = try unwrap(CGImageSourceCreateWithData(png as CFData, nil))
            let image = try unwrap(CGImageSourceCreateImageAtIndex(source, 0, nil))
            context.draw(image, in: CGRect(x: 36, y: 792 - 36 - CGFloat(image.height) * 540 / CGFloat(image.width), width: 540, height: CGFloat(image.height) * 540 / CGFloat(image.width)))
        } else {
            let font = CTFontCreateWithName("Helvetica" as CFString, 14, nil)
            for (index, line) in lines.enumerated() {
                context.textPosition = CGPoint(x: 72, y: 720 - CGFloat(index) * 22)
                CTLineDraw(CTLineCreateWithAttributedString(NSAttributedString(string: line, attributes: [NSAttributedString.Key(kCTFontAttributeName as String): font])), context)
            }
        }
        context.endPDFPage(); context.closePDF()
        return data as Data
    }

    func zip(_ files: [String: Data], deflate: Bool) -> Data {
        var out = Data(), directory = Data()
        func u16(_ data: inout Data, _ v: Int) { data.append(UInt8(v & 0xff)); data.append(UInt8(v >> 8 & 0xff)) }
        func u32(_ data: inout Data, _ v: Int) { u16(&data, v & 0xffff); u16(&data, v >> 16 & 0xffff) }
        for (name, content) in files.sorted(by: { $0.key < $1.key }) {
            var body = content
            if deflate {
                var buffer = [UInt8](repeating: 0, count: content.count + 1_024)
                let size = content.withUnsafeBytes { compression_encode_buffer(&buffer, buffer.count, $0.bindMemory(to: UInt8.self).baseAddress!, content.count, nil, COMPRESSION_ZLIB) }
                body = Data(buffer.prefix(size))
            }
            let nameBytes = Data(name.utf8), offset = out.count
            var common = Data()
            for value in [20, 0, deflate ? 8 : 0, 0, 0] { u16(&common, value) }
            for value in [crc32(content), body.count, content.count] { u32(&common, value) }
            u16(&common, nameBytes.count); u16(&common, 0)
            u32(&out, 0x04034B50); out.append(common); out.append(nameBytes); out.append(body)
            u32(&directory, 0x02014B50); u16(&directory, 20); directory.append(common)
            for _ in 0..<3 { u16(&directory, 0) }
            u32(&directory, 0); u32(&directory, offset); directory.append(nameBytes)
        }
        let start = out.count
        out.append(directory)
        u32(&out, 0x06054B50)
        for value in [0, 0, files.count, files.count] { u16(&out, value) }
        u32(&out, directory.count); u32(&out, start); u16(&out, 0)
        return out
    }
    func crc32(_ data: Data) -> Int {
        var crc: UInt32 = 0xFFFFFFFF
        for byte in data { crc ^= UInt32(byte); for _ in 0..<8 { crc = crc & 1 == 1 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1 } }
        return Int(crc ^ 0xFFFFFFFF)
    }
    func le24(_ v: Int) -> [UInt8] { [UInt8(v & 0xff), UInt8(v >> 8 & 0xff), UInt8(v >> 16 & 0xff)] }
    /// A valid Snappy block made of one literal.
    func snappyLiteral(_ bytes: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        var n = bytes.count
        repeat { out.append(UInt8(n & 0x7f) | (n >= 0x80 ? 0x80 : 0)); n >>= 7 } while n > 0
        if bytes.count <= 60 { out.append(UInt8(bytes.count - 1) << 2) } else { out.append(60 << 2); out.append(UInt8(bytes.count - 1)) }
        return out + bytes
    }

    static let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
    func base58(_ bytes: [UInt8]) -> String {
        var digits: [Int] = []
        for byte in bytes {
            var carry = Int(byte)
            for i in digits.indices { carry += digits[i] << 8; digits[i] = carry % 58; carry /= 58 }
            while carry > 0 { digits.append(carry % 58); carry /= 58 }
        }
        let zeros = bytes.prefix { $0 == 0 }.count
        return String(repeating: "1", count: zeros) + String(digits.reversed().map { Self.alphabet[$0] })
    }
    func base58Check(_ payload: [UInt8]) -> String { base58(payload + Array(SHA256.hash(data: Data(SHA256.hash(data: payload)))).prefix(4)) }
}

/// Collects progress reports sent from the search threads.
final class ProgressLog: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [SecretScanProgress] = []
    func add(_ progress: SecretScanProgress) { lock.lock(); stored.append(progress); lock.unlock() }
    var items: [SecretScanProgress] { lock.lock(); defer { lock.unlock() }; return stored }
}

/// Deterministic numbers for fixtures (SplitMix64).
struct SeededGenerator: RandomNumberGenerator {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E3779B97F4A7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
        z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
        return z ^ (z >> 31)
    }
}

extension PrivateChecks {
    var cases: [(String, () throws -> Void)] {
        [
            ("Word lists match their published hashes", testWordListsMatchTheirPublishedHashes),
            ("Published phrases in every layout, public examples quiet", testPublishedPhrasesInEveryLayout),
            ("Failed checksums are likely only when not prose or a list", testFailedChecksumIsLikelyOnlyWhenItIsNotProse),
            ("Electrum and SLIP-39 phrases", testElectrumAndShamirPhrases),
            ("Private keys generated here, with their near misses", testPrivateKeysGeneratedHere),
            ("Hashes, transaction ids, UUIDs and addresses stay quiet", testNearMissesStayQuiet),
            ("Office, HTML, Pages, UTF-16, RTF and PDF text, scanned pages", testDocumentFormats),
            ("Wallet backup files", testWalletBackupFiles),
            ("Default folders, Photos names and Delete choices shared with the screens", testFoldersAndChoicesTheScreensRelyOn),
            ("Pictures in several fonts and on a dark background", testPicturesInSeveralFontsAndDarkMode),
            ("Search counts what it skips and never leaks a phrase", testSearchCountsSkipsAndNeverLeaks),
            ("Quick reading comes first and survives a failure", testQuickReadingComesFirstAndSurvivesAFailure),
            ("Cancel stops the search within a second", testCancelStopsWithinASecond),
            ("Delete removes only the unchanged, checked file", testDeleteOnlyTheCheckedFile),
            ("Wallet app verdicts never accuse on weak evidence", testWalletVerdicts),
            ("Real signatures: valid, changed and unsigned apps", testRealSignaturesAreReadCorrectly),
            ("Malware selection includes hidden files and apps and counts the rest", testMalwareSelectionIncludesHiddenFilesAndAppsAndCountsTheRest)
        ]
    }
}
