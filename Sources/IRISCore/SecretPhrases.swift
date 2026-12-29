import Foundation
import CryptoKit

/// One detection, described without the secret: a kind, a confidence and a hint that is
/// safe to show ("12 words"). Its descriptions never include the text it came from.
public struct SecretMatch: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let kind: SecretKind
    public let confidence: SecretConfidence
    public let hint: String
    public init(kind: SecretKind, confidence: SecretConfidence, hint: String) { self.kind = kind; self.confidence = confidence; self.hint = hint }
    public var description: String { "SecretMatch(\(kind.rawValue), \(confidence.rawValue), \(hint))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["kind": kind, "confidence": confidence, "hint": hint]) }
}

/// Recognises BIP-39 (and Electrum) recovery phrases and SLIP-39 shares in UTF-8 text.
///
/// Leak rules for this file: candidate words exist only as list indices in small local arrays
/// and in byte buffers that are wiped before release. Nothing here prints, logs, throws or
/// stores text. Strings handed in by readers cannot be wiped; callers release them quickly.
enum PhraseDetector {
    static let bip39Sizes = [24, 21, 18, 15, 12]
    /// Label words next to a phrase ("wallet seed: …") are allowed on either side.
    static let labelSlack = 3

    struct Word {
        var bip: Int16 = -1
        var slip: Int16 = -1
        var letters: (UInt64, UInt8) = (0, 0)
        var line: Int32 = 0
        var number: Int32 = -1
        var title = false
        var upper = false
        var sentenceEnd = false
        var near = false
        /// First word after a colon or an equals sign ("seed: …", "MNEMONIC=…"): where a phrase may start after a label.
        var labelled = false
    }

    // MARK: Tables

    struct Tables {
        var bip: [UInt64: Int16] = [:]
        var slip: [UInt64: Int16] = [:]
        var byLength: [[[UInt8]]] = Array(repeating: [], count: 10)
        var stop = Set<Int16>()
    }
    static let tables: Tables = {
        var t = Tables()
        for (index, word) in SecretWordLists.bip39English.enumerated() {
            let bytes = Array(word.utf8); t.bip[pack(bytes)] = Int16(index); t.byLength[bytes.count].append(bytes)
        }
        for (index, word) in SecretWordLists.slip39.enumerated() { t.slip[pack(Array(word.utf8))] = Int16(index) }
        // Common English function words that BIP-39 also contains. Several in a row reads as prose.
        let stopWords = "about above across again all almost alone already also always among another any around away because before behind below between beyond can during either else enough few first give have into just later like little more much must myself near need neither never next nothing now off often once one only other over own please rather same since soon still such that then there they thing this together toward under until upon very way what when where will you"
        t.stop = Set(stopWords.split(separator: " ").compactMap { t.bip[pack(Array($0.utf8))] })
        return t
    }()

    /// Phrases published by developer tools and in documentation. Anyone can already use them and
    /// money sent there is swept within seconds, so reporting them would only be a false alarm.
    /// SHA-256 of the word indices as big-endian UInt16.
    static let publicPhrases: Set<String> = [
        "15a5d8b3d24420a581820f31b0ba17c5f73196f3ab744a2c36e17c7361b8d76e", // abandon x11 about (BIP-39 example)
        "d82ec3f6dc74e58776a47f9c7d01e8a57d49000ce27507c5489537d4f1785c58", // abandon x17 agent
        "4cfba9512e9e5430cbae0bfb038f89759b466fbfe0ddf6061badbe19cdb35ec9", // abandon x23 art
        "c93dc4f8508e3f3d8962dd029ec801c10756392ee18522534700cfc8d4bec06b", // Hardhat, Anvil and Foundry default
        "c7cf766e239b2f7cbbb71d986040caf96a9cf05d94ded699dddd80c2c42bb159", // Truffle default
        "66b394550d4fd2eaf0af67a696b9afe9da4818a4a80efa9c02575b5de6349173"  // Ganache default
    ]

    /// Lowercase ASCII letters, five bits each. Up to 12 letters fit; list words have at most 8.
    static func pack<C: Collection>(_ letters: C) -> UInt64 where C.Element == UInt8 {
        var key: UInt64 = 0
        for letter in letters.prefix(12) { key = key << 5 | UInt64((letter | 0x20) &- 0x60) }
        return key
    }

    // MARK: Tokens

    static func isLetter(_ b: UInt8) -> Bool { (b | 0x20) >= 0x61 && (b | 0x20) <= 0x7a }
    static func isDigit(_ b: UInt8) -> Bool { b >= 0x30 && b <= 0x39 }

    /// Decodes one UTF-8 scalar starting at `i`. Invalid bytes count as a one-byte separator.
    static func scalar(_ t: UnsafeBufferPointer<UInt8>, _ i: Int) -> (Unicode.Scalar?, Int) {
        let b = t[i]
        let length = b >= 0xF0 ? 4 : b >= 0xE0 ? 3 : b >= 0xC0 ? 2 : 1
        guard length > 1, i + length <= t.count else { return (nil, 1) }
        var value = UInt32(b) & (length == 2 ? 0x1F : length == 3 ? 0x0F : 0x07)
        for k in 1..<length { let c = t[i + k]; guard c & 0xC0 == 0x80 else { return (nil, 1) }; value = value << 6 | UInt32(c & 0x3F) }
        return (Unicode.Scalar(value), length)
    }

    /// Streams words to `emit`, keeping only what phrase detection needs.
    static func tokenize(_ t: UnsafeBufferPointer<UInt8>, _ emit: (Word) -> Void) {
        var i = 0, line: Int32 = 0, pendingNumber: Int32 = -1
        var previous: Word?
        var opening = false
        var letters = [UInt8](repeating: 0, count: 12)
        defer { wipe(&letters) }
        func flush() { if let word = previous { emit(word); previous = nil } }
        while i < t.count {
            let b = t[i]
            var start = isLetter(b)
            var width = 1
            if b >= 0x80 { let (s, w) = scalar(t, i); width = w; start = s?.properties.isAlphabetic == true }
            if start {
                flush()
                var count = 0, ascii = true, upperCount = 0, firstUpper = false
                let first = i
                while i < t.count {
                    let c = t[i]
                    if isLetter(c) {
                        if c < 0x61 { upperCount += 1; if i == first { firstUpper = true } }
                        if count < 12 { letters[count] = c }
                        count += 1; i += 1
                    } else if c >= 0x80, case let (s, w) = scalar(t, i), s?.properties.isAlphabetic == true {
                        ascii = false; i += w
                    } else { break }
                }
                var word = Word()
                word.line = line; word.number = pendingNumber; pendingNumber = -1
                word.labelled = opening; opening = false
                if ascii && count <= 12 {
                    word.letters = (pack(letters[0..<count]), UInt8(count))
                    if count <= 8 { word.bip = tables.bip[word.letters.0] ?? -1; word.slip = tables.slip[word.letters.0] ?? -1 }
                    word.upper = count > 1 && upperCount == count
                    word.title = count > 1 && firstUpper && upperCount == 1
                }
                previous = word
                // "word." directly followed by a space or line end closes a sentence.
                if i < t.count, t[i] == 0x2E || t[i] == 0x21 || t[i] == 0x3F, i + 1 >= t.count || t[i + 1] == 0x20 || t[i + 1] == 0x0A || t[i + 1] == 0x0D { previous?.sentenceEnd = true }
                continue
            }
            if isDigit(b) {
                flush()
                var value: Int32 = 0
                while i < t.count, isDigit(t[i]) { if value < 100_000 { value = value * 10 + Int32(t[i] - 0x30) }; i += 1 }
                pendingNumber = value
                continue
            }
            if b == 0x0A || b == 0x0D || b == 0x0B || b == 0x0C {
                // A Windows line end (CR LF) is one line end.
                flush(); line += 1; pendingNumber = -1; i += b == 0x0D && i + 1 < t.count && t[i + 1] == 0x0A ? 2 : 1; continue
            }
            if b == 0x3A || b == 0x3D { opening = true }
            if b >= 0x80, case let (s, w) = scalar(t, i), let s, s.value == 0x2028 || s.value == 0x2029 || s.value == 0x85 {
                flush(); line += 1; pendingNumber = -1; i += w; continue
            }
            i += width
        }
        flush()
    }

    /// True when the word differs from one BIP-39 word by a single letter (an OCR slip or a typo).
    static func nearBIP39(_ word: Word) -> Bool {
        let length = Int(word.letters.1)
        guard word.bip < 0, (3...9).contains(length) else { return false }
        var mine = (0..<length).map { UInt8(truncatingIfNeeded: (word.letters.0 >> (5 * UInt64(length - 1 - $0))) & 31) + 0x60 }
        defer { wipe(&mine) }
        for candidateLength in max(3, length - 1)...min(8, length + 1) {
            for candidate in tables.byLength[candidateLength] where withinOneEdit(mine, candidate) { return true }
        }
        return false
    }
    static func withinOneEdit(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        if a.count == b.count {
            var differences = 0
            for k in 0..<a.count where a[k] != b[k] { differences += 1; if differences > 1 { return false } }
            return differences == 1
        }
        let (short, long) = a.count < b.count ? (a, b) : (b, a)
        guard long.count - short.count == 1 else { return false }
        var i = 0, j = 0, skipped = false
        while i < short.count && j < long.count {
            if short[i] == long[j] { i += 1; j += 1 } else if skipped { return false } else { skipped = true; j += 1 }
        }
        return true
    }

    // MARK: Detection

    static func detect(_ text: UnsafeBufferPointer<UInt8>, recognized: Bool = false) -> [SecretMatch] {
        var matches: [SecretMatch] = []
        var run: [Word] = [], nearInRun = 0, pendingNear: Word?
        var slipRun: [Int16] = []
        func closeRun() {
            if let near = pendingNear, run.count >= 11 { var w = near; w.near = true; run.append(w) }
            pendingNear = nil
            if run.count >= 12 { matches += evaluate(run) }
            for k in run.indices { run[k] = Word() }
            run.removeAll(keepingCapacity: true); nearInRun = 0
        }
        func closeSlip() {
            if slipRun.count >= 20, let size = slip39Window(slipRun) { matches.append(SecretMatch(kind: .recoveryPhrase, confidence: .certain, hint: "\(size) words")) }
            wipe(&slipRun)
        }
        tokenize(text) { word in
            if word.slip >= 0 { slipRun.append(word.slip) } else { closeSlip() }
            if var near = pendingNear {
                pendingNear = nil
                if word.bip >= 0 { near.near = true; run.append(near); nearInRun += 1; run.append(word); if word.sentenceEnd && !recognized { closeRun() }; return }
                pendingNear = near; closeRun(); return
            }
            // In typed text a full stop ends a run: a phrase is not split by sentences. Recognised
            // text keeps going, as text recognition adds stray full stops.
            if word.bip >= 0 { run.append(word); if word.sentenceEnd && !recognized { closeRun() }; return }
            // In recognised text, up to two single-letter slips inside a long run keep a recognition
            // error from hiding a phrase. Typed text gets no such slack: "the" is one letter from "they".
            if recognized, run.count >= 4, nearInRun < 2, run.last?.near == false, nearBIP39(word) { pendingNear = word; return }
            closeRun()
        }
        closeRun(); closeSlip()
        // A SLIP-39 share is also mostly BIP-39 words; its failed BIP-39 checksum is not a second phrase.
        let slipShare = matches.contains { $0.confidence == .certain && !bip39Sizes.map({ "\($0) words" }).contains($0.hint) }
        if slipShare { matches.removeAll { $0.confidence == .likely } }
        return matches
    }

    enum Check { case certain(SecretMatch, Range<Int>), publicPhrase, none }

    /// One run of list words: is it a phrase, or only shaped like one?
    static func evaluate(_ run: [Word]) -> [SecretMatch] {
        if let unlabelled = droppingLabels(run) { return evaluate(unlabelled) }
        if run.count > 24 + labelSlack {
            // Several phrases one per line or between blank lines, a numbered phrase, or a long word list.
            if let numbered = numberedOrder(run), numbered.count <= 24, case .certain(let match, _) = check(numbered, reach: .whole) { return [match] }
            let paragraphs = split(run) { $1.line - $0.line >= 2 }.filter { $0.count >= 12 }
            if paragraphs.count > 1 || paragraphs.first.map({ $0.count < run.count }) == true { return paragraphs.flatMap { evaluate($0) } }
            let lines = Dictionary(grouping: run, by: \.line).values.filter { $0.count >= 12 && $0.count < run.count }
            return lines.sorted { ($0.first?.line ?? 0) < ($1.first?.line ?? 0) }.flatMap { evaluate(Array($0)) }
        }
        // In order of how much each reading can be trusted: numbered words, the run as written,
        // the whole grid read down columns, then the run as written with the phrase between a label
        // or line start and a line end, leaving more list words around it.
        let numbered = numberedOrder(run), columns = columnOrder(run)
        if let numbered, case .certain(let match, _) = check(numbered, reach: .whole) { return [match] }
        // Words numbered from 7 on are the end of a longer numbered phrase whose other words were
        // not read: never a phrase of their own.
        if run.allSatisfy({ $0.number >= 1 }), let lowest = run.map(\.number).min(), lowest > 1 { return likely(run).map { [$0] } ?? [] }
        // Phrases between blank lines are read one by one before the run is read as a whole.
        let paragraphs = split(run) { $1.line - $0.line >= 2 }
        if paragraphs.count > 1, paragraphs.allSatisfy({ $0.count >= 12 }) {
            let found = paragraphs.flatMap { evaluate($0) }
            if found.contains(where: { $0.confidence == .certain }) { return found }
        }
        let readings: [(order: [Word]?, reach: Reach, asWritten: Bool)] = [(run, .whole, true), (columns, .whole, false), (run, .narrow, true), (run, .wide, true)]
        for reading in readings {
            guard let order = reading.order else { continue }
            switch check(order, reach: reading.reach) {
            case .certain(let match, let range):
                guard reading.asWritten else { return [match] }
                // Another phrase may follow in the same run (two phrases, one after the other).
                let before = Array(run[..<range.lowerBound]), after = Array(run[range.upperBound...])
                return (before.count >= 12 ? evaluate(before) : []) + [match] + (after.count >= 12 ? evaluate(after) : [])
            case .publicPhrase: return []
            case .none: continue
            }
        }
        return likely(run).map { [$0] } ?? []
    }

    /// Printed backup cards read "Word 1: abandon  Word 2: ability …" or "word1 abandon …", and
    /// "word" is itself a list word. When at least 12 times the same list word is directly followed
    /// by a numbered word, the label words are dropped. Nil when the run has no such labels.
    static func droppingLabels(_ run: [Word]) -> [Word]? {
        for start in 0..<min(2, run.count) {
            let label = run[start].letters
            var index = start, kept = Array(run[..<start])
            while index + 1 < run.count, run[index].letters == label, run[index].number < 0, run[index + 1].number >= 0 {
                kept.append(run[index + 1]); index += 2
            }
            guard kept.count - start >= 12 else { continue }
            return kept + run[index...]
        }
        return nil
    }

    /// Splits a run where `isBreak` holds between two neighbouring words.
    static func split(_ run: [Word], where isBreak: (Word, Word) -> Bool) -> [[Word]] {
        var pieces: [[Word]] = [[]]
        for (index, word) in run.enumerated() {
            if index > 0 && isBreak(run[index - 1], word) { pieces.append([]) }
            pieces[pieces.count - 1].append(word)
        }
        return pieces
    }

    /// Which windows of a run `check` tries. Whole: the run itself. Narrow: aligned windows up to
    /// `labelSlack` words shorter. Wide: aligned windows further in ("seed: <12 words>" with more
    /// list words on the next line).
    enum Reach { case whole, narrow, wide }

    /// The first window of the run that is a valid phrase, with where it lies in the run.
    static func check(_ words: [Word], reach: Reach) -> Check {
        let length = words.count
        // A window shorter than its run ends where a line or the run ends, or before a label, and
        // starts at the run's start or after a label; a narrow window may also start a line
        // ("Seed phrase" on the line above). Windows in the middle of a line are word salad.
        func aligned(_ offset: Int, _ end: Int) -> Bool {
            let lineStart = offset > 0 && words[offset].line != words[offset - 1].line
            let start = offset == 0 || words[offset].labelled || (reach == .narrow && lineStart)
            return start && (end == length || words[end].labelled || words[end].line != words[end - 1].line)
        }
        for size in bip39Sizes where size <= length {
            let slack = length - size
            switch reach {
            case .whole: if slack != 0 { continue }
            case .narrow: if slack == 0 || slack > labelSlack { continue }
            case .wide: if slack <= labelSlack { continue }
            }
            for offset in 0...slack where reach == .whole || aligned(offset, offset + size) {
                let window = words[offset..<offset + size]
                guard !window.contains(where: { $0.near }) else { continue }
                var indices = window.map { $0.bip }
                defer { wipe(&indices) }
                guard bip39ChecksumValid(indices) || (size == 12 && electrumVersionValid(indices)) else { continue }
                if isPublicPhrase(indices) { return .publicPhrase }
                if isWordListOrder(indices) { return .none }
                return .certain(SecretMatch(kind: .recoveryPhrase, confidence: .certain, hint: "\(size) words"), offset..<offset + size)
            }
        }
        return .none
    }

    /// Shaped like a phrase but the checksum failed (a typo, an OCR slip, or a wallet with its own
    /// rules). Only when it does not read like prose, a heading list or a word list.
    static func likely(_ run: [Word]) -> SecretMatch? {
        let length = run.count
        guard length >= 12, length <= 24 + labelSlack else { return nil }
        var known = run.map { $0.bip }.filter { $0 >= 0 }
        defer { wipe(&known) }
        guard !run.dropLast().contains(where: { $0.sentenceEnd }) else { return nil }
        guard known.filter({ tables.stop.contains($0) }).count <= max(2, length / 6) else { return nil }
        let titled = run.filter { $0.title }.count, upper = run.filter { $0.upper }.count
        guard !(titled * 2 > length && upper * 2 < length) else { return nil }
        guard !isWordListOrder(known) else { return nil }
        var counts: [Int16: Int] = [:]
        for index in known { counts[index, default: 0] += 1 }
        guard counts.values.allSatisfy({ $0 < 3 }) else { return nil }
        return SecretMatch(kind: .recoveryPhrase, confidence: .likely, hint: "\(length) words")
    }

    /// "1. abandon  7. ability" written in columns: the numbers give the order.
    static func numberedOrder(_ run: [Word]) -> [Word]? {
        guard run.allSatisfy({ $0.number >= 1 }) else { return nil }
        let numbers = run.map { Int($0.number) }
        guard Set(numbers).count == numbers.count, numbers.min() == 1, numbers.max() == numbers.count else { return nil }
        return run.sorted { $0.number < $1.number }
    }
    /// An unnumbered grid, read down each column.
    static func columnOrder(_ run: [Word]) -> [Word]? {
        let rows = Dictionary(grouping: run, by: \.line).sorted { $0.key < $1.key }.map(\.value)
        guard rows.count >= 2, let width = rows.first?.count, width >= 2, rows.allSatisfy({ $0.count == width }) else { return nil }
        return (0..<width).flatMap { column in rows.map { $0[column] } }
    }

    static func isWordListOrder(_ indices: [Int16]) -> Bool {
        guard indices.count >= 6 else { return false }
        var ascending = 0, consecutive = 0
        for k in 1..<indices.count {
            if indices[k] > indices[k - 1] { ascending += 1 }
            if indices[k] == indices[k - 1] + 1 { consecutive += 1 }
        }
        return Double(ascending) >= 0.75 * Double(indices.count - 1) || consecutive >= 3
    }
    static func isPublicPhrase(_ indices: [Int16]) -> Bool {
        var bytes = [UInt8](); bytes.reserveCapacity(indices.count * 2)
        for index in indices { bytes.append(UInt8(truncatingIfNeeded: index >> 8)); bytes.append(UInt8(truncatingIfNeeded: index)) }
        defer { wipe(&bytes) }
        return publicPhrases.contains(SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined())
    }

    // MARK: Checksums

    static func bip39ChecksumValid(_ indices: [Int16]) -> Bool {
        let count = indices.count
        guard bip39Sizes.contains(count), !indices.contains(where: { $0 < 0 }) else { return false }
        let checksumBits = count / 3, entropyBytes = (count * 11 - checksumBits) / 8
        var bits = [UInt8](repeating: 0, count: (count * 11 + 7) / 8)
        defer { wipe(&bits) }
        var position = 0
        for index in indices {
            for bit in stride(from: 10, through: 0, by: -1) {
                if (Int(index) >> bit) & 1 == 1 { bits[position / 8] |= UInt8(0x80) >> UInt8(position % 8) }
                position += 1
            }
        }
        var entropy = Array(bits[0..<entropyBytes])
        defer { wipe(&entropy) }
        let digest = Array(SHA256.hash(data: entropy))
        for bit in 0..<checksumBits {
            let expected = (digest[bit / 8] >> (7 - UInt8(bit % 8))) & 1
            let at = entropyBytes * 8 + bit
            if expected != (bits[at / 8] >> (7 - UInt8(at % 8))) & 1 { return false }
        }
        return true
    }

    /// Electrum's own seeds: HMAC-SHA512("Seed version", phrase) starts with 01, 100, 101 or 102.
    static func electrumVersionValid(_ indices: [Int16]) -> Bool {
        guard !indices.contains(where: { $0 < 0 }) else { return false }
        var phrase = [UInt8]()
        defer { wipe(&phrase) }
        for (position, index) in indices.enumerated() {
            if position > 0 { phrase.append(0x20) }
            phrase.append(contentsOf: SecretWordLists.bip39English[Int(index)].utf8)
        }
        let mac = Array(HMAC<SHA512>.authenticationCode(for: phrase, using: SymmetricKey(data: Data("Seed version".utf8))))
        return mac[0] == 0x01 || (mac[0] == 0x10 && (mac[1] >> 4) <= 2)
    }

    /// The share length when some window of the run is a valid SLIP-39 share.
    static func slip39Window(_ run: [Int16]) -> Int? {
        for size in stride(from: min(33, run.count), through: 20, by: -1) where run.count - size <= labelSlack {
            for offset in 0...(run.count - size) {
                var share = Array(run[offset..<offset + size])
                defer { wipe(&share) }
                if slip39ChecksumValid(share) { return size }
            }
        }
        return nil
    }
    static func slip39ChecksumValid(_ words: [Int16]) -> Bool {
        guard words.count >= 20 else { return false }
        let extendable = ((Int(words[0]) << 10 | Int(words[1])) >> 4) & 1 == 1
        let customization = Array((extendable ? "shamir_extendable" : "shamir").utf8).map { Int($0) }
        return rs1024Polymod(customization + words.map { Int($0) }) == 1
    }
    static func rs1024Polymod(_ values: [Int]) -> Int {
        let generator = [0xe0e040, 0x1c1c080, 0x3838100, 0x7070200, 0xe0e0009, 0x1c0c2412, 0x38086c24, 0x3090fc48, 0x21b1f890, 0x3f3f120]
        var check = 1
        for value in values {
            let top = check >> 20
            check = (check & 0xfffff) << 10 ^ value
            for i in 0..<10 where (top >> i) & 1 == 1 { check ^= generator[i] }
        }
        return check
    }
}

/// Overwrites a buffer before it is released. Best effort: copies made elsewhere are not reached.
func wipe<T: FixedWidthInteger>(_ buffer: inout [T]) {
    buffer.withUnsafeMutableBytes { raw in if let base = raw.baseAddress { _ = memset_s(base, raw.count, 0, raw.count) } }
    buffer.removeAll()
}
func wipe(_ data: inout Data) {
    let count = data.count
    if count > 0 { data.withUnsafeMutableBytes { raw in if let base = raw.baseAddress { _ = memset_s(base, count, 0, count) } } }
    data.removeAll()
}
