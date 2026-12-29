import Foundation
import Compression

/// Text out of the document formats the recovery-phrase search reads without AppKit:
/// plain text, HTML, Office and OpenDocument files (zip + XML) and Pages, Numbers and Keynote
/// files (zip + Snappy + protobuf strings). Everything stays in memory and is size-limited.
public enum SecretDocuments {
    /// Largest single part inside a document that is unpacked.
    static let entryLimit = 32_000_000

    // MARK: Zip

    struct ZipEntry { let name: String; let method: UInt16; let flags: UInt16; let compressed: Int; let size: Int; let offset: Int }

    /// Lists the entries of a zip archive held in memory. Zip64 and encrypted entries are skipped.
    static func zipEntries(_ d: UnsafeBufferPointer<UInt8>) -> [ZipEntry]? {
        func u16(_ o: Int) -> Int { Int(d[o]) | Int(d[o + 1]) << 8 }
        func u32(_ o: Int) -> Int { u16(o) | u16(o + 2) << 16 }
        guard d.count >= 22 else { return nil }
        var end = -1
        var o = d.count - 22
        while o >= max(0, d.count - 65_557) { if d[o] == 0x50, d[o + 1] == 0x4B, d[o + 2] == 0x05, d[o + 3] == 0x06 { end = o; break }; o -= 1 }
        guard end >= 0 else { return nil }
        let count = u16(end + 10), directory = u32(end + 16)
        var entries: [ZipEntry] = []
        var p = directory
        for _ in 0..<min(count, 20_000) {
            guard p + 46 <= d.count, u32(p) == 0x02014B50 else { break }
            let flags = UInt16(u16(p + 8)), method = UInt16(u16(p + 10)), compressed = u32(p + 20), size = u32(p + 24)
            let nameLength = u16(p + 28), extra = u16(p + 30), comment = u16(p + 32), local = u32(p + 42)
            guard p + 46 + nameLength <= d.count else { break }
            let name = String(decoding: UnsafeBufferPointer(rebasing: d[(p + 46)..<(p + 46 + nameLength)]), as: UTF8.self)
            entries.append(ZipEntry(name: name, method: method, flags: flags, compressed: compressed, size: size, offset: local))
            p += 46 + nameLength + extra + comment
        }
        return entries
    }
    /// Unpacks one entry (stored or deflated). Nil when it is encrypted, too big or damaged.
    static func zipRead(_ d: UnsafeBufferPointer<UInt8>, _ entry: ZipEntry) -> [UInt8]? {
        guard entry.flags & 1 == 0, entry.size <= entryLimit, entry.compressed != 0xFFFFFFFF, entry.offset + 30 <= d.count else { return nil }
        let o = entry.offset
        guard d[o] == 0x50, d[o + 1] == 0x4B, d[o + 2] == 0x03, d[o + 3] == 0x04 else { return nil }
        let start = o + 30 + (Int(d[o + 26]) | Int(d[o + 27]) << 8) + (Int(d[o + 28]) | Int(d[o + 29]) << 8)
        guard start + entry.compressed <= d.count else { return nil }
        if entry.method == 0 { return Array(d[start..<(start + entry.compressed)]) }
        guard entry.method == 8, entry.size > 0 else { return entry.size == 0 ? [] : nil }
        var out = [UInt8](repeating: 0, count: entry.size)
        let written = out.withUnsafeMutableBufferPointer { dst in
            compression_decode_buffer(dst.baseAddress!, entry.size, d.baseAddress! + start, entry.compressed, nil, COMPRESSION_ZLIB)
        }
        guard written > 0 else { wipe(&out); return nil }
        if written < out.count { out.removeLast(out.count - written) }
        return out
    }

    // MARK: Markup

    /// Elements whose end starts a new line, so paragraphs, list items and table rows stay apart.
    static let lineElements: Set<String> = ["p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "title", "si", "row", "dt", "dd", "table", "section", "article", "header", "footer", "line-break", "ul", "ol"]
    /// Elements that separate words like a space. Inline formatting (runs, spans, bold) separates nothing,
    /// because editors split one word across several of them.
    static let cellElements: Set<String> = ["td", "th", "tab", "c", "tc", "table-cell", "s"]

    /// Strips tags, keeps text, turns block ends into new lines and decodes the basic entities.
    /// `html` also drops script and style contents.
    public static func markupText(_ t: UnsafeBufferPointer<UInt8>, html: Bool) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(t.count / 2)
        var i = 0
        var skipping: [UInt8]?
        while i < t.count {
            let b = t[i]
            if b == 0x3C {
                var j = i + 1
                while j < t.count, t[j] != 0x3E { j += 1 }
                guard j < t.count else { break }
                // Element name without namespace prefix, lowercased.
                var k = i + 1
                let closing = k < j && t[k] == 0x2F
                if closing { k += 1 }
                var name = [UInt8]()
                while k < j, t[k] != 0x20, t[k] != 0x2F, t[k] != 0x0A, t[k] != 0x09 { name.append(t[k] | (t[k] >= 0x41 && t[k] <= 0x5A ? 0x20 : 0)); k += 1 }
                if let colon = name.lastIndex(of: 0x3A) { name.removeSubrange(...colon) }
                let element = String(decoding: name, as: UTF8.self)
                if let skip = skipping {
                    if closing && name == skip { skipping = nil }
                } else if html && !closing && (element == "script" || element == "style") && t[j - 1] != 0x2F {
                    skipping = name
                } else if lineElements.contains(element) && (closing || element == "br" || t[j - 1] == 0x2F) {
                    out.append(0x0A)
                } else if cellElements.contains(element) {
                    out.append(0x20)
                }
                i = j + 1; continue
            }
            if skipping != nil { i += 1; continue }
            if b == 0x26, let (decoded, length) = entity(t, i) { out.append(contentsOf: decoded); i += length; continue }
            out.append(b); i += 1
        }
        return out
    }
    static func entity(_ t: UnsafeBufferPointer<UInt8>, _ i: Int) -> ([UInt8], Int)? {
        var j = i + 1
        while j < t.count, j - i < 12, t[j] != 0x3B { j += 1 }
        guard j < t.count, t[j] == 0x3B else { return nil }
        let body = String(decoding: UnsafeBufferPointer(rebasing: t[(i + 1)..<j]), as: UTF8.self)
        let named: [String: String] = ["amp": "&", "lt": "<", "gt": ">", "quot": "\"", "apos": "'", "nbsp": " "]
        if let value = named[body] { return (Array(value.utf8), j - i + 1) }
        if body.hasPrefix("#") {
            let digits = body.dropFirst()
            let code = digits.hasPrefix("x") || digits.hasPrefix("X") ? UInt32(digits.dropFirst(), radix: 16) : UInt32(digits)
            if let code, let scalar = Unicode.Scalar(code) { return (Array(String(Character(scalar)).utf8), j - i + 1) }
        }
        return ([0x20], j - i + 1)
    }

    // MARK: Office, OpenDocument and iWork

    /// Text of a docx, xlsx, pptx, odt, ods or odp file, or nil when it is not one.
    public static func officeText(_ d: UnsafeBufferPointer<UInt8>) -> [UInt8]? {
        guard let entries = zipEntries(d) else { return nil }
        let wanted = entries.filter { e in
            let n = e.name
            return n == "word/document.xml" || n.hasPrefix("word/header") || n.hasPrefix("word/footer") || n == "word/footnotes.xml"
                || n == "xl/sharedStrings.xml" || (n.hasPrefix("xl/worksheets/sheet") && n.hasSuffix(".xml"))
                || (n.hasPrefix("ppt/slides/slide") && n.hasSuffix(".xml")) || n == "content.xml"
        }
        guard !wanted.isEmpty else { return nil }
        var out = [UInt8]()
        for entry in wanted.prefix(400) {
            guard var xml = zipRead(d, entry) else { continue }
            out += xml.withUnsafeBufferPointer { markupText($0, html: false) }
            out.append(0x0A)
            wipe(&xml)
        }
        return out
    }

    /// Text of a Pages, Numbers or Keynote file saved as one file (a zip of .iwa parts).
    public static func iWorkText(_ d: UnsafeBufferPointer<UInt8>) -> [UInt8]? {
        guard let entries = zipEntries(d) else { return nil }
        if let inner = entries.first(where: { $0.name == "Index.zip" }), var nested = zipRead(d, inner) {
            defer { wipe(&nested) }
            return nested.withUnsafeBufferPointer { iWorkText($0) }
        }
        let parts = entries.filter { $0.name.hasSuffix(".iwa") }
        guard !parts.isEmpty else { return nil }
        var out = [UInt8]()
        var total = 0
        for entry in parts.sorted(by: { ($0.name.contains("Document") ? 0 : 1) < ($1.name.contains("Document") ? 0 : 1) }).prefix(400) {
            guard var packed = zipRead(d, entry) else { continue }
            var plain = packed.withUnsafeBufferPointer { iwaUnpack($0) } ?? []
            wipe(&packed)
            out += plain.withUnsafeBufferPointer { protobufStrings($0) }
            total += plain.count
            wipe(&plain)
            if total > 4 * entryLimit { break }
        }
        return out
    }
    /// An .iwa part is a series of chunks: a zero byte, a 24-bit length, then raw Snappy data.
    static func iwaUnpack(_ d: UnsafeBufferPointer<UInt8>) -> [UInt8]? {
        var out = [UInt8]()
        var i = 0
        while i + 4 <= d.count {
            guard d[i] == 0 else { return nil }
            let length = Int(d[i + 1]) | Int(d[i + 2]) << 8 | Int(d[i + 3]) << 16
            guard i + 4 + length <= d.count, snappy(UnsafeBufferPointer(rebasing: d[(i + 4)..<(i + 4 + length)]), into: &out) else { return nil }
            i += 4 + length
        }
        return out
    }
    /// Raw Snappy decompression (no framing), appending to `out`.
    static func snappy(_ s: UnsafeBufferPointer<UInt8>, into out: inout [UInt8]) -> Bool {
        var i = 0, expected = 0, shift = 0
        while i < s.count {
            let b = s[i]; i += 1
            expected |= Int(b & 0x7F) << shift
            if b & 0x80 == 0 { break }
            shift += 7; guard shift < 32 else { return false }
        }
        guard expected <= entryLimit, out.count + expected <= 4 * entryLimit else { return false }
        let base = out.count
        out.reserveCapacity(base + expected)
        while i < s.count {
            let tag = s[i]; i += 1
            switch tag & 3 {
            case 0:
                var length = Int(tag >> 2) + 1
                if length > 60 {
                    let bytes = length - 60
                    guard i + bytes <= s.count else { return false }
                    length = 0
                    for k in 0..<bytes { length |= Int(s[i + k]) << (8 * k) }
                    length += 1; i += bytes
                }
                guard i + length <= s.count else { return false }
                out.append(contentsOf: s[i..<(i + length)]); i += length
            default:
                var length: Int, offset: Int
                if tag & 3 == 1 {
                    guard i < s.count else { return false }
                    length = 4 + Int((tag >> 2) & 7); offset = Int(tag >> 5) << 8 | Int(s[i]); i += 1
                } else if tag & 3 == 2 {
                    guard i + 2 <= s.count else { return false }
                    length = Int(tag >> 2) + 1; offset = Int(s[i]) | Int(s[i + 1]) << 8; i += 2
                } else {
                    guard i + 4 <= s.count else { return false }
                    length = Int(tag >> 2) + 1; offset = Int(s[i]) | Int(s[i + 1]) << 8 | Int(s[i + 2]) << 16 | Int(s[i + 3]) << 24; i += 4
                }
                guard offset > 0, offset <= out.count - base else { return false }
                let from = out.count - offset
                for k in 0..<length { out.append(out[from + k]) }
            }
            guard out.count - base <= expected else { return false }
        }
        return out.count - base == expected
    }
    /// The text fields of protobuf messages: a tag of wire type 2, a length, then valid UTF-8 text.
    /// Each one goes on its own line. Binary fields fail the text test and are left out.
    static func protobufStrings(_ t: UnsafeBufferPointer<UInt8>) -> [UInt8] {
        var out = [UInt8]()
        var i = 0
        while i + 2 < t.count {
            let tag = t[i]
            guard tag & 7 == 2, tag < 0x80, tag >= 0x08 else { i += 1; continue }
            var length = 0, shift = 0, k = i + 1
            while k < t.count, k - i <= 4 { let b = t[k]; length |= Int(b & 0x7F) << shift; k += 1; if b & 0x80 == 0 { break }; shift += 7 }
            guard length >= 4, k + length <= t.count, isText(UnsafeBufferPointer(rebasing: t[k..<(k + length)])) else { i += 1; continue }
            out.append(contentsOf: t[k..<(k + length)]); out.append(0x0A)
            i = k + length
        }
        return out
    }
    static func isText(_ t: UnsafeBufferPointer<UInt8>) -> Bool {
        var i = 0, letters = 0
        while i < t.count {
            let b = t[i]
            if b < 0x80 {
                if b < 0x20 && b != 0x0A && b != 0x09 && b != 0x0D { return false }
                if PhraseDetector.isLetter(b) { letters += 1 }
                i += 1
            } else {
                let (scalar, width) = PhraseDetector.scalar(t, i)
                guard let scalar, scalar.value >= 0xA0 else { return false }
                i += width
            }
        }
        return letters * 2 >= t.count / 2
    }

    // MARK: Plain text

    /// Plain-text bytes as UTF-8; UTF-16 files (with a byte-order mark) are converted.
    public static func plainText(_ t: UnsafeBufferPointer<UInt8>) -> [UInt8]? {
        if t.count >= 2, (t[0] == 0xFF && t[1] == 0xFE) || (t[0] == 0xFE && t[1] == 0xFF) {
            let little = t[0] == 0xFF
            var units = [UInt16](repeating: 0, count: (t.count - 2) / 2)
            defer { wipe(&units) }
            for k in units.indices { let a = UInt16(t[2 + 2 * k]), b = UInt16(t[3 + 2 * k]); units[k] = little ? a | b << 8 : a << 8 | b }
            return Array(String(decoding: units, as: UTF16.self).utf8)
        }
        return nil
    }
    /// True when the start of the data looks like text rather than a binary format.
    public static func looksLikeText(_ t: UnsafeBufferPointer<UInt8>) -> Bool {
        let head = UnsafeBufferPointer(rebasing: t[0..<min(t.count, 4096)])
        if head.count >= 2, (head[0] == 0xFF && head[1] == 0xFE) || (head[0] == 0xFE && head[1] == 0xFF) { return true }
        return !head.contains(0) && head.filter { $0 < 0x09 || ($0 > 0x0D && $0 < 0x20) }.count * 50 < max(1, head.count)
    }
}
