import Foundation
import AppKit
import CoreGraphics
import ImageIO
import PDFKit
import Vision
import IRISCore

/// Reads text from pictures, scanned PDF pages, PDF text and RTF or Word 97 files, on this Mac only.
/// Vision's text recognition runs on the device; nothing here opens a network connection.
/// Recognised text is returned to the finder and dropped; it is never logged or stored.
public struct CompanionMediaReader: SecretMediaReader {
    /// Longest side a picture is read at. Bigger pictures are scaled down first.
    public var maxPixels = 4_096
    /// Pictures larger than this are not decoded at all (protects against decompression bombs).
    public var maxMegapixels = 200
    public var maxPDFPages = 500
    public var maxScannedPages = 30
    /// Shared by the pictures of one search: once text recognition stops answering, the rest are skipped.
    let recognition = RecognitionGate()
    public init() {}

    public func pictureText(_ data: Data, control: SecretSearchControl) -> String? {
        guard let image = Self.decode(data, maxPixels: maxPixels, maxMegapixels: maxMegapixels) else { return nil }
        // Icons and tiny pictures cannot hold readable words.
        if image.width < 120 || image.height < 40 { return "" }
        return Self.recognize(image, control: control, gate: recognition)
    }

    public func quickPictureText(_ data: Data, enlarged: Bool) -> String? {
        guard let image = Self.decode(data, maxPixels: maxPixels, maxMegapixels: maxMegapixels) else { return nil }
        return image.width < 120 || image.height < 40 ? "" : Self.quickText(image, enlarged: enlarged)
    }

    public func pdfText(_ data: Data, control: SecretSearchControl) -> (text: String, unreadPages: Int)? {
        guard let document = PDFDocument(data: data) else { return nil }
        if document.isLocked && !document.unlock(withPassword: "") { return nil }
        let pages = document.pageCount
        var text = "", unread = max(0, pages - maxPDFPages), scanned = 0
        var graphics: CGPDFDocument?
        for index in 0..<min(pages, maxPDFPages) {
            if control.isCancelled { return nil }
            guard let page = document.page(at: index) else { unread += 1; continue }
            let pageText = page.string ?? ""
            if pageText.unicodeScalars.filter({ CharacterSet.letters.contains($0) }).count >= 24 {
                text += pageText + "\n"
                continue
            }
            // A page without text is probably a scan or a photo: recognise it, within a limit.
            guard scanned < maxScannedPages else { unread += 1; continue }
            scanned += 1
            if graphics == nil, let provider = CGDataProvider(data: data as CFData) { graphics = CGPDFDocument(provider) }
            guard let graphics, let render = Self.render(graphics, page: index + 1, longestSide: 2_400) else { unread += 1; continue }
            if let words = Self.recognize(render, control: control, gate: recognition) { text += words + "\n" }
            else { unread += 1; for enlarged in [false, true] { text += (Self.quickText(render, enlarged: enlarged) ?? "") + "\n\n" } }
        }
        return (text, unread)
    }

    public func richText(_ data: Data, type: String) -> String? {
        let kind: NSAttributedString.DocumentType = type == "doc" ? .docFormat : .rtf
        // Only these two importers are used: they never load remote content (the HTML importer could).
        return try? NSAttributedString(data: data, options: [.documentType: kind], documentAttributes: nil).string
    }

    // MARK: Pictures

    static func decode(_ data: Data, maxPixels: Int, maxMegapixels: Int) -> CGImage? {
        let options = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(data as CFData, options), CGImageSourceGetCount(source) > 0,
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, options) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int, let height = properties[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0, width * height <= maxMegapixels * 1_000_000 else { return nil }
        let thumbnail: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true, kCGImageSourceCreateThumbnailWithTransform: true,
                                          kCGImageSourceThumbnailMaxPixelSize: min(maxPixels, max(width, height)), kCGImageSourceShouldCacheImmediately: true, kCGImageSourceShouldCache: false]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, thumbnail as CFDictionary)
    }

    /// Recognises text and rebuilds its lines: observations on the same row are joined left to
    /// right, rows go top to bottom, so a grid of numbered words keeps its numbers next to its words.
    static func recognize(_ image: CGImage, control: SecretSearchControl, gate: RecognitionGate? = nil) -> String? {
        // Recognition can fail while macOS is still preparing its text model, or when memory is short.
        for pause in [0, 1, 4] as [TimeInterval] {
            if pause > 0 { Thread.sleep(forTimeInterval: pause) }
            if gate?.stalled == true || control.isCancelled { return nil }
            let request = VNRecognizeTextRequest()
            request.recognitionLevel = .accurate
            // The list words are common English words, so English language correction reads them better
            // ("female", not "temale"); a phrase still needs its checksum to count as certain.
            request.usesLanguageCorrection = true
            request.recognitionLanguages = ["en-US"]
            guard let observations = perform(request, on: image, control: control, gate: gate) else { continue }
            let lines = observations.compactMap { observation -> (CGRect, String)? in
                guard let best = observation.topCandidates(1).first else { return nil }
                return (observation.boundingBox, best.string)
            }
            gate?.succeeded()
            return Self.repairListWords(Self.layout(lines))
        }
        if !control.isCancelled { gate?.failed() }
        return nil
    }

    /// Vision's small, quick recogniser. It needs no preparation by macOS and reads clear screen text
    /// well, but misses faint, slanted or handwritten words that `recognize` can read.
    /// `enlarged` reads it at twice the size, which finds more small text but takes twice as long.
    static func quickText(_ image: CGImage, enlarged: Bool = false) -> String? {
        var image = image
        if enlarged {
            guard max(image.width, image.height) <= 5_000,
                  let context = CGContext(data: nil, width: image.width * 2, height: image.height * 2, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return nil }
            context.interpolationQuality = .high
            context.draw(image, in: CGRect(x: 0, y: 0, width: image.width * 2, height: image.height * 2))
            guard let bigger = context.makeImage() else { return nil }
            image = bigger
        }
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .fast
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        do { try VNImageRequestHandler(cgImage: image, options: [:]).perform([request]) } catch { return nil }
        return repairListWords(layout((request.results ?? []).compactMap { observation in
            observation.topCandidates(1).first.map { (observation.boundingBox, $0.string) }
        }))
    }

    /// True while the first exact recognition of this run has been going for a few seconds: macOS is
    /// preparing its text model, which happens once after an install or update.
    public static var isPreparing: Bool { preparation.waiting }
    static let preparation = Preparation()
    final class Preparation: @unchecked Sendable {
        private let lock = NSLock()
        private var running: [UUID: Date] = [:]
        private var ready = false
        var waiting: Bool { lock.lock(); defer { lock.unlock() }; return !ready && running.values.contains { Date().timeIntervalSince($0) > 3 } }
        func start() -> UUID { let id = UUID(); lock.lock(); running[id] = Date(); lock.unlock(); return id }
        func stop(_ id: UUID, worked: Bool) { lock.lock(); running[id] = nil; if worked { ready = true }; lock.unlock() }
    }

    /// Runs one request. The first recognition after an install or update can wait minutes while
    /// macOS prepares its text model, and that wait cannot be cancelled. The search stops waiting on
    /// Cancel, or after `RecognitionGate.limit`; the recognition finishes on its own and is dropped.
    static func perform(_ request: VNRecognizeTextRequest, on image: CGImage, control: SecretSearchControl, gate: RecognitionGate?) -> [VNRecognizedTextObservation]? {
        let handler = VNImageRequestHandler(cgImage: image, options: [:])
        let token = control.onCancel { request.cancel() }
        defer { control.remove(token) }
        guard token != nil else { return nil }
        let done = DispatchSemaphore(value: 0)
        let outcome = RecognitionOutcome()
        DispatchQueue.global(qos: .userInitiated).async {
            do { try handler.perform([request]); outcome.succeeded = true } catch { lastFailure.set(String(describing: error)) }
            done.signal()
        }
        let started = Date(), waiting = preparation.start()
        defer { preparation.stop(waiting, worked: outcome.succeeded) }
        while done.wait(timeout: .now() + 0.1) == .timedOut {
            if control.isCancelled { return nil }
            if Date().timeIntervalSince(started) > RecognitionGate.limit { gate?.stalled = true; return nil }
        }
        guard outcome.succeeded, !control.isCancelled else { return nil }
        return request.results ?? []
    }

    /// Vision's last error, for the checks' messages. It describes the failure, never the picture.
    public static var lastRecognitionFailure: String? { lastFailure.get() }
    static let lastFailure = LockedText()
    final class LockedText: @unchecked Sendable {
        private let lock = NSLock()
        private var value: String?
        func get() -> String? { lock.lock(); defer { lock.unlock() }; return value }
        func set(_ text: String) { lock.lock(); value = String(text.prefix(300)); lock.unlock() }
    }

    static let listWords = Set(SecretWordLists.bip39English + SecretWordLists.slip39)

    /// Text recognition without language correction confuses look-alike letters: a small "l" and a
    /// capital "I" ("sIush"), or a plain letter and an accented or hooked one ("ƒemale"). A word that
    /// is a list word only once "I", "|" or "1" between letters become "l" and other Latin letters
    /// become plain ones is read that way. A phrase still needs its checksum to count as certain.
    public static func repairListWords(_ text: String) -> String {
        var out = "", token = ""
        func flush() {
            defer { token = "" }
            let suspect = token.contains { $0 == "I" || $0 == "|" || $0 == "1" || !$0.isASCII }
            guard suspect, token.contains(where: \.isLowercase), !listWords.contains(token.lowercased()) else { out += token; return }
            let plain = token.applyingTransform(StringTransform("Latin-ASCII"), reverse: false) ?? token
            let repaired = String(plain.map { $0 == "I" || $0 == "|" || $0 == "1" ? "l" : $0 })
            out += listWords.contains(repaired.lowercased()) ? repaired : token
        }
        for character in text {
            if character.isLetter || character == "|" || (character == "1" && token.last?.isLetter == true) { token.append(character) }
            else { flush(); out.append(character) }
        }
        flush()
        return out
    }

    /// Whether text recognition stopped answering, or kept failing, during this search.
    final class RecognitionGate: @unchecked Sendable {
        /// Far above the minutes macOS may take to prepare its text model the first time.
        static let limit: TimeInterval = 600
        private let lock = NSLock()
        private var value = false, failures = 0
        /// Three pictures in a row that could not be read exactly: stop trying for the rest of this search.
        func failed() { lock.lock(); failures += 1; if failures >= 3 { value = true }; lock.unlock() }
        func succeeded() { lock.lock(); failures = 0; lock.unlock() }
        var stalled: Bool {
            get { lock.lock(); defer { lock.unlock() }; return value }
            set { lock.lock(); value = newValue; lock.unlock() }
        }
    }

    /// Written once by the recognition thread before it signals, read after the wait.
    final class RecognitionOutcome: @unchecked Sendable { var succeeded = false }

    /// Groups recognised pieces into rows by their vertical centre.
    static func layout(_ pieces: [(CGRect, String)]) -> String {
        guard !pieces.isEmpty else { return "" }
        let heights = pieces.map { $0.0.height }.sorted()
        let tolerance = max(heights[heights.count / 2] * 0.6, 0.004)
        var rows: [(y: CGFloat, items: [(CGRect, String)])] = []
        for piece in pieces.sorted(by: { $0.0.midY > $1.0.midY }) {
            if let index = rows.firstIndex(where: { abs($0.y - piece.0.midY) <= tolerance }) { rows[index].items.append(piece) }
            else { rows.append((piece.0.midY, [piece])) }
        }
        return rows.sorted { $0.y > $1.y }.map { row in row.items.sorted { $0.0.minX < $1.0.minX }.map { $0.1 }.joined(separator: "  ") }.joined(separator: "\n")
    }

    // MARK: PDF pages

    static func render(_ document: CGPDFDocument, page number: Int, longestSide: CGFloat) -> CGImage? {
        guard let page = document.page(at: number) else { return nil }
        let box = page.getBoxRect(.mediaBox)
        guard box.width > 1, box.height > 1 else { return nil }
        let scale = min(longestSide / max(box.width, box.height), 4)
        let width = Int(box.width * scale), height = Int(box.height * scale)
        guard let context = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return nil }
        context.setFillColor(CGColor(gray: 1, alpha: 1)); context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        context.scaleBy(x: scale, y: scale); context.translateBy(x: -box.minX, y: -box.minY)
        context.drawPDFPage(page)
        return context.makeImage()
    }
}
