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
    public init() {}

    public func pictureText(_ data: Data, control: SecretSearchControl) -> String? {
        guard let image = Self.decode(data, maxPixels: maxPixels, maxMegapixels: maxMegapixels) else { return nil }
        // Icons and tiny pictures cannot hold readable words.
        if image.width < 120 || image.height < 40 { return "" }
        return Self.recognize(image, control: control)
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
            guard let graphics, let render = Self.render(graphics, page: index + 1, longestSide: 2_400), let words = Self.recognize(render, control: control) else { unread += 1; continue }
            text += words + "\n"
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
    static func recognize(_ image: CGImage, control: SecretSearchControl) -> String? {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        // Language correction could turn a list word into another word; read what is there.
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        let handler = VNImageRequestHandler(cgImage: image, options: [:])
        let token = control.onCancel { request.cancel() }
        defer { control.remove(token) }
        guard token != nil else { return nil }
        // The first recognition after an install or update can wait minutes while macOS prepares
        // its text model, and that wait cannot be cancelled. The search stops waiting on Cancel;
        // the recognition finishes on its own and its text is dropped.
        let done = DispatchSemaphore(value: 0)
        let outcome = RecognitionOutcome()
        DispatchQueue.global(qos: .userInitiated).async {
            outcome.succeeded = (try? handler.perform([request])) != nil
            done.signal()
        }
        while done.wait(timeout: .now() + 0.1) == .timedOut { if control.isCancelled { return nil } }
        guard outcome.succeeded, !control.isCancelled else { return nil }
        let lines = (request.results ?? []).compactMap { observation -> (CGRect, String)? in
            guard let best = observation.topCandidates(1).first else { return nil }
            return (observation.boundingBox, best.string)
        }
        return Self.layout(lines)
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
