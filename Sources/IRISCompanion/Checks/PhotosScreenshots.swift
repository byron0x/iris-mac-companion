import Foundation
import AppKit
import Photos
import CoreGraphics
import IRISCore

/// The optional second step: screenshots in the Photos library, read on this Mac through PhotoKit.
/// Only pictures already on the Mac are read (originals or previews); nothing is downloaded from
/// iCloud. Off unless the `IRISPhotosScreenshotSearch` setting is on: its permission prompt and
/// the Photos entitlement are not proven on a release build yet.
public enum PhotosScreenshots {
    public static let settingKey = "IRISPhotosScreenshotSearch"
    public static var enabled: Bool { UserDefaults.standard.bool(forKey: settingKey) }
    /// Findings from Photos point at this scheme; the asset id follows it.
    public static let scheme = "iris-photos"

    public struct Outcome: Sendable {
        public var findings: [SecretFinding] = []
        public var checked = 0
        /// Screenshots kept only in iCloud or that could not be read.
        public var unreadable = 0
        /// Screenshots only the quick reading could read.
        public var notReadClosely = 0
        public var denied = false
    }

    /// Asks for Photos access (macOS shows its own prompt once).
    public static func requestAccess() async -> Bool {
        let status = PHPhotoLibrary.authorizationStatus(for: .readWrite)
        if status == .authorized || status == .limited { return true }
        guard status == .notDetermined else { return false }
        return await withCheckedContinuation { done in PHPhotoLibrary.requestAuthorization(for: .readWrite) { done.resume(returning: $0 == .authorized || $0 == .limited) } }
    }

    /// Reads up to `limit` screenshots, newest first. Call off the main thread.
    public static func search(reader: CompanionMediaReader, control: SecretSearchControl, limit: Int = 2_000, progress: (_ checked: Int, _ total: Int, _ found: Int) -> Void = { _, _, _ in }) -> Outcome {
        var outcome = Outcome()
        let status = PHPhotoLibrary.authorizationStatus(for: .readWrite)
        guard status == .authorized || status == .limited else { outcome.denied = true; return outcome }
        let options = PHFetchOptions()
        options.predicate = NSPredicate(format: "(mediaSubtypes & %d) != 0", PHAssetMediaSubtype.photoScreenshot.rawValue)
        options.sortDescriptors = [NSSortDescriptor(key: "creationDate", ascending: false)]
        options.fetchLimit = limit
        let assets = PHAsset.fetchAssets(with: .image, options: options)
        let request = PHImageRequestOptions()
        request.isNetworkAccessAllowed = false
        request.isSynchronous = true
        request.deliveryMode = .highQualityFormat
        request.resizeMode = .exact
        func picture(_ asset: PHAsset) -> CGImage? {
            var image: CGImage?
            var inCloud = false
            PHImageManager.default().requestImage(for: asset, targetSize: CGSize(width: 2_400, height: 2_400), contentMode: .aspectFit, options: request) { picture, info in
                inCloud = (info?[PHImageResultIsInCloudKey] as? Bool) == true
                image = picture?.cgImage(forProposedRect: nil, context: nil, hints: nil)
            }
            guard let image, !inCloud || image.width >= 600 else { return nil }
            return image
        }
        func matches(_ text: String?) -> [SecretMatch] { text.map { SecretFinder.summarize(SecretFinder.matches(in: $0, fileName: "Screenshot", recognized: true)) } ?? [] }
        func settle(_ asset: PHAsset, _ found: [SecretMatch]) {
            outcome.checked += 1
            if !found.isEmpty, let url = URL(string: scheme + "://asset/" + (asset.localIdentifier.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")) {
                files += 1
                for match in found {
                    outcome.findings.append(SecretFinding(url: url, kind: match.kind, confidence: match.confidence, hint: match.hint, inPicture: true, modified: asset.creationDate, size: 0))
                }
            }
            progress(outcome.checked, assets.count, files)
        }
        // As with files: a quick reading of every screenshot first, then an exact one of those it did not settle.
        var files = 0, open: [(Int, [SecretMatch])] = []
        progress(0, assets.count, 0)
        for index in 0..<assets.count {
            if control.isCancelled { return outcome }
            autoreleasepool {
                let asset = assets.object(at: index)
                guard let image = picture(asset) else { outcome.unreadable += 1; settle(asset, []); return }
                let quick = matches(CompanionMediaReader.quickText(image))
                if quick.contains(where: { $0.confidence == .certain }) { settle(asset, quick) } else { open.append((index, quick)) }
            }
        }
        for (index, quick) in open {
            if control.isCancelled { return outcome }
            autoreleasepool {
                let asset = assets.object(at: index)
                guard let image = picture(asset) else { outcome.unreadable += 1; settle(asset, quick); return }
                if let text = CompanionMediaReader.recognize(image, control: control, gate: reader.recognition) { settle(asset, matches(text)); return }
                guard !control.isCancelled else { return }
                outcome.notReadClosely += 1
                settle(asset, SecretFinder.summarize(quick + matches(CompanionMediaReader.quickText(image, enlarged: true))))
            }
        }
        return outcome
    }
}
