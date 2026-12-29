import Foundation
import CryptoKit

/// The recovery-phrase finder: what to look at, how to read it and what counts.
///
/// Privacy rules, enforced here and tested in IRISCoreChecks:
/// - Results carry a kind, a confidence and a hint ("12 words"). Never the words or the key.
/// - Nothing is logged, printed, written to disk or sent anywhere. Results live in memory only.
/// - Byte buffers that held file contents are overwritten before they are released.
/// - Files that live only in iCloud are never downloaded to be read; they are counted as skipped.
public enum SecretFinder {
    /// Everything found in one piece of UTF-8 text. `recognized` is text read from a picture or a
    /// PDF, where a word may carry a one-letter recognition slip.
    public static func matches(in text: UnsafeBufferPointer<UInt8>, fileName: String, recognized: Bool = false) -> [SecretMatch] {
        PhraseDetector.detect(text, recognized: recognized) + KeyDetector.detect(text, fileName: fileName)
    }
    /// Same, for text that arrives as a String (picture and PDF text). The String itself cannot be wiped,
    /// so callers drop it as soon as this returns.
    public static func matches(in text: String, fileName: String, recognized: Bool = false) -> [SecretMatch] {
        var copy = Array(text.utf8)
        defer { wipe(&copy) }
        return copy.withUnsafeBufferPointer { matches(in: $0, fileName: fileName, recognized: recognized) }
    }
    /// A wallet backup recognised by its structure (keystore, Electrum file, Bitcoin Core wallet).
    public static func backup(in data: UnsafeBufferPointer<UInt8>, fileName: String) -> SecretMatch? { KeyDetector.backup(data, fileName: fileName) }

    /// One result per kind, with a hint that counts what was found.
    public static func summarize(_ matches: [SecretMatch]) -> [SecretMatch] {
        SecretKind.allCases.compactMap { kind in
            let group = matches.filter { $0.kind == kind }
            guard let first = group.first else { return nil }
            let confidence: SecretConfidence = group.contains { $0.confidence == .certain } ? .certain : .likely
            if group.count == 1 { return first }
            switch kind {
            case .recoveryPhrase: return SecretMatch(kind: kind, confidence: confidence, hint: "\(group.count) phrases")
            case .privateKey: return SecretMatch(kind: kind, confidence: confidence, hint: Set(group.map(\.hint)).count == 1 ? first.hint : "\(group.count) kinds of private key")
            case .walletBackup: return first
            }
        }
    }
}

// MARK: - File types

public enum SecretFileType: Sendable, Equatable {
    case text, markup, office, iWork, richText, pdf, picture, walletFile, unknownSmall

    static let textExtensions: Set<String> = ["txt", "text", "md", "markdown", "csv", "tsv", "json", "env", "log", "yaml", "yml", "toml", "ini", "conf", "cfg", "key", "pk", "priv", "bak", "backup", "asc", "sol", "js", "ts", "py", "sh", "wallet", "seed", "note", "notes", "tex", "srt", "vcf"]
    static let markupExtensions: Set<String> = ["html", "htm", "xhtml", "xml", "svg", "webarchive"]
    static let officeExtensions: Set<String> = ["docx", "docm", "xlsx", "xlsm", "pptx", "odt", "ods", "odp"]
    static let iWorkExtensions: Set<String> = ["pages", "numbers", "key"]
    static let richExtensions: Set<String> = ["rtf", "rtfd", "doc"]
    static let pictureExtensions: Set<String> = ["png", "jpg", "jpeg", "heic", "heif", "webp", "tif", "tiff", "gif", "bmp"]

    /// What the finder does with a file, or nil when it is not a type that can hold a phrase it can read.
    public static func classify(name: String, isPackage: Bool) -> SecretFileType? {
        let lower = name.lowercased()
        let ext = (lower as NSString).pathExtension
        if lower.contains("wallet") && (ext == "dat" || lower.contains(".dat.")) { return .walletFile }
        if lower == ".ds_store" || lower == ".localized" || lower.hasPrefix("icon\r") || lower.hasPrefix("._") { return nil }
        if isPackage { return ext == "rtfd" ? .richText : iWorkExtensions.contains(ext) ? .iWork : nil }
        if lower.hasPrefix(".env") || lower.hasSuffix(".env") { return .text }
        // ".key" is also Keynote; a Keynote file is a zip, which the reader tells apart.
        if ext == "key" { return .iWork }
        if textExtensions.contains(ext) { return .text }
        if markupExtensions.contains(ext) { return ext == "webarchive" ? nil : .markup }
        if officeExtensions.contains(ext) { return .office }
        if iWorkExtensions.contains(ext) { return .iWork }
        if richExtensions.contains(ext) { return .richText }
        if ext == "pdf" { return .pdf }
        if pictureExtensions.contains(ext) { return .picture }
        if ext.isEmpty || ext.count > 12 || ext.contains(" ") { return .unknownSmall }
        return nil
    }
    /// Largest file of each type that is read. Bigger files are counted as skipped.
    public var sizeLimit: Int {
        switch self {
        case .text, .markup: return 16_000_000
        case .office, .iWork, .richText: return 100_000_000
        case .pdf: return 100_000_000
        case .picture: return 40_000_000
        case .walletFile: return Int.max
        case .unknownSmall: return 1_000_000
        }
    }
}

// MARK: - Search plumbing

/// Stops a running search within a second: the flag is checked per file and per page, and
/// registered handlers cancel work in flight (text recognition requests).
public final class SecretSearchControl: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var handlers: [UUID: () -> Void] = [:]
    public init() {}
    public var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }
    public func cancel() {
        lock.lock(); cancelled = true; let pending = Array(handlers.values); handlers.removeAll(); lock.unlock()
        pending.forEach { $0() }
    }
    /// Runs `handler` on cancel. Returns nil, without running it, when already cancelled.
    public func onCancel(_ handler: @escaping () -> Void) -> UUID? {
        lock.lock(); defer { lock.unlock() }
        guard !cancelled else { return nil }
        let id = UUID(); handlers[id] = handler; return id
    }
    public func remove(_ id: UUID?) { guard let id else { return }; lock.lock(); handlers[id] = nil; lock.unlock() }
}

/// Reads text the core cannot read itself: pictures and scanned pages (Vision), PDF text (PDFKit),
/// RTF and Word 97 files (AppKit). Implementations must never use the network.
public protocol SecretMediaReader: Sendable {
    /// A quick first reading of a picture: less exact, but ready at once. Nil when it failed.
    func quickPictureText(_ data: Data) -> String?
    /// Text recognised in a picture, or nil when the picture could not be read.
    func pictureText(_ data: Data, control: SecretSearchControl) -> String?
    /// Text of a PDF, with scanned pages recognised. `unreadPages` counts pages left out.
    func pdfText(_ data: Data, control: SecretSearchControl) -> (text: String, unreadPages: Int)?
    /// Text of an RTF, RTFD (its TXT.rtf) or .doc file.
    func richText(_ data: Data, type: String) -> String?
}
public extension SecretMediaReader {
    func quickPictureText(_ data: Data) -> String? { nil }
}

/// What a finding's file looked like when it was checked, so Delete can refuse a file that changed.
public struct SecretFileFingerprint: Sendable, Equatable {
    public let path: String
    public let device: UInt64
    public let inode: UInt64
    public let size: Int
    public let modified: TimeInterval
    public let contentSHA256: String
    public init(path: String, device: UInt64, inode: UInt64, size: Int, modified: TimeInterval, contentSHA256: String) {
        self.path = path; self.device = device; self.inode = inode; self.size = size; self.modified = modified; self.contentSHA256 = contentSHA256
    }
}

/// "Ignore" is remembered as a keyed hash of the path and the content, so the list on disk says
/// nothing about either, and a changed file shows up again.
public enum SecretIgnore {
    public static func tag(key: SymmetricKey, path: String, contentSHA256: String) -> String {
        HMAC<SHA256>.authenticationCode(for: Data((path + "\u{0}" + contentSHA256).utf8), using: key).map { String(format: "%02x", $0) }.joined()
    }
}

public struct SecretSearchOutcome: Sendable {
    public var result = SecretScanResult()
    public var fingerprints: [UUID: SecretFileFingerprint] = [:]
    /// Files skipped because they live only in iCloud (part of `result.skipped`).
    public var notDownloaded = 0
    /// Folders not entered because they hold tools or code, not documents (part of `result.skipped`).
    public var toolFolders = 0
    public init() {}
}

public struct SecretSearchLimits: Sendable {
    public var maxDepth = 16
    public var maxListed = 400_000
    public var maxDocuments = 100_000
    public var maxPictures = 3_000
    public var pictureWorkers = 2
    public init() {}
}

// MARK: - The search

public final class SecretSearch: @unchecked Sendable {
    /// Folders that hold tools, code or caches rather than a person's documents.
    public static let toolFolderNames: Set<String> = ["node_modules", ".git", ".svn", ".hg", "Pods", "DerivedData", ".build", ".venv", "venv", "__pycache__", ".gradle", ".tox", ".mypy_cache", ".pytest_cache", ".next", ".nuxt", ".cache", ".npm", ".yarn", "bower_components", ".terraform", ".Spotlight-V100", ".fseventsd", ".Trashes", ".DocumentRevisions-V100", ".TemporaryItems", ".cargo", ".rustup", "site-packages"]
    /// Names that suggest someone saved a phrase or a screenshot of one; checked first.
    static let urgentWords = ["seed", "phrase", "mnemonic", "recovery", "wallet", "backup", "secret", "private", "key", "words", "metamask", "ledger", "trezor", "phantom", "exodus", "crypto"]
    static let screenshotWords = ["screenshot", "screen shot", "cleanshot", "bildschirmfoto", "capture", "captura", "schermata"]

    let roots: [URL]
    let reader: SecretMediaReader?
    let control: SecretSearchControl
    let limits: SecretSearchLimits
    let ignoreKey: SymmetricKey?
    let ignored: Set<String>
    let progress: @Sendable (SecretScanProgress) -> Void

    private let lock = NSLock()
    private var outcome = SecretSearchOutcome()
    private var state = SecretScanProgress()
    private var lastProgress = Date.distantPast
    private var seen = Set<FileID>()
    /// What the quick reading saw in pictures that still need the exact one. Kinds and hints, never words.
    private var firstReading: [String: [SecretMatch]] = [:]

    struct FileID: Hashable { let device: UInt64; let inode: UInt64 }
    struct Candidate { let url: URL; let type: SecretFileType; let modified: Date?; let rank: Int }

    public init(roots: [URL], reader: SecretMediaReader?, control: SecretSearchControl, limits: SecretSearchLimits = SecretSearchLimits(), ignoreKey: SymmetricKey? = nil, ignored: Set<String> = [], progress: @escaping @Sendable (SecretScanProgress) -> Void = { _ in }) {
        self.roots = roots; self.reader = reader; self.control = control; self.limits = limits; self.ignoreKey = ignoreKey; self.ignored = ignored; self.progress = progress
    }

    /// Runs the whole search on the calling thread (pictures on up to two more). Call it off the main thread.
    public func run() -> SecretSearchOutcome {
        Self.withoutDownloads {
            var documents: [Candidate] = [], pictures: [Candidate] = []
            for root in roots where !control.isCancelled { list(root, documents: &documents, pictures: &pictures) }
            if documents.count > limits.maxDocuments { add(skipped: documents.count - limits.maxDocuments); documents.removeLast(documents.count - limits.maxDocuments) }
            pictures.sort { ($0.rank, -($0.modified?.timeIntervalSince1970 ?? 0)) < ($1.rank, -($1.modified?.timeIntervalSince1970 ?? 0)) }
            if pictures.count > limits.maxPictures { add(skipped: pictures.count - limits.maxPictures); pictures.removeLast(pictures.count - limits.maxPictures) }
            // PDFs last: a scanned page may have to wait for text recognition, and nothing else should.
            documents.sort { ($0.type == .pdf ? 1 : 0, $0.rank) < ($1.type == .pdf ? 1 : 0, $1.rank) }
            update { $0.total = documents.count + pictures.count }

            let group = DispatchGroup()
            let slots = DispatchSemaphore(value: max(1, limits.pictureWorkers))
            let queue = DispatchQueue(label: "io.undercoveriris.secret-pictures", qos: .utility, attributes: .concurrent)
            if reader != nil {
                // Every picture is read quickly first, so what is plain to see is found at once. The rest is
                // then read exactly, which waits for macOS the first time.
                let open = OpenPictures()
                @Sendable func each(_ list: [Candidate], _ body: @escaping @Sendable (Candidate) -> Void) {
                    let step = DispatchGroup()
                    for picture in list {
                        slots.wait()
                        if control.isCancelled { slots.signal(); break }
                        queue.async(group: step) {
                            defer { slots.signal() }
                            autoreleasepool { Self.withoutDownloads { body(picture) } }
                        }
                    }
                    step.wait()
                }
                let all = pictures
                queue.async(group: group) { [self] in
                    each(all) { [self] picture in if !check(picture, quickly: true) { open.add(picture) } }
                    flush()
                    each(open.sorted()) { [self] picture in check(picture) }
                }
            } else if !pictures.isEmpty { add(skipped: pictures.count) }
            for document in documents {
                if control.isCancelled { break }
                autoreleasepool { _ = check(document) }
            }
            flush()
            group.wait()
            lock.lock(); defer { lock.unlock() }
            outcome.result.cancelled = control.isCancelled
            outcome.result.findings.sort { ($0.kind == .walletBackup ? 1 : 0, $0.confidence == .certain ? 0 : 1, $0.url.path) < ($1.kind == .walletBackup ? 1 : 0, $1.confidence == .certain ? 0 : 1, $1.url.path) }
            state.current = ""
            progress(state)
            return outcome
        }
    }

    /// Checks single files (for example new files seen by monitoring). Folders are ignored.
    public func check(files: [URL]) -> SecretSearchOutcome {
        Self.withoutDownloads {
            for url in files where !control.isCancelled {
                guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .isPackageKey, .contentModificationDateKey]),
                      values.isSymbolicLink != true, values.isRegularFile == true, let type = SecretFileType.classify(name: url.lastPathComponent, isPackage: false) else { continue }
                if type == .picture && reader == nil { continue }
                check(Candidate(url: url, type: type, modified: values.contentModificationDate, rank: 0))
            }
            lock.lock(); defer { lock.unlock() }
            outcome.result.cancelled = control.isCancelled
            return outcome
        }
    }

    // MARK: Listing

    func list(_ root: URL, documents: inout [Candidate], pictures: inout [Candidate]) {
        let keys: [URLResourceKey] = [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey, .isPackageKey, .contentModificationDateKey, .nameKey, .fileSizeKey]
        var rootIsDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: root.path, isDirectory: &rootIsDirectory), rootIsDirectory.boolValue else { return }
        guard (try? FileManager.default.contentsOfDirectory(atPath: root.path)) != nil else {
            lock.lock(); outcome.result.unreadableFolders.append(Self.displayName(root)); lock.unlock(); return
        }
        var errors = 0
        guard let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: keys, options: [.skipsPackageDescendants], errorHandler: { _, _ in errors += 1; return true }) else {
            lock.lock(); outcome.result.unreadableFolders.append(Self.displayName(root)); lock.unlock(); return
        }
        var listed = 0
        for case let url as URL in walker {
            if control.isCancelled { return }
            listed += 1
            if listed > limits.maxListed { add(skipped: 1); return }
            guard let values = try? url.resourceValues(forKeys: Set(keys)) else { add(skipped: 1); continue }
            if values.isSymbolicLink == true { continue }
            let name = values.name ?? url.lastPathComponent
            if values.isDirectory == true && values.isPackage != true {
                if Self.toolFolderNames.contains(name) || name.hasSuffix(".photoslibrary") {
                    walker.skipDescendants()
                    if !name.hasSuffix(".photoslibrary") { lock.lock(); outcome.toolFolders += 1; outcome.result.skipped += 1; lock.unlock() }
                } else if walker.level >= limits.maxDepth {
                    walker.skipDescendants(); add(skipped: 1)
                }
                continue
            }
            guard values.isRegularFile == true || values.isPackage == true, let type = SecretFileType.classify(name: name, isPackage: values.isPackage == true) else { continue }
            if type == .unknownSmall && (values.fileSize ?? 0) > type.sizeLimit { continue }
            guard let id = Self.fileID(url.path) else { add(skipped: 1); continue }
            lock.lock(); let fresh = seen.insert(id).inserted; lock.unlock()
            guard fresh else { continue }
            let lower = name.lowercased()
            let urgent = Self.urgentWords.contains(where: lower.contains)
            if type == .picture {
                let screenshot = Self.screenshotWords.contains(where: lower.contains)
                pictures.append(Candidate(url: url, type: type, modified: values.contentModificationDate, rank: urgent ? 0 : screenshot ? 1 : 2))
            } else {
                documents.append(Candidate(url: url, type: type, modified: values.contentModificationDate, rank: urgent ? 0 : 1))
            }
        }
        if errors > 0 { add(skipped: errors) }
    }

    /// "iCloud Drive" for iCloud folders, otherwise the folder's own name.
    public static func displayName(_ folder: URL) -> String {
        folder.path.contains("/Library/Mobile Documents/") ? "iCloud Drive" : FileManager.default.displayName(atPath: folder.path)
    }

    static func fileID(_ path: String) -> FileID? {
        var info = stat()
        guard lstat(path, &info) == 0 else { return nil }
        return FileID(device: UInt64(bitPattern: Int64(info.st_dev)), inode: UInt64(info.st_ino))
    }

    // MARK: Checking one file

    /// Returns false when a quick reading settled nothing and the picture still needs the exact one.
    @discardableResult func check(_ candidate: Candidate, quickly: Bool = false) -> Bool {
        guard !control.isCancelled else { return true }
        let url = candidate.url, name = url.lastPathComponent
        update { $0.current = url.deletingLastPathComponent().lastPathComponent }
        var file = SecretFile.Read()
        defer { file.wipe() }
        let status = url.hasDirectoryPath
            ? SecretFile.readPackage(url, type: candidate.type, into: &file)
            : SecretFile.read(url, limit: candidate.type.sizeLimit, headOnly: candidate.type == .walletFile, into: &file)
        switch status {
        case .ok: break
        case .notDownloaded: lock.lock(); outcome.notDownloaded += 1; outcome.result.skipped += 1; lock.unlock(); finish(candidate, read: false); return true
        case .tooLarge, .unreadable: add(skipped: 1); finish(candidate, read: false); return true
        }
        var matches: [SecretMatch] = []
        var partial = false
        switch candidate.type {
        case .richText, .pdf, .picture:
            guard let reader else { add(skipped: 1); finish(candidate, read: false); return true }
            if candidate.type == .picture {
                func quick() -> [SecretMatch] { reader.quickPictureText(file.bytes).map { SecretFinder.matches(in: $0, fileName: name, recognized: true) } ?? [] }
                if quickly {
                    matches = quick()
                    guard matches.contains(where: { $0.confidence == .certain }) else {
                        lock.lock(); firstReading[url.path] = matches; lock.unlock()
                        return false
                    }
                } else if let text = reader.pictureText(file.bytes, control: control) {
                    matches = SecretFinder.matches(in: text, fileName: name, recognized: true)
                } else {
                    // The exact reading failed: what the quick one saw still counts, and the picture counts as not fully read.
                    lock.lock(); let seen = firstReading[url.path]; lock.unlock()
                    matches = seen ?? quick()
                    partial = true
                }
            } else if candidate.type == .pdf {
                if let result = reader.pdfText(file.bytes, control: control) {
                    matches += SecretFinder.matches(in: result.text, fileName: name, recognized: true)
                    partial = result.unreadPages > 0
                } else { partial = true }
            } else if let text = reader.richText(file.bytes, type: (name as NSString).pathExtension.lowercased()) {
                matches += SecretFinder.matches(in: text, fileName: name)
            } else { partial = true }
        default:
            file.bytes.withUnsafeBytes { raw in
                let bytes = raw.bindMemory(to: UInt8.self)
                (matches, partial) = Self.inspect(bytes, type: candidate.type, name: name)
            }
        }
        if partial && !control.isCancelled { add(skipped: 1) }
        let found = SecretFinder.summarize(matches)
        if !found.isEmpty, !control.isCancelled {
            let digest = SHA256.hash(data: file.bytes).map { String(format: "%02x", $0) }.joined()
            let path = url.path
            let hidden = ignoreKey.map { ignored.contains(SecretIgnore.tag(key: $0, path: path, contentSHA256: digest)) } ?? false
            if !hidden {
                let fingerprint = SecretFileFingerprint(path: path, device: file.device, inode: file.inode, size: file.size, modified: file.modified, contentSHA256: digest)
                lock.lock()
                for match in found {
                    let finding = SecretFinding(url: url, kind: match.kind, confidence: match.confidence, hint: match.hint, inPicture: candidate.type == .picture, modified: candidate.modified, size: file.size)
                    outcome.result.findings.append(finding); outcome.fingerprints[finding.id] = fingerprint
                }
                state.found += 1
                lock.unlock()
            }
        }
        finish(candidate, read: !partial)
        return true
    }

    /// Pictures the quick reading left open, kept in the order they were listed in.
    final class OpenPictures: @unchecked Sendable {
        private let lock = NSLock()
        private var list: [Candidate] = []
        func add(_ picture: Candidate) { lock.lock(); list.append(picture); lock.unlock() }
        func sorted() -> [Candidate] {
            lock.lock(); defer { lock.unlock() }
            return list.sorted { ($0.rank, -($0.modified?.timeIntervalSince1970 ?? 0)) < ($1.rank, -($1.modified?.timeIntervalSince1970 ?? 0)) }
        }
    }

    /// The formats the core reads itself. Returns the matches and whether part of the file could not be read.
    static func inspect(_ bytes: UnsafeBufferPointer<UInt8>, type: SecretFileType, name: String) -> ([SecretMatch], Bool) {
        var matches: [SecretMatch] = []
        func scan(_ text: inout [UInt8]) { matches += text.withUnsafeBufferPointer { SecretFinder.matches(in: $0, fileName: name) }; wipe(&text) }
        switch type {
        case .walletFile:
            if let match = SecretFinder.backup(in: bytes, fileName: name) { matches.append(match) }
        case .text, .unknownSmall:
            if let match = SecretFinder.backup(in: bytes, fileName: name) { matches.append(match) }
            if type == .unknownSmall && !SecretDocuments.looksLikeText(bytes) { break }
            if var converted = SecretDocuments.plainText(bytes) { scan(&converted) } else { matches += SecretFinder.matches(in: bytes, fileName: name) }
        case .markup:
            var text = SecretDocuments.markupText(bytes, html: !name.lowercased().hasSuffix(".xml")); scan(&text)
        case .office:
            guard var text = SecretDocuments.officeText(bytes) else { return (matches, true) }
            scan(&text)
        case .iWork:
            if var text = SecretDocuments.iWorkText(bytes) { scan(&text) }
            else if name.lowercased().hasSuffix(".key") {
                // Not a Keynote file: a key file in plain text.
                if SecretDocuments.looksLikeText(bytes) { matches += SecretFinder.matches(in: bytes, fileName: name) }
            } else { return (matches, true) }
        case .richText, .pdf, .picture:
            return (matches, true)
        }
        return (matches, false)
    }

    /// Progress counts every file handled; the result counts only files that were read in full.
    func finish(_ candidate: Candidate, read: Bool) {
        update { state in
            state.checked += 1
            if candidate.type == .picture { state.pictures += 1 }
        }
        guard read else { return }
        lock.lock()
        if candidate.type == .picture { outcome.result.picturesChecked += 1 } else { outcome.result.filesChecked += 1 }
        lock.unlock()
    }
    /// Sends the progress as it is now: `update` leaves out changes that follow each other closely.
    func flush() { lock.lock(); lastProgress = Date(); let snapshot = state; lock.unlock(); progress(snapshot) }
    func add(skipped count: Int) { lock.lock(); outcome.result.skipped += count; lock.unlock() }
    func update(_ change: (inout SecretScanProgress) -> Void) {
        lock.lock()
        change(&state)
        let now = Date()
        let send = now.timeIntervalSince(lastProgress) >= 0.2
        if send { lastProgress = now }
        let snapshot = state
        lock.unlock()
        if send { progress(snapshot) }
    }

    /// Runs `body` with this thread barred from downloading files that live only in iCloud.
    /// A read of such a file then fails instead of starting a download.
    public static func withoutDownloads<T>(_ body: () -> T) -> T {
        let previous = getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD)
        _ = setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD, IOPOL_MATERIALIZE_DATALESS_FILES_OFF)
        defer { if previous >= 0 { _ = setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD, previous) } }
        return body()
    }
}

// MARK: - Reading files safely

/// Reads a file into a buffer the caller wipes: no symlinks, regular files only, never a download.
public enum SecretFile {
    /// The `SF_DATALESS` flag: the file's contents are in iCloud, not on this Mac.
    static let datalessFlag: UInt32 = 0x40000000

    public enum Status: Sendable { case ok, notDownloaded, tooLarge, unreadable }
    public struct Read {
        public var bytes = Data()
        public var device: UInt64 = 0
        public var inode: UInt64 = 0
        public var size = 0
        public var modified: TimeInterval = 0
        public init() {}
        public mutating func wipe() { IRISCore.wipe(&bytes) }
    }

    public static func read(_ url: URL, limit: Int, headOnly: Bool = false, into out: inout Read) -> Status {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return errno == EDEADLK ? .notDownloaded : .unreadable }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return .unreadable }
        if info.st_flags & datalessFlag != 0 { return .notDownloaded }
        let size = Int(info.st_size)
        out.device = UInt64(bitPattern: Int64(info.st_dev)); out.inode = UInt64(info.st_ino); out.size = size
        out.modified = TimeInterval(info.st_mtimespec.tv_sec) + TimeInterval(info.st_mtimespec.tv_nsec) / 1e9
        guard headOnly || size <= limit else { return .tooLarge }
        let wanted = headOnly ? min(size, 64) : size
        // Keep file contents out of the system's file cache where possible.
        _ = fcntl(fd, F_NOCACHE, 1)
        out.bytes = Data(count: wanted)
        var done = 0
        while done < wanted {
            let n = out.bytes.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + done, wanted - done) }
            if n < 0 && errno == EINTR { continue }
            if n < 0 { let deadlock = errno == EDEADLK; out.wipe(); return deadlock ? .notDownloaded : .unreadable }
            if n == 0 { break }
            done += n
        }
        if done < wanted { out.bytes.removeSubrange(done..<wanted) }
        return .ok
    }

    /// Pages, Numbers and Keynote packages (folders) and RTFD packages: reads the part that holds the text.
    static func readPackage(_ url: URL, type: SecretFileType, into out: inout Read) -> Status {
        if type == .richText { return read(url.appendingPathComponent("TXT.rtf"), limit: type.sizeLimit, into: &out) }
        let index = url.appendingPathComponent("Index.zip")
        if FileManager.default.fileExists(atPath: index.path) { return read(index, limit: type.sizeLimit, into: &out) }
        return .unreadable
    }
}

/// The folders the recovery-phrase search looks in unless the person chooses others.
public enum SecretFolders {
    /// Desktop, Documents, Downloads, Pictures, iCloud Drive, and the iCloud folders of apps such as
    /// Pages, Numbers and TextEdit (each keeps its files in a Documents folder). Only files already
    /// on the Mac are read; the search never downloads.
    public static func defaults(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> [URL] {
        ["Desktop", "Documents", "Downloads", "Pictures"].map { home.appendingPathComponent($0) } + iCloudDrive(home.appendingPathComponent(iCloudDrivePath))
    }

    /// Where iCloud Drive keeps its files, from the home folder.
    public static let iCloudDrivePath = "Library/Mobile Documents/com~apple~CloudDocs"

    /// iCloud Drive and the folders its apps show in it: each app keeps its files in a Documents
    /// folder next to iCloud Drive's own.
    public static func iCloudDrive(_ drive: URL) -> [URL] {
        let mobile = drive.deletingLastPathComponent()
        let containers = (try? FileManager.default.contentsOfDirectory(at: mobile, includingPropertiesForKeys: nil)) ?? []
        return [drive] + containers.filter { $0.lastPathComponent != drive.lastPathComponent }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .map { $0.appendingPathComponent("Documents", isDirectory: true) }
            .filter { FileManager.default.fileExists(atPath: $0.path) }
    }
}
