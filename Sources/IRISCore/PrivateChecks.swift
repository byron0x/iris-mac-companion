import Foundation
public enum SecretKind: String, Codable, Sendable, CaseIterable { case recoveryPhrase, privateKey, walletBackup }
public enum SecretConfidence: String, Codable, Sendable { case certain, likely }
/// Never carries the secret. `hint` is safe to show, for example "12 words".
public struct SecretFinding: Identifiable, Sendable, Equatable {
    public let id: UUID; public let url: URL; public let kind: SecretKind; public let confidence: SecretConfidence
    public let hint: String; public let inPicture: Bool; public let modified: Date?; public let size: Int
    public init(url: URL, kind: SecretKind, confidence: SecretConfidence, hint: String, inPicture: Bool, modified: Date?, size: Int) {
        id = UUID(); self.url = url; self.kind = kind; self.confidence = confidence; self.hint = hint; self.inPicture = inPicture; self.modified = modified; self.size = size }
}
public struct SecretScanProgress: Sendable, Equatable { public var checked = 0; public var total = 0; public var pictures = 0; public var current = ""; public var found = 0; public init() {} }
public struct SecretScanResult: Sendable, Equatable { public var findings: [SecretFinding] = []; public var filesChecked = 0; public var picturesChecked = 0; public var picturesNotReadClosely = 0; public var skipped = 0; public var unreadableFolders: [String] = []; public var cancelled = false; public init() {} }
public enum WalletAppVerdict: String, Codable, Sendable { case genuine, wrongSigner, altered, unconfirmed }
public struct WalletAppResult: Identifiable, Codable, Sendable, Equatable {
    public var id: String { path }; public let name: String; public let maker: String; public let path: String; public let version: String?; public let verdict: WalletAppVerdict; public let signedBy: String?
    public init(name: String, maker: String, path: String, version: String?, verdict: WalletAppVerdict, signedBy: String?) { self.name = name; self.maker = maker; self.path = path; self.version = version; self.verdict = verdict; self.signedBy = signedBy }
}
