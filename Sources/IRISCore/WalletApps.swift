import Foundation

/// "Is this wallet app real?": the makers IRIS knows, how an installed app is matched to one,
/// and the verdict. A false accusation is as bad as a miss, so a signer only counts as wrong
/// when IRIS holds the maker's confirmed signer and the app is clearly that maker's app.
public struct WalletMaker: Sendable {
    public let maker: String
    /// App names the maker ships, as shown in Finder.
    public let names: [String]
    public let bundleIDs: [String]
    /// Apple team identifiers confirmed from the maker's own download (see `source`). Empty: unconfirmed.
    public let teams: [String]
    /// Bundle identifiers of the maker's Mac App Store version, when confirmed.
    public let appStoreBundleIDs: [String]
    /// Words that appear in the maker's legal names. A different signer whose name contains one is
    /// treated as unconfirmed, not wrong: makers change signing companies (older releases).
    public let signerWords: [String]
    /// The name or bundle identifier is a common word that other apps use too.
    public let genericName: Bool
    /// Builds from the source code are common and carry no maker signature.
    public let selfBuilt: Bool
    public let source: String
}

public enum WalletApps {
    /// Confirmed 29 Dec 2026. Every team below was read with codesign from the maker's current Mac
    /// download (arm64 or universal), which passed `codesign --verify --deep --strict` and Gatekeeper's
    /// notarization check. Ledger: from the copy installed on the build Mac.
    public static let makers: [WalletMaker] = [
        WalletMaker(maker: "Ledger", names: ["Ledger Wallet", "Ledger Live"], bundleIDs: ["com.ledger.live"], teams: ["X6LFS5BQKN"], appStoreBundleIDs: [], signerWords: ["ledger"], genericName: false, selfBuilt: false,
                    source: "Ledger Wallet 2.143.0, Developer ID Application: Ledger SAS (X6LFS5BQKN)"),
        WalletMaker(maker: "Trezor", names: ["Trezor Suite"], bundleIDs: ["io.trezor.TrezorSuite"], teams: ["C3P22XVH2C"], appStoreBundleIDs: [], signerWords: ["trezor", "satoshilabs"], genericName: false, selfBuilt: false,
                    source: "Trezor Suite 26.12.1 from data.trezor.io, linked from trezor.io/trezor-suite; Developer ID Application: Trezor Company s.r.o. (C3P22XVH2C)"),
        WalletMaker(maker: "Exodus", names: ["Exodus"], bundleIDs: ["com.electron.exodus"], teams: ["VK5Q293EVL"], appStoreBundleIDs: [], signerWords: ["exodus"], genericName: false, selfBuilt: false,
                    source: "Exodus 26.12.14 from downloads.exodus.com, linked from exodus.com/download; Exodus support article “How can I verify that my Exodus download is authentic” names the same signer (VK5Q293EVL)"),
        WalletMaker(maker: "Electrum", names: ["Electrum"], bundleIDs: ["Electrum"], teams: ["L6P37P7P56"], appStoreBundleIDs: [], signerWords: ["electrum"], genericName: false, selfBuilt: true,
                    source: "Electrum 4.9.0 from download.electrum.org, linked from electrum.org; spesmilo/electrum contrib/osx/README.md sets APPLE_TEAM_ID L6P37P7P56"),
        WalletMaker(maker: "Bitcoin Core", names: ["Bitcoin Core", "Bitcoin-Qt"], bundleIDs: ["org.bitcoinfoundation.Bitcoin-Qt"], teams: ["YZC7WH3MRU"], appStoreBundleIDs: [], signerWords: ["bitcoin"], genericName: false, selfBuilt: true,
                    source: "Bitcoin Core 32.1 from bitcoincore.org/en/download; Developer ID Application: Bitcoin Core Code Signing Association (YZC7WH3MRU)"),
        WalletMaker(maker: "Sparrow", names: ["Sparrow"], bundleIDs: ["com.sparrowwallet.sparrow"], teams: ["UPLVMSK9D7"], appStoreBundleIDs: [], signerWords: ["craig raw", "sparrow"], genericName: true, selfBuilt: true,
                    source: "Sparrow 2.5.7 from the GitHub release linked from sparrowwallet.com/download; Developer ID Application: Craig Raw (UPLVMSK9D7)"),
        WalletMaker(maker: "Wasabi", names: ["Wasabi Wallet"], bundleIDs: ["zksnacks.wasabiwallet"], teams: ["L233B2JQ68"], appStoreBundleIDs: [], signerWords: ["zksnacks", "wasabi"], genericName: false, selfBuilt: true,
                    source: "Wasabi 2.8.5 from the GitHub release linked from wasabiwallet.io; Developer ID Application: zkSNACKs Ltd. (L233B2JQ68)"),
        WalletMaker(maker: "Atomic Wallet", names: ["Atomic Wallet"], bundleIDs: ["io.atomicwallet"], teams: ["LHKPAAU85B"], appStoreBundleIDs: [], signerWords: ["atomic"], genericName: false, selfBuilt: false,
                    source: "Atomic Wallet 2.106.13 from releases.atomicwallet.io, linked from atomicwallet.io/downloads; Developer ID Application: ATOMIC PROTOCOL SYSTEMS OÜ (LHKPAAU85B)"),
        WalletMaker(maker: "Feather", names: ["Feather", "Feather Wallet"], bundleIDs: ["org.monero-project.feather"], teams: ["48W3886PAT"], appStoreBundleIDs: [], signerWords: ["smart code", "feather"], genericName: true, selfBuilt: true,
                    source: "Feather 2.9.1 from featherwallet.org/download; Developer ID Application: SMART CODE SP Z O O (48W3886PAT). Releases before 2.8.0 were not Developer ID signed"),
        // Known wallet apps whose signer IRIS has not confirmed yet. Said calmly as "unconfirmed".
        WalletMaker(maker: "BitBox", names: ["BitBoxApp", "BitBox", "BitBox Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["bitbox", "shift crypto"], genericName: false, selfBuilt: true, source: "Not confirmed: the maker's download page did not answer automated requests"),
        WalletMaker(maker: "Blockstream", names: ["Blockstream", "Blockstream Green", "Blockstream App"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["blockstream"], genericName: false, selfBuilt: true, source: "Not confirmed"),
        WalletMaker(maker: "Guarda", names: ["Guarda", "Guarda Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["guarda"], genericName: false, selfBuilt: false, source: "Not confirmed"),
        WalletMaker(maker: "OneKey", names: ["OneKey", "OneKey Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: ["so.onekey.wallet"], signerWords: ["onekey"], genericName: false, selfBuilt: false,
                    source: "Not confirmed for the direct download. Mac App Store version: so.onekey.wallet (Apple's listing, linked from data.onekey.so/config.json)"),
        WalletMaker(maker: "Coinomi", names: ["Coinomi", "Coinomi Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["coinomi"], genericName: false, selfBuilt: false, source: "Not confirmed"),
        WalletMaker(maker: "Monero", names: ["monero-wallet-gui", "Monero GUI", "Monero Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["monero"], genericName: false, selfBuilt: true, source: "Not confirmed"),
        WalletMaker(maker: "Daedalus", names: ["Daedalus", "Daedalus Mainnet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["iohk", "input output"], genericName: true, selfBuilt: true, source: "Not confirmed"),
        WalletMaker(maker: "Rabby", names: ["Rabby", "Rabby Wallet", "Rabby Desktop"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["rabby", "debank"], genericName: false, selfBuilt: false, source: "Not confirmed"),
        WalletMaker(maker: "Frame", names: ["Frame"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["frame"], genericName: true, selfBuilt: true, source: "Not confirmed"),
        WalletMaker(maker: "Specter", names: ["Specter", "Specter Desktop"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["specter", "cryptoadvance"], genericName: true, selfBuilt: true, source: "Not confirmed"),
        WalletMaker(maker: "MetaMask", names: ["MetaMask"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["metamask", "consensys"], genericName: false, selfBuilt: false, source: "Not confirmed: MetaMask is a browser extension and a phone app"),
        WalletMaker(maker: "Phantom", names: ["Phantom", "Phantom Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["phantom"], genericName: true, selfBuilt: false, source: "Not confirmed: Phantom is a browser extension and a phone app"),
        WalletMaker(maker: "Trust Wallet", names: ["Trust Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["trust wallet", "six days"], genericName: false, selfBuilt: false, source: "Not confirmed: Trust Wallet is a browser extension and a phone app"),
        WalletMaker(maker: "Keplr", names: ["Keplr", "Keplr Wallet"], bundleIDs: [], teams: [], appStoreBundleIDs: [], signerWords: ["keplr", "chainapsis"], genericName: false, selfBuilt: false, source: "Not confirmed")
    ]

    /// What the signature check of an app found. Built by the reader in IRISCompanion/Checks.
    public struct Signature: Sendable, Equatable {
        public enum State: Sendable, Equatable { case valid, unsigned, adHoc, broken, unknown }
        public var state: State
        public var teamID: String?
        /// The leaf certificate's common name, for example "Developer ID Application: Ledger SAS (X6LFS5BQKN)".
        public var authority: String?
        public var appStore: Bool
        public init(state: State, teamID: String?, authority: String?, appStore: Bool) { self.state = state; self.teamID = teamID; self.authority = authority; self.appStore = appStore }
    }

    public struct Match: Sendable { public let maker: WalletMaker; public let strong: Bool }

    // MARK: Matching

    /// Letters that look like Latin ones, folded to them, so "Lеdger" (Cyrillic е) still matches.
    static let confusables: [Character: Character] = [
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d", "ӏ": "l", "ɡ": "g", "һ": "h", "ո": "n", "ս": "u", "ν": "v", "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
        "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x", "Ѕ": "s", "І": "i", "Ј": "j", "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x",
        "0": "o", "1": "l", "ł": "l", "ø": "o"
    ]
    /// Lowercase letters only, look-alikes folded, accents removed. "Ledger Live 2" and "ledger-live" both give "ledgerlive".
    public static func fold(_ name: String) -> String {
        let trimmed = name.replacingOccurrences(of: "\\s+\\d+(\\.\\d+)*$", with: "", options: .regularExpression)
        let mapped = String(trimmed.map { confusables[$0] ?? $0 }).folding(options: [.diacriticInsensitive, .caseInsensitive, .widthInsensitive], locale: Locale(identifier: "en_US_POSIX"))
        return mapped.filter { $0.isASCII && $0.isLetter }.lowercased()
    }
    /// The maker an app looks like, if any. Strong: a distinctive name or bundle id, or a generic
    /// name together with the maker's bundle id. Weak: only a common name.
    public static func match(name: String, bundleID: String?) -> Match? {
        let folded = fold(name)
        guard !folded.isEmpty else { return nil }
        let id = bundleID?.lowercased()
        for maker in makers {
            let nameHit = maker.names.contains { fold($0) == folded }
            let idHit = id.map { id in maker.bundleIDs.contains { $0.lowercased() == id } || maker.appStoreBundleIDs.contains { $0.lowercased() == id } } ?? false
            guard nameHit || idHit else { continue }
            let distinctiveID = idHit && !(maker.genericName && id?.hasPrefix("com.electron.") == true) && id != "electrum"
            return Match(maker: maker, strong: (nameHit && !maker.genericName) || distinctiveID || (nameHit && idHit))
        }
        return nil
    }

    // MARK: Verdict

    public static func verdict(_ match: Match, signature: Signature, bundleID: String?) -> WalletAppVerdict {
        let maker = match.maker
        switch signature.state {
        case .broken:
            return match.strong ? .altered : .unconfirmed
        case .unknown:
            return .unconfirmed
        case .unsigned, .adHoc:
            return match.strong && !maker.selfBuilt && !maker.teams.isEmpty ? .wrongSigner : .unconfirmed
        case .valid:
            if signature.appStore {
                if let id = bundleID?.lowercased(), maker.appStoreBundleIDs.contains(where: { $0.lowercased() == id }) { return .genuine }
                if let team = signature.teamID, maker.teams.contains(team) { return .genuine }
                return .unconfirmed
            }
            guard !maker.teams.isEmpty else { return .unconfirmed }
            if let team = signature.teamID, maker.teams.contains(team) { return .genuine }
            let signer = (signature.authority ?? "").lowercased()
            if maker.signerWords.contains(where: { signer.contains($0) }) { return .unconfirmed }
            return match.strong ? .wrongSigner : .unconfirmed
        }
    }

    /// Who signed it, in plain words, from the signature.
    public static func signerDescription(_ signature: Signature) -> String {
        switch signature.state {
        case .unsigned: return "Not signed"
        case .adHoc: return "Not signed by a developer"
        case .broken: return "Signature no longer matches the app"
        case .unknown: return "Signature could not be checked"
        case .valid:
            if signature.appStore { return "Mac App Store" + (signature.teamID.map { " (\($0))" } ?? "") }
            guard let authority = signature.authority else { return signature.teamID ?? "Unknown signer" }
            return String(authority.replacingOccurrences(of: "Developer ID Application: ", with: "").prefix(120))
        }
    }

    // MARK: Report findings

    /// Report findings for the two verdicts that need action. Genuine and unconfirmed apps only appear in the list.
    public static func finding(for result: WalletAppResult, home: String = NSHomeDirectory()) -> Finding? {
        let maker = String(result.maker.prefix(60)), name = String(result.name.prefix(120))
        switch result.verdict {
        case .wrongSigner:
            return Finding(path: result.path, title: name, category: "Wallet app", level: .threat,
                           explanation: "This app is named like \(maker)’s wallet, but \(maker) did not sign it. Fake wallet apps steal recovery phrases. Don’t open it or type your words into it. Get the app from \(maker)’s own website.",
                           evidence: ["Signed by: " + (result.signedBy ?? "Unknown"), "Checked against \(maker)’s confirmed signature"], action: .reveal, home: home)
        case .altered:
            return Finding(path: result.path, title: name, category: "Wallet app", level: .threat,
                           explanation: "This copy of \(maker)’s app was changed after \(maker) signed it. Stealers change wallet apps this way. Don’t open it. Delete it and install a fresh copy from \(maker)’s own website.",
                           evidence: ["Signature: " + (result.signedBy ?? "No longer matches the app")], action: .reveal, home: home)
        case .genuine, .unconfirmed:
            return nil
        }
    }
    /// The list as it goes into the shared report: home folder shortened to "~".
    public static func redacted(_ results: [WalletAppResult], home: String = NSHomeDirectory()) -> [WalletAppResult] {
        results.map { r in
            let path = r.path.hasPrefix(home + "/") ? "~" + r.path.dropFirst(home.count) : r.path
            return WalletAppResult(name: String(r.name.prefix(120)), maker: r.maker, path: path, version: r.version.map { String($0.prefix(40)) }, verdict: r.verdict, signedBy: r.signedBy.map { String($0.prefix(120)) })
        }
    }
}
