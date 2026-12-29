import Foundation
import Security
import IRISCore

/// Finds wallet apps in Applications, Downloads and Desktop and checks who signed them and
/// whether the app, its resources included, is still exactly what was signed. Read-only:
/// nothing is opened, launched or changed.
public enum WalletAppCheck {
    /// Where wallet apps are looked for, with how deep to look inside each folder.
    public static func locations(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> [(URL, Int)] {
        [(URL(fileURLWithPath: "/Applications"), 2), (home.appendingPathComponent("Applications"), 2), (home.appendingPathComponent("Downloads"), 3), (home.appendingPathComponent("Desktop"), 3)]
    }

    public static func run(locations: [(URL, Int)] = locations(), cancelled: () -> Bool = { false }) -> [WalletAppResult] {
        var results: [WalletAppResult] = []
        var seen = Set<String>()
        for (folder, depth) in locations {
            for app in apps(in: folder, depth: depth) where !cancelled() {
                guard seen.insert(app.path).inserted, let result = check(app) else { continue }
                results.append(result)
            }
        }
        let order: [WalletAppVerdict: Int] = [.altered: 0, .wrongSigner: 1, .unconfirmed: 2, .genuine: 3]
        return results.sorted { (order[$0.verdict] ?? 9, $0.name) < (order[$1.verdict] ?? 9, $1.name) }
    }

    /// App bundles in a folder, not looking inside apps.
    static func apps(in folder: URL, depth: Int) -> [URL] {
        guard let walker = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsPackageDescendants, .skipsHiddenFiles], errorHandler: { _, _ in true }) else { return [] }
        var found: [URL] = []
        for case let url as URL in walker {
            if walker.level > depth { walker.skipDescendants(); continue }
            guard url.pathExtension.lowercased() == "app" else { continue }
            if (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true { continue }
            found.append(url)
            if found.count >= 2_000 { break }
        }
        return found
    }

    /// The result for one app, or nil when it does not look like a wallet app IRIS knows.
    public static func check(_ app: URL) -> WalletAppResult? {
        let info = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist")) as? [String: Any] ?? [:]
        let bundleID = info["CFBundleIdentifier"] as? String
        let names = [app.deletingPathExtension().lastPathComponent, info["CFBundleDisplayName"] as? String, info["CFBundleName"] as? String].compactMap { $0 }
        guard let match = names.lazy.compactMap({ WalletApps.match(name: $0, bundleID: bundleID) }).first else { return nil }
        let signature = signature(of: app, teams: match.maker.teams, appStoreIDs: match.maker.appStoreBundleIDs)
        let verdict = WalletApps.verdict(match, signature: signature, bundleID: bundleID)
        return WalletAppResult(name: names[0], maker: match.maker.maker, path: app.path, version: info["CFBundleShortVersionString"] as? String, verdict: verdict, signedBy: WalletApps.signerDescription(signature))
    }

    /// Failures that mean the app was changed after signing, as opposed to "could not check".
    /// errSecCSUnsealedAppRoot is handled on its own (extra files in the app's top folder).
    static let brokenStatuses: Set<OSStatus> = [errSecCSSignatureFailed, errSecCSBadResource, errSecCSResourcesInvalid, errSecCSResourcesNotFound, errSecCSResourcesNotSealed,
                                                errSecCSUnsealedFrameworkRoot, errSecCSBadMainExecutable, errSecCSBadNestedCode, errSecCSSignatureInvalid,
                                                errSecCSInfoPlistFailed, errSecCSBadObjectFormat, errSecCSResourceDirectoryFailed, errSecCSResourceNotSupported]

    /// Reads an app's signature. `teams` and `appStoreIDs` are the maker's confirmed values; each is
    /// checked with a code requirement, which is what proves Apple issued the certificate.
    public static func signature(of app: URL, teams: [String] = [], appStoreIDs: [String] = []) -> WalletApps.Signature {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code else { return .init(state: .unknown) }
        // Every architecture, nested code and every sealed resource (stealers swap app.asar in Electron wallets).
        let full = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode)
        var status = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: full.rawValue | kSecCSStrictValidate), nil)
        if status == errSecCSUnsigned { return .init(state: .unsigned) }
        // Extra files in the app's top folder (older macOS also counts a custom Finder icon,
        // "Icon\r") are not tampering, but the seal no longer vouches for the whole app. Check the
        // rest without that rule: an Apple-signed app becomes "not confirmed" below, a fake stays a fake.
        let unsealedRoot = status == errSecCSUnsealedAppRoot
        if unsealedRoot { status = SecStaticCodeCheckValidity(code, full, nil) }
        let intact = status == errSecSuccess
        guard intact || brokenStatuses.contains(status) else { return .init(state: .unknown) }
        var raw: CFDictionary?
        _ = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &raw)
        let values = raw as? [String: Any] ?? [:]
        let certificates = values[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
        let flags = (values[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        if flags & 0x0002 != 0 || certificates.isEmpty { return .init(state: intact ? .adHoc : .broken) }
        // Who signed it is decided by requirements only. For a broken app these check the
        // signature itself, which still shows whose certificate made it.
        let anchored = satisfies(code, "anchor apple generic")
        guard anchored else { return .init(state: intact ? .untrusted : .broken) }
        if unsealedRoot { return .init(state: .unknown) }
        let verifiedTeam = teams.first { team in WalletApps.developerIDRequirement(team: team).map { satisfies(code, $0) } ?? false }
        let appStore = WalletApps.appStoreRequirement().map { satisfies(code, $0) } ?? false
        let verifiedAppStoreID = appStore ? appStoreIDs.first { id in WalletApps.appStoreRequirement(bundleID: id).map { satisfies(code, $0) } ?? false } : nil
        return .init(state: intact ? .valid : .broken, teamID: values[kSecCodeInfoTeamIdentifier as String] as? String,
                     authority: certificates.first.flatMap { SecCertificateCopySubjectSummary($0) as String? },
                     anchored: true, appStore: appStore, verifiedTeam: verifiedTeam, verifiedAppStoreID: verifiedAppStoreID)
    }

    static func satisfies(_ code: SecStaticCode, _ text: String) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else { return false }
        // Checks the signature and the requirement only, not the files: the full check ran before,
        // and for a broken app this still tells whose certificate signed it.
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSBasicValidateOnly), requirement) == errSecSuccess
    }
}
