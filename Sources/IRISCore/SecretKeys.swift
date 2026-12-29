import Foundation
import CryptoKit

/// Recognises private keys and wallet backup files. Every candidate is proven by its own math
/// (base58 checksum, key range, the Solana public half) before it counts, so hashes, transaction
/// ids and random strings stay quiet. Decoded bytes are wiped; nothing is logged or kept.
enum KeyDetector {
    static let base58Alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".utf8)
    static let base58Values: [Int8] = {
        var table = [Int8](repeating: -1, count: 256)
        for (index, byte) in base58Alphabet.enumerated() { table[Int(byte)] = Int8(index) }
        return table
    }()
    /// secp256k1 group order, big-endian.
    static let secp256k1Order: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
                                          0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41]
    /// Mainnet WIF versions: Bitcoin, Litecoin, Dogecoin, Dash. Test networks hold nothing of value.
    static let wifNetworks: [UInt8: String] = [0x80: "Bitcoin private key", 0xB0: "Litecoin private key", 0x9E: "Dogecoin private key", 0xCC: "Dash private key"]
    /// xprv, yprv, zprv, Yprv, Zprv.
    static let extendedVersions: Set<UInt32> = [0x0488ADE4, 0x049D7878, 0x04B2430C, 0x0295B005, 0x02AA7A99]
    /// SHA-256 of the 20 published development keys of the Hardhat, Anvil and Foundry default
    /// phrase (m/44'/60'/0'/0/0 to /19). Anyone can use them, so they are not reported.
    static let publicDevelopmentKeys: Set<String> = [
        "59891c96881dfbcf7d2ddc270b7813e666694fbbffe8ddd2736bf91c1b0e85d4", "bca4c2c0761d850f0c403a699280f70f86ab6659a611ada431019203cd66098f",
        "193ae84c4c9567c25105535802f463f3f8dc420b0ce9a5b57c7931c764e623d6", "e25a680eff8baac7b15129a830ecc40211017919d5d32fce8c6b409af753e50f",
        "6718ba8966161cc843e01e8d19f018859e1bcba7f0e8f2c108578b497ac408b7", "ac29b3735d1b57180dea890d6321cd27e593723cbe9e227eed8a3fa35945122c",
        "93e372c67f7238faf2dfdc029246b299e88d71937680cbb895fedeb2a262ed19", "59ad99d565557cc0968550ed2f5ea5ff5fd1d279324a25d324a531053c9c16a3",
        "2d1831e800ec18fe3e29da2e4357db936efce5b9792d76683d465582f0910db0", "25061aad2bb0917814989eb38f95608a744ecb8173fdce329486e8b83086e5f0",
        "ea72a3e7d4937af3e138d48889290ace71d6fa2c9846509efee3ff2483fbc8da", "e77b7f2257fe244cec79340345d2044069e5544129acce4947388e67a6b26200",
        "3d10abbc9c3e287bd2c89cd83cf1849b9368352fe9318823bb25cafd0aa23fbd", "6503803831c946cdadd00c0116828972f5dcdffa5f2417ea136f75eba8a58859",
        "74f97a55058da1bab0311ae9d2530606fd1aed2612b552886a4163a290633b63", "b8acf5d5eb4e7fd0b086cc02be9efbb57ced88c3528e151565341e685753cbee",
        "a9c85ef9ebbbe0685ca5c740e814b69797a557e0bdabd24e7363b2c72fa3f929", "c188a572f30c631c29864a510a25759a260e95a52df2f83b89c64436411a5de2",
        "ac70e04ef12b755b829661e0f57bd3349f0f006536b739f154212be4c1a7191f", "fd375fcf38ac71dd90e0ff16ae924cd13bd9dd120a8b6135b3e63b87b8ff532f"
    ]
    /// Labels that, right before a 64-character hex string, say it is a private key (letters only, so
    /// "PRIVATE_KEY=" and "private key:" both match). "Secret key" is left out: apps use 64-hex secrets too.
    static let hexKeyLabels = ["privatekey", "privkey", "walletkey", "privatekeyhex"]

    static func isBase58(_ b: UInt8) -> Bool { base58Values[Int(b)] >= 0 }
    static func isHex(_ b: UInt8) -> Bool { (b >= 0x30 && b <= 0x39) || ((b | 0x20) >= 0x61 && (b | 0x20) <= 0x66) }
    static func isWordByte(_ b: UInt8) -> Bool { PhraseDetector.isLetter(b) || PhraseDetector.isDigit(b) }

    static func detect(_ t: UnsafeBufferPointer<UInt8>, fileName: String) -> [SecretMatch] {
        var hints = Set<String>()
        let keyFile = isKeyFileName(fileName)
        var i = 0
        while i < t.count {
            let b = t[i]
            if b == 0x5B, let end = solanaArray(t, i) { hints.insert("Solana private key"); i = end; continue }
            guard isWordByte(b) else { i += 1; continue }
            // One token: a run of letters and digits. Keys are whole tokens, never parts of longer ones.
            var j = i
            while j < t.count, isWordByte(t[j]) { j += 1 }
            let length = j - i
            let prefixed = length == 66 && t[i] == 0x30 && t[i + 1] | 0x20 == 0x78
            let hexStart = prefixed ? i + 2 : i
            if length == 64 || prefixed, !t[hexStart..<j].contains(where: { !isHex($0) }) {
                if hexKey(t, hexStart, tokenStart: i, keyFile: keyFile) { hints.insert("Private key, 64 hex characters") }
            } else if [51, 52, 111, 86, 87, 88].contains(length), !t[i..<j].contains(where: { !isBase58($0) }) {
                if length <= 52, let hint = wif(t, i, length) { hints.insert(hint) }
                else if length == 111, extendedKey(t, i, length) { hints.insert("Extended private key") }
                else if length >= 86, solanaBase58(t, i, length) { hints.insert("Solana private key") }
            }
            i = j
        }
        return hints.sorted().map { SecretMatch(kind: .privateKey, confidence: .certain, hint: $0) }
    }

    // MARK: Base58

    /// Decodes base58 into `out`; false when the value does not fit.
    static func base58Decode(_ t: UnsafeBufferPointer<UInt8>, _ start: Int, _ length: Int, into out: inout [UInt8]) -> Bool {
        var zeros = 0
        while zeros < length, t[start + zeros] == 0x31 { zeros += 1 }
        var number = [UInt8](repeating: 0, count: length * 733 / 1000 + 1)
        defer { wipe(&number) }
        var used = 0
        for k in start..<(start + length) {
            var carry = Int(base58Values[Int(t[k])])
            var n = 0, index = number.count - 1
            while (carry != 0 || n < used) && index >= 0 {
                carry += 58 * Int(number[index]); number[index] = UInt8(carry & 0xff); carry >>= 8
                index -= 1; n += 1
            }
            guard carry == 0 else { return false }
            used = n
        }
        let first = number.firstIndex(where: { $0 != 0 }) ?? number.count
        out = [UInt8](repeating: 0, count: zeros) + number[first...]
        return true
    }
    /// Decodes base58check and hands the payload to `body`; the decoded bytes are wiped afterwards.
    static func base58Check<R>(_ t: UnsafeBufferPointer<UInt8>, _ start: Int, _ length: Int, _ body: ([UInt8]) -> R?) -> R? {
        var bytes = [UInt8]()
        defer { wipe(&bytes) }
        guard base58Decode(t, start, length, into: &bytes), bytes.count > 4 else { return nil }
        var payload = Array(bytes.dropLast(4))
        defer { wipe(&payload) }
        let check = Array(SHA256.hash(data: Data(SHA256.hash(data: payload))).prefix(4))
        guard check == Array(bytes.suffix(4)) else { return nil }
        return body(payload)
    }
    static func validScalar<C: Collection>(_ key: C) -> Bool where C.Element == UInt8 {
        guard key.count == 32, key.contains(where: { $0 != 0 }) else { return false }
        for (a, b) in zip(key, secp256k1Order) where a != b { return a < b }
        return false
    }
    static func wif(_ t: UnsafeBufferPointer<UInt8>, _ start: Int, _ length: Int) -> String? {
        base58Check(t, start, length) { payload in
            guard let network = wifNetworks[payload[0]] else { return nil }
            guard payload.count == 33 || (payload.count == 34 && payload[33] == 0x01) else { return nil }
            return validScalar(payload[1..<33]) ? network : nil
        }
    }
    static func extendedKey(_ t: UnsafeBufferPointer<UInt8>, _ start: Int, _ length: Int) -> Bool {
        base58Check(t, start, length) { payload -> Bool? in
            guard payload.count == 78 else { return nil }
            let version = payload[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            guard extendedVersions.contains(version), payload[45] == 0, validScalar(payload[46..<78]) else { return nil }
            return true
        } ?? false
    }

    // MARK: Solana

    static func solanaPair(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 64, let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: bytes[0..<32]) else { return false }
        return key.publicKey.rawRepresentation.elementsEqual(bytes[32..<64])
    }
    static func solanaBase58(_ t: UnsafeBufferPointer<UInt8>, _ start: Int, _ length: Int) -> Bool {
        var bytes = [UInt8]()
        defer { wipe(&bytes) }
        return base58Decode(t, start, length, into: &bytes) && solanaPair(bytes)
    }
    /// A JSON array of exactly 64 numbers from 0 to 255, as in a Solana CLI key file.
    static func solanaArray(_ t: UnsafeBufferPointer<UInt8>, _ start: Int) -> Int? {
        var bytes = [UInt8]()
        bytes.reserveCapacity(64)
        defer { wipe(&bytes) }
        var i = start + 1, value = -1, ended = false
        while i < t.count, i - start < 1_000 {
            let b = t[i]
            if PhraseDetector.isDigit(b) {
                guard !ended else { return nil }
                value = (value < 0 ? 0 : value) * 10 + Int(b - 0x30)
                guard value <= 255 else { return nil }
            } else if b == 0x20 || b == 0x0A || b == 0x0D || b == 0x09 {
                if value >= 0 { ended = true }
            } else if b == 0x2C || b == 0x5D {
                guard value >= 0, bytes.count < 64 else { return nil }
                bytes.append(UInt8(value)); value = -1; ended = false
                if b == 0x5D { return bytes.count == 64 && solanaPair(bytes) ? i + 1 : nil }
            } else {
                return nil
            }
            i += 1
        }
        return nil
    }

    // MARK: Hex keys

    static func isKeyFileName(_ name: String) -> Bool {
        let folded = name.lowercased().filter { $0.isLetter }
        let ext = (name as NSString).pathExtension.lowercased()
        return hexKeyLabels.contains(where: folded.contains) || ["key", "pk", "priv"].contains(ext)
    }
    /// 64 hex characters count only after a private-key label on the same line, or as the whole
    /// content of a key file. Plain hashes, transaction ids and commit ids never qualify.
    static func hexKey(_ t: UnsafeBufferPointer<UInt8>, _ start: Int, tokenStart: Int, keyFile: Bool) -> Bool {
        var letters = [UInt8]()
        defer { wipe(&letters) }
        var k = tokenStart - 1
        while k >= 0, tokenStart - k <= 48, t[k] != 0x0A, t[k] != 0x0D {
            if PhraseDetector.isLetter(t[k]) { letters.append(t[k] | 0x20) }
            k -= 1
        }
        letters.reverse()
        var labelled = hexKeyLabels.contains { label in letters.count >= label.utf8.count && letters.suffix(label.utf8.count).elementsEqual(label.utf8) }
        if !labelled && keyFile {
            func blank(_ b: UInt8) -> Bool { b == 0x20 || b == 0x0A || b == 0x0D || b == 0x09 || b == 0x22 || b == 0x27 }
            labelled = t[..<tokenStart].allSatisfy(blank) && t[(start + 64)...].allSatisfy(blank)
        }
        guard labelled else { return false }
        var key = [UInt8](repeating: 0, count: 32)
        defer { wipe(&key) }
        for n in 0..<32 { key[n] = hexValue(t[start + 2 * n]) << 4 | hexValue(t[start + 2 * n + 1]) }
        guard validScalar(key), !isLowEntropy(key) else { return false }
        return !publicDevelopmentKeys.contains(SHA256.hash(data: key).map { String(format: "%02x", $0) }.joined())
    }
    static func hexValue(_ b: UInt8) -> UInt8 { b <= 0x39 ? b - 0x30 : (b | 0x20) - 0x61 + 10 }
    /// Placeholders such as 0x000…001 or a repeated pattern.
    static func isLowEntropy(_ key: [UInt8]) -> Bool { Set(key).count < 8 }

    // MARK: Wallet backups

    /// Recognises wallet backup files by their structure. `head` is the start of the file.
    static func backup(_ t: UnsafeBufferPointer<UInt8>, fileName: String) -> SecretMatch? {
        let name = fileName.lowercased()
        if name.contains("wallet"), name.contains(".dat"), t.count >= 16 {
            let sqlite = Array("SQLite format 3".utf8)
            let berkeley = t.count >= 16 && ((t[12] == 0x62 && t[13] == 0x31 && t[14] == 0x05 && t[15] == 0x00) || (t[12] == 0x00 && t[13] == 0x05 && t[14] == 0x31 && t[15] == 0x62))
            if berkeley || t.starts(with: sqlite) { return SecretMatch(kind: .walletBackup, confidence: .certain, hint: "Bitcoin Core wallet file") }
        }
        guard t.count < 4_000_000 else { return nil }
        let start = t.firstIndex(where: { !($0 == 0x20 || $0 == 0x0A || $0 == 0x0D || $0 == 0x09 || $0 == 0xEF || $0 == 0xBB || $0 == 0xBF) }) ?? t.count
        if t[start...].starts(with: Array("QklFMQ".utf8)) { return SecretMatch(kind: .walletBackup, confidence: .certain, hint: "Electrum wallet file") }
        guard start < t.count, t[start] == 0x7B else { return nil }
        func has(_ key: String) -> Bool { contains(t, Array(("\"" + key + "\"").utf8)) }
        if (has("crypto") || has("Crypto")) && has("ciphertext") && has("kdf") && has("mac") { return SecretMatch(kind: .walletBackup, confidence: .certain, hint: "Ethereum keystore file") }
        if has("seed_version") && (has("wallet_type") || has("keystore")) { return SecretMatch(kind: .walletBackup, confidence: .certain, hint: "Electrum wallet file") }
        return nil
    }
    static func contains(_ t: UnsafeBufferPointer<UInt8>, _ needle: [UInt8]) -> Bool {
        guard let first = needle.first, t.count >= needle.count else { return false }
        var i = 0
        let last = t.count - needle.count
        while i <= last {
            if t[i] == first {
                var k = 1
                while k < needle.count, t[i + k] == needle[k] { k += 1 }
                if k == needle.count { return true }
            }
            i += 1
        }
        return false
    }
}
