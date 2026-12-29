import Foundation
import CryptoKit

/// Deletes a file that holds a recovery phrase or a private key: straight away, not to the Trash.
/// Only a regular file this user owns, with one name, exactly as it was when it was checked.
/// Wallet backup files are never deleted here (Show in Finder only).
public enum SecretRemoval {
    public enum Failure: Error, Equatable, LocalizedError {
        case notAllowed, changed, notOwned, notRegular, otherNames, failed
        public var errorDescription: String? {
            switch self {
            case .notAllowed: return "IRIS does not delete wallet backup files. Show it in Finder to move it yourself."
            case .changed: return "This file changed since IRIS checked it. Search again before deleting it."
            case .notOwned: return "This file belongs to another user of this Mac. IRIS has not changed it."
            case .notRegular: return "This is not an ordinary file. IRIS has not changed it."
            case .otherNames: return "This file has other names on this Mac, so deleting one would not remove it. IRIS has not changed it."
            case .failed: return "IRIS could not delete this file. It has not been changed."
            }
        }
    }

    /// Whether Delete may be offered for a finding at all.
    public static func offered(for kind: SecretKind) -> Bool { kind != .walletBackup }
    /// Delete is offered for a phrase or key in a file, never for a wallet backup or a picture in Photos.
    public static func offered(for finding: SecretFinding) -> Bool { offered(for: finding.kind) && finding.url.isFileURL }

    /// Checks the file without changing it.
    public static func verify(_ fingerprint: SecretFileFingerprint, kind: SecretKind) -> Failure? {
        guard offered(for: kind) else { return .notAllowed }
        do {
            let (parent, fd) = try open(fingerprint)
            close(fd); close(parent)
            return nil
        } catch let failure as Failure { return failure } catch { return .failed }
    }

    /// Deletes the file after checking it again. Throws `Failure` and leaves the file alone on any doubt.
    public static func delete(_ fingerprint: SecretFileFingerprint, kind: SecretKind) throws {
        guard offered(for: kind) else { throw Failure.notAllowed }
        let (parent, fd) = try open(fingerprint)
        defer { close(fd); close(parent) }
        let name = (fingerprint.path as NSString).lastPathComponent
        // Rename first, then make sure the renamed entry is still the checked file, then remove it.
        let temporary = ".iris-delete-" + UUID().uuidString
        guard renameatx_np(parent, name, parent, temporary, UInt32(RENAME_EXCL)) == 0 else { throw Failure.failed }
        var moved = stat()
        guard fstatat(parent, temporary, &moved, AT_SYMLINK_NOFOLLOW) == 0, UInt64(bitPattern: Int64(moved.st_dev)) == fingerprint.device, UInt64(moved.st_ino) == fingerprint.inode else {
            _ = renameatx_np(parent, temporary, parent, name, UInt32(RENAME_EXCL)); throw Failure.changed
        }
        guard unlinkat(parent, temporary, 0) == 0 else { _ = renameatx_np(parent, temporary, parent, name, UInt32(RENAME_EXCL)); throw Failure.failed }
    }

    /// Opens the parent folder (no symbolic links anywhere in the path) and the file, and checks both.
    static func open(_ fingerprint: SecretFileFingerprint) throws -> (Int32, Int32) {
        let path = fingerprint.path
        guard path.hasPrefix("/"), !path.contains("\u{0}"), !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }) else { throw Failure.notRegular }
        let url = URL(fileURLWithPath: path)
        guard let parent = try? QuarantineStore.openDirectory(url.deletingLastPathComponent().path) else { throw Failure.failed }
        let fd = openat(parent, url.lastPathComponent, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { close(parent); throw errno == ENOENT ? Failure.changed : Failure.notRegular }
        do {
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw Failure.notRegular }
            guard info.st_uid == getuid() else { throw Failure.notOwned }
            guard info.st_nlink == 1 else { throw Failure.otherNames }
            guard info.st_flags & UInt32(UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND) == 0 else { throw Failure.notRegular }
            let modified = TimeInterval(info.st_mtimespec.tv_sec) + TimeInterval(info.st_mtimespec.tv_nsec) / 1e9
            guard UInt64(bitPattern: Int64(info.st_dev)) == fingerprint.device, UInt64(info.st_ino) == fingerprint.inode, Int(info.st_size) == fingerprint.size, abs(modified - fingerprint.modified) < 0.000_01 else { throw Failure.changed }
            guard try digest(fd) == fingerprint.contentSHA256 else { throw Failure.changed }
            return (parent, fd)
        } catch { close(fd); close(parent); throw error }
    }

    static func digest(_ fd: Int32) throws -> String {
        var hash = SHA256()
        var buffer = [UInt8](repeating: 0, count: 65_536)
        defer { wipe(&buffer) }
        guard lseek(fd, 0, SEEK_SET) >= 0 else { throw Failure.failed }
        while true {
            let n = read(fd, &buffer, buffer.count)
            if n < 0 { if errno == EINTR { continue }; throw Failure.failed }
            if n == 0 { break }
            buffer.withUnsafeBufferPointer { hash.update(bufferPointer: UnsafeRawBufferPointer(rebasing: UnsafeRawBufferPointer($0)[0..<n])) }
        }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
