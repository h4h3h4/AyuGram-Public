import Foundation
import CryptoKit
import Postbox
import SwiftSignalKit

/// The record is local to this installation. No peer IDs or message data in preference files.
public final class AyuPrivacy {
    private static let registryLock = NSLock()
    private static var instances: [Int64: AyuPrivacy] = [:]
    private static let bindings = NSMapTable<Postbox, NSNumber>(keyOptions: [.weakMemory, .objectPointerPersonality], valueOptions: .strongMemory)

    static func bind(_ postbox: Postbox, record: Int64) {
        registryLock.lock()
        defer { registryLock.unlock() }
        bindings.setObject(NSNumber(value: record), forKey: postbox)
    }

    static func record(for postbox: Postbox) -> Int64? {
        registryLock.lock()
        defer { registryLock.unlock() }
        return bindings.object(forKey: postbox)?.int64Value
    }

    public static func forRecord(_ record: Int64) -> AyuPrivacy {
        registryLock.lock()
        defer { registryLock.unlock() }
        if let value = instances[record] { return value }
        let value = AyuPrivacy(record)
        instances[record] = value
        return value
    }

    static func retire(_ record: Int64) {
        registryLock.lock()
        let old = instances.removeValue(forKey: record) ?? AyuPrivacy(record)
        registryLock.unlock()
        old.lock.lock()
        old.retired = true
        if let file = old.file { try? FileManager.default.removeItem(at: file) }
        old.lock.unlock()
    }

    private let file: URL?
    private let lock = NSLock()
    private var retired = false
    private var value: AyuMask
    private let updates: ValuePromise<AyuMask>
    public var changes: Signal<AyuMask, NoError> { return updates.get() }

    public var current: AyuMask {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    private init(_ record: Int64) {
        let hash = SHA256.hash(data: Data("AyuGram.preferences.v1.\(record)".utf8)).map { String(format: "%02x", $0) }.joined()
        let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?.appendingPathComponent("AyuPrivacy-" + hash)
        self.file = url
        let initial: AyuMask
        do {
            guard let url else { throw CocoaError(.fileReadUnknown) }
            initial = try AyuMask.decode(Data(contentsOf: url))
        } catch CocoaError.fileReadNoSuchFile {
            initial = []
        } catch {
            // Do not leak activity if a stored preference is unreadable.
            initial = .all
        }
        self.value = initial
        self.updates = ValuePromise(initial, ignoreRepeated: true)
    }

    /// Only called from the preferences controller on the main queue.
    public func set(_ flag: AyuMask, enabled: Bool) throws {
        lock.lock()
        let next = value.setting(flag, enabled: enabled)
        do {
            guard var file, !retired else { throw CocoaError(.fileWriteUnknown) }
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            var options = URLResourceValues()
            options.isExcludedFromBackup = true
            #if os(iOS)
            try next.encoded.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            #else
            try next.encoded.write(to: file, options: .atomic)
            #endif
            value = next
            try file.setResourceValues(options)
        } catch {
            let actual = value
            lock.unlock()
            updates.set(actual)
            throw error
        }
        lock.unlock()
        updates.set(next)
    }
}
