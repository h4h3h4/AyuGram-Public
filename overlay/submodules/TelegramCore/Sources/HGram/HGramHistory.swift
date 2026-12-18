import CryptoKit
import Foundation
import Security

public struct AyuMask: OptionSet, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public static let online = AyuMask(rawValue: 1)
    public static let reads = AyuMask(rawValue: 2)
    public static let typing = AyuMask(rawValue: 4)
    public static let voice = AyuMask(rawValue: 8)
    public static let stories = AyuMask(rawValue: 16)
    public static let all: AyuMask = [.online, .reads, .typing, .voice, .stories]

    func setting(_ flag: AyuMask, enabled: Bool) -> AyuMask {
        return enabled ? union(flag) : subtracting(flag)
    }

    var encoded: Data { return Data([1, rawValue, ~rawValue]) }
    static func decode(_ data: Data) throws -> AyuMask {
        let bytes = Array(data)
        guard bytes.count == 3, bytes[0] == 1, bytes[1] == ~bytes[2], bytes[1] <= all.rawValue else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return AyuMask(rawValue: bytes[1])
    }
}

/// One vault per local account record. Telegram peer IDs are never used as file names.
public enum HGramHistory {
    public enum Kind: String, Codable {
        case edit
        case deletion
        case incomingEdit
        case incomingDeletion
    }

    public struct Row: Codable, Equatable {
        public let kind: Kind
        public let timestamp: Date
        public let messageId: Int32
        public let text: String
    }

    public struct State: Codable, Equatable {
        public fileprivate(set) var edits = false
        public fileprivate(set) var deletions = false
        // Optional for compatibility with the first encrypted schema.
        public fileprivate(set) var incomingEdits: Bool?
        public fileprivate(set) var incomingDeletions: Bool?
        public fileprivate(set) var rows: [Row] = []

        func accepts(_ kind: Kind) -> Bool {
            switch kind {
            case .edit: return edits
            case .deletion: return deletions
            case .incomingEdit: return incomingEdits == true
            case .incomingDeletion: return incomingDeletions == true
            }
        }

        mutating func add(_ row: Row) {
            guard accepts(row.kind), !row.text.isEmpty, row.text.utf8.count <= 16_384 else { return }
            rows.append(row)
            if rows.count > 200 {
                rows.removeFirst(rows.count - 200)
            }
        }
    }

    public enum Action {
        case read
        case set(Kind, Bool)
        case erase
    }

    private static let store = HGramVault()
    private static let queue = DispatchQueue(label: "AyuGram.HGram.vault", qos: .utility)
    private static var retired = Set<Int64>()
    private static var missed = Set<Int64>()

    /// All changes and reads are serialized. A nil result means storage is unavailable.
    public static func perform(_ action: Action, record: Int64, completion: @escaping (State?, Bool) -> Void) {
        queue.async {
            let result: State?
            do {
                guard !retired.contains(record) else { throw HGramVault.Failure.unavailable }
                switch action {
                case .read:
                    result = try store.read(record)
                case let .set(kind, value):
                    result = try store.set(record, kind: kind, enabled: value)
                case .erase:
                    try store.erase(record)
                    missed.remove(record)
                    result = State()
                }
            } catch {
                result = nil
            }
            let lost = missed.contains(record)
            DispatchQueue.main.async {
                completion(result, lost)
            }
        }
    }

    static func record(_ kind: Kind, record: Int64, messageId: Int32, text: String) {
        let row = Row(kind: kind, timestamp: Date(), messageId: messageId, text: text)
        queue.async {
            guard !retired.contains(record) else { return }
            do {
                try store.append(record, row: row)
            } catch {
                missed.insert(record)
            }
        }
    }

    static func retire(_ record: Int64) {
        queue.async {
            retired.insert(record)
            do {
                try store.erase(record)
                missed.remove(record)
            } catch {
                missed.insert(record)
            }
        }
    }
}

protocol HGramKeys {
    func get(_ name: String) throws -> SymmetricKey?
    func insert(_ name: String, key: SymmetricKey) throws
    func delete(_ name: String) throws
}

struct HGramKeychain: HGramKeys {
    private func attributes(_ name: String) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "AyuGram.HGram.v1",
            kSecAttrAccount as String: name,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    func get(_ name: String) throws -> SymmetricKey? {
        var query = attributes(name)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes = item as? Data, bytes.count == 32 else {
            throw HGramVault.Failure.unavailable
        }
        return SymmetricKey(data: bytes)
    }

    func insert(_ name: String, key: SymmetricKey) throws {
        var query = attributes(name)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else {
            throw HGramVault.Failure.unavailable
        }
    }

    func delete(_ name: String) throws {
        let status = SecItemDelete(attributes(name) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw HGramVault.Failure.unavailable
        }
    }
}

/// No cleartext staging files, shared defaults, synchronization or export.
final class HGramVault {
    enum Failure: Error {
        case unavailable
    }

    private let folder: URL?
    private let keys: HGramKeys
    private let fm = FileManager.default

    init(folder: URL? = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?.appendingPathComponent("HGram-v1", isDirectory: true), keys: HGramKeys = HGramKeychain()) {
        self.folder = folder
        self.keys = keys
    }

    func namespace(_ record: Int64) -> String {
        let bytes = Data("AyuGram.history.v1.\(record)".utf8)
        return SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    private func url(_ name: String) throws -> URL {
        guard let folder else { throw Failure.unavailable }
        return folder.appendingPathComponent(name + ".bin")
    }

    func read(_ record: Int64) throws -> HGramHistory.State {
        let name = namespace(record)
        let file = try url(name)
        let data: Data
        do {
            data = try Data(contentsOf: file)
        } catch CocoaError.fileReadNoSuchFile {
            return HGramHistory.State()
        }
        guard let key = try keys.get(name) else { throw Failure.unavailable }
        let clear = try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key, authenticating: Data(name.utf8))
        return try JSONDecoder().decode(HGramHistory.State.self, from: clear)
    }

    private func save(_ state: HGramHistory.State, record: Int64, allowCreate: Bool) throws {
        let name = namespace(record)
        guard var folder = folder else { throw Failure.unavailable }
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        var options = URLResourceValues()
        options.isExcludedFromBackup = true
        try folder.setResourceValues(options)
        let key: SymmetricKey
        if let existing = try keys.get(name) {
            key = existing
        } else {
            guard allowCreate else { throw Failure.unavailable }
            key = SymmetricKey(size: .bits256)
            try keys.insert(name, key: key)
        }
        let json = try JSONEncoder().encode(state)
        let sealed = try AES.GCM.seal(json, using: key, authenticating: Data(name.utf8))
        guard let bytes = sealed.combined else { throw Failure.unavailable }
        #if os(iOS)
        try bytes.write(to: url(name), options: [.atomic, .completeFileProtection])
        #else
        try bytes.write(to: url(name), options: [.atomic])
        #endif
    }

    func set(_ record: Int64, kind: HGramHistory.Kind, enabled: Bool) throws -> HGramHistory.State {
        var state = try read(record)
        switch kind {
        case .edit: state.edits = enabled
        case .deletion: state.deletions = enabled
        case .incomingEdit: state.incomingEdits = enabled
        case .incomingDeletion: state.incomingDeletions = enabled
        }
        try save(state, record: record, allowCreate: true)
        return state
    }

    func append(_ record: Int64, row: HGramHistory.Row) throws {
        var state = try read(record)
        guard state.accepts(row.kind) else { return }
        let old = state
        state.add(row)
        if old != state {
            try save(state, record: record, allowCreate: false)
        }
    }

    func erase(_ record: Int64) throws {
        let name = namespace(record)
        var keyFailed = false
        do {
            try keys.delete(name)
        } catch {
            keyFailed = true
        }
        do {
            try fm.removeItem(at: url(name))
        } catch CocoaError.fileNoSuchFile {
            // Idempotent when this account has never opted in.
        }
        if keyFailed { throw Failure.unavailable }
    }
}
