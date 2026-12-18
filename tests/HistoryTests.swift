import CryptoKit
import Foundation

private enum TestError: Error { case expectedFailure, keyUnavailable, checkFailed }

private final class FakeKeys: HGramKeys {
    var values: [String: SymmetricKey] = [:]
    var locked = false

    func get(_ name: String) throws -> SymmetricKey? {
        guard !locked else { throw TestError.keyUnavailable }
        return values[name]
    }

    func insert(_ name: String, key: SymmetricKey) throws {
        guard !locked, values[name] == nil else { throw TestError.keyUnavailable }
        values[name] = key
    }

    func delete(_ name: String) throws {
        guard !locked else { throw TestError.keyUnavailable }
        values.removeValue(forKey: name)
    }
}

private func check(_ input: Bool) throws {
    guard input else { throw TestError.checkFailed }
}

private func mustFail(_ operation: () throws -> Void) throws {
    do {
        try operation()
    } catch {
        return
    }
    throw TestError.expectedFailure
}

@main
struct HistoryTests {
    static func main() throws {
        let flags: [AyuMask] = [.online, .reads, .typing, .voice, .stories]
        for raw in UInt8(0)...UInt8(31) {
            let mask = AyuMask(rawValue: raw)
            try check(try AyuMask.decode(mask.encoded) == mask)
            try check(mask.setting(.all, enabled: true) == .all)
            try check(mask.setting(.all, enabled: false).isEmpty)
            for flag in flags {
                for enabled in [true, false] {
                    let updated = mask.setting(flag, enabled: enabled)
                    try check(updated.contains(flag) == enabled)
                    try check(mask.subtracting(flag) == updated.subtracting(flag))
                }
            }
        }
        for bad in [Data(), Data([1, 0, 0]), Data([1, 32, 223]), Data([2, 0, 255])] {
            try mustFail { _ = try AyuMask.decode(bad) }
        }
        let legacy = Data(#"{"edits":true,"deletions":true,"rows":[]}"#.utf8)
        let previous = try JSONDecoder().decode(HGramHistory.State.self, from: legacy)
        try check(previous.edits && previous.deletions && !previous.accepts(.incomingEdit) && !previous.accepts(.incomingDeletion))
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: temp) }
        let keys = FakeKeys()
        let vault = HGramVault(folder: temp, keys: keys)
        let one: Int64 = 523
        let two: Int64 = -523
        let marker = "AyuGram private message 092187"
        let old = HGramHistory.Row(kind: .edit, timestamp: Date(timeIntervalSince1970: 12), messageId: 11, text: marker)
        let deleted = HGramHistory.Row(kind: .deletion, timestamp: Date(timeIntervalSince1970: 13), messageId: 12, text: "Удалено")
        try vault.append(one, row: old)
        try check(try vault.read(one).rows.isEmpty)
        try check(keys.values.isEmpty)
        _ = try vault.set(one, kind: .edit, enabled: true)
        _ = try vault.set(two, kind: .deletion, enabled: true)
        for record in [one, two] {
            try vault.append(record, row: old)
            try vault.append(record, row: deleted)
        }
        try check(try vault.read(one).rows == [old])
        try check(try vault.read(two).rows == [deleted])
        try check(keys.values.count == 2)
        _ = try vault.set(one, kind: .edit, enabled: false)
        try vault.append(one, row: old)
        try check(try vault.read(one).rows == [old])
        let a = temp.appendingPathComponent(vault.namespace(one) + ".bin")
        let b = temp.appendingPathComponent(vault.namespace(two) + ".bin")
        let good = try Data(contentsOf: a)
        try check(good.range(of: Data(marker.utf8)) == nil)
        try check(try temp.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)
        keys.locked = true
        try mustFail { _ = try vault.read(one) }
        try mustFail { try vault.append(two, row: deleted) }
        keys.locked = false
        try check(try vault.read(two).rows.count == 1)
        var corrupted = good
        corrupted[corrupted.count - 1] ^= 0x01
        try corrupted.write(to: a)
        try mustFail { _ = try vault.read(one) }
        try mustFail { _ = try vault.set(one, kind: .edit, enabled: true) }
        try check(try Data(contentsOf: a) == corrupted)
        try Data(contentsOf: b).write(to: a)
        let first = keys.values[vault.namespace(one)]
        keys.values[vault.namespace(one)] = keys.values[vault.namespace(two)]
        try mustFail { _ = try vault.read(one) } // Identical key, wrong authenticated namespace.
        keys.values[vault.namespace(one)] = first
        try good.write(to: a)
        try vault.erase(one)
        try check(keys.values[vault.namespace(one)] == nil)
        try check(!FileManager.default.fileExists(atPath: a.path))
        try vault.erase(one)
        try vault.append(one, row: old)
        try check(try vault.read(one).rows.isEmpty)
        try check(try vault.read(two).rows == [deleted])
        var state = try vault.read(two)
        state.add(.init(kind: .deletion, timestamp: Date(), messageId: 13, text: ""))
        state.add(.init(kind: .deletion, timestamp: Date(), messageId: 14, text: String(repeating: "я", count: 8193)))
        try check(state.rows == [deleted])
        for number in 1 ... 205 {
            state.add(.init(kind: .deletion, timestamp: Date(), messageId: Int32(number), text: "revision"))
        }
        try check(state.rows.count == 200 && state.rows.first?.messageId == 6)
        keys.locked = true
        try mustFail { try vault.erase(two) }
        keys.locked = false
        try vault.erase(two)
        try check(keys.values.isEmpty)
        let revision = HGramHistory.Row(kind: .incomingEdit, timestamp: Date(timeIntervalSince1970: 14), messageId: 14, text: marker)
        let removed = HGramHistory.Row(kind: .incomingDeletion, timestamp: Date(timeIntervalSince1970: 15), messageId: 14, text: "Second")
        _ = try vault.set(one, kind: .incomingEdit, enabled: true)
        for row in [old, deleted, removed, revision] { try vault.append(one, row: row) }
        try check(try vault.read(one).rows == [revision])
        _ = try vault.set(one, kind: .incomingEdit, enabled: false)
        _ = try vault.set(one, kind: .incomingDeletion, enabled: true)
        for row in [revision, removed] { try vault.append(one, row: row) }
        try check(try vault.read(one).rows == [revision, removed])
        try check(try vault.read(two).rows.isEmpty)
        try vault.erase(one)
        try check(try vault.read(one) == HGramHistory.State())
        try check(keys.values.isEmpty)
        print("History tests passed with simulated key availability and real CryptoKit.")
    }
}
