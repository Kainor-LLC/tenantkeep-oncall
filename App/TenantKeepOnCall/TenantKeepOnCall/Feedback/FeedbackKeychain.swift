import Foundation
import Security

// The seventh Keychain item, `com.kainor.tenantkeep.oncall.feedback` (approved by Connor on
// 2026-12-07, FEEDBACK-PLAN.md): the references of the requests this phone has sent with their
// reply tokens, and the App Attest key ID. After first unlock, this device only, never
// synchronized. Nothing a person wrote is in it: not the text, the report or the email.
//
// It is not cleared at sign-out, like the other items that belong to the install. Whether an
// organization's erase (`OrganizationErase`) clears it is not decided yet: today it does not.
// That is Connor's decision to record (loop F3, review finding R1-2).

/// What the item holds.
nonisolated struct FeedbackKeychainRecord: Codable, Equatable, Sendable {
    /// One request this phone sent.
    struct Request: Codable, Equatable, Sendable {
        /// The service's reference, such as TK-142.
        var reference: String
        /// The reply token the service keeps only a hash of.
        var token: String
        var sent: Date
    }

    var requests: [Request] = []
    /// `DCAppAttestService`'s ID for this install's key, kept from when it is made.
    var attestKeyId: String?
    /// Whether the service has taken the key's attestation.
    var attestKeyAttested = false

    init(requests: [Request] = [], attestKeyId: String? = nil, attestKeyAttested: Bool = false) {
        self.requests = requests
        self.attestKeyId = attestKeyId
        self.attestKeyAttested = attestKeyAttested
    }

    enum CodingKeys: String, CodingKey { case requests, attestKeyId, attestKeyAttested }

    /// A field a later build adds, or an earlier one left out, reads as its default.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        requests = try container.decodeIfPresent([Request].self, forKey: .requests) ?? []
        attestKeyId = try container.decodeIfPresent(String.self, forKey: .attestKeyId)
        attestKeyAttested = try container.decodeIfPresent(Bool.self, forKey: .attestKeyAttested) ?? false
    }

    /// Adds a request once; the same reference again replaces the earlier entry.
    mutating func add(_ request: Request) {
        requests.removeAll { $0.reference == request.reference }
        requests.append(request)
    }

    /// Forgets the App Attest key, so the next send makes and attests a new one.
    mutating func forgetAttestKey() {
        attestKeyId = nil
        attestKeyAttested = false
    }
}

protocol FeedbackRecordStoring: Sendable {
    func load() throws -> FeedbackKeychainRecord
    func save(_ record: FeedbackKeychainRecord) throws
}

nonisolated enum FeedbackKeychainError: Error, Equatable {
    case readFailed(OSStatus)
    case unreadable
    case writeFailed(OSStatus)
}

nonisolated struct KeychainFeedbackStore: FeedbackRecordStoring {
    static let service = "com.kainor.tenantkeep.oncall.feedback"
    static let account = "requests"

    private let service: String
    private let account: String

    /// The service and account are for the tests, which use their own item.
    init(service: String = KeychainFeedbackStore.service, account: String = KeychainFeedbackStore.account) {
        self.service = service
        self.account = account
    }

    /// Names the one item, and only items that are not synchronized.
    var baseQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false,
         kSecUseDataProtectionKeychain as String: true]
    }

    /// No item yet is an empty record. An item that will not decode is an error rather than
    /// an empty record, so a save cannot overwrite references a later build wrote.
    func load() throws -> FeedbackKeychainRecord {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return FeedbackKeychainRecord() }
        guard status == errSecSuccess, let data = item as? Data else { throw FeedbackKeychainError.readFailed(status) }
        guard let record = try? JSONDecoder().decode(FeedbackKeychainRecord.self, from: data) else { throw FeedbackKeychainError.unreadable }
        return record
    }

    func save(_ record: FeedbackKeychainRecord) throws {
        let data = try JSONEncoder().encode(record)
        let status = SecItemUpdate(baseQuery as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw FeedbackKeychainError.writeFailed(status) }
        var insert = baseQuery
        insert[kSecValueData as String] = data
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let added = SecItemAdd(insert as CFDictionary, nil)
        guard added == errSecSuccess else { throw FeedbackKeychainError.writeFailed(added) }
    }

    /// For the tests: removes the item.
    func remove() {
        SecItemDelete(baseQuery as CFDictionary)
    }
}
