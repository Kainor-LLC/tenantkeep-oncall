import Foundation
import Security

// The seventh Keychain item, `com.kainor.tenantkeep.oncall.feedback` (approved by Connor on
// 2026-12-07, FEEDBACK-PLAN.md): the references of the requests this phone has sent with their
// reply tokens, kinds and how many of Kainor's replies have been opened (loop F4), and the App
// Attest key ID. Kainor's replies and the person's answers are read from the service each time
// and held in memory only. After first unlock, this device only, never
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
        /// The kind as the service names it (`bug`, `feature`, `question`, `security`): the
        /// person's choice, not anything they wrote. Nil for a request kept by F3's build.
        var kind: String?
        /// How many of Kainor's replies the person has opened, for the badge (loop F4).
        var seenReplies: Int

        init(reference: String, token: String, sent: Date, kind: String? = nil, seenReplies: Int = 0) {
            self.reference = reference
            self.token = token
            self.sent = sent
            self.kind = kind
            self.seenReplies = seenReplies
        }

        enum CodingKeys: String, CodingKey { case reference, token, sent, kind, seenReplies }

        /// A request kept before a field was added reads with its default.
        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            reference = try container.decode(String.self, forKey: .reference)
            token = try container.decode(String.self, forKey: .token)
            sent = try container.decode(Date.self, forKey: .sent)
            kind = try container.decodeIfPresent(String.self, forKey: .kind)
            seenReplies = try container.decodeIfPresent(Int.self, forKey: .seenReplies) ?? 0
        }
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

    /// Adds a request once; the same reference again replaces the earlier entry, keeping how
    /// many of Kainor's replies were opened on it, so the `409 token_used` lookup does not bring
    /// back a badge already cleared (review note R1-6 of F4).
    mutating func add(_ request: Request) {
        var request = request
        if let earlier = requests.first(where: { $0.reference == request.reference }) {
            request.seenReplies = max(request.seenReplies, earlier.seenReplies)
        }
        requests.removeAll { $0.reference == request.reference }
        requests.append(request)
    }

    /// Records that the person has opened `count` of Kainor's replies on `reference`.
    mutating func markSeen(_ reference: String, count: Int) {
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference) {
            requests[index].seenReplies = max(0, count)
        }
    }

    /// Forgets a request, as the person asks once the service no longer has it on record.
    mutating func remove(_ reference: String) {
        requests.removeAll { FeedbackReference.same($0.reference, reference) }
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
