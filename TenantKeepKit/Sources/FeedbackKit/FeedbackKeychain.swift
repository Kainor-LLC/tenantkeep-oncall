import Foundation
import Security

// The feedback Keychain item, named by the app that uses it (FeedbackKit, loop F6a): on the
// iPhone the seventh item, `com.kainor.tenantkeep.oncall.feedback` (approved by Connor on
// 2026-12-07, FEEDBACK-PLAN.md), whose name the app passes in. It holds the references of the
// requests this phone has sent with their reply tokens, kinds and which of Kainor's replies have been opened (loop F4: the time of the
// newest one opened, F4b, and which of those without a time the app could read, each by the
// SHA-256 of its text, F4d), which requests have Notify me of replies on (loop F7b: a flag, never
// the push address, which is asked of Apple at each launch; since F7d also the SHA-256 of the
// address the service last took, with the date it was last sent since F7e, and the off owed after the organization turned feedback off; since FS6 the off owed for a request removed from My Requests, by its reference and reply token only), a failed send's reply token with the SHA-256 that tells a retry of the same request (loop F3d, decided by Connor 2026-12-08), and the App Attest key ID. Kainor's replies and the person's answers are read from the service each time
// and held in memory only. After first unlock, this device only, never
// synchronized. Nothing a person wrote is in it: not the text, the report or the email.
// When it is removed (a sign-out, an organization's erase) is the app's to say.

/// Which of Kainor's replies on a request the person has opened: the time of the newest one,
/// and how many of Kainor's replies carry exactly that time, since two can share a second. A
/// reply is told by its time rather than counted, so one deleted and another posted after it
/// still shows as new (review note R1-6 of F4). `undatedSeen` holds, for each of Kainor's
/// replies that had no time the app could read when the thread was opened, the SHA-256 of its
/// text (`FeedbackReply.identity`, never the text): those have no place in time, so they are
/// told apart by what they say, and one deleted and another posted still shows (F4d, review
/// note R1-3 of F4c). `opened` is the mark of a thread opened with no reply of Kainor's on it.
public struct FeedbackSeenMark: Codable, Equatable, Sendable {
    public var through: Date
    public var atThatTime: Int
    /// Nil for a mark an earlier build kept, which did not keep them: F4b's build kept nothing
    /// for such replies and showed none of them as unread, so none of those is unread now
    /// either (review note R1-2 of F4c); F4c's kept how many there were (`undatedCount`), but
    /// only above 0, so its mark for a thread opened with none is read as F4b's and covers
    /// those present at the first read after the update (F4d, review note R1-3).
    /// Either is kept as identities at the next read of the thread (`FeedbackThread.keeping(_:)`).
    public var undatedSeen: [String]?
    /// How many such replies F4c's build counted as opened. Read only, until kept as `undatedSeen`.
    public var undatedCount: Int?

    public init(through: Date, atThatTime: Int, undatedSeen: [String]? = [], undatedCount: Int? = nil) {
        self.through = through
        self.atThatTime = atThatTime
        self.undatedSeen = undatedSeen
        self.undatedCount = undatedCount
    }

    public static let opened = FeedbackSeenMark(through: .distantPast, atThatTime: 0)

    public enum CodingKeys: String, CodingKey {
        case through, atThatTime, undatedSeen
        case undatedCount = "undated"
    }

    /// A mark kept by F4b's build has neither field; one kept by F4c's may have `undated`.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        through = try container.decode(Date.self, forKey: .through)
        atThatTime = try container.decode(Int.self, forKey: .atThatTime)
        undatedSeen = try container.decodeIfPresent([String].self, forKey: .undatedSeen)
        undatedCount = try container.decodeIfPresent(Int.self, forKey: .undatedCount)
    }

    /// Writes `undatedSeen` whenever it is known, empty included, so it never reads back as an
    /// earlier build's mark.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(through, forKey: .through)
        try container.encode(atThatTime, forKey: .atThatTime)
        try container.encodeIfPresent(undatedSeen, forKey: .undatedSeen)
        try container.encodeIfPresent(undatedCount, forKey: .undatedCount)
    }
}

/// What the item holds.
public struct FeedbackKeychainRecord: Codable, Equatable, Sendable {
    /// One request this phone sent.
    public struct Request: Codable, Equatable, Sendable {
        /// The service's reference, such as TK-142.
        public var reference: String
        /// The reply token the service keeps only a hash of.
        public var token: String
        public var sent: Date
        /// The kind as the service names it (`bug`, `feature`, `question`, `security`): the
        /// person's choice, not anything they wrote. Nil for a request kept by F3's build.
        public var kind: String?
        /// Which of Kainor's replies the person has opened, for the badge. Nil until the
        /// thread is first opened.
        public var seen: FeedbackSeenMark?
        /// How many of Kainor's replies had been opened, as F4's build kept it. Turned into
        /// `seen` at the next read of the thread (`FeedbackThread.mark(seenCount:)`), then
        /// dropped. Nil for a request kept since.
        public var legacySeenCount: Int?
        /// Whether Notify me of replies is on for this request (loop F7b). Only the switch: the
        /// push address is never kept, and goes to the service only while this is true. False
        /// for a request kept before, and written only when true.
        public var push: Bool
        /// The SHA-256 of the push address and environment the service last took for this
        /// request (loop F7d, R2-5), never the address: a launch whose address has the same
        /// hash sends nothing. Nil while the switch is off, or before the service took one.
        public var pushSent: String?
        /// When the service last took the address `pushSent` is the hash of (loop F7e): a
        /// launch more than `FeedbackPush.resendAfter` later sends it again, so an address the
        /// service dropped without the phone hearing of it is put back. Only the date, never
        /// the address. Nil whenever `pushSent` is, and for a hash an F7d build kept.
        public var pushSentAt: Date?
        /// When a launch last sent this very address again as the backstop (`pushSentAt` more
        /// than `FeedbackPush.resendAfter` ago, or none) and the service did not take it (Z2,
        /// from Z1's review, R1-4): the backstop's order reads it before `pushSentAt`, so a
        /// request that failed is tried after the others at the next launch, not first every
        /// time. Only the date, never the address. Nil whenever `pushSent` is, and once the
        /// service takes an address.
        public var pushTriedAt: Date?
        /// How many more launches try the off this request is owed, since the organization
        /// turned feedback off while its switch was on (loop F7d, R1-7). Nil when none is owed.
        public var pushOffOwed: Int?

        public init(reference: String, token: String, sent: Date, kind: String? = nil, seen: FeedbackSeenMark? = nil,
             legacySeenCount: Int? = nil, push: Bool = false, pushSent: String? = nil, pushSentAt: Date? = nil,
             pushTriedAt: Date? = nil, pushOffOwed: Int? = nil) {
            self.reference = reference
            self.token = token
            self.sent = sent
            self.kind = kind
            self.seen = seen
            self.legacySeenCount = legacySeenCount
            self.push = push
            self.pushSent = pushSent
            self.pushSentAt = pushSentAt
            self.pushTriedAt = pushTriedAt
            self.pushOffOwed = pushOffOwed
        }

        public enum CodingKeys: String, CodingKey {
            case reference, token, sent, kind, seen, push, pushSent, pushSentAt, pushTriedAt, pushOffOwed
            case legacySeenCount = "seenReplies"
        }

        /// A request kept before a field was added reads with its default.
        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            reference = try container.decode(String.self, forKey: .reference)
            token = try container.decode(String.self, forKey: .token)
            sent = try container.decode(Date.self, forKey: .sent)
            kind = try container.decodeIfPresent(String.self, forKey: .kind)
            seen = try container.decodeIfPresent(FeedbackSeenMark.self, forKey: .seen)
            legacySeenCount = try container.decodeIfPresent(Int.self, forKey: .legacySeenCount)
            push = try container.decodeIfPresent(Bool.self, forKey: .push) ?? false
            pushSent = try container.decodeIfPresent(String.self, forKey: .pushSent)
            pushSentAt = try container.decodeIfPresent(Date.self, forKey: .pushSentAt)
            pushTriedAt = try container.decodeIfPresent(Date.self, forKey: .pushTriedAt)
            pushOffOwed = try container.decodeIfPresent(Int.self, forKey: .pushOffOwed)
        }

        /// Writes only what is there, so the count an earlier build kept goes once it is turned
        /// into a mark.
        public func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(reference, forKey: .reference)
            try container.encode(token, forKey: .token)
            try container.encode(sent, forKey: .sent)
            try container.encodeIfPresent(kind, forKey: .kind)
            try container.encodeIfPresent(seen, forKey: .seen)
            try container.encodeIfPresent(legacySeenCount, forKey: .legacySeenCount)
            if push { try container.encode(push, forKey: .push) }
            try container.encodeIfPresent(pushSent, forKey: .pushSent)
            try container.encodeIfPresent(pushSentAt, forKey: .pushSentAt)
            try container.encodeIfPresent(pushTriedAt, forKey: .pushTriedAt)
            try container.encodeIfPresent(pushOffOwed, forKey: .pushOffOwed)
        }
    }

    /// A send that made a reply token and got no answer naming its reference (loop F3d,
    /// decided by Connor 2026-12-08), kept so that quitting between a dropped connection and
    /// the retry cannot file the request twice. Only the token and what tells a retry of the
    /// same request (`FeedbackDraft.retryMatch(token:)`, a SHA-256 salted with that token,
    /// loop F3e): never the text, the email or the report.
    public struct PendingSend: Codable, Equatable, Sendable {
        public var token: String
        /// `FeedbackDraft.retryMatch(token:)` of the request the token went with, salted with
        /// `token`. One kept by an earlier build was not salted and matches no draft.
        public var draft: String

        public init(token: String, draft: String) {
            self.token = token
            self.draft = draft
        }
    }

    /// The off owed for a request removed from My Requests (FS6) whose Notify me of replies was
    /// on, held an address as sent, or was owed an off: only what sends it, the reference, the
    /// reply token and how many more launches try it, nothing shown. Kept apart from `requests`
    /// so a removed request is read, listed and sent nothing else. Goes once the service takes
    /// the off, or says it has no such request, or the tries are used.
    public struct OwedOff: Codable, Equatable, Sendable {
        public var reference: String
        public var token: String
        public var tries: Int

        public init(reference: String, token: String, tries: Int) {
            self.reference = reference
            self.token = token
            self.tries = tries
        }
    }

    public var requests: [Request] = []
    /// `DCAppAttestService`'s ID for this install's key, kept from when it is made.
    public var attestKeyId: String?
    /// Whether the service has taken the key's attestation.
    public var attestKeyAttested = false
    /// Sends with no answer naming their reference, oldest first, at most `pendingLimit`.
    /// Removed once the service names the reference, and at every session end
    /// (`UnansweredFeedback`), as the kept draft is.
    public var pendingSends: [PendingSend] = []
    /// Offs owed for requests removed from My Requests (FS6), oldest first.
    public var offsOwed: [OwedOff] = []

    /// Two iPad windows can each leave one; more than this and the oldest goes.
    public static let pendingLimit = 5

    public init(requests: [Request] = [], attestKeyId: String? = nil, attestKeyAttested: Bool = false, pendingSends: [PendingSend] = [],
                offsOwed: [OwedOff] = []) {
        self.requests = requests
        self.attestKeyId = attestKeyId
        self.attestKeyAttested = attestKeyAttested
        self.pendingSends = pendingSends
        self.offsOwed = offsOwed
    }

    public enum CodingKeys: String, CodingKey { case requests, attestKeyId, attestKeyAttested, pendingSends, offsOwed }

    /// A field a later build adds, or an earlier one left out, reads as its default.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        requests = try container.decodeIfPresent([Request].self, forKey: .requests) ?? []
        attestKeyId = try container.decodeIfPresent(String.self, forKey: .attestKeyId)
        attestKeyAttested = try container.decodeIfPresent(Bool.self, forKey: .attestKeyAttested) ?? false
        pendingSends = try container.decodeIfPresent([PendingSend].self, forKey: .pendingSends) ?? []
        offsOwed = try container.decodeIfPresent([OwedOff].self, forKey: .offsOwed) ?? []
    }

    /// Writes the pending sends and the offs owed only when there are any.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(requests, forKey: .requests)
        try container.encodeIfPresent(attestKeyId, forKey: .attestKeyId)
        try container.encode(attestKeyAttested, forKey: .attestKeyAttested)
        if !pendingSends.isEmpty { try container.encode(pendingSends, forKey: .pendingSends) }
        if !offsOwed.isEmpty { try container.encode(offsOwed, forKey: .offsOwed) }
    }

    /// The token kept for a send of `draft`, or nil: each entry's hash worked out again with
    /// that entry's own token.
    public func pendingToken(for draft: FeedbackDraft) -> String? {
        pendingSends.last { $0.draft == draft.retryMatch(token: $0.token) }?.token
    }

    /// Keeps `token` as the one a retry of `draft` sends, in place of any earlier one for the
    /// same request.
    public mutating func keepPending(token: String, draft: FeedbackDraft) {
        pendingSends.removeAll { $0.token == token || $0.draft == draft.retryMatch(token: $0.token) }
        pendingSends.append(PendingSend(token: token, draft: draft.retryMatch(token: token)))
        if pendingSends.count > Self.pendingLimit { pendingSends.removeFirst(pendingSends.count - Self.pendingLimit) }
    }

    /// The service named the reference of the request `token` went with: nothing to retry.
    public mutating func settlePending(token: String) {
        pendingSends.removeAll { $0.token == token }
    }

    /// Adds a request once; the same reference again replaces the earlier entry, keeping which
    /// of Kainor's replies were opened on it, so the `409 token_used` lookup does not bring
    /// back a badge already cleared (review note R1-6 of F4), and its Notify me of replies.
    public mutating func add(_ request: Request) {
        var request = request
        if let earlier = requests.first(where: { $0.reference == request.reference }) {
            if request.seen == nil, request.legacySeenCount == nil {
                request.seen = earlier.seen
                request.legacySeenCount = earlier.legacySeenCount
            }
            request.push = request.push || earlier.push
            if request.push, request.pushSent == nil {
                request.pushSent = earlier.pushSent
                request.pushSentAt = earlier.pushSentAt
                request.pushTriedAt = earlier.pushTriedAt
            }
            if !request.push, request.pushOffOwed == nil { request.pushOffOwed = earlier.pushOffOwed }
        }
        requests.removeAll { $0.reference == request.reference }
        requests.append(request)
    }

    /// Records which of Kainor's replies on `reference` the person has opened, in place of any
    /// count an earlier build kept.
    public mutating func markSeen(_ reference: String, through mark: FeedbackSeenMark?) {
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference) {
            requests[index].seen = mark
            requests[index].legacySeenCount = nil
        }
    }

    /// Requests found by email (loop F5), each with the new reply token the service issued.
    /// One already held takes the new token, since the service no longer knows the old one,
    /// and keeps its kind, when it was sent and which replies were opened. One not held is
    /// added with when the service says it was sent and no kind, which the service does not
    /// keep. No new item: these go in the seventh, as every request does.
    ///
    /// Notify me of replies is off on every request found: the service deleted the push
    /// address when it moved the request to its new token (F7a, review note R2-3), so the
    /// switch shows what the service holds, and the person turns it on again with this
    /// launch's address (loop F7b).
    public mutating func merge(recovered: [FeedbackRecoveredRequest]) {
        for found in recovered {
            if let index = requests.firstIndex(where: { FeedbackReference.same($0.reference, found.reference) }) {
                requests[index].token = found.token
                requests[index].push = false
                requests[index].pushSent = nil
                requests[index].pushSentAt = nil
                requests[index].pushTriedAt = nil
                // The service deleted the address with the old token, so no off is owed.
                requests[index].pushOffOwed = nil
            } else {
                requests.append(Request(reference: found.reference, token: found.token, sent: found.sent))
            }
        }
    }

    /// Turns Notify me of replies on or off for `reference`, as the service last took it.
    /// Turned on, no off is owed any more; turned off, no address is held as sent.
    public mutating func setPush(_ reference: String, on: Bool) {
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference) {
            requests[index].push = on
            if on { requests[index].pushOffOwed = nil } else { forgetPushSent(at: index) }
        }
    }

    /// Records the hash of the address the service took for `reference`, and when, while its
    /// switch is on.
    public mutating func markPushSent(_ reference: String, hash: String, at date: Date) {
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference) && requests[index].push {
            requests[index].pushSent = hash
            requests[index].pushSentAt = date
            requests[index].pushTriedAt = nil
        }
    }

    /// Records that a launch sent the address with `hash` again for `reference` as the
    /// backstop, at `date`, and the service did not take it (Z2): while its switch is on and
    /// the hash is still the one the service last took, so the next launch tries it after the
    /// others. Nothing else changes.
    public mutating func markPushTried(_ reference: String, hash: String, at date: Date) {
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference)
            && requests[index].push && requests[index].pushSent == hash {
            requests[index].pushTriedAt = date
        }
    }

    /// The service says it holds no push address for `reference` (loop F7e): no address is
    /// held as sent, so the next launch sends this launch's again. The switch stays as it is.
    /// True when a hash was forgotten.
    @discardableResult
    public mutating func forgetPushSent(_ reference: String) -> Bool {
        var forgot = false
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference) && requests[index].pushSent != nil {
            forgetPushSent(at: index)
            forgot = true
        }
        return forgot
    }

    private mutating func forgetPushSent(at index: Int) {
        requests[index].pushSent = nil
        requests[index].pushSentAt = nil
        requests[index].pushTriedAt = nil
    }

    /// The organization turned feedback off (loop F7d, R1-7): every switch that is on is
    /// turned off and owes the service one off, tried at most `tries` times. The references
    /// changed, or none.
    public mutating func owePushOffs(tries: Int) -> [String] {
        var owed: [String] = []
        for index in requests.indices where requests[index].push {
            requests[index].push = false
            forgetPushSent(at: index)
            requests[index].pushOffOwed = tries
            owed.append(requests[index].reference)
        }
        return owed
    }

    /// One try of an owed off is over: taken (or nothing there to turn off), so none is owed;
    /// or not, so one fewer try is left, and none once they are used.
    public mutating func settleOwedOff(_ reference: String, taken: Bool) {
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference) {
            guard let left = requests[index].pushOffOwed else { continue }
            requests[index].pushOffOwed = taken || left <= 1 ? nil : left - 1
        }
    }

    /// Forgets a request, as the person asks, whether or not the service still has it (FS6).
    /// One whose Notify me of replies is on, holds an address as sent, or is owed an off leaves
    /// an off owed (`offsOwed`) with its reference and reply token only, tried `tries` times, or
    /// as many as were left of an off already owed. The offs owed, or none.
    @discardableResult
    public mutating func remove(_ reference: String, offTries tries: Int) -> [OwedOff] {
        var owed: [OwedOff] = []
        for request in requests where FeedbackReference.same(request.reference, reference) {
            let left = request.pushOffOwed ?? 0
            guard request.push || request.pushSent != nil || left > 0 else { continue }
            let off = OwedOff(reference: request.reference, token: request.token, tries: left > 0 && !request.push ? left : tries)
            offsOwed.removeAll { $0.token == off.token }
            offsOwed.append(off)
            owed.append(off)
        }
        requests.removeAll { FeedbackReference.same($0.reference, reference) }
        return owed
    }

    /// One try of the off owed for a removed request with `token` is over: taken (or the
    /// service has no such request), so it goes; or not, so one fewer try is left, and it goes
    /// once they are used.
    public mutating func settleRemovedOff(token: String, taken: Bool) {
        for index in offsOwed.indices.reversed() where offsOwed[index].token == token {
            if taken || offsOwed[index].tries <= 1 {
                offsOwed.remove(at: index)
            } else {
                offsOwed[index].tries -= 1
            }
        }
    }

    /// Forgets the App Attest key, so the next send makes and attests a new one.
    public mutating func forgetAttestKey() {
        attestKeyId = nil
        attestKeyAttested = false
    }
}

public protocol FeedbackRecordStoring: Sendable {
    func load() throws -> FeedbackKeychainRecord
    func save(_ record: FeedbackKeychainRecord) throws
}

public enum FeedbackKeychainError: Error, Equatable {
    case readFailed(OSStatus)
    case unreadable
    case writeFailed(OSStatus)
}

/// The feedback item in the Keychain, under the service name the app passes in: each app keeps
/// its own item, so FeedbackKit names none (loop F6a).
public struct KeychainFeedbackStore: FeedbackRecordStoring {
    public static let account = "requests"

    private let service: String
    private let account: String

    /// `service` is the app's item; the tests pass their own, and their own account.
    public init(service: String, account: String = KeychainFeedbackStore.account) {
        self.service = service
        self.account = account
    }

    /// Names the one item, and only items that are not synchronized.
    public var baseQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false,
         kSecUseDataProtectionKeychain as String: true]
    }

    /// No item yet is an empty record. An item that will not decode is an error rather than
    /// an empty record, so a save cannot overwrite references a later build wrote.
    public func load() throws -> FeedbackKeychainRecord {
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

    public func save(_ record: FeedbackKeychainRecord) throws {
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
    public func remove() {
        SecItemDelete(baseQuery as CFDictionary)
    }
}
