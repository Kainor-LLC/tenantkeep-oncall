import CryptoKit
import Foundation

// Replies and status (release 2.1, loop F4; FEEDBACK-PLAN.md, "How It Works" steps 4 and 5).
// What the feedback service answers for `GET /feedback/threads` and takes at
// `POST /feedback/threads/{ref}/reply` (`feedback/README.md`, "Threads and Status"), read and
// built by value so a test can check each.
//
// `GET /feedback/threads` answers `{"threads":[{"reference","status","locked","push","replies":[{"from",
// "text","at"}]}]}`. A token the service does not know is left out. `from` is `kainor` (a comment by a
// member of Kainor-LLC) or `you` (the person's own answer, posted by the service).

/// A reference as the service hands them out: TK and digits.
public enum FeedbackReference {
    public static func isValid(_ reference: String) -> Bool {
        guard reference.hasPrefix("TK-") else { return false }
        let digits = reference.dropFirst(3)
        return !digits.isEmpty && digits.count <= 10 && digits.allSatisfy { $0.isASCII && $0.isNumber }
    }

    /// The service compares references without regard to case.
    public static func same(_ a: String, _ b: String) -> Bool {
        a.caseInsensitiveCompare(b) == .orderedSame
    }

    public static func key(_ reference: String) -> String { reference.uppercased() }
}

/// A request's status, as the service names it, and in words.
public enum FeedbackStatus: String, CaseIterable, Sendable {
    case received
    case planned
    case inProgress
    case done
    case wontDo
    /// The issue was deleted; the service's record goes at its next Retention run.
    case unavailable

    public var words: String {
        switch self {
        case .received: "Received"
        case .planned: "Planned"
        case .inProgress: "In Progress"
        case .done: "Done"
        case .wontDo: "Won't Do"
        case .unavailable: "Unavailable"
        }
    }

    /// A status a later service adds reads as Received, the one that promises nothing.
    public init(service: String?) {
        self = service.flatMap(FeedbackStatus.init(rawValue:)) ?? .received
    }
}

/// One reply on a request's thread.
public struct FeedbackReply: Equatable, Sendable {
    public enum From: String, Sendable {
        case kainor
        case you
    }

    public let from: From
    public let text: String
    /// When it was posted. Nil only when the service's time could not be read.
    public let at: Date?

    public init(from: From, text: String, at: Date?) {
        self.from = from
        self.text = text
        self.at = at
    }

    public var author: String {
        switch from {
        case .kainor: "Kainor"
        case .you: "You"
        }
    }

    /// What tells a reply without a readable time apart from another: the SHA-256 of its text,
    /// lowercase hex, kept in the seen mark in place of the text (F4d).
    public var identity: String { Self.identity(text) }

    public static func identity(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

/// A request's status and its replies, in the order the service gives them.
public struct FeedbackThread: Equatable, Sendable {
    public let reference: String
    public let status: FeedbackStatus
    public let replies: [FeedbackReply]
    /// The issue is locked on GitHub, so it takes no answers (F4c, review note R1-2 of F4b).
    /// False when the service did not say.
    public var locked = false
    /// Whether the service holds a push address for this request (loop F7e), never the
    /// address. Nil when the service did not say, as one from before F7e does not.
    public var push: Bool?

    public init(reference: String, status: FeedbackStatus, replies: [FeedbackReply], locked: Bool = false, push: Bool? = nil) {
        self.reference = reference
        self.status = status
        self.replies = replies
        self.locked = locked
        self.push = push
    }

    /// Kainor's replies, the ones the badge counts.
    public var kainorReplies: Int { kainor.count }

    private var kainor: [FeedbackReply] { replies.filter { $0.from == .kainor } }

    /// What tells one of Kainor's replies from another, in order: its time, or for one whose
    /// time could not be read, its identity.
    public enum ReplyKey: Hashable, Sendable {
        case at(Date)
        case undated(String)
    }

    /// Kainor's replies told apart, in order. A thread view marks them seen again whenever this
    /// changes, which a reply deleted and another posted does though the count does not, a
    /// reply without a readable time included (F4d).
    public var kainorTimes: [ReplyKey] { kainor.map { reply in reply.at.map(ReplyKey.at) ?? .undated(reply.identity) } }

    /// The mark that covers every one of Kainor's replies here.
    public var newestMark: FeedbackSeenMark { Self.mark(covering: kainor) }

    /// The mark for the first `seenCount` of Kainor's replies, in the service's order: how F4's
    /// build's count reads today. Nil when it counted none.
    public func mark(seenCount: Int) -> FeedbackSeenMark? {
        seenCount > 0 ? Self.mark(covering: Array(kainor.prefix(seenCount))) : nil
    }

    /// Kainor's replies `mark` does not cover: each after its time, and those at its time beyond
    /// the number it counted there. All of them when nothing was opened yet. Replies whose time
    /// could not be read have no place in time, so they are told apart by identity: each one
    /// the mark does not hold is unread, so one deleted and another posted shows (F4d, review
    /// note R1-3 of F4c). A mark an earlier build kept is read as `keeping(_:)` keeps it.
    public func unseen(after mark: FeedbackSeenMark?) -> Int {
        guard let mark else { return kainorReplies }
        let newer = kainor.filter { reply in reply.at.map { $0 > mark.through } ?? false }.count
        let atTheMark = kainor.filter { $0.at == mark.through }.count
        var seen = keeping(mark).undatedSeen ?? []
        var undatedUnseen = 0
        for reply in kainor where reply.at == nil {
            if let index = seen.firstIndex(of: reply.identity) { seen.remove(at: index) } else { undatedUnseen += 1 }
        }
        return newer + max(0, atTheMark - mark.atThatTime) + undatedUnseen
    }

    /// `mark` with the replies without a readable time it covers as identities. One kept by
    /// F4b's build covers every such reply here, since that build showed none of them as unread
    /// (review note R1-2 of F4c); one kept by F4c's covers the first as many as it counted.
    public func keeping(_ mark: FeedbackSeenMark) -> FeedbackSeenMark {
        guard mark.undatedSeen == nil else { return mark }
        let undated = kainor.filter { $0.at == nil }.map(\.identity)
        var kept = mark
        kept.undatedSeen = mark.undatedCount.map { Array(undated.prefix($0)) } ?? undated
        kept.undatedCount = nil
        return kept
    }

    private static func mark(covering replies: [FeedbackReply]) -> FeedbackSeenMark {
        let times = replies.compactMap(\.at)
        let undated = replies.filter { $0.at == nil }.map(\.identity)
        guard let newest = times.max() else { return FeedbackSeenMark(through: .distantPast, atThatTime: 0, undatedSeen: undated) }
        return FeedbackSeenMark(through: newest, atThatTime: times.filter { $0 == newest }.count, undatedSeen: undated)
    }

    /// The answer's threads, or nil when it is not the shape the service answers with. A
    /// thread without a reference is left out, and so is a reply from anyone but `kainor` or
    /// `you`, or without text.
    public static func parse(_ data: Data) -> [FeedbackThread]? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let threads = object["threads"] as? [[String: Any]] else { return nil }
        return threads.compactMap { thread in
            guard let reference = thread["reference"] as? String, !reference.isEmpty else { return nil }
            let replies = (thread["replies"] as? [[String: Any]] ?? []).compactMap { reply -> FeedbackReply? in
                guard let from = (reply["from"] as? String).flatMap(FeedbackReply.From.init(rawValue:)),
                      let text = reply["text"] as? String, !text.isEmpty else { return nil }
                return FeedbackReply(from: from, text: text, at: (reply["at"] as? String).flatMap(FeedbackTime.parse))
            }
            return FeedbackThread(reference: reference, status: FeedbackStatus(service: thread["status"] as? String), replies: replies,
                                  locked: thread["locked"] as? Bool ?? false, push: thread["push"] as? Bool)
        }
    }
}

/// The service's times: ISO 8601 with an offset, as .NET writes a `DateTimeOffset`, with or
/// without fractional seconds (up to seven digits, which `ISO8601DateFormatter` does not read).
public enum FeedbackTime {
    public static func parse(_ raw: String) -> Date? {
        var text = raw
        if let dot = text.firstIndex(of: ".") {
            let end = text[text.index(after: dot)...].firstIndex { !$0.isNumber } ?? text.endIndex
            text.removeSubrange(dot..<end)
        }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: text)
    }
}

/// At most 50 tokens to a call (`MaxTokens` in the service's `FeedbackRequest.cs`).
public enum FeedbackThreadsPage {
    public static let size = 50

    /// The tokens without repeats, in order, in pages of `size`. Empty for no tokens.
    public static func pages(_ tokens: [String]) -> [[String]] {
        var seen = Set<String>()
        let unique = tokens.filter { !$0.isEmpty && seen.insert($0).inserted }
        return stride(from: 0, to: unique.count, by: size).map { Array(unique[$0..<min($0 + size, unique.count)]) }
    }
}

/// What a read of the threads returned: the threads, the tokens whose page was answered (so a
/// request missing from an answered page is known to be no longer on record), and the failure
/// that stopped it, if one did.
public struct FeedbackThreadsRead: Equatable, Sendable {
    public var threads: [FeedbackThread] = []
    public var answered: Set<String> = []
    public var failure: FeedbackFailure?

    public init(threads: [FeedbackThread] = [], answered: Set<String> = [], failure: FeedbackFailure? = nil) {
        self.threads = threads
        self.answered = answered
        self.failure = failure
    }
}

/// What became of an answer.
public enum FeedbackAnswerOutcome: Equatable, Sendable {
    case sent
    /// `409 thread_closed`: the issue takes no more comments.
    case closed
    /// `410 thread_gone`: the issue is no longer kept.
    case gone
    /// `404 not_found`: the service knows no request for this reference and token.
    case notOnRecord
    case failed(FeedbackFailure)

    /// The kind recorded for the diagnostic report, or nil when it went.
    public var recordedKind: FeedbackFailure? {
        switch self {
        case .sent: nil
        case .closed, .gone, .notOnRecord: .service
        case .failed(let failure): failure
        }
    }
}

/// The body of `POST /feedback/threads/{ref}/reply`, `{"replyId","text","token"}`. `replyId` is
/// this answer's own random value, the same on each try of it, so the service can tell a try
/// whose answer was lost from a new answer (F4b, review note R1-8 of F4).
public struct FeedbackReplyBody: Encodable, Equatable {
    public let text: String
    public let token: String
    public let replyId: String

    public init(text: String, token: String, replyId: String) {
        self.text = text
        self.token = token
        self.replyId = replyId
    }

    /// The bytes sent, and the bytes the assertion signs. Encoded once, so the two are the same.
    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

/// An answer's text, under the same limits as a request's.
public enum FeedbackAnswerText {
    public static func isTooLong(_ text: String) -> Bool {
        text.count > FeedbackLimits.textCharacters || text.utf16.count > FeedbackLimits.textUnits
    }

    public static func canSend(_ text: String) -> Bool {
        !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isTooLong(text)
    }
}

/// Why a request's answer box is closed, in one line each.
public enum FeedbackAnswerBlock: Equatable, Sendable {
    case closed
    case gone
    case notOnRecord
    /// The demo's sample request.
    case demo
    /// Answers cannot leave the phone: the organization, the build or the device.
    case route(FeedbackEmailReason)

    public var line: String {
        switch self {
        case .closed:
            "This request no longer takes answers."
        case .gone:
            "Kainor no longer keeps this request, so it can't take answers."
        case .notOnRecord:
            "This request is no longer on record."
        case .demo:
            "This is a sample request, so answers aren't sent."
        case .route(.organizationTurnedOff):
            "Your organization has turned off feedback from the app, so answers can't be sent."
        case .route:
            "This device can't send answers from the app."
        }
    }
}

extension FeedbackFailure {
    /// The line under My Requests when a read of the threads failed.
    public var readLine: String {
        switch self {
        case .attestRefused: "Couldn't check for replies: the feedback service couldn't confirm this is the genuine app."
        case .rateLimited: "Couldn't check for replies: this phone has asked too often. Try again later."
        case .network: "Couldn't check for replies: the feedback service couldn't be reached."
        case .service: "Couldn't check for replies: the feedback service couldn't answer just now."
        case .keychain: "Couldn't check for replies: this phone couldn't read where it keeps your requests."
        }
    }

    /// The line under the answer box when an answer was not sent.
    public var answerLine: String {
        switch self {
        case .attestRefused: "The feedback service couldn't confirm this is the genuine app, so the answer wasn't sent."
        case .rateLimited: "This phone has sent too much for now, so the answer wasn't sent. Try again later."
        case .network: "The feedback service couldn't be reached, so the answer wasn't sent. Check the connection and try again."
        case .service: "The feedback service couldn't take the answer just now. Try again shortly."
        case .keychain: "This phone couldn't read where it keeps your requests, so nothing was sent."
        }
    }
}

/// One call to the feedback service at a time in the process, in the order they asked. The
/// service takes a key's assertions only in the order they were made, and Send Feedback and
/// My Requests each hold a sender. Every read and write of the seventh Keychain item that
/// could race a call goes through it too. One write also goes round it: a session end removes
/// the kept send tokens at once, so a process ended straight after leaves none, and again
/// through the gate once any call out is done (`UnansweredFeedback`, loop F3e).
@MainActor
public final class FeedbackCallGate {
    nonisolated deinit {} // DeinitPathTests
    public static let shared = FeedbackCallGate()

    public init() {}

    /// How many times an organization's erase has removed the feedback item in this process
    /// (`itemErased()`). A call that asked for its turn before an erase and is given it after
    /// sends nothing and writes nothing (`FeedbackSender`, loop F7e, W1 R2-2).
    public private(set) var erasures = 0

    /// An organization's erase removed the feedback item.
    public func itemErased() {
        erasures += 1
    }

    /// Waits for the gate, as `enter()`, and answers whether no erase has removed the feedback
    /// item since `asked`, an earlier `erasures` taken when the work began, or since now when
    /// nil. False: the caller writes nothing, as it would write the item back (W1 R2-2, F7e;
    /// for the switch, the address's mark and a reply's seen mark since Z1, F7e's review,
    /// R1-5). The gate is held either way, and left by the caller.
    public func turn(since asked: Int? = nil) async -> Bool {
        let asked = asked ?? erasures
        await enter()
        return erasures == asked
    }

    private var busy = false
    /// Those in line, each answered true when the gate is handed to it, or false when it gave
    /// up waiting (`enter(within:)`).
    private var waiting: [(id: Int, turn: CheckedContinuation<Bool, Never>)] = []
    private var lastId = 0

    public func enter() async {
        _ = await queue(giveUpAfter: nil)
    }

    /// Enters when the calls before it are done, or gives up once `limit` has passed: true
    /// when it entered, and must `leave()`; false when it did not, and holds nothing. Given
    /// up, it is out of the line, so the gate is never handed to it later. For an
    /// organization's erase, which waits a bounded time for a call out (W2 item 7).
    public func enter(within limit: Duration) async -> Bool {
        await queue(giveUpAfter: limit)
    }

    private func queue(giveUpAfter limit: Duration?) async -> Bool {
        guard busy else {
            busy = true
            return true
        }
        lastId += 1
        let id = lastId
        let timer = limit.map { limit in
            Task { @MainActor [weak self] in
                try? await Task.sleep(for: limit)
                guard !Task.isCancelled else { return }
                self?.giveUp(id)
            }
        }
        let entered = await withCheckedContinuation { waiting.append((id, $0)) }
        timer?.cancel()
        return entered
    }

    private func giveUp(_ id: Int) {
        guard let index = waiting.firstIndex(where: { $0.id == id }) else { return }
        waiting.remove(at: index).turn.resume(returning: false)
    }

    /// Hands the gate to the next in line, or opens it.
    public func leave() {
        if waiting.isEmpty {
            busy = false
        } else {
            waiting.removeFirst().turn.resume(returning: true)
        }
    }
}
