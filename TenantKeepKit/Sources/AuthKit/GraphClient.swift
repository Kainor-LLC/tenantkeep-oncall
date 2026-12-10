import Foundation

// The Graph client for the modules that read tenant state: sign-in triage, tenant pulse,
// Conditional Access, and whatever follows. Build Spec section 3.4 asked for one client in
// AuthKit for non-sensitive calls; until now each Kit carried its own session, its own
// validate and its own 429 handling. New modules use this one. The three existing Kits are
// deliberately NOT moved onto it: the credential path is verified on hardware and stays as
// it is.
//
// What it is not for: credentials. CredentialKit keeps its own fetch, which parses a
// password straight into a SensitiveValue and never hands a response body to a general
// decoder. Nothing here should ever be given a scope that can read one.
//
// Foundation only, no logging framework. AuthKit sits inside CredentialKit's link graph, so
// a logger here would be a logger there. What diagnostics may know travels through
// `observer`: the path TEMPLATE, the API version, the method, the status and the duration.
// Never a URL with an identifier in it, never a header, never a body.
//
// Rules carried in code rather than in a comment:
//   * The API version is pinned per request and is part of the record, because Graph moves
//     endpoints between beta and v1.0 and changes shapes when it does.
//   * 429 is retried for GET only, honouring Retry-After up to a cap, a bounded number of
//     times, and so is a POST that only reads and says so (`readOnly`). A 503 or 504 on
//     either is retried once. A write is never retried by this client; whoever owns the
//     write decides. One 429 slows every read this client sends to the same workload (the
//     path's first segment: deviceManagement, auditLogs, security..., with advanced hunting
//     apart from the rest of security) until its wait is over, and no read to another
//     workload.
//   * Every failing response records its request-id in GraphResponseTracer, because that
//     id is the first thing Microsoft support asks for.
//   * The session is ephemeral: no disk cache, no cookies. Nothing the networking layer
//     sees is written to the app container.
//
// A claims challenge on a read is `signInRenewal`, carrying the claims, the read's scopes
// and this client's auth, so the screen can offer Sign in again (`SignInRenewal`). Until
// 2026-11-25 it was consentRequired, which this comment called wrong in detail and right in
// effect. It was wrong in effect too: after a revoke the screen's Try again repeated the
// silent read with the token Microsoft had refused (CAE-PLAN.md, section 6, finding 2). A
// write's 401 is read by its owner (`sendUnvalidated`), and a write sent here that meets one
// stays consentRequired, as before.

public enum GraphAPIVersion: String, Sendable, Equatable, CaseIterable {
    case v1_0 = "v1.0"
    case beta = "beta"
}

public struct GraphRequest: Sendable, Equatable {
    public enum Method: String, Sendable, Equatable {
        case get = "GET"
        case post = "POST"
        case patch = "PATCH"
        case delete = "DELETE"

        /// Anything but a GET changes something, so it is never retried and only the
        /// write gate may send it.
        public var isWrite: Bool { self != .get }
    }

    public var method: Method
    public var version: GraphAPIVersion
    /// Path under the version segment, with a leading slash:
    /// `/identity/conditionalAccess/policies`.
    public var path: String
    /// What the observer sees. Defaults to the path. Pass one whenever the path carries an
    /// identifier, so a diagnostics report says `/users/{id}` and not whose id it was.
    public var template: String
    public var query: [URLQueryItem]
    public var headers: [String: String]
    public var body: Data?
    /// Delegated scopes to acquire a token for. A module declares them once and passes the
    /// same list on every call, which is what makes incremental consent predictable.
    public var scopes: [String]
    /// Silent by default. A module turns this on for exactly one call, the first after the
    /// user opened it, so the consent prompt appears at a moment that makes sense.
    public var allowInteractive: Bool
    /// A claims challenge to satisfy when acquiring the token, as the JSON Graph sent.
    /// Set by a write's explicit resume after a challenge and by nothing else.
    public var claims: String?
    /// A POST that only reads, such as `getByIds` or an advanced hunting query. It gives
    /// that POST a GET's retries. Set by the Kit that builds such a read and by nothing
    /// else: `ActionRunner` refuses any request carrying it, so a write cannot borrow it.
    public var readOnly: Bool
    /// A read whose caller is written for `RegistrationChecksPassed.writeAppNotChecked`: when
    /// its token is refused at the organization's unchecked write app, the refusal is thrown
    /// as it is, as a write's is, rather than as `GraphError.transport(status: -1)`. Off by
    /// default, so no other reader's catch meets an error it was not written for (A5c). Set
    /// by an approval's stage lookup, so its decision says the write switches' plain line
    /// rather than that the connection failed (A5d item 1).
    public var carriesWriteAppRefusal = false

    /// Whether this client may send it again: a GET, or a POST marked `readOnly`. Never a
    /// PATCH or DELETE, whatever the flag says.
    public var isRetryable: Bool {
        method == .get || (method == .post && readOnly)
    }

    public init(
        method: Method = .get,
        version: GraphAPIVersion = .v1_0,
        path: String,
        template: String? = nil,
        query: [URLQueryItem] = [],
        headers: [String: String] = [:],
        body: Data? = nil,
        scopes: [String],
        allowInteractive: Bool = false,
        claims: String? = nil,
        readOnly: Bool = false
    ) {
        self.method = method
        self.version = version
        self.path = path.hasPrefix("/") ? path : "/" + path
        self.template = template ?? self.path
        self.query = query
        self.headers = headers
        self.body = body
        self.scopes = scopes
        self.allowInteractive = allowInteractive
        self.claims = claims
        self.readOnly = readOnly
    }
}

public enum GraphError: Error, Sendable, Equatable, SignInRenewalCarrying, SessionEndCarrying {
    /// No token could be acquired silently, or a write met a 401 through `send`. The module
    /// re-requests with `allowInteractive` on, once, and then stops.
    case consentRequired
    /// The token request met Microsoft's end of the session (`AuthError.sessionEnded`), with
    /// where it was heard. Until M4 (2026-11-29) this was `consentRequired`, so a module's
    /// screen said a permission was missing when Microsoft had ended the sign-in. A screen
    /// says `SessionStanding.endedSentence(heard:)` and offers the window's sign-in. The write
    /// gate reads it as consent required, as before (`GraphError.isConsentAsBefore`).
    case sessionEnded(SessionEndHeard)
    /// A read Graph answered 401 Unauthorized with no claims challenge. Not a missing
    /// permission, which fails before anything is sent, and not the session, which the
    /// session check reads: Intune answered this for an account without an Intune role on
    /// step 0's first run (CAE-PLAN.md, section 6, finding 6), and Graph answers it for a
    /// token it will not take. Each module reads it as its `notAuthorized`, whose words name
    /// the roles that can read the data. The write gate reads it as consent required, as it
    /// read every 401 before 2026-11-25 (`GraphError.isConsentAsBefore`).
    case unauthorized
    /// A read refused with a claims challenge, a 401 or 403 that carries one. The screen
    /// offers Sign in again (`SignInRenewal`), never Try again.
    case signInRenewal(SignInRenewal)
    /// 403. The scope is consented but the signed-in admin's role does not cover it, or a
    /// licence is missing. Graph does not say which; the module's copy has to.
    case notAuthorized
    case notFound
    /// 400, with Graph's own error code when it sent one. The code is an identifier such as
    /// `Request_UnsupportedQuery` and is safe to record; the message beside it is prose and
    /// is dropped here.
    case badRequest(code: String?)
    /// 429 after the retry budget, or on a write, which is never retried.
    case throttled(retryAfter: TimeInterval?)
    case serviceUnavailable(status: Int)
    /// No HTTP response, or a status nothing above claims. -1 when nothing arrived.
    case transport(status: Int)
    case decodeFailure
    case cancelled
    /// The sign-in answered for an account other than the one asked for
    /// (`AuthError.differentAccount`): the identity guard refused the answer and removed that
    /// account, and nothing was sent. Recorded as a tenant mismatch, as the sign-in, the
    /// device list, the device page and an activation record it. Until loop task 43 this was
    /// `cancelled`, so a module recorded the guard's refusal as a closed prompt. Never sent
    /// again: a write that meets it fails as `ActionFailure.differentAccount` (loop task 43b),
    /// is logged "not sent: different account", and is not offered to resume.
    case differentAccount

    public var signInRenewal: SignInRenewal? {
        if case .signInRenewal(let renewal) = self { return renewal }
        return nil
    }

    public var sessionEndHeard: SessionEndHeard? {
        if case .sessionEnded(let heard) = self { return heard }
        return nil
    }
}

extension GraphError {
    /// What a module's screen says for `differentAccount`. The words the device page already
    /// says when the BitLocker key list's sign-in answered for another account
    /// (`DeviceDetailModel.describeBitLockerList`), so no screen says a refusal was cancelled
    /// (loop task 43: Security, Conditional Access, Tenant Pulse, People and the device
    /// actions record said "Cancelled.").
    public static let differentAccountLine = "Microsoft answered for a different account than yours, so TenantKeep didn't use the answer."
}

/// What the app layer may learn about a call. Typed fields only, by construction.
public struct GraphCallRecord: Sendable, Equatable {
    public let template: String
    public let version: GraphAPIVersion
    public let method: GraphRequest.Method
    /// Nil when no response arrived.
    public let httpStatus: Int?
    public let durationMs: Int
    /// How many times the request was sent again before this outcome: 429s waited out,
    /// and a 503 or 504 retried.
    public let retries: Int
    /// The URL system's error code when the request failed without an HTTP answer (-1009
    /// offline, -1005 a dropped connection, -1001 a timeout, -999 cut off). A number only;
    /// the error's description and failing URL never reach the record.
    public let urlErrorCode: Int?
    /// How the call ended when the client ended it itself, rather than by what Graph
    /// answered: cut off, refused because its session had ended, or refused by the sign-in.
    /// Nil when the call ended on an answer (its `httpStatus`) or on a failed send (its
    /// `urlErrorCode`). Without it each of these had no status and no code, as a dropped
    /// connection does, and was recorded as a transport error, and one that met a 429 first
    /// was recorded as throttled (loop task 42 and its first review).
    public let refusal: GraphCallRefusal?

    /// Graph's `request-id` on the last answer the call met, for a support case. Nil when no
    /// answer came, or when the last send failed without one.
    public let requestId: String?
    /// The client's number for the call, one per call in the process, so a screen's line for
    /// the read can name the call it is the outcome of and the call's own line can point at
    /// it (`GraphCallWatch`, C2). Nil for a record made by hand.
    public let callId: Int?
    /// True when the call ended before anything of it was sent to Graph, whatever the
    /// refusal: at its request for a token (a prompt the person cancelled, or a task cut off
    /// while it waited for the sign-in), or after it and before its first send, refused by
    /// its ended connection, by `stillValid` or by the ledger, or cut off while it waited out
    /// a workload's 429. Each of these is `cancelled` as a send cut off is, or the ledger's
    /// refusal, and only this says it was never sent (C2's first review, R1-4; L6; L7). A
    /// call refused before a retry was sent once, and is false. False for a record made by
    /// hand.
    public let endedBeforeSending: Bool

    /// True when the call ended as `GraphError.cancelled` (`GraphCallRefusal.cancelled`).
    public var cancelled: Bool { refusal == .cancelled }

    /// True when the call was never sent to Graph, whatever ended it: the sign-in refused
    /// the call's token, or its request for one failed or was cancelled, or the call ended
    /// after it and before its first send (`endedBeforeSending`, L7), its task cut off
    /// included. The report's `sent=no`. It was `refusedBySignIn` until L2, when it already
    /// covered calls the sign-in never refused.
    public var neverSent: Bool {
        if endedBeforeSending { return true }
        switch refusal {
        case .consentRequired, .signInSessionEnded, .differentAccount, .signInFailed: return true
        case .cancelled, .tokensSessionEnded, nil: return false
        }
    }

    /// True when the call was refused because Microsoft ended its session: heard by the
    /// sign-in, or kept in the record of the end and found in the ledger.
    public var refusedForEndedSession: Bool {
        refusal == .signInSessionEnded || refusal == .tokensSessionEnded
    }

    /// True when the call ended on a 2xx answer that the client handed back: what a read
    /// whose answer would not decode ended on.
    public var endedOnAnswer: Bool {
        refusal == nil && urlErrorCode == nil && httpStatus.map { (200...299).contains($0) } == true
    }

    public init(template: String, version: GraphAPIVersion, method: GraphRequest.Method,
                httpStatus: Int?, durationMs: Int, retries: Int, urlErrorCode: Int? = nil,
                refusal: GraphCallRefusal? = nil, requestId: String? = nil, callId: Int? = nil,
                endedBeforeSending: Bool = false) {
        self.template = template
        self.version = version
        self.method = method
        self.httpStatus = httpStatus
        self.durationMs = durationMs
        self.retries = retries
        self.urlErrorCode = urlErrorCode
        self.refusal = refusal
        self.requestId = requestId
        self.callId = callId
        self.endedBeforeSending = endedBeforeSending
    }
}

/// The calls one read made through any `GraphClient`, so the screen's line for the read can
/// carry what the client saw for the call it failed on, and that call's own line can point at
/// the screen's instead of counting as a second failure or a success (C2, MASTER-TODO "After
/// 2.1" item 18f, decided by Connor on 2026-12-07: one failure, one outcome).
///
/// A task-local rather than a last-seen box, so a call is attributed to the read that made it
/// and to nothing else: a read beside it on another screen, or the next card's, is not in
/// this watch. Calls made in tasks the read starts (a task group, `async let`) are in it too;
/// a detached task's are not.
public final class GraphCallWatch: @unchecked Sendable {
    @TaskLocal static var current: GraphCallWatch?
    /// The watch around an `unwatched` body, which keeps its calls aside (L7).
    @TaskLocal static var outside: GraphCallWatch?

    private let lock = NSLock()
    private var records: [GraphCallRecord] = []
    /// The calls made within `unwatched` inside this watch, in the order each ended. Never
    /// named as the call a read failed on; named only as one ended session (L7).
    private var asideRecords: [GraphCallRecord] = []
    /// The calls whose answer the client itself could not decode (`decode`, `collection`),
    /// by number, so a read made of calls side by side names the answer that failed it
    /// rather than any that ended on a 200 (C2's second review, R2-1).
    private var undecodable: Set<Int> = []

    public init() {}

    /// Runs `body` with every call made through a `GraphClient` within it kept here.
    public func watching<T>(isolation: isolated (any Actor)? = #isolation,
                            _ body: () async throws -> T) async rethrows -> T {
        try await Self.$current.withValue(self, operation: body, isolation: isolation)
    }

    /// Runs `body` outside any watch: calls made within it, and in tasks it starts, are kept
    /// by no watch, though the client's observer still records each. For reads beside a
    /// watched read whose failure is not that read's: Tenant Pulse's Expiring card's extras,
    /// which fail quietly, so a call of theirs is never named as the call the card failed
    /// on (C2's second and third reviews, R2-2 and R3-2; L6). The watch around it keeps them
    /// aside, for one thing only: a call of theirs that Microsoft's end of the session
    /// refused, or that found nobody signed in after it, is that one ended session
    /// (`callsBehindAnEndedSession`, L7).
    public static func unwatched<T>(isolation: isolated (any Actor)? = #isolation,
                                    _ body: () async throws -> T) async rethrows -> T {
        try await $outside.withValue(current ?? outside, operation: {
            try await $current.withValue(nil, operation: body, isolation: isolation)
        }, isolation: isolation)
    }

    func add(_ record: GraphCallRecord) {
        lock.lock()
        records.append(record)
        lock.unlock()
    }

    func addAside(_ record: GraphCallRecord) {
        lock.lock()
        asideRecords.append(record)
        lock.unlock()
    }

    /// The client could not decode the answer call `id` ended on.
    func noteUndecodable(_ id: Int?) {
        guard let id else { return }
        lock.lock()
        undecodable.insert(id)
        lock.unlock()
    }

    /// Every call made within `watching`, in the order each ended.
    public var calls: [GraphCallRecord] {
        lock.lock()
        defer { lock.unlock() }
        return records
    }

    /// Every call made within `unwatched` inside `watching`, in the order each ended.
    public var callsAside: [GraphCallRecord] {
        lock.lock()
        defer { lock.unlock() }
        return asideRecords
    }

    /// The call a read that failed failed on: the last call made, when it ended as the read
    /// did. A read whose answer would not decode (`decodeFailed`) ended on an answer, so its
    /// call is one that did; any other failure ended on a call that failed. Nil when the last
    /// call does not agree, such as a walk refused between pages after a page that answered:
    /// no call was made for that refusal, and the page before it is not what failed. A walk
    /// whose next link leaves Graph's host is a decode failure of the answer that carried the
    /// link, so that answer is named.
    ///
    /// For a read whose calls run one after another. One whose calls run side by side uses
    /// `concurrentCall(behindFailureThatDecoded:cancelled:)`.
    public func call(behindFailureThatDecoded decodeFailed: Bool) -> GraphCallRecord? {
        guard let last = calls.last, last.endedOnAnswer == decodeFailed else { return nil }
        return last
    }

    /// The call a read failed on when the read makes its calls side by side (`async let`, a
    /// task group), so the last call to end need not be the one whose error the read threw.
    /// Only calls that could have ended the read as it ended are weighed: for a read whose
    /// answer would not decode, the one answer the client could not decode, or, when the
    /// client decoded none of them itself, the one call that ended on an answer; for a
    /// cancelled read, a cancelled call; for any other failure, a call that failed, was not
    /// cancelled (a sibling cut off when another threw is not what failed) and that `matches`
    /// says could have failed the read as it failed (its caller compares the outcome each
    /// would be recorded as, so a sibling that found nobody signed in after another heard
    /// Microsoft's end, or a form refused and passed over before the next one dropped, is not
    /// what failed). When more than one is left they must all have met the same thing
    /// (status, URL system code, refusal, and whether it was sent, L7), and the last is
    /// named; otherwise nil, and the read's line keeps its own code. Tenant Pulse's cards
    /// (C2's first review, R1-2, and its second, R2-1 and R2-3).
    public func concurrentCall(behindFailureThatDecoded decodeFailed: Bool, cancelled: Bool,
                               matching matches: (GraphCallRecord) -> Bool = { _ in true }) -> GraphCallRecord? {
        let calls = self.calls
        if decodeFailed {
            let marked = lock.withLock { undecodable }
            let undecoded = calls.filter { $0.callId.map(marked.contains) == true }
            if !undecoded.isEmpty { return undecoded.count == 1 ? undecoded[0] : nil }
            let answered = calls.filter(\.endedOnAnswer)
            return answered.count == 1 ? answered[0] : nil
        }
        let failed = calls.filter { !$0.endedOnAnswer && $0.cancelled == cancelled && matches($0) }
        guard let last = failed.last else { return nil }
        let same = failed.allSatisfy {
            $0.httpStatus == last.httpStatus && $0.urlErrorCode == last.urlErrorCode && $0.refusal == last.refusal
                && $0.endedBeforeSending == last.endedBeforeSending
        }
        return same ? last : nil
    }

    /// The calls behind a read that failed because Microsoft ended its session, its calls
    /// side by side. Only the first token request refused hears the end; a read beside it
    /// is refused for the same ended session another way (kept in the record of the end and
    /// found in the ledger), or finds nobody signed in, which the client records as consent
    /// required. Each is the one ended session, so the read's line names every one of them
    /// and no line of their own says consent required while the screen says the sign-in
    /// ended (C2's third review, R3-1 and R3-3; L6). The calls kept aside (`unwatched`) are
    /// weighed with the rest, so an extra of a card that heard the end, or found nobody
    /// signed in, is the same one end and not a failure of its own (L7).
    ///
    /// `call` is the one the line carries: the last call the sign-in refused with Microsoft's
    /// end, otherwise the last refused for the ended session, otherwise the last that found
    /// nobody signed in (a read of the card's that heard the end outside this watch). `others`
    /// are the rest of those, in the order they ended. A call that met anything else (a 403,
    /// a dropped connection, a cancellation) is not the end and keeps its own line. Nil when
    /// no call was refused in any of those ways.
    public func callsBehindAnEndedSession() -> (call: GraphCallRecord, others: [GraphCallRecord])? {
        Self.callsBehindAnEndedSession(in: [self])
    }

    /// The same across the watches of several reads that one ended session failed, such as
    /// Tenant Pulse's cards in one load: one line for the end names every call of theirs it
    /// refused, in the order they ended, whichever read heard it (L7).
    public static func callsBehindAnEndedSession(in watches: [GraphCallWatch]) -> (call: GraphCallRecord, others: [GraphCallRecord])? {
        let all = watches.flatMap { $0.calls + $0.callsAside }.enumerated().sorted {
            switch ($0.element.callId, $1.element.callId) {
            case let (a?, b?) where a != b: return a < b
            default: return $0.offset < $1.offset
            }
        }.map(\.element)
        var ended = all.filter { $0.refusedForEndedSession || $0.refusal == .consentRequired }
        let index = ended.lastIndex { $0.refusal == .signInSessionEnded }
            ?? ended.lastIndex { $0.refusal == .tokensSessionEnded }
            ?? ended.indices.last
        guard let index else { return nil }
        let call = ended.remove(at: index)
        return (call, ended)
    }
}

/// One number per call, across every client in the process.
private final class GraphCallNumbers: @unchecked Sendable {
    static let shared = GraphCallNumbers()
    private let lock = NSLock()
    private var last = 0

    func next() -> Int {
        lock.lock()
        defer { lock.unlock() }
        last += 1
        return last
    }
}

/// Why the client ended a call itself, for the record (loop task 42). Each names the error
/// the call threw, so the app's line for the call can say what the module's own line for
/// the same failure says.
public enum GraphCallRefusal: Sendable, Equatable {
    /// Thrown as `GraphError.cancelled`: a read cut off while it was out (-999 in
    /// `urlErrorCode` when the URL system gave it, nothing when the task was cancelled), a
    /// request refused because its session's connection had ended (before the token was
    /// asked for, after a wait, or at send), a sign-in that did not finish, or a request
    /// whose token's session ended in the ledger with no answer from Microsoft kept for it
    /// (a sign-out or an erase in another window, its connection still standing), which
    /// the app treats as nothing to say: what the other window did is what shows. Until
    /// loop task 42c that last was consent required, and a screen said a permission was
    /// missing. A write cut
    /// off while out is not one: it may have reached Microsoft, so it ends as no answer
    /// (`cutOff(_:)`) and stays a transport failure with its -999. A write whose task was
    /// cut off before its first send is one: nothing went (L2's review, R1-3).
    case cancelled
    /// Thrown as `GraphError.consentRequired`: the sign-in had no token for the request
    /// without asking (consent or interaction required, or no account).
    case consentRequired
    /// Thrown as `GraphError.sessionEnded`: Microsoft ended the session the request's token
    /// belongs to, heard by another request and kept in the record of the end
    /// (`SessionEndRecord.answer(endingSession:)`), while its connection still stood. Found
    /// after a workload's hold or before a retry, so nothing more was sent with that token.
    /// Until loop task 42b it was thrown as `consentRequired`, and a screen said a
    /// permission was missing. A sign-out or an organization switch ends the connection
    /// first and is `cancelled`.
    case tokensSessionEnded
    /// Thrown as `GraphError.sessionEnded`: the sign-in met Microsoft's end of the session.
    case signInSessionEnded
    /// Thrown as `GraphError.differentAccount`: the sign-in answered for another account and
    /// the identity guard refused it (loop task 43; it was `cancelled`).
    case differentAccount
    /// Thrown as `GraphError.transport(status: -1)`: the sign-in's request for a token failed
    /// for its own reason (a dropped connection, a tenant mismatch, the library's own error),
    /// so nothing was sent to Graph. The URL system's code, when the sign-in kept one for
    /// this request (`TokenRequestNote`), is the record's `urlErrorCode`. Until C2 the record
    /// had no refusal and no code for it, so it read as a Graph request that got no answer.
    case signInFailed

    /// What the sign-in's refusal, as `token(for:)` throws it, is in the record.
    static func ofSignIn(_ error: GraphError) -> GraphCallRefusal? {
        switch error {
        case .cancelled:       return .cancelled
        case .consentRequired: return .consentRequired
        case .sessionEnded:    return .signInSessionEnded
        case .differentAccount: return .differentAccount
        case .transport:       return .signInFailed
        default:               return nil
        }
    }
}

public struct GraphResponse: Sendable {
    public let status: Int
    public let data: Data
    /// Graph's `request-id`, for a support case.
    public let requestId: String?
    /// The response headers, for the one caller that needs them: a write reading a claims
    /// challenge out of `WWW-Authenticate`. Empty on the validated path.
    public let headers: [String: String]

    public init(status: Int, data: Data, requestId: String?, headers: [String: String] = [:]) {
        self.status = status
        self.data = data
        self.requestId = requestId
        self.headers = headers
    }
}

/// Items gathered across pages, and whether the walk stopped before the end.
public struct GraphCollection<Item: Sendable>: Sendable {
    public let items: [Item]
    /// Where the next page would come from, when the page budget ran out first.
    public let nextLink: URL?
    public var truncated: Bool { nextLink != nil }

    public init(items: [Item], nextLink: URL?) {
        self.items = items
        self.nextLink = nextLink
    }
}

public struct GraphRetryPolicy: Sendable, Equatable {
    /// 429 retries on a retryable request. Writes get none regardless.
    public var maxRetries: Int
    /// Longest Retry-After honoured. Graph can ask for minutes; an admin on a phone will
    /// not wait that long for a list, so beyond this the module hears about it instead.
    public var maxWait: TimeInterval
    /// Wait when Graph sent no Retry-After, or one that could not be read.
    public var defaultWait: TimeInterval
    /// Retries for a 503 or 504 on a retryable request: Graph's brief unavailability, which
    /// a second attempt usually gets past.
    public var serviceRetries: Int

    public init(maxRetries: Int, maxWait: TimeInterval, defaultWait: TimeInterval, serviceRetries: Int = 1) {
        self.maxRetries = maxRetries
        self.maxWait = maxWait
        self.defaultWait = defaultWait
        self.serviceRetries = serviceRetries
    }

    public static let standard = GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2)
    public static let none = GraphRetryPolicy(maxRetries: 0, maxWait: 0, defaultWait: 0, serviceRetries: 0)
}

public final class GraphClient: Sendable {

    public typealias Sleeper = @Sendable (TimeInterval) async throws -> Void
    public typealias Observer = @Sendable (GraphCallRecord) -> Void
    /// Extra seconds added to a wait of the given length.
    public typealias Jitter = @Sendable (TimeInterval) -> TimeInterval

    public static let defaultBase = URL(string: "https://graph.microsoft.com")!

    public static let systemSleep: Sleeper = { seconds in
        try await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
    }

    /// Up to a fifth more, so reads that were throttled together do not all come back in
    /// the same instant and get throttled again.
    public static let systemJitter: Jitter = { wait in
        wait > 0 ? Double.random(in: 0...(wait * 0.2)) : 0
    }

    private let auth: any AuthManaging
    private let base: URL
    private let connection: SessionConnection
    private let retryPolicy: GraphRetryPolicy
    private let observer: Observer?
    private let tracer: GraphResponseTracer
    private let sleep: Sleeper
    private let jitter: Jitter
    private let ledger: SharedSessionLedger
    private let sessionEnds: SessionEndRecord
    private let throttle = Throttle()

    /// - Parameters:
    ///   - session: a URLSession of the caller's own; tests pass one. Nil builds an
    ///     ephemeral one.
    ///   - connection: the app passes the signed-in session's one connection, so every
    ///     service reuses its connections and none sends anything once it has ended. Used
    ///     in place of `session` when given.
    ///   - observer: receives one record per call, success or failure. The app wires it to
    ///     the diagnostics recorder; the Kits never see it.
    ///   - sleep: injected by tests so a 429 retry does not actually wait.
    ///   - jitter: injected by tests so a wait is exact.
    ///   - ledger: whose sessions a paged walk checks between pages. The process's one;
    ///     a test passes its own.
    ///   - sessionEnds: where Microsoft's end of a session is kept, read when the ledger
    ///     says a request's session has ended, to say whether Microsoft ended it and where
    ///     it was heard. The app's one; a test passes its own.
    public init(
        auth: any AuthManaging,
        base: URL = GraphClient.defaultBase,
        session: URLSession? = nil,
        connection: SessionConnection? = nil,
        retryPolicy: GraphRetryPolicy = .standard,
        observer: Observer? = nil,
        tracer: GraphResponseTracer = .shared,
        sleep: @escaping Sleeper = GraphClient.systemSleep,
        jitter: @escaping Jitter = GraphClient.systemJitter,
        ledger: SharedSessionLedger = .process,
        sessionEnds: SessionEndRecord = .standard
    ) {
        self.auth = auth
        self.base = base
        self.connection = connection ?? SessionConnection(session ?? Self.makeSession())
        self.retryPolicy = retryPolicy
        self.observer = observer
        self.tracer = tracer
        self.sleep = sleep
        self.jitter = jitter
        self.ledger = ledger
        self.sessionEnds = sessionEnds
    }

    /// When this client was last told to slow down, per workload. Every retryable request
    /// waits out its own workload's hold before going, so a burst of reads after a 429 waits
    /// once together instead of each meeting its own 429. Graph throttles each service on
    /// its own, so advanced hunting's 429 never holds a read of the sign-in log. Writes never
    /// wait on it: they go when the admin confirmed. Before the third review (S2,
    /// 2026-11-28) there was one hold for every workload.
    private actor Throttle {
        private var until: [String: Date] = [:]

        func hold(_ workload: String, for seconds: TimeInterval, from now: Date = Date()) {
            let end = now.addingTimeInterval(seconds)
            if until[workload].map({ end > $0 }) ?? true { until[workload] = end }
        }

        func remaining(_ workload: String, at now: Date = Date()) -> TimeInterval {
            guard let end = until[workload] else { return 0 }
            return max(0, end.timeIntervalSince(now))
        }
    }

    /// The workload a request belongs to, for the hold after a 429: the first segment of
    /// its path after the version, lowercased, without any function call or query on it.
    /// `/deviceManagement/managedDevices/{id}` is `devicemanagement`, `/auditLogs/signIns`
    /// is `auditlogs`. One exception: advanced hunting (`/security/runHuntingQuery`, or the
    /// same action under its qualified name) is `security.hunting`, its own workload, so a
    /// 429 from a hunting query holds no incidents or Secure Score read (S2 review R1-1).
    static func workload(of path: String) -> String {
        let segments = path.split(separator: "/", omittingEmptySubsequences: true)
            .map { $0.prefix { $0 != "(" && $0 != "?" }.lowercased() }
        let first = segments.first ?? ""
        if first == "security", segments.count > 1, segments[1].hasSuffix("runhuntingquery") {
            return Self.huntingWorkload
        }
        return first
    }

    /// The workload advanced hunting is held under after a 429.
    static let huntingWorkload = "security.hunting"

    /// Ephemeral: no disk cache, no cookie store. Same shape as the sessions the existing
    /// Kits build, written once here.
    ///
    /// - timeout: seconds a request may wait for data. The background check passes less,
    ///   so one slow response cannot hold its run past iOS's thirty seconds.
    public static func makeSession(timeout: TimeInterval = 30) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = timeout
        return URLSession(configuration: cfg)
    }

    /// Microsoft's end of the last session to end in this client's ledger, as this client's
    /// record of the end kept it, while nobody has signed in or restored since
    /// (`SessionEndRecord.endHeard(since:)`): what a service that belongs to that session
    /// says for a decision, though its own requests heard nothing, because a token asked for
    /// now would find nobody signed in, which reads as consent required (loop task C5, 19a).
    /// Nil when no end was heard in this process, when the session ended by a sign-out or an
    /// erase, and once a new session has begun.
    public var sessionEndHeardInProcess: SessionEndHeard? {
        sessionEnds.endHeard(since: ledger)
    }

    // MARK: - building

    public func url(for request: GraphRequest) -> URL {
        var comps = URLComponents(url: base, resolvingAgainstBaseURL: false)!
        comps.path = "/" + request.version.rawValue + request.path
        comps.queryItems = request.query.isEmpty ? nil : request.query
        return comps.url!
    }

    // MARK: - sending

    /// One call, with the 429 policy applied. Throws `GraphError`, or
    /// `RegistrationChecksPassed.writeAppNotChecked` as it is when a write's token, or the
    /// token of a read marked `carriesWriteAppRefusal`, was refused at the organization's
    /// unchecked write app, before anything was sent.
    public func send(_ request: GraphRequest) async throws -> GraphResponse {
        try await perform(url: url(for: request), request: request)
    }

    /// One call whose status is handed back rather than judged, for a write that must
    /// read a 401's claims challenge or a 403 itself. Transport and token failures still
    /// throw; nothing is retried, whatever the status.
    public func sendUnvalidated(_ request: GraphRequest) async throws -> GraphResponse {
        try await perform(url: url(for: request), request: request, validate: false)
    }

    /// The same, asked once more after the token is in hand and before anything is sent:
    /// false means the request is not sent, and this throws `cancelled`. For a resumed
    /// write, whose sign-in can outlast the time its confirmation is good for.
    public func sendUnvalidated(_ request: GraphRequest, sendingOnlyIf stillValid: @escaping @Sendable () -> Bool) async throws -> GraphResponse {
        try await perform(url: url(for: request), request: request, validate: false, token: nil, stillValid: stillValid).response
    }

    /// One call decoded into a model with the Graph date rules applied.
    public func decode<T: Decodable>(_ type: T.Type, from request: GraphRequest) async throws -> T {
        let sent = try await perform(url: url(for: request), request: request, token: nil)
        do {
            return try Self.decoder.decode(T.self, from: sent.response.data)
        } catch {
            GraphCallWatch.current?.noteUndecodable(sent.callId)
            throw GraphError.decodeFailure
        }
    }

    /// Walks `value` across `@odata.nextLink` pages, up to `maxPages`.
    ///
    /// A budget rather than "until exhausted", because a tenant's sign-in log is not
    /// something to page through on a phone. The result says whether it stopped short.
    public func collection<T: Decodable & Sendable>(
        _ type: T.Type,
        from request: GraphRequest,
        maxPages: Int = 20
    ) async throws -> GraphCollection<T> {
        try await collection(type, at: url(for: request), like: request, maxPages: maxPages)
    }

    /// Continues a walk from a `nextLink`, for a load-more row.
    ///
    /// One token for the whole walk, not one per page: MSAL hands out a token with at least
    /// five minutes left, and asking again for every page queued each one behind the
    /// Keychain lookups of every other request in flight.
    ///
    /// So the walk asks the ledger before each page after the first whether the session it
    /// began in still stands. Once that session has ended (a sign-out, Microsoft's end, an
    /// erase, in any window), no further page goes out with its token. When Microsoft ended
    /// it the walk throws `sessionEnded`, with where the end was heard, as a token request
    /// that met the end does (loop task 42b); otherwise `cancelled` (loop task 42c). See
    /// `refusal(endedSession:)`. A session begun since,
    /// even the same person's, is not the walk's. Third review W1, 2026-11-28.
    public func collection<T: Decodable & Sendable>(
        _ type: T.Type,
        at start: URL,
        like request: GraphRequest,
        maxPages: Int = 20
    ) async throws -> GraphCollection<T> {
        var items: [T] = []
        var next: URL? = start
        var pages = 0
        var token: String?
        // The call the last page came from: a next link off Graph's host is a decode failure
        // of the answer that carried it.
        var lastCall: Int?
        let session = ledger.ended
        while let pageURL = next, pages < max(1, maxPages) {
            guard Self.isPageLink(pageURL, on: base) else {
                GraphCallWatch.current?.noteUndecodable(lastCall)
                throw GraphError.decodeFailure
            }
            if pages > 0, ledger.ended != session { throw refusal(endedSession: session).error }
            let sent = try await perform(url: pageURL, request: request, token: token, session: session)
            token = sent.token
            lastCall = sent.callId
            let response = sent.response
            let page: Page<T>
            do {
                page = try Self.decoder.decode(Page<T>.self, from: response.data)
            } catch {
                GraphCallWatch.current?.noteUndecodable(sent.callId)
                throw GraphError.decodeFailure
            }
            items.append(contentsOf: page.value)
            next = page.nextLink.flatMap { URL(string: $0) }
            pages += 1
        }
        return GraphCollection(items: items, nextLink: next)
    }

    /// Whether a page link may be followed. The bearer token goes with every request, so a
    /// link is followed only over https to the host this client was built for. Graph never
    /// sends anything else; this makes sure a response that did could not collect a token.
    public static func isPageLink(_ url: URL, on base: URL = GraphClient.defaultBase) -> Bool {
        url.scheme?.lowercased() == "https" && url.host?.lowercased() == base.host?.lowercased()
    }

    private struct Page<T: Decodable>: Decodable {
        let value: [T]
        let nextLink: String?
        enum CodingKeys: String, CodingKey {
            case value
            case nextLink = "@odata.nextLink"
        }
    }

    private func perform(url: URL, request: GraphRequest, validate: Bool = true) async throws -> GraphResponse {
        try await perform(url: url, request: request, validate: validate, token: nil).response
    }

    /// Sends one request, with a token already held for it or a fresh one, and hands back
    /// the token it used so a paged walk can use it again.
    ///
    /// A 429, 503 or 504 is asked again with the same token, after a wait of up to
    /// `retryPolicy.maxWait`. After a read waits out its workload's hold, and before each
    /// retry, the ledger is asked whether the session the
    /// token belongs to still stands: `session` for a page of a walk, which is the walk's,
    /// and otherwise the session when this request began, before its token was asked for.
    /// Once that session has ended (a sign-out, Microsoft's end, an erase, in any window),
    /// nothing more goes out with its token, and this throws what the walk throws between
    /// pages (Q7's review): `sessionEnded` when Microsoft ended it, otherwise
    /// `cancelled` (`refusal(endedSession:)`). The connection is asked first: once it has ended
    /// (a sign-out or a switch ends it before the ledger) this throws `cancelled`, as the
    /// send itself would (loop task 42).
    private func perform(
        url: URL, request: GraphRequest, validate: Bool = true, token held: String?,
        stillValid: (@Sendable () -> Bool)? = nil, session began: Int? = nil
    ) async throws -> (response: GraphResponse, token: String, callId: Int?) {
        let tokensSession = began ?? ledger.ended
        let started = Date()
        var retries = 0
        var throttledRetries = 0
        var serviceRetries = 0
        var lastStatus: Int?
        // Graph's request-id on that answer, for the record.
        var lastRequestId: String?
        // The URL system's code when the last send failed without an answer, for the record.
        var lastURLErrorCode: Int?
        // Set where the client ends the call itself and the thrown error alone would not say
        // why, for the record.
        var refusal: GraphCallRefusal?
        // Set once a send has gone to the connection, so a call that ends before it, at its
        // token or at any check before the first send, is recorded as never sent, a
        // cancelled prompt included (L6, L7).
        var sentOnce = false

        do {
            // The session this client's connection belongs to has ended: nothing is asked of
            // the sign-in and nothing is sent (loop task 35).
            if connection.hasEnded { throw GraphError.cancelled }
            let token: String
            if let held {
                token = held
            } else {
                // The sign-in leaves the URL system's code of a token request that failed
                // on the network here, for this call's record (item 20).
                let note = TokenRequestNote()
                do {
                    token = try await TokenRequestNote.$current.withValue(note) {
                        try await self.token(for: request)
                    }
                } catch let error as GraphError {
                    refusal = GraphCallRefusal.ofSignIn(error)
                    if refusal == .signInFailed { lastURLErrorCode = note.urlErrorCode }
                    throw error
                }
            }
            if let stillValid, !stillValid() { throw GraphError.cancelled }
            // A read waits out a 429 another request to the same workload already met, once,
            // before going.
            let workload = Self.workload(of: request.path)
            if request.isRetryable {
                let pause = await throttle.remaining(workload)
                if pause > 0 {
                    try await sleep(pause + jitter(pause))
                    // That wait can be up to a minute: the token goes only while its session
                    // stands, as on a retry (Q23a review, R1-2).
                    // The connection first: a sign-out or a switch ends it before the
                    // ledger, and a request it refuses is cancelled (loop task 42, R1-1).
                    if connection.hasEnded { throw GraphError.cancelled }
                    if ledger.ended != tokensSession {
                        let refused = self.refusal(endedSession: tokensSession)
                        refusal = refused.recorded
                        throw refused.error
                    }
                }
            }
            while true {
                // A retry, after a wait: only while the token's session stands.
                if retries > 0 {
                    if connection.hasEnded { throw GraphError.cancelled }
                    if ledger.ended != tokensSession {
                        let refused = self.refusal(endedSession: tokensSession)
                        refusal = refused.recorded
                        throw refused.error
                    }
                }
                var urlRequest = URLRequest(url: url)
                urlRequest.httpMethod = request.method.rawValue
                urlRequest.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
                urlRequest.setValue("application/json", forHTTPHeaderField: "Accept")
                if let body = request.body {
                    urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
                    urlRequest.httpBody = body
                }
                for (name, value) in request.headers {
                    urlRequest.setValue(value, forHTTPHeaderField: name)
                }

                let data: Data
                let response: URLResponse
                // What an earlier attempt met is not this send's: a 503 retried that then
                // fails without an answer is recorded with that failure's code alone, not
                // `http=503 urlError=-1005` (item 8). A refusal heard at the top of this
                // attempt, by the connection or the ledger, keeps the status the attempt before
                // it met; one heard by the send itself, below, has none. Both are recorded as
                // cancelled.
                lastStatus = nil
                lastRequestId = nil
                // A task already cut off when its first send begins sends nothing: it ends
                // here, recorded as never sent, as a cut-off at any earlier check is (L7
                // review, R1-3). It went to the connection and was recorded as sent. A write
                // too is `cancelled` here, as at every check before its first send, not the
                // "no answer" of a write cut off while out, which says it may have arrived:
                // nothing went, as its record says (L2's review, R1-3).
                if !sentOnce, Task.isCancelled { throw GraphError.cancelled }
                // A retry follows an answer, so an earlier send went out whatever this one meets.
                let sentBefore = sentOnce
                sentOnce = true
                do {
                    // Refused without a request once the connection has ended, a 429's or a
                    // 503's retry after its wait included: nothing was sent, so a write is
                    // cancelled too, not "no answer".
                    (data, response) = try await connection.data(for: urlRequest)
                } catch is SessionConnectionEnded {
                    sentOnce = sentBefore
                    throw GraphError.cancelled
                } catch is CancellationError {
                    throw Self.cutOff(request)
                } catch let error as URLError where error.code == .cancelled {
                    lastURLErrorCode = error.code.rawValue
                    throw Self.cutOff(request)
                } catch {
                    lastURLErrorCode = (error as? URLError)?.code.rawValue
                    throw GraphError.transport(status: -1)
                }

                guard let http = response as? HTTPURLResponse else {
                    throw GraphError.transport(status: -1)
                }
                lastStatus = http.statusCode
                lastRequestId = http.value(forHTTPHeaderField: "request-id")
                if !(200...299).contains(http.statusCode) {
                    tracer.recordFailure(http)
                }

                if http.statusCode == 429 {
                    // Every read this client sends to this workload waits this out, not only
                    // this one, for as long as Graph asked, up to a minute. A write's 429
                    // holds its workload's reads the same way; the write itself is not sent
                    // again.
                    let asked = Self.retryAfter(http) ?? retryPolicy.defaultWait
                    await throttle.hold(workload, for: min(asked, Self.longestHold))
                    // Asked again only when Graph's wait is one this client keeps: never
                    // sooner than Graph said. A longer one goes back to the caller with
                    // Graph's number, and a fill decides from it (FillRetry). Before the
                    // second review (R2-27, 2026-11-24) a Retry-After of 30 was asked again
                    // at 10 and 20 seconds.
                    if request.isRetryable, throttledRetries < retryPolicy.maxRetries, asked <= retryPolicy.maxWait {
                        throttledRetries += 1
                        retries += 1
                        try await sleep(asked + jitter(asked))
                        continue
                    }
                }

                if http.statusCode == 503 || http.statusCode == 504,
                   request.isRetryable, serviceRetries < retryPolicy.serviceRetries,
                   (Self.retryAfter(http) ?? retryPolicy.defaultWait) <= retryPolicy.maxWait {
                    serviceRetries += 1
                    retries += 1
                    let wait = Self.retryAfter(http) ?? retryPolicy.defaultWait
                    try await sleep(wait + jitter(wait))
                    continue
                }

                if validate {
                    // A read only. A write sent here keeps reading a 401 as before.
                    if request.isRetryable, let renewal = SignInRenewal.from(http, scopes: request.scopes, auth: auth) {
                        throw GraphError.signInRenewal(renewal)
                    }
                    // A read's 401 without a challenge: the account cannot read this, as
                    // far as the screen can tell. A write's stays consent required.
                    if request.isRetryable, http.statusCode == 401 {
                        throw GraphError.unauthorized
                    }
                    try Self.validate(http, data: data)
                }
                let callId = record(request, status: http.statusCode, started: started, retries: retries,
                                    requestId: lastRequestId)
                var headers: [String: String] = [:]
                if !validate {
                    for (key, value) in http.allHeaderFields {
                        if let key = key as? String, let value = value as? String { headers[key] = value }
                    }
                }
                let graphResponse = GraphResponse(
                    status: http.statusCode,
                    data: data,
                    requestId: http.value(forHTTPHeaderField: "request-id"),
                    headers: headers)
                return (graphResponse, token, callId)
            }
        } catch let error as GraphError {
            record(request, status: lastStatus, started: started, retries: retries, urlErrorCode: lastURLErrorCode,
                   refusal: refusal ?? (error == .cancelled ? .cancelled : nil), requestId: lastRequestId,
                   endedBeforeSending: !sentOnce)
            throw error
        } catch let error as AuthError where Self.isWriteAppRefusal(error) {
            // A write's token refused at the organization's unchecked write app, or at a
            // write app its app registrations do not name (A5e), or a read's that asked for
            // the refusal (`token(for:)`): recorded as a sign-in that failed, never sent, and
            // thrown as it is (A5c item 5, A5d item 1).
            record(request, status: nil, started: started, retries: retries, urlErrorCode: nil,
                   refusal: .signInFailed, requestId: nil, endedBeforeSending: true)
            throw error
        } catch {
            // Only the injected sleep can throw anything else, and it throws on cancellation.
            record(request, status: lastStatus, started: started, retries: retries, urlErrorCode: lastURLErrorCode,
                   refusal: .cancelled, requestId: lastRequestId, endedBeforeSending: !sentOnce)
            throw GraphError.cancelled
        }
    }

    /// What a request whose token's session, `session` by the ledger's count, has ended in
    /// the ledger is refused with, its connection still standing: the error thrown and the
    /// record's refusal.
    ///
    /// When Microsoft ended that session, the answer is kept in the record of the end
    /// (`SessionEndRecord.answer(endingSession:)`), by whichever request heard it, in this
    /// process: `sessionEnded`, with where it was heard read from that answer, as the sign-in
    /// screen reads it (`SessionEndHeard.from`): an end heard in a customer names none, since
    /// the record names nobody, and every other is home. Before loop task 42b this was
    /// `consentRequired`, and a screen said its organization had not granted a permission.
    /// Otherwise (a sign-out or an erase in another window, before this connection ends),
    /// `cancelled`, as a request that window's end cut off is: the screen shows no failure,
    /// and what the other window did is what shows (Connor, 2026-12-06, loop task 42c). It
    /// was `consentRequired`, and a screen said a permission was missing.
    ///
    /// Only a read ever comes here: a write is never held for a workload and never retried,
    /// so neither check that calls this runs for one.
    private func refusal(endedSession session: Int) -> (error: GraphError, recorded: GraphCallRefusal) {
        guard let standing = sessionEnds.answer(endingSession: session), standing.endsTheSession else {
            return (.cancelled, .cancelled)
        }
        return (.sessionEnded(SessionEndHeard.from(standing, askedIn: nil, name: { _ in nil })), .tokensSessionEnded)
    }

    private func token(for request: GraphRequest) async throws -> String {
        do {
            if let claims = request.claims {
                return try await auth.token(scopes: request.scopes, claims: claims, allowInteractive: request.allowInteractive)
            }
            return try await auth.token(scopes: request.scopes, allowInteractive: request.allowInteractive)
        } catch let error as AuthError {
            switch error {
            case .consentRequired, .interactionRequired, .noAccount:
                throw GraphError.consentRequired
            // Microsoft's end of the session, carried through with where it was heard, so a
            // screen says the sign-in ended rather than that a permission is missing (M4).
            case .sessionEnded(let heard):
                throw GraphError.sessionEnded(heard)
            case .userCancelled:
                throw GraphError.cancelled
            // A different person signed in at the prompt. Their session was discarded and
            // nothing was sent. Carried through as what it is, so every module records the
            // guard's refusal as the sign-in does (loop task 43); it was `cancelled`.
            case .differentAccount:
                throw GraphError.differentAccount
            case .tenantMismatch, .underlying:
                // A write's token refused because the organization's write app has not
                // passed the checks, or because its app registrations name no write app
                // (`AuthError.noWriteApp`, A5e): nothing was sent. Carried through as it is,
                // so `ActionRunner` says the plain line instead of a transport failure's "may
                // still have arrived" (A5c item 5). A read keeps the transport failure,
                // unless it asked for the refusal (`carriesWriteAppRefusal`, A5d item 1).
                if !request.isRetryable || request.carriesWriteAppRefusal,
                   Self.isWriteAppRefusal(error) { throw error }
                throw GraphError.transport(status: -1)
            }
        } catch is CancellationError {
            throw GraphError.cancelled
        } catch {
            throw GraphError.transport(status: -1)
        }
    }

    /// One record per call, to the observer and to the read watching it (`GraphCallWatch`),
    /// which has it before the call's error reaches the screen. Hands back the call's number,
    /// nil when nobody keeps the record.
    @discardableResult
    private func record(_ request: GraphRequest, status: Int?, started: Date, retries: Int, urlErrorCode: Int? = nil,
                        refusal: GraphCallRefusal? = nil, requestId: String? = nil,
                        endedBeforeSending: Bool = false) -> Int? {
        let watch = GraphCallWatch.current
        let aside = watch == nil ? GraphCallWatch.outside : nil
        guard observer != nil || watch != nil || aside != nil else { return nil }
        let record = GraphCallRecord(
            template: request.template,
            version: request.version,
            method: request.method,
            httpStatus: status,
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            retries: retries,
            urlErrorCode: urlErrorCode,
            refusal: refusal,
            requestId: requestId,
            callId: GraphCallNumbers.shared.next(),
            endedBeforeSending: endedBeforeSending)
        watch?.add(record)
        aside?.addAside(record)
        observer?(record)
        return record.callId
    }

    // MARK: - validating

    static func validate(_ http: HTTPURLResponse, data: Data) throws {
        switch http.statusCode {
        case 200...299: return
        case 401: throw GraphError.consentRequired
        case 403: throw GraphError.notAuthorized
        case 404: throw GraphError.notFound
        case 400: throw GraphError.badRequest(code: errorCode(data))
        case 429: throw GraphError.throttled(retryAfter: retryAfter(http))
        case 500...599: throw GraphError.serviceUnavailable(status: http.statusCode)
        default: throw GraphError.transport(status: http.statusCode)
        }
    }

    /// The longest a workload's reads are held back after a 429: a minute, as a fill's own
    /// wait.
    static let longestHold: TimeInterval = 60

    /// A request stopped while it was out: a cancelled read is a cancellation, but a write
    /// may already have reached Microsoft, so it is "no answer", which says the request may
    /// have arrived. Before the second review (R2-21, 2026-11-24) a write cut off by a
    /// sign-out or a switch of organization was shown and logged as cancelled.
    static func cutOff(_ request: GraphRequest) -> GraphError {
        request.isRetryable ? .cancelled : .transport(status: 0)
    }

    /// The two refusals of a token at the organization's write app, before anything is
    /// sent: not passed the checks, or not named by its app registrations at all (A5e).
    static func isWriteAppRefusal(_ error: AuthError) -> Bool {
        error == RegistrationChecksPassed.writeAppNotChecked || error == AuthError.noWriteApp
    }

    /// Seconds from `Retry-After`. Graph sends an integer; the HTTP-date form is ignored
    /// and falls back to the policy default.
    static func retryAfter(_ http: HTTPURLResponse) -> TimeInterval? {
        guard let raw = http.value(forHTTPHeaderField: "Retry-After")?
                .trimmingCharacters(in: .whitespacesAndNewlines),
              let seconds = TimeInterval(raw), seconds >= 0
        else { return nil }
        return seconds
    }

    /// Graph's error code alone. The message beside it is prose and stays out.
    static func errorCode(_ data: Data) -> String? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let error = json["error"] as? [String: Any],
              let code = error["code"] as? String, !code.isEmpty
        else { return nil }
        return code
    }

    // MARK: - decoding

    /// Graph's dates, which carry up to seven fractional digits where Foundation reads three.
    /// Built once: decoding does not change it, and a decoder per call and per page added up.
    public static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let raw = try container.decode(String.self)
            guard let date = GraphDates.parse(raw) else {
                throw DecodingError.dataCorruptedError(
                    in: container, debugDescription: "not an ISO 8601 date")
            }
            return date
        }
        return decoder
    }()
}

public enum GraphDates {

    /// Parses `2026-10-25T12:34:56Z` and `2026-10-25T12:34:56.1234567Z` alike.
    ///
    /// Fractions are cut to three digits before parsing rather than dropped, so two
    /// events inside the same second still order correctly in a sign-in list.
    public static func parse(_ raw: String) -> Date? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let dot = value.firstIndex(of: ".") else {
            return plain.date(from: value)
        }
        let afterDot = value[value.index(after: dot)...]
        let digits = afterDot.prefix { $0.isNumber }
        let rest = afterDot.dropFirst(digits.count)
        let threeDigits = String(digits.prefix(3)).padding(toLength: 3, withPad: "0", startingAt: 0)
        return fractional.date(from: String(value[..<dot]) + "." + threeDigits + String(rest))
    }

    // Built once. They were computed properties, so every date parsed built a formatter:
    // thousands for one Expiring Credentials load. ISO8601DateFormatter is thread-safe.
    private static let plain: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter
    }()

    private static let fractional: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()
}
