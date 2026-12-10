import Foundation

// Sending one request to Kainor's feedback service (`feedback/README.md`), with App Attest.
//
// 1. The install's App Attest key: made once and its ID kept in the seventh Keychain item
//    before anything else, then attested over a challenge from `POST /feedback/attest/challenge`
//    at `POST /feedback/attest`. A refused challenge gets a new one; a key App Attest no longer
//    knows (the app was deleted and installed again, which keeps the Keychain item but not
//    the key) is made again.
// 2. `POST /feedback` with an assertion over "POST /feedback", a line feed and the body. A
//    `401 not_genuine` gets one new assertion, as the README says, since the service cannot
//    tell a write it retried from a replay.
// 3. A send whose answer was lost (a dropped connection) keeps its reply token, so sending the
//    same draft again sends the same token. The service then answers `409 token_used`, and the
//    reference is looked up with `GET /feedback/threads` before a new token is made, so the
//    report is not filed twice. The token is kept in the seventh Keychain item with the
//    SHA-256 that tells the same request (kind, text and reply email, never the report), so a
//    relaunch between the drop and the retry keeps it too (loop F3d).
// 4. My Requests (loop F4): `GET /feedback/threads` for the kept tokens and
//    `POST /feedback/threads/{ref}/reply` for an answer, with the same key. An answer whose
//    response was lost keeps its reply ID, so trying the same text again sends the same ID; the
//    service then answers `409 reply_used` instead of posting it twice, which is taken as sent.
//
// 5. Find my requests (loop F5): `POST /feedback/recover/start` with the email, then
//    `POST /feedback/recover/finish` with the email and the code, each with an assertion over
//    the route, a line feed and the body. The requests found come back with new reply tokens
//    and are merged into the seventh Keychain item. Neither is repeated after an answer.
//
// 6. Notify me of replies (loop F7b): `POST /feedback/push` with the request's reply token and,
//    to turn it on, this launch's push address and the build's environment, with an assertion
//    over the route, a line feed and the body. Not repeated after an answer.
//
// One call at a time, across every sender in the process (`FeedbackCallGate`): the service
// needs a key's assertions in the order they were made.
// Nothing here logs. A failure is recorded by kind in `FeedbackFailureLog`, never the text.

/// Why a send did not go, by kind. The only thing about a failed send that is recorded.
public enum FeedbackFailure: String, CaseIterable, Sendable {
    /// App Attest, or the service's check of it, refused.
    case attestRefused
    /// The service's limit for this install or address.
    case rateLimited
    /// No answer from the service.
    case network
    /// The service answered with something else: unavailable, or a request it would not take.
    case service
    /// The Keychain item could not be read, so nothing was sent.
    case keychain

    public var line: String {
        switch self {
        case .attestRefused:
            "The feedback service couldn't confirm this is the genuine app, so email it to Kainor instead."
        case .rateLimited:
            "This phone has sent too many requests for now. Try again later, or email it to Kainor instead."
        case .network:
            "The feedback service couldn't be reached. Check the connection and try again, or email it to Kainor instead."
        case .service:
            "The feedback service couldn't take it just now. Try again shortly, or email it to Kainor instead."
        case .keychain:
            "This phone couldn't read where it keeps your requests, so nothing was sent. Email it to Kainor instead."
        }
    }
}

public enum FeedbackSendOutcome: Equatable, Sendable {
    /// Sent, with the service's reference. `kept` is false when the Keychain would not take it.
    case sent(reference: String, kept: Bool)
    case failed(FeedbackFailure)
}

/// The service's routes (`feedback/README.md`), written without the leading slash, which the
/// address and the signed client data add.
public enum FeedbackPath {
    public static let send = "feedback"
    public static let threads = "feedback/threads"
    public static let challenge = "feedback/attest/challenge"
    public static let attest = "feedback/attest"
    public static let recoverStart = "feedback/recover/start"
    public static let recoverFinish = "feedback/recover/finish"
    public static let push = "feedback/push"

    /// `feedback/threads/{ref}/reply`, for a reference as the service hands them out (TK and
    /// digits) only, so nothing kept can put anything else in the path. Nil otherwise.
    public static func reply(_ reference: String) -> String? {
        guard FeedbackReference.isValid(reference) else { return nil }
        // Joined, so no literal here starts with "/" and a name, which the Graph manifest
        // scan (GraphManifestTests) would take for a Graph path.
        return [threads, reference, "reply"].joined(separator: "/")
    }
}

public protocol FeedbackTransport: Sendable {
    /// The answer's body and HTTP status. Throws when there was no answer.
    func perform(_ request: URLRequest) async throws -> (Data, Int)
}

/// An ephemeral session: no cookies, no cache, nothing kept on disk.
public struct URLSessionFeedbackTransport: FeedbackTransport {
    public init() {}

    public static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 30
        return URLSession(configuration: configuration)
    }()

    public func perform(_ request: URLRequest) async throws -> (Data, Int) {
        let (data, response) = try await Self.session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        return (data, http.statusCode)
    }
}

@MainActor
public final class FeedbackSender {
    nonisolated deinit {} // DeinitPathTests

    public static let tokensHeader = "X-Feedback-Tokens"
    public static let keyHeader = "X-Attest-Key-Id"
    public static let assertionHeader = "X-Attest-Assertion"

    private let base: URL
    private let transport: any FeedbackTransport
    private let attest: any FeedbackAttesting
    private let store: any FeedbackRecordStoring
    private let failures: FeedbackFailureLog
    private let now: () -> Date
    /// One call at a time across every sender in the process (loop F4): Send Feedback's and
    /// My Requests' each hold one, and the service needs a key's assertions in order.
    private let gate: FeedbackCallGate

    /// The request of the last send that was not answered with a reference
    /// (`FeedbackDraft.retryMatch(token:)`), and the token it went with: any send that got as
    /// far as making a token and then failed, a lost answer, a 429, a 400 or a refused
    /// attestation alike. Also kept in the seventh Keychain item, so a relaunch keeps it (loop
    /// F3d); this copy covers a launch whose Keychain write failed.
    private var pending: (draft: String, token: String)?

    /// The token in memory, when `draft` is the request it went with.
    private func pendingToken(for draft: FeedbackDraft) -> String? {
        guard let pending, pending.draft == draft.retryMatch(token: pending.token) else { return nil }
        return pending.token
    }

    /// Whether the last send made a token and was not answered with a reference, so the
    /// token is kept for trying the same draft again. Any failure after the Keychain read,
    /// not only a lost answer (review note R1-3 of F3c).
    public var hasUnansweredSend: Bool { pending != nil }

    /// The token of that send, or nil: the shelf keeps another window's in the item while it
    /// lets go of this window's (loop F7e).
    public var unansweredToken: String? { pending?.token }

    /// For each request, by `FeedbackReference.key`, the last answer that did not get a
    /// settled answer from the service and the reply ID it went with, so the same text tried
    /// again goes with the same ID and the service does not post it twice. In memory only.
    private var pendingReplies: [String: (text: String, replyId: String)] = [:]

    public init(base: URL, transport: any FeedbackTransport = URLSessionFeedbackTransport(), attest: any FeedbackAttesting = DeviceAppAttest(),
         store: any FeedbackRecordStoring, failures: FeedbackFailureLog = .shared, now: @escaping () -> Date = Date.init,
         gate: FeedbackCallGate? = nil) {
        self.base = base
        self.transport = transport
        self.attest = attest
        self.store = store
        self.failures = failures
        self.now = now
        self.gate = gate ?? .shared
    }

    private struct Stop: Error {
        let failure: FeedbackFailure
        var http: Int? = nil
    }

    /// App Attest no longer knows the key.
    private struct KeyGone: Error {}

    private struct Answer {
        let status: Int
        let body: Data
        var code: String? { (try? JSONSerialization.jsonObject(with: body) as? [String: Any])?["error"] as? String }
        func string(_ name: String) -> String? { (try? JSONSerialization.jsonObject(with: body) as? [String: Any])?[name] as? String }
    }

    /// Waits for this call's turn at the gate. False when an organization's erase removed the
    /// feedback item while the call waited (W1 R2-2, loop F7e): the call then sends nothing and
    /// writes nothing, as it would write the item back, with a new App Attest key ID if
    /// nothing else. The gate is held either way, and left by the caller.
    private func turn() async -> Bool {
        let asked = gate.erasures
        await gate.enter()
        return gate.erasures == asked
    }

    public func send(_ draft: FeedbackDraft) async -> FeedbackSendOutcome {
        let inTurn = await turn()
        defer { gate.leave() }
        do {
            guard inTurn else { throw Stop(failure: .keychain) }
            return try await sendChecked(draft)
        } catch let stop as Stop {
            await failures.record(stop.failure, httpStatus: stop.http)
            return .failed(stop.failure)
        } catch {
            await failures.record(.service, httpStatus: nil)
            return .failed(.service)
        }
    }

    private func sendChecked(_ draft: FeedbackDraft) async throws -> FeedbackSendOutcome {
        var record: FeedbackKeychainRecord
        do { record = try store.load() } catch { throw Stop(failure: .keychain) }

        // The same request again, whether or not its report has finished building since, and
        // after a relaunch too (loop F3d), goes with the same token.
        var token = try pendingToken(for: draft) ?? record.pendingToken(for: draft) ?? newToken()
        keepPending(token: token, draft: draft, record: &record)
        var keyRenewed = false
        var tokenRenewed = false

        while true {
            let keyId = try await attestedKey(&record)
            let body: Data
            do { body = try FeedbackSendBody(draft: draft, token: token).encoded() } catch { throw Stop(failure: .service) }
            let answer: Answer
            do {
                answer = try await asserted(method: "POST", path: FeedbackPath.send, body: body, signed: body, headers: [:], keyId: keyId, record: &record)
            } catch is KeyGone {
                guard !keyRenewed else { throw Stop(failure: .attestRefused) }
                keyRenewed = true
                record.forgetAttestKey()
                try save(record)
                continue
            }
            switch answer.status {
            case 201:
                guard let reference = answer.string("reference"), !reference.isEmpty else { throw Stop(failure: .service, http: 201) }
                return finish(reference: reference, token: token, kind: draft.kind, record: &record)
            case 409 where answer.code == "token_used":
                // The first try of this send may have landed: ask which request holds the token.
                if let reference = try await lookUp(token: token, keyId: keyId, record: &record) {
                    return finish(reference: reference, token: token, kind: draft.kind, record: &record)
                }
                guard !tokenRenewed else { throw Stop(failure: .service, http: 409) }
                tokenRenewed = true
                token = try newToken()
                keepPending(token: token, draft: draft, record: &record)
            default:
                throw Self.stop(for: answer)
            }
        }
    }

    /// Keeps `token` for a retry of `draft`, in memory and in the Keychain item before it is
    /// sent. A Keychain write that fails does not stop the send: the copy in memory still
    /// covers this launch.
    private func keepPending(token: String, draft: FeedbackDraft, record: inout FeedbackKeychainRecord) {
        pending = (draft.retryMatch(token: token), token)
        record.keepPending(token: token, draft: draft)
        try? store.save(record)
    }

    private func finish(reference: String, token: String, kind: FeedbackKind, record: inout FeedbackKeychainRecord) -> FeedbackSendOutcome {
        pending = nil
        record.settlePending(token: token)
        record.add(.init(reference: reference, token: token, sent: now(), kind: kind.rawValue))
        let kept = (try? store.save(record)) != nil
        return .sent(reference: reference, kept: kept)
    }

    private func newToken() throws -> String {
        guard let token = FeedbackToken.make() else { throw Stop(failure: .service) }
        return token
    }

    private func save(_ record: FeedbackKeychainRecord) throws {
        do { try store.save(record) } catch { throw Stop(failure: .keychain) }
    }

    private static func stop(for answer: Answer) -> Stop {
        switch answer.status {
        case 429: Stop(failure: .rateLimited, http: 429)
        case 401: Stop(failure: .attestRefused, http: 401)
        default: Stop(failure: .service, http: answer.status)
        }
    }

    /// The reference of the request that holds `token`, or nil when the service knows none.
    private func lookUp(token: String, keyId: String, record: inout FeedbackKeychainRecord) async throws -> String? {
        let answer: Answer
        do {
            answer = try await asserted(method: "GET", path: FeedbackPath.threads, body: nil, signed: Data(token.utf8),
                                        headers: [Self.tokensHeader: token], keyId: keyId, record: &record)
        } catch is KeyGone {
            throw Stop(failure: .attestRefused)
        }
        guard answer.status == 200 else { throw Self.stop(for: answer) }
        guard let object = try? JSONSerialization.jsonObject(with: answer.body) as? [String: Any],
              let threads = object["threads"] as? [[String: Any]] else { throw Stop(failure: .service, http: 200) }
        return threads.compactMap { $0["reference"] as? String }.first { !$0.isEmpty }
    }

    // MARK: - threads and answers (loop F4)

    /// `GET /feedback/threads` for `tokens`, at most `FeedbackThreadsPage.size` to a call, in
    /// pages one after another. Nothing is sent for an empty list. A page that fails stops
    /// the read: what earlier pages returned is kept, and the failure is recorded by kind
    /// and status, never a token.
    public func threads(tokens: [String]) async -> FeedbackThreadsRead {
        let pages = FeedbackThreadsPage.pages(tokens)
        guard !pages.isEmpty else { return FeedbackThreadsRead() }
        let inTurn = await turn()
        defer { gate.leave() }
        var read = FeedbackThreadsRead()
        do {
            guard inTurn else { throw Stop(failure: .keychain) }
            var record: FeedbackKeychainRecord
            do { record = try store.load() } catch { throw Stop(failure: .keychain) }
            for page in pages {
                read.threads += try await threadsPage(page, record: &record)
                read.answered.formUnion(page)
            }
        } catch {
            let stop = error as? Stop ?? Stop(failure: .service)
            await failures.record(stop.failure, httpStatus: stop.http, operation: .read)
            read.failure = stop.failure
        }
        return read
    }

    private func threadsPage(_ page: [String], record: inout FeedbackKeychainRecord) async throws -> [FeedbackThread] {
        let header = page.joined(separator: ",")
        var keyRenewed = false
        while true {
            let keyId = try await attestedKey(&record)
            let answer: Answer
            do {
                answer = try await asserted(method: "GET", path: FeedbackPath.threads, body: nil, signed: Data(header.utf8),
                                            headers: [Self.tokensHeader: header], keyId: keyId, record: &record)
            } catch is KeyGone {
                guard !keyRenewed else { throw Stop(failure: .attestRefused) }
                keyRenewed = true
                record.forgetAttestKey()
                try save(record)
                continue
            }
            guard answer.status == 200 else { throw Self.stop(for: answer) }
            guard let threads = FeedbackThread.parse(answer.body) else { throw Stop(failure: .service, http: 200) }
            return threads
        }
    }

    /// `POST /feedback/threads/{ref}/reply`: the person's answer, with an assertion over the
    /// route with the reference as in the path, a line feed and the body. Never retried after
    /// an answer from the service but `401 not_genuine`, which the service refuses before it
    /// writes anything. A failure is recorded by kind and status, never the text or the token.
    public func reply(reference: String, token: String, text: String) async -> FeedbackAnswerOutcome {
        let inTurn = await turn()
        defer { gate.leave() }
        let outcome: FeedbackAnswerOutcome
        var http: Int?
        do {
            guard inTurn else { throw Stop(failure: .keychain) }
            (outcome, http) = try await replyChecked(reference: reference, token: token, text: text)
        } catch {
            let stop = error as? Stop ?? Stop(failure: .service)
            (outcome, http) = (.failed(stop.failure), stop.http)
        }
        // A failure may have reached the issue, so its reply ID is kept for trying again.
        if case .failed = outcome {} else { pendingReplies[FeedbackReference.key(reference)] = nil }
        if let kind = outcome.recordedKind {
            await failures.record(kind, httpStatus: http, operation: .answer)
        }
        return outcome
    }

    private func replyChecked(reference: String, token: String, text: String) async throws -> (FeedbackAnswerOutcome, Int?) {
        guard let path = FeedbackPath.reply(reference) else { return (.notOnRecord, nil) }
        var record: FeedbackKeychainRecord
        do { record = try store.load() } catch { throw Stop(failure: .keychain) }
        let key = FeedbackReference.key(reference)
        let replyId: String
        if let pending = pendingReplies[key], pending.text == text {
            replyId = pending.replyId
        } else {
            replyId = try newToken()
        }
        pendingReplies[key] = (text, replyId)
        let body: Data
        do { body = try FeedbackReplyBody(text: text, token: token, replyId: replyId).encoded() } catch { throw Stop(failure: .service) }
        var keyRenewed = false
        while true {
            let keyId = try await attestedKey(&record)
            let answer: Answer
            do {
                answer = try await asserted(method: "POST", path: path, body: body, signed: body, headers: [:], keyId: keyId, record: &record)
            } catch is KeyGone {
                guard !keyRenewed else { throw Stop(failure: .attestRefused) }
                keyRenewed = true
                record.forgetAttestKey()
                try save(record)
                continue
            }
            switch answer.status {
            case 201: return (.sent, 201)
            // An earlier try of this same answer reached the issue, though its answer was lost.
            case 409 where answer.code == "reply_used": return (.sent, 409)
            case 409 where answer.code == "thread_closed": return (.closed, 409)
            // The service's own 410 only, as with 404: any other leaves the box open (R2-2).
            case 410 where answer.code == "thread_gone": return (.gone, 410)
            // The service's own 404 only. Any other (a host without the route, something in
            // front of the service) is a failure that leaves the box open and offers no
            // removal, so the only copy of the token is not given up on it (R1-2).
            case 404 where answer.code == "not_found": return (.notOnRecord, 404)
            default: throw Self.stop(for: answer)
            }
        }
    }

    // MARK: - recovery by email (loop F5)

    /// `POST /feedback/recover/start`: asks the service to mail a code to `email`, with an
    /// assertion over the route, a line feed and the body. The service answers the same whether
    /// or not any request has the address. A failure is recorded by kind and status, never the
    /// address.
    public func recoverStart(email: String) async -> FeedbackRecoveryStart {
        let inTurn = await turn()
        defer { gate.leave() }
        do {
            guard inTurn else { throw RecoveryStop(failure: .keychain) }
            let body = try Self.recoveryBody(["email": email])
            var record: FeedbackKeychainRecord
            do { record = try store.load() } catch { throw RecoveryStop(failure: .keychain) }
            let answer = try await recoveryCall(path: FeedbackPath.recoverStart, body: body, record: &record)
            switch answer.status {
            case 202: return .asked
            default: throw Self.recoveryStop(for: answer)
            }
        } catch {
            let stop = Self.recoveryStop(for: error)
            await failures.record(recovery: stop.failure, httpStatus: stop.http, operation: .recoverStart)
            return .failed(stop.failure)
        }
    }

    /// `POST /feedback/recover/finish`: sends the address and the code. On the right code the
    /// service answers with each request it found and a new reply token for it, and they are
    /// merged into the Keychain item (`FeedbackKeychainRecord.merge(recovered:)`). A failure is
    /// recorded by kind and status, never the address or the code.
    public func recoverFinish(email: String, code: String) async -> FeedbackRecoveryFinish {
        let inTurn = await turn()
        defer { gate.leave() }
        do {
            guard inTurn else { throw RecoveryStop(failure: .keychain) }
            let body = try Self.recoveryBody(["email": email, "code": code])
            var record: FeedbackKeychainRecord
            do { record = try store.load() } catch { throw RecoveryStop(failure: .keychain) }
            let answer = try await recoveryCall(path: FeedbackPath.recoverFinish, body: body, record: &record)
            switch answer.status {
            case 200:
                guard let found = FeedbackRecoveredRequest.parse(answer.body, now: now()) else { throw RecoveryStop(failure: .service, http: 200) }
                // Read again just before the write, so nothing kept while this call was out is lost.
                var latest = (try? store.load()) ?? record
                latest.merge(recovered: found)
                do { try store.save(latest) } catch { throw RecoveryStop(failure: .notKept, http: 200) }
                return .recovered(found.count)
            default:
                throw Self.recoveryStop(for: answer)
            }
        } catch {
            let stop = Self.recoveryStop(for: error)
            await failures.record(recovery: stop.failure, httpStatus: stop.http, operation: .recoverFinish)
            return .failed(stop.failure)
        }
    }

    private struct RecoveryStop: Error {
        let failure: FeedbackRecoveryFailure
        var http: Int? = nil
    }

    private static func recoveryBody(_ fields: [String: String]) throws -> Data {
        do {
            return try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
        } catch {
            throw RecoveryStop(failure: .service)
        }
    }

    /// One recovery call with the install's attested key, making and attesting a new one once
    /// when App Attest no longer knows it. Never repeated after an answer but `401 not_genuine`,
    /// which `asserted` tries once more and the service refuses before anything is stored.
    private func recoveryCall(path: String, body: Data, record: inout FeedbackKeychainRecord) async throws -> Answer {
        var keyRenewed = false
        while true {
            let keyId = try await attestedKey(&record)
            do {
                return try await asserted(method: "POST", path: path, body: body, signed: body, headers: [:], keyId: keyId, record: &record)
            } catch is KeyGone {
                guard !keyRenewed else { throw Stop(failure: .attestRefused) }
                keyRenewed = true
                record.forgetAttestKey()
                try save(record)
            }
        }
    }

    private static func recoveryStop(for answer: Answer) -> RecoveryStop {
        switch (answer.status, answer.code) {
        case (503, "recovery_unavailable"): RecoveryStop(failure: .notAvailable, http: 503)
        case (400, "bad_email"): RecoveryStop(failure: .badEmail, http: 400)
        case (403, "code_refused"): RecoveryStop(failure: .codeRefused, http: 403)
        case (429, _): RecoveryStop(failure: .rateLimited, http: 429)
        case (401, _): RecoveryStop(failure: .attestRefused, http: 401)
        default: RecoveryStop(failure: .service, http: answer.status)
        }
    }

    /// A send's kinds of failure, from attesting the key or the Keychain, as recovery's.
    private static func recoveryStop(for error: Error) -> RecoveryStop {
        if let stop = error as? RecoveryStop { return stop }
        guard let stop = error as? Stop else { return RecoveryStop(failure: .service) }
        let failure: FeedbackRecoveryFailure = switch stop.failure {
        case .attestRefused: .attestRefused
        case .rateLimited: .rateLimited
        case .network: .network
        case .service: .service
        case .keychain: .keychain
        }
        return RecoveryStop(failure: failure, http: stop.http)
    }

    // MARK: - Notify me of replies (loop F7b)

    /// `POST /feedback/push`: turns notifications of Kainor's replies on for the request with
    /// `token`, with `address` (this launch's push address, lowercase hex) and `environment`,
    /// or off when `address` is nil. A failure is recorded by kind and status, never the token
    /// or the address.
    public func push(token: String, address: String?, environment: String) async -> FeedbackPushOutcome {
        await push(tokenAtSend: { token }, address: address, environment: environment) ?? .failed(.notOnRecord)
    }

    /// As `push(token:address:environment:)`, with the token read once this call holds the
    /// gate, so what was decided before waiting there cannot go out stale (F7b R1-1). Nil,
    /// with nothing sent or recorded, when `tokenAtSend` gives none, or the item was erased
    /// while this call waited for its turn.
    public func push(tokenAtSend: @MainActor () -> String?, address: String?, environment: String) async -> FeedbackPushOutcome? {
        let inTurn = await turn()
        defer { gate.leave() }
        guard inTurn, let token = tokenAtSend() else { return nil }
        let on = address != nil
        var http: Int?
        let outcome: FeedbackPushOutcome
        do {
            let body: Data
            do {
                body = try FeedbackPushBody(token: token, on: on, deviceToken: address, environment: on ? environment : nil).encoded()
            } catch { throw Stop(failure: .service) }
            var record: FeedbackKeychainRecord
            do { record = try store.load() } catch { throw Stop(failure: .keychain) }
            let answer = try await recoveryCall(path: FeedbackPath.push, body: body, record: &record)
            http = answer.status
            switch (answer.status, answer.code) {
            case (200, _):
                guard let object = try? JSONSerialization.jsonObject(with: answer.body) as? [String: Any],
                      let push = object["push"] as? Bool else { throw Stop(failure: .service, http: 200) }
                outcome = .done(on: push)
            case (404, "not_found"): outcome = .failed(.notOnRecord)
            case (503, "unavailable") where on: outcome = .failed(.notAvailable)
            case (429, _): outcome = .failed(.rateLimited)
            case (401, _): outcome = .failed(.attestRefused)
            default: outcome = .failed(.service)
            }
        } catch {
            let stop = error as? Stop ?? Stop(failure: .service)
            http = stop.http
            outcome = .failed(FeedbackPushFailure(stop.failure))
        }
        if case .failed(let failure) = outcome {
            await failures.record(push: failure, httpStatus: http)
        }
        return outcome
    }

    // MARK: - App Attest

    /// The install's attested key, made and attested first when there is none.
    private func attestedKey(_ record: inout FeedbackKeychainRecord) async throws -> String {
        if let keyId = record.attestKeyId, record.attestKeyAttested { return keyId }
        // A key made in this send that App Attest has not yet attested. Refused on its first
        // attestation, there is no point making another: the device will not attest.
        var freshUnattested = false
        for _ in 0..<3 {
            let keyId: String
            if let kept = record.attestKeyId {
                keyId = kept
            } else {
                do { keyId = try await attest.generateKey() } catch { throw Self.stop(for: error) }
                freshUnattested = true
                record.attestKeyId = keyId
                record.attestKeyAttested = false
                try save(record)
            }

            let challengeAnswer = try await perform(path: FeedbackPath.challenge, method: "POST", body: Data(), headers: [:])
            guard challengeAnswer.status == 200 else { throw Self.stop(for: challengeAnswer) }
            guard let challenge = challengeAnswer.string("challenge"), !challenge.isEmpty else { throw Stop(failure: .service, http: 200) }

            let attestation: Data
            do {
                attestation = try await attest.attestKey(keyId, clientDataHash: FeedbackClientData.challengeHash(challenge))
            } catch FeedbackAttestError.invalidKey {
                // Gone, or attested already by an earlier try the service did not take
                // (`challenge_refused`, in this send or an earlier one): a new key.
                guard !freshUnattested else { throw Stop(failure: .attestRefused) }
                record.forgetAttestKey()
                try save(record)
                continue
            } catch FeedbackAttestError.unavailable {
                // Apple's server, for now: the key is kept for the next try.
                throw Stop(failure: .network)
            } catch {
                // Any other refusal: Apple's guidance is to discard the key, so the next send
                // makes a new one instead of trying this one again.
                record.forgetAttestKey()
                try? store.save(record)
                throw Stop(failure: .attestRefused)
            }
            freshUnattested = false

            let body = try JSONSerialization.data(withJSONObject: ["keyId": keyId, "challenge": challenge,
                                                                   "attestation": attestation.base64EncodedString()],
                                                  options: [.sortedKeys])
            let answer = try await perform(path: FeedbackPath.attest, method: "POST", body: body, headers: [:])
            switch answer.status {
            case 201:
                record.attestKeyAttested = true
                try save(record)
                return keyId
            case 401 where answer.code == "challenge_refused":
                continue
            case 401:
                record.forgetAttestKey()
                try save(record)
                throw Stop(failure: .attestRefused, http: 401)
            default:
                throw Self.stop(for: answer)
            }
        }
        throw Stop(failure: .attestRefused)
    }

    private static func stop(for attestError: Error) -> Stop {
        (attestError as? FeedbackAttestError) == .unavailable ? Stop(failure: .network) : Stop(failure: .attestRefused)
    }

    /// One call with an assertion, and one more with a new assertion after `401 not_genuine`.
    /// After the second, the key is marked as not attested, so the next send attests it again.
    private func asserted(method: String, path: String, body: Data?, signed: Data, headers: [String: String], keyId: String,
                          record: inout FeedbackKeychainRecord) async throws -> Answer {
        let hash = FeedbackClientData.hash(method: method, path: path, signed: signed)
        var answer: Answer?
        for _ in 0..<2 {
            let assertion: Data
            do {
                assertion = try await attest.generateAssertion(keyId, clientDataHash: hash)
            } catch FeedbackAttestError.invalidKey {
                throw KeyGone()
            } catch {
                throw Self.stop(for: error)
            }
            var all = headers
            all[Self.keyHeader] = keyId
            all[Self.assertionHeader] = assertion.base64EncodedString()
            let next = try await perform(path: path, method: method, body: body, headers: all)
            answer = next
            guard next.status == 401, next.code == "not_genuine" else { return next }
        }
        record.attestKeyAttested = false
        try? store.save(record)
        return answer!
    }

    private func perform(path: String, method: String, body: Data?, headers: [String: String]) async throws -> Answer {
        var request = URLRequest(url: base.appendingPathComponent(path))
        request.httpMethod = method
        request.httpBody = body
        if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        do {
            let (data, status) = try await transport.perform(request)
            return Answer(status: status, body: data)
        } catch {
            throw Stop(failure: .network)
        }
    }
}

// MARK: - diagnostics

/// Which call to the feedback service failed: a send, a read of the threads, an answer, or
/// either step of finding requests by email.
public enum FeedbackOperation: String, Sendable {
    case send
    case read
    case answer
    case recoverStart
    case recoverFinish
    case push
}

/// Failed sends, reads and answers, by kind and HTTP status, for the diagnostic report. In
/// memory only, like `DiagnosticsRecorder`, and never the text, a reply, the report, the email,
/// a recovery code or a token.
public actor FeedbackFailureLog {
    public static let shared = FeedbackFailureLog()

    public struct Entry: Equatable, Sendable {
        public let time: Date
        public let failure: FeedbackFailure
        public let httpStatus: Int?
        public var operation: FeedbackOperation = .send
        /// For a failure to find requests by email, its own kind, which the report names;
        /// `failure` then holds the nearest kind of a send's.
        public var recovery: FeedbackRecoveryFailure? = nil
        /// For a failure to turn Notify me of replies on or off, its own kind, as `recovery`.
        public var push: FeedbackPushFailure? = nil
    }

    public private(set) var entries: [Entry] = []
    private let capacity: Int

    public init(capacity: Int = 20) { self.capacity = max(1, capacity) }

    public func record(_ failure: FeedbackFailure, httpStatus: Int?, operation: FeedbackOperation = .send) {
        entries.append(Entry(time: Date(), failure: failure, httpStatus: httpStatus, operation: operation))
        if entries.count > capacity { entries.removeFirst(entries.count - capacity) }
    }

    /// A failure to find requests by email, by kind and status. Never the address or the code.
    public func record(recovery: FeedbackRecoveryFailure, httpStatus: Int?, operation: FeedbackOperation) {
        let nearest: FeedbackFailure = switch recovery {
        case .attestRefused: .attestRefused
        case .rateLimited: .rateLimited
        case .network: .network
        case .keychain, .notKept: .keychain
        case .notAvailable, .badEmail, .codeRefused, .service: .service
        }
        entries.append(Entry(time: Date(), failure: nearest, httpStatus: httpStatus, operation: operation, recovery: recovery))
        if entries.count > capacity { entries.removeFirst(entries.count - capacity) }
    }

    /// A failure to turn Notify me of replies on or off, by kind and status. Never the token or
    /// the push address.
    public func record(push: FeedbackPushFailure, httpStatus: Int?) {
        let nearest: FeedbackFailure = switch push {
        case .attestRefused: .attestRefused
        case .rateLimited: .rateLimited
        case .network, .noAddress: .network
        case .keychain: .keychain
        case .notificationsOff, .notAvailable, .notOnRecord, .service: .service
        }
        entries.append(Entry(time: Date(), failure: nearest, httpStatus: httpStatus, operation: .push, push: push))
        if entries.count > capacity { entries.removeFirst(entries.count - capacity) }
    }

    /// The report's section, or nothing when no call failed.
    public func reportLines() -> [String] {
        guard !entries.isEmpty else { return [] }
        let formatter = ISO8601DateFormatter()
        return ["Send Feedback failures"] + entries.map { entry in
            var line = "  " + formatter.string(from: entry.time) + "  " + entry.operation.rawValue + "  " + (entry.recovery?.rawValue ?? entry.push?.rawValue ?? entry.failure.rawValue)
            if let status = entry.httpStatus { line += "  http=" + String(status) }
            return line
        }
    }
}
