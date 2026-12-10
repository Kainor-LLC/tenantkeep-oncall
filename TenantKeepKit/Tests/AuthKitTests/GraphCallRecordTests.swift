import XCTest
@testable import AuthKit

// C2, from MASTER-TODO "After 2.1" items 8, 18f and 20. What a call's record says, run through
// a real GraphClient over a stand-in for Graph:
//   * a send that throws is recorded with what that send met, not the status an earlier
//     attempt met (item 8: one record read `http=503 urlError=-1005`);
//   * each record carries Graph's request-id and a number of its own, and the read watching
//     it (`GraphCallWatch`) has it before the error reaches the screen (18f);
//   * a token request that failed on the network is recorded with the URL system's code the
//     sign-in noted for it (`TokenRequestNote`), and as never sent (item 20).

/// Answers each request in turn: a status with headers and a body, or the URL system's own
/// failure.
private final class CallRecordStub: URLProtocol {
    enum Answer {
        case status(Int, headers: [String: String], body: String)
        case fail(URLError.Code)
    }
    nonisolated(unsafe) static var answers: [Answer] = []
    nonisolated(unsafe) static var sent = 0
    /// Runs as each request arrives, before it is answered.
    nonisolated(unsafe) static var onRequest: (() -> Void)?
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.onRequest?()
        let answer: Answer = Self.lock.withLock {
            Self.sent += 1
            return Self.answers.isEmpty ? .status(599, headers: [:], body: "{}") : Self.answers.removeFirst()
        }
        switch answer {
        case .fail(let code):
            client?.urlProtocol(self, didFailWithError: URLError(code))
        case .status(let status, let headers, let body):
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(body.utf8))
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    override func stopLoading() {}

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CallRecordStub.self]
        return URLSession(configuration: cfg)
    }
}

/// A sign-in that hands out a token, or fails as told, first noting a URL system code for the
/// Graph call that asked, as the sign-in manager does for a request that met one.
private final class NotingAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")
    var failure: AuthError?
    var notedCode: Int?
    /// Runs as a token is asked for, before it is handed out or refused.
    var onToken: (() -> Void)?

    var currentAccount: AdminAccount? { get async { account } }

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        onToken?()
        if let failure {
            TokenRequestNote.current?.noteFailure(urlErrorCode: notedCode)
            throw failure
        }
        return "token"
    }

    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

private final class Kept: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [GraphCallRecord] = []
    var all: [GraphCallRecord] { lock.withLock { list } }
    func add(_ record: GraphCallRecord) { lock.withLock { list.append(record) } }
}

private struct Item: Decodable, Sendable { let id: String }

final class GraphCallRecordTests: XCTestCase {

    private static let requestId = "11111111-2222-3333-4444-555555555555"
    private static let otherRequestId = "66666666-7777-8888-9999-000000000000"
    private let read = GraphRequest(path: "/identity/conditionalAccess/policies", scopes: ["Policy.Read.All"])

    private var auth: NotingAuth!
    private var kept: Kept!
    private var ledger: SharedSessionLedger!
    private var sessionEndsSuite: String!

    override func setUp() {
        super.setUp()
        CallRecordStub.lock.withLock { CallRecordStub.answers = []; CallRecordStub.sent = 0 }
        CallRecordStub.onRequest = nil
        auth = NotingAuth()
        kept = Kept()
        ledger = SharedSessionLedger()
        sessionEndsSuite = "GraphCallRecordTests." + UUID().uuidString
    }

    override func tearDown() {
        CallRecordStub.onRequest = nil
        UserDefaults().removePersistentDomain(forName: sessionEndsSuite)
        super.tearDown()
    }

    private func answer(_ answers: CallRecordStub.Answer...) {
        CallRecordStub.lock.withLock { CallRecordStub.answers = answers }
    }

    private func client(observed: Bool = true, connection: SessionConnection? = nil,
                        sleep: @escaping GraphClient.Sleeper = { _ in }) -> GraphClient {
        let kept = self.kept!
        var observer: GraphClient.Observer?
        if observed { observer = { record in kept.add(record) } }
        let sessionEnds = SessionEndRecord(defaults: UserDefaults(suiteName: sessionEndsSuite)!)
        return GraphClient(
            auth: auth, connection: connection ?? SessionConnection(CallRecordStub.session()),
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: observer, tracer: GraphResponseTracer(), sleep: sleep, jitter: { _ in 0 },
            ledger: ledger, sessionEnds: sessionEnds)
    }

    private func sendExpectingFailure(_ client: GraphClient) async -> GraphError? {
        do {
            _ = try await client.send(read)
            return nil
        } catch {
            return error as? GraphError
        }
    }

    // MARK: item 8

    /// A 503 is asked again, and the second send drops: the record has the drop's code and no
    /// status, and no request-id, since the drop had no answer. It said http=503 urlError=-1005.
    func testARetriedServiceErrorThatThenDropsIsRecordedAsTheDropAlone() async {
        answer(.status(503, headers: ["Retry-After": "1", "request-id": Self.requestId], body: "{}"),
               .fail(.networkConnectionLost))
        let thrown = await sendExpectingFailure(client())
        XCTAssertEqual(thrown, .transport(status: -1))
        XCTAssertEqual(CallRecordStub.sent, 2, "the 503 was asked again")
        let record = kept.all.last
        XCTAssertEqual(record?.retries, 1)
        XCTAssertEqual(record?.urlErrorCode, -1005)
        XCTAssertNil(record?.httpStatus, "not the status the first attempt met")
        XCTAssertNil(record?.requestId)
    }

    /// The same for a retry cut off while it was out: a cancellation with -999 and no status.
    func testARetriedServiceErrorThenCutOffHasNoStatus() async {
        answer(.status(503, headers: ["Retry-After": "1"], body: "{}"), .fail(.cancelled))
        let thrown = await sendExpectingFailure(client())
        XCTAssertEqual(thrown, .cancelled)
        XCTAssertEqual(kept.all.last?.urlErrorCode, -999)
        XCTAssertNil(kept.all.last?.httpStatus)
    }

    // MARK: 18f

    /// Each record carries the request-id of the answer it ended on, a failure's and a
    /// success's alike, and a number no other record has.
    func testEachRecordCarriesItsRequestIdAndItsOwnNumber() async throws {
        answer(.status(200, headers: ["request-id": Self.requestId], body: #"{"value":[]}"#),
               .status(404, headers: ["request-id": Self.otherRequestId], body: "{}"))
        let client = client()
        _ = try await client.send(read)
        _ = await sendExpectingFailure(client)
        let records = kept.all
        XCTAssertEqual(records.map(\.requestId), [Self.requestId, Self.otherRequestId])
        XCTAssertEqual(records.map(\.httpStatus), [200, 404])
        let numbers = records.compactMap(\.callId)
        XCTAssertEqual(numbers.count, 2)
        XCTAssertEqual(Set(numbers).count, 2, "one number per call")
    }

    /// A watch keeps the calls made inside it and no others, even through a client with no
    /// observer, and has the failed call by the time the error reaches the caller.
    func testAWatchKeepsTheCallsMadeInsideItAndNoOthers() async {
        answer(.status(200, headers: [:], body: #"{"value":[]}"#),
               .status(500, headers: ["request-id": Self.requestId], body: "{}"))
        let client = client(observed: false)
        _ = try? await client.send(read)
        let watch = GraphCallWatch()
        var seenAtTheThrow: [GraphCallRecord] = []
        do {
            try await watch.watching { _ = try await client.send(read) }
            XCTFail("the 500 throws")
        } catch {
            seenAtTheThrow = watch.calls
        }
        XCTAssertEqual(seenAtTheThrow.map(\.httpStatus), [500], "only the call made inside the watch")
        XCTAssertEqual(seenAtTheThrow.first?.requestId, Self.requestId)
        XCTAssertNotNil(seenAtTheThrow.first?.callId)
        XCTAssertEqual(watch.call(behindFailureThatDecoded: false)?.httpStatus, 500)
        XCTAssertNil(watch.call(behindFailureThatDecoded: true), "a 500 is not an answer that would not decode")
    }

    /// A 200 whose body would not decode: the call behind that failure is the one that
    /// answered, with its request-id.
    func testTheCallBehindADecodeFailureIsTheAnswerThatWouldNotDecode() async {
        answer(.status(200, headers: ["request-id": Self.requestId], body: #"{"value":"not a list"}"#))
        let client = client()
        let watch = GraphCallWatch()
        do {
            _ = try await watch.watching { try await client.collection(Item.self, from: read) }
            XCTFail("the body does not decode")
        } catch {
            XCTAssertEqual(error as? GraphError, .decodeFailure)
        }
        let call = watch.call(behindFailureThatDecoded: true)
        XCTAssertEqual(call?.httpStatus, 200)
        XCTAssertEqual(call?.requestId, Self.requestId)
        XCTAssertNil(watch.call(behindFailureThatDecoded: false))
    }

    /// A walk refused between pages makes no call for the refusal: the page before it
    /// answered, so no call is behind the failure, rather than that page's 200.
    func testAWalkRefusedBetweenPagesHasNoCallBehindItsFailure() async {
        let next = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"
        answer(.status(200, headers: [:], body: #"{"value":[{"id":"a"}],"@odata.nextLink":""# + next + #""}"#))
        let ledger = self.ledger!
        // The session ends while the first page is out, so the walk is refused before the
        // second is asked for.
        CallRecordStub.onRequest = { ledger.endSession() }
        let client = client()
        let watch = GraphCallWatch()
        var thrown: GraphError?
        do {
            _ = try await watch.watching { try await client.collection(Item.self, from: read, maxPages: 2) }
        } catch {
            thrown = error as? GraphError
        }
        XCTAssertEqual(thrown, .cancelled)
        XCTAssertEqual(CallRecordStub.sent, 1)
        XCTAssertEqual(watch.calls.map(\.httpStatus), [200])
        XCTAssertNil(watch.call(behindFailureThatDecoded: false))
    }

    /// Calls side by side (Tenant Pulse's cards, C2's first review R1-2): the call behind a
    /// failure is one that could have ended the read as it ended, not merely the last to end.
    func testTheCallBehindAFailureOfCallsSideBySide() {
        func call(_ status: Int?, url: Int? = nil, refusal: GraphCallRefusal? = nil, id: Int) -> GraphCallRecord {
            GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: status, durationMs: 1,
                            retries: 0, urlErrorCode: url, refusal: refusal, callId: id)
        }
        func watch(_ records: GraphCallRecord...) -> GraphCallWatch {
            let watch = GraphCallWatch()
            records.forEach(watch.add)
            return watch
        }

        // A 401 and a sibling's 200 that ended after it: the 401, where the last-call rule
        // finds none.
        let refused = watch(call(401, id: 1), call(200, id: 2))
        XCTAssertEqual(refused.concurrentCall(behindFailureThatDecoded: false, cancelled: false)?.callId, 1)
        XCTAssertNil(refused.call(behindFailureThatDecoded: false))

        // A drop and a sibling cut off after it: the drop, not the cut-off sibling.
        let dropped = watch(call(nil, url: -1005, id: 3), call(nil, url: -999, refusal: .cancelled, id: 4))
        XCTAssertEqual(dropped.concurrentCall(behindFailureThatDecoded: false, cancelled: false)?.callId, 3)
        XCTAssertEqual(dropped.concurrentCall(behindFailureThatDecoded: false, cancelled: true)?.callId, 4,
                       "a cancelled read is the cancelled call's")

        // Two drops alike: the last. A drop and a 403: either could be the one thrown, so none.
        let twoDrops = watch(call(nil, url: -1005, id: 5), call(nil, url: -1005, id: 6))
        XCTAssertEqual(twoDrops.concurrentCall(behindFailureThatDecoded: false, cancelled: false)?.callId, 6)
        let unlike = watch(call(nil, url: -1005, id: 7), call(403, id: 8))
        XCTAssertNil(unlike.concurrentCall(behindFailureThatDecoded: false, cancelled: false))

        // A decode failure: the one answer, or none when two calls answered.
        let oneAnswer = watch(call(200, id: 9), call(nil, url: -999, refusal: .cancelled, id: 10))
        XCTAssertEqual(oneAnswer.concurrentCall(behindFailureThatDecoded: true, cancelled: false)?.callId, 9)
        let twoAnswers = watch(call(200, id: 11), call(200, id: 12))
        XCTAssertNil(twoAnswers.concurrentCall(behindFailureThatDecoded: true, cancelled: false))

        XCTAssertNil(GraphCallWatch().concurrentCall(behindFailureThatDecoded: false, cancelled: false))

        // Two cancelled calls alike but for whether they were sent: either could be the one,
        // so none, and the line does not take `sent=no` from whichever ended last (L6's
        // review, R1-4; L7). Alike in that too: the last.
        func cancelled(sent: Bool, id: Int) -> GraphCallRecord {
            GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: nil, durationMs: 1,
                            retries: 0, refusal: .cancelled, callId: id, endedBeforeSending: !sent)
        }
        XCTAssertNil(watch(cancelled(sent: true, id: 13), cancelled(sent: false, id: 14))
            .concurrentCall(behindFailureThatDecoded: false, cancelled: true))
        XCTAssertEqual(watch(cancelled(sent: false, id: 15), cancelled(sent: false, id: 16))
            .concurrentCall(behindFailureThatDecoded: false, cancelled: true)?.callId, 16)
    }

    /// Two answers in one read, one that would not decode: the call behind the read's decode
    /// failure is the answer the client could not decode, in either order, by `collection`,
    /// `decode` and a next link off Graph's host (C2's second review, R2-1). Two answers
    /// had named none.
    func testTheCallBehindADecodeFailureAmongAnswersIsTheOneTheClientCouldNotDecode() async throws {
        let good = CallRecordStub.Answer.status(200, headers: ["request-id": Self.otherRequestId], body: #"{"value":[]}"#)
        let bad = CallRecordStub.Answer.status(200, headers: ["request-id": Self.requestId], body: #"{"value":"not a list"}"#)
        let offHost = CallRecordStub.Answer.status(200, headers: ["request-id": Self.requestId],
                                                   body: #"{"value":[],"@odata.nextLink":"https://example.com/next"}"#)
        let client = client()
        struct Shape: Decodable { let id: String }
        let reads: [(String, [CallRecordStub.Answer], (GraphClient) async throws -> Void)] = [
            ("collection, bad first", [bad, good], { c in
                do {
                    _ = try await c.collection(Item.self, from: self.read)
                } catch {
                    // The answer beside it still comes in, after the failure.
                    _ = try await c.collection(Item.self, from: self.read)
                    throw error
                }
            }),
            ("collection, bad last", [good, bad], { c in
                _ = try await c.collection(Item.self, from: self.read)
                _ = try await c.collection(Item.self, from: self.read)
            }),
            ("decode", [good, bad], { c in
                _ = try await c.collection(Item.self, from: self.read)
                _ = try await c.decode(Shape.self, from: self.read)
            }),
            ("next link off the host", [good, offHost], { c in
                _ = try await c.collection(Item.self, from: self.read)
                _ = try await c.collection(Item.self, from: self.read, maxPages: 2)
            }),
        ]
        for (name, answers, body) in reads {
            CallRecordStub.lock.withLock { CallRecordStub.answers = answers }
            let watch = GraphCallWatch()
            do {
                try await watch.watching { try await body(client) }
                XCTFail(name + ": one answer does not decode")
            } catch {
                XCTAssertEqual(error as? GraphError, .decodeFailure, name)
            }
            XCTAssertEqual(watch.calls.count, 2, name)
            let named = watch.concurrentCall(behindFailureThatDecoded: true, cancelled: false)
            XCTAssertEqual(named?.requestId, Self.requestId, name)
            XCTAssertNotNil(named?.callId, name)
        }
    }

    /// Failed calls side by side that met different things: the one `matching` says could
    /// have failed the read as it failed is named (C2's second review, R2-1 and R2-3).
    func testACallSideBySideIsNamedOnlyWhenItCouldHaveFailedTheRead() {
        func call(_ status: Int?, url: Int? = nil, refusal: GraphCallRefusal? = nil, id: Int) -> GraphCallRecord {
            GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: status, durationMs: 1,
                            retries: 0, urlErrorCode: url, refusal: refusal, callId: id)
        }
        // One read heard Microsoft's end, the other then found nobody signed in.
        let ended = GraphCallWatch()
        [call(nil, refusal: .signInSessionEnded, id: 1), call(nil, refusal: .consentRequired, id: 2)].forEach(ended.add)
        XCTAssertNil(ended.concurrentCall(behindFailureThatDecoded: false, cancelled: false))
        XCTAssertEqual(ended.concurrentCall(behindFailureThatDecoded: false, cancelled: false,
                                            matching: { $0.refusal == .signInSessionEnded })?.callId, 1)
        // A form refused with a 400 and passed over, then the next form dropped.
        let passedOver = GraphCallWatch()
        [call(400, id: 3), call(nil, url: -1005, id: 4)].forEach(passedOver.add)
        XCTAssertNil(passedOver.concurrentCall(behindFailureThatDecoded: false, cancelled: false))
        XCTAssertEqual(passedOver.concurrentCall(behindFailureThatDecoded: false, cancelled: false,
                                                 matching: { $0.urlErrorCode != nil })?.callId, 4)
        // Nothing that could have failed it: none.
        XCTAssertNil(passedOver.concurrentCall(behindFailureThatDecoded: false, cancelled: false,
                                               matching: { $0.httpStatus == 503 }))
    }

    // MARK: item 20

    /// A token request that dropped: the record has the URL system's code the sign-in noted,
    /// no status, and says nothing was sent. It had no code and no refusal.
    func testATokenRequestThatDroppedIsRecordedWithItsCodeAndAsNotSent() async {
        auth.failure = .underlying("MSAL error -50000")
        auth.notedCode = -1005
        let thrown = await sendExpectingFailure(client())
        XCTAssertEqual(thrown, .transport(status: -1))
        XCTAssertEqual(CallRecordStub.sent, 0, "nothing was sent")
        let record = kept.all.last
        XCTAssertEqual(record?.urlErrorCode, -1005)
        XCTAssertNil(record?.httpStatus)
        XCTAssertEqual(record?.refusal, .signInFailed)
        XCTAssertEqual(record?.neverSent, true)
    }

    /// A token request that failed with no code noted has none, and the code one call's token
    /// request noted is that call's alone.
    func testACodeNotedForOneCallIsThatCallsAlone() async throws {
        auth.failure = .underlying("library")
        auth.notedCode = nil
        _ = await sendExpectingFailure(client())
        XCTAssertNil(kept.all.last?.urlErrorCode)

        auth.notedCode = -1009
        _ = await sendExpectingFailure(client())
        XCTAssertEqual(kept.all.last?.urlErrorCode, -1009)

        auth.failure = nil
        answer(.status(200, headers: [:], body: #"{"value":[]}"#))
        _ = try await client().send(read)
        XCTAssertNil(kept.all.last?.urlErrorCode, "the next call does not inherit it")
        XCTAssertNil(kept.all.last?.refusal)
        XCTAssertNil(TokenRequestNote.current, "bound only around the token request")
    }

    /// A refusal by the sign-in for consent, or Microsoft's end, is never sent either; a
    /// cancellation and a refusal by an ended session in the ledger are not the sign-in's.
    func testWhichRefusalsAreTheSignInsOwn() {
        let theSignIns: [GraphCallRefusal] = [.consentRequired, .signInSessionEnded, .differentAccount, .signInFailed]
        for refusal in theSignIns {
            XCTAssertTrue(record(refusal).neverSent, "\(refusal)")
        }
        for refusal in [GraphCallRefusal.cancelled, .tokensSessionEnded] {
            XCTAssertFalse(record(refusal).neverSent, "\(refusal)")
        }
        XCTAssertFalse(record(nil).neverSent)
    }

    // MARK: L6, the leftovers of C2's reviews

    /// A prompt the person cancelled: nothing was sent, and the record says so, though its
    /// refusal is the `cancelled` a send cut off has. A send cut off was sent, and says
    /// nothing of the kind (C2's first review, R1-4).
    func testACancelledPromptIsRecordedAsNotSentAndACutOffSendIsNot() async {
        auth.failure = .userCancelled
        let thrown = await sendExpectingFailure(client())
        XCTAssertEqual(thrown, .cancelled)
        XCTAssertEqual(CallRecordStub.sent, 0)
        let prompt = kept.all.last
        XCTAssertEqual(prompt?.refusal, .cancelled)
        XCTAssertEqual(prompt?.endedBeforeSending, true)
        XCTAssertEqual(prompt?.neverSent, true)

        auth.failure = nil
        answer(.fail(.cancelled))
        let cut = await sendExpectingFailure(client())
        XCTAssertEqual(cut, .cancelled)
        XCTAssertEqual(CallRecordStub.sent, 1)
        let send = kept.all.last
        XCTAssertEqual(send?.refusal, .cancelled)
        XCTAssertEqual(send?.endedBeforeSending, false)
        XCTAssertEqual(send?.neverSent, false)
    }

    // MARK: L7, from L6's review (R1-4 and R1-1)

    /// Every other way a call ends before its first send says it was never sent, as the
    /// cancelled prompt does: refused by its ended connection before the token, by
    /// `stillValid` after it, by the connection ended, the ledger ended, or the task cut off
    /// while it waited out its workload's 429, and by the connection ended between the token
    /// and the send. Each said only that it was cancelled, as a send cut off does.
    func testEveryCallEndedBeforeItsFirstSendIsRecordedAsNotSent() async {
        let ledger = self.ledger!
        let ended = SessionConnection(CallRecordStub.session())
        ended.end()
        let cases: [(String, (GraphClient) async -> Void, GraphClient, Int, GraphCallRefusal)] = [
            ("connection ended before the token", { c in _ = await self.sendExpectingFailure(c) },
             client(connection: ended), 0, .cancelled),
            ("refused by stillValid", { c in _ = try? await c.sendUnvalidated(self.read, sendingOnlyIf: { false }) },
             client(), 0, .cancelled),
        ]
        for (name, send, client, sent, refusal) in cases {
            CallRecordStub.lock.withLock { CallRecordStub.sent = 0 }
            await send(client)
            XCTAssertEqual(CallRecordStub.sent, sent, name)
            let record = kept.all.last
            XCTAssertEqual(record?.refusal, refusal, name)
            XCTAssertEqual(record?.endedBeforeSending, true, name)
            XCTAssertEqual(record?.neverSent, true, name)
        }

        // A read held by its workload's 429 (Retry-After 60, longer than this client asks
        // again after), and ended in each way while it waits.
        let waits: [(String, SessionConnection, @Sendable (SessionConnection) throws -> Void)] = [
            ("connection ended in the wait", SessionConnection(CallRecordStub.session()), { $0.end() }),
            ("ledger ended in the wait", SessionConnection(CallRecordStub.session()), { _ in ledger.endSession() }),
            ("cut off in the wait", SessionConnection(CallRecordStub.session()), { _ in throw CancellationError() }),
        ]
        for (name, connection, inTheWait) in waits {
            answer(.status(429, headers: ["Retry-After": "60"], body: "{}"))
            let client = client(connection: connection, sleep: { _ in try inTheWait(connection) })
            let thrown = await sendExpectingFailure(client)
            XCTAssertEqual(thrown, .throttled(retryAfter: 60), name)
            XCTAssertEqual(kept.all.last?.endedBeforeSending, false, name + ": the 429 was sent")
            CallRecordStub.lock.withLock { CallRecordStub.sent = 0 }
            let held = await sendExpectingFailure(client)
            XCTAssertEqual(held, .cancelled, name)
            XCTAssertEqual(CallRecordStub.sent, 0, name)
            XCTAssertEqual(kept.all.last?.refusal, .cancelled, name)
            XCTAssertEqual(kept.all.last?.endedBeforeSending, true, name)
            XCTAssertEqual(kept.all.last?.neverSent, true, name)
        }

        // The connection ended after the token was handed out: it creates no request.
        let between = SessionConnection(CallRecordStub.session())
        auth.onToken = { between.end() }
        CallRecordStub.lock.withLock { CallRecordStub.sent = 0 }
        let refused = await sendExpectingFailure(client(connection: between))
        auth.onToken = nil
        XCTAssertEqual(refused, .cancelled)
        XCTAssertEqual(CallRecordStub.sent, 0)
        XCTAssertEqual(kept.all.last?.endedBeforeSending, true)
        XCTAssertEqual(kept.all.last?.neverSent, true)
    }

    /// A call refused before a retry was sent once: a 503 answered, then the connection ended
    /// in the wait before asking again. It does not say it was never sent.
    func testACallRefusedBeforeItsRetryWasSent() async {
        answer(.status(503, headers: ["Retry-After": "1"], body: "{}"))
        let connection = SessionConnection(CallRecordStub.session())
        let thrown = await sendExpectingFailure(client(connection: connection, sleep: { _ in connection.end() }))
        XCTAssertEqual(thrown, .cancelled)
        XCTAssertEqual(CallRecordStub.sent, 1)
        XCTAssertEqual(kept.all.last?.refusal, .cancelled)
        XCTAssertEqual(kept.all.last?.endedBeforeSending, false)
        XCTAssertEqual(kept.all.last?.neverSent, false)
    }

    /// A task already cut off when its first send begins: the token was handed out, then the
    /// task was cancelled before anything went to the connection. Nothing is sent and the
    /// record says so; it said the call was sent (L7's review, R1-3).
    func testATaskCutOffBeforeItsFirstSendIsRecordedAsNotSent() async {
        auth.onToken = { withUnsafeCurrentTask { $0?.cancel() } }
        let client = client()
        let call = Task { await self.sendExpectingFailure(client) }
        let thrown = await call.value
        auth.onToken = nil
        XCTAssertEqual(thrown, .cancelled)
        XCTAssertEqual(CallRecordStub.sent, 0)
        XCTAssertEqual(kept.all.last?.refusal, .cancelled)
        XCTAssertEqual(kept.all.last?.endedBeforeSending, true)
        XCTAssertEqual(kept.all.last?.neverSent, true)
    }

    /// The same for a write: nothing went, so it ends as cancelled, as at every check before
    /// a write's first send, not as the "no answer" of a write cut off while out, which says it
    /// may have arrived while its record said never sent (L2's review, R1-3).
    func testAWriteCutOffBeforeItsFirstSendIsCancelledNotNoAnswer() async {
        auth.onToken = { withUnsafeCurrentTask { $0?.cancel() } }
        let client = client()
        let write = GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                 template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                 scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"])
        let call = Task { () -> GraphError? in
            do {
                _ = try await client.sendUnvalidated(write)
                return nil
            } catch {
                return error as? GraphError
            }
        }
        let thrown = await call.value
        auth.onToken = nil
        XCTAssertEqual(thrown, .cancelled, "not transport(0), which says it may have arrived")
        XCTAssertEqual(CallRecordStub.sent, 0)
        XCTAssertEqual(kept.all.last?.neverSent, true)
    }

    /// A call made inside `unwatched` within a watch is kept aside by that watch, not among
    /// its calls, and is weighed only as one ended session: an extra that heard the end, or
    /// found nobody signed in after it, is named with the card's own calls, in the order
    /// they ended, across the watches of several reads (L6's review, R1-1 and R1-2).
    func testACallKeptAsideIsNamedOnlyAsTheEndedSession() async {
        auth.failure = .sessionEnded(.home)
        let client = client()
        let card = GraphCallWatch()
        let other = GraphCallWatch()
        await card.watching {
            _ = await GraphCallWatch.unwatched { await self.sendExpectingFailure(client) }
        }
        auth.failure = .noAccount
        await card.watching { _ = await self.sendExpectingFailure(client) }
        await other.watching { _ = await self.sendExpectingFailure(client) }
        let extra = kept.all[0], own = kept.all[1], beside = kept.all[2]
        XCTAssertEqual(extra.refusal, .signInSessionEnded)
        XCTAssertEqual(card.calls.map(\.callId), [own.callId], "never among the card's calls")
        XCTAssertEqual(card.callsAside.map(\.callId), [extra.callId])
        XCTAssertNil(card.concurrentCall(behindFailureThatDecoded: false, cancelled: false,
                                         matching: { $0.refusal == .signInSessionEnded }),
                     "never the call the card failed on")
        let one = card.callsBehindAnEndedSession()
        XCTAssertEqual(one?.call.callId, extra.callId, "the call that heard the end")
        XCTAssertEqual(one?.others.map(\.callId), [own.callId])
        let both = GraphCallWatch.callsBehindAnEndedSession(in: [other, card])
        XCTAssertEqual(both?.call.callId, extra.callId)
        XCTAssertEqual(both?.others.map(\.callId), [own.callId, beside.callId], "in the order they ended")
        // Outside any watch, nothing is kept aside.
        _ = await GraphCallWatch.unwatched { await self.sendExpectingFailure(client) }
        XCTAssertEqual(card.callsAside.count, 1)
    }

    /// A call made inside `unwatched` is kept by no watch, the one around it included, and
    /// still reaches the client's observer.
    func testACallMadeUnwatchedIsInNoWatch() async throws {
        answer(.status(403, headers: ["request-id": Self.otherRequestId], body: "{}"),
               .status(403, headers: ["request-id": Self.requestId], body: "{}"))
        let client = client()
        let watch = GraphCallWatch()
        try? await watch.watching {
            _ = try? await GraphCallWatch.unwatched { try await client.send(read) }
            _ = try await client.send(read)
        }
        XCTAssertEqual(watch.calls.map(\.requestId), [Self.requestId])
        XCTAssertEqual(kept.all.map(\.requestId), [Self.otherRequestId, Self.requestId])
    }

    /// A read that failed because Microsoft ended its session: the call that heard the end is
    /// the one the line carries, and every other call the end refused, or that found nobody
    /// signed in after it, is named with it. A call that met anything else is not (C2's
    /// third review, R3-1 and R3-3).
    func testTheCallsBehindAnEndedSession() {
        func call(_ status: Int?, url: Int? = nil, refusal: GraphCallRefusal? = nil, id: Int) -> GraphCallRecord {
            GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: status, durationMs: 1,
                            retries: 0, urlErrorCode: url, refusal: refusal, callId: id)
        }
        func named(_ records: GraphCallRecord...) -> [Int?]? {
            let watch = GraphCallWatch()
            records.forEach(watch.add)
            return watch.callsBehindAnEndedSession().map { [$0.call.callId] + $0.others.map(\.callId) }
        }
        // The Service Health card: one read heard the end, the other found nobody signed in,
        // in either order.
        XCTAssertEqual(named(call(nil, refusal: .signInSessionEnded, id: 1), call(nil, refusal: .consentRequired, id: 2)), [1, 2])
        XCTAssertEqual(named(call(nil, refusal: .consentRequired, id: 3), call(nil, refusal: .signInSessionEnded, id: 4)), [4, 3])
        // Two refusals for the one end: the sign-in's is carried, the ledger's named with it.
        XCTAssertEqual(named(call(nil, refusal: .signInSessionEnded, id: 5), call(503, refusal: .tokensSessionEnded, id: 6)), [5, 6])
        XCTAssertEqual(named(call(503, refusal: .tokensSessionEnded, id: 7), call(nil, refusal: .tokensSessionEnded, id: 8)), [8, 7])
        // A 403, a drop and a cancelled sibling beside the end are not the end.
        XCTAssertEqual(named(call(403, id: 9), call(nil, refusal: .signInSessionEnded, id: 10),
                             call(nil, url: -1005, id: 11), call(nil, url: -999, refusal: .cancelled, id: 12)), [10])
        // The end heard outside the watch: the read that found nobody signed in is the call.
        XCTAssertEqual(named(call(nil, refusal: .consentRequired, id: 13)), [13])
        // Nothing the end refused: none.
        XCTAssertNil(named(call(403, id: 14), call(nil, url: -1005, id: 15)))
        XCTAssertNil(named())
    }

    private func record(_ refusal: GraphCallRefusal?) -> GraphCallRecord {
        GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: nil,
                        durationMs: 1, retries: 0, refusal: refusal)
    }
}
