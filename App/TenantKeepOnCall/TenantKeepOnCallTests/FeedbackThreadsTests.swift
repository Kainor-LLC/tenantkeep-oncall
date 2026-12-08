import XCTest
import CryptoKit
@testable import TenantKeepOnCall

// Replies and status (release 2.1, loop F4): the read of `GET /feedback/threads` run against a
// stand-in for the feedback service, through `FeedbackInbox` as My Requests and the Help row
// use it. The header and what is signed, pages of 50, nothing sent when no request is kept or
// feedback cannot be sent from the app, once a day, the status words, the replies as the
// service returns them, and a failed read recorded by kind and status.

/// The feedback service, as told: each request recorded and answered by `answer`. Shared by
/// the F4 test files.
final class F4Service: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [URLRequest] = []
    var answer: (URLRequest, Int) throws -> (Int, Any) = { _, _ in (500, [String: Any]()) }

    var requests: [URLRequest] { lock.lock(); defer { lock.unlock() }; return recorded }
    func requests(to path: String) -> [URLRequest] { requests.filter { $0.url!.path == path } }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        lock.lock()
        recorded.append(request)
        let count = recorded.filter { $0.url!.path == request.url!.path }.count
        lock.unlock()
        let (status, body) = try answer(request, count)
        return (try JSONSerialization.data(withJSONObject: body), status)
    }

    /// Answers a threads read with one thread for each token in `threads`, as the service
    /// does: a token it does not know is left out.
    static func threadsAnswer(_ threads: [String: [String: Any]]) -> (URLRequest) -> (Int, Any) {
        { request in
            let tokens = (request.value(forHTTPHeaderField: FeedbackSender.tokensHeader) ?? "").split(separator: ",").map(String.init)
            return (200, ["threads": tokens.compactMap { threads[$0] }])
        }
    }
}

/// App Attest, as told. Each assertion is the client data hash it signed, so a test can read
/// what was signed.
final class F4Attest: FeedbackAttesting, @unchecked Sendable {
    private let lock = NSLock()
    var isSupported = true
    private var signed: [Data] = []
    var asserted: [Data] { lock.lock(); defer { lock.unlock() }; return signed }

    func generateKey() async throws -> String { "new-key" }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data(("attestation-of-" + keyId).utf8) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        lock.lock(); defer { lock.unlock() }
        signed.append(clientDataHash)
        return clientDataHash
    }
}

final class F4Store: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    var failLoad = false
    init(_ value: FeedbackKeychainRecord) { self.value = value }
    var record: FeedbackKeychainRecord { lock.lock(); defer { lock.unlock() }; return value }
    func load() throws -> FeedbackKeychainRecord {
        if failLoad { throw FeedbackKeychainError.readFailed(errSecInteractionNotAllowed) }
        return record
    }
    var failSave = false
    func save(_ record: FeedbackKeychainRecord) throws {
        if failSave { throw FeedbackKeychainError.writeFailed(errSecInteractionNotAllowed) }
        lock.lock(); value = record; lock.unlock()
    }
}

/// The feedback service, holding every answer until `release()`, as a slow connection does.
/// A call whose task is cancelled while it waits throws, as URLSession does.
final class F4HeldService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var open = false
    private var made = 0
    private let threads: [String: [String: Any]]

    init(threads: [String: [String: Any]]) { self.threads = threads }

    var calls: Int { lock.lock(); defer { lock.unlock() }; return made }
    func release() { lock.lock(); open = true; lock.unlock() }
    private var isOpen: Bool { lock.lock(); defer { lock.unlock() }; return open }

    private func count() { lock.lock(); made += 1; lock.unlock() }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        count()
        while !isOpen { try await Task.sleep(nanoseconds: 1_000_000) }
        let (status, body) = F4Service.threadsAnswer(threads)(request)
        return (try JSONSerialization.data(withJSONObject: body), status)
    }
}

/// A clock a test moves.
final class F4Clock: @unchecked Sendable {
    var now = Date(timeIntervalSince1970: 1_800_000_000)
}

/// What the F4 tests share: a store with an attested key and requests, and an inbox on it.
@MainActor
enum F4 {
    static let base = URL(string: "https://feedback.example.test")!

    static func request(_ number: Int, kind: FeedbackKind? = .bug, seen: FeedbackSeenMark? = nil,
                        legacySeenCount: Int? = nil) -> FeedbackKeychainRecord.Request {
        .init(reference: "TK-" + String(number), token: "token-" + String(number),
              sent: Date(timeIntervalSince1970: 1_700_000_000 + Double(number) * 60), kind: kind?.rawValue, seen: seen,
              legacySeenCount: legacySeenCount)
    }

    /// A reply from Kainor at a time the service would write.
    static func kainor(_ text: String, at: String) -> [String: Any] { ["from": "kainor", "text": text, "at": at] }

    static func time(_ raw: String) -> Date { FeedbackTime.parse(raw)! }

    static func store(_ requests: [FeedbackKeychainRecord.Request]) -> F4Store {
        F4Store(FeedbackKeychainRecord(requests: requests, attestKeyId: "kept-key", attestKeyAttested: true))
    }

    /// Defaults are nil and made here: a default argument is evaluated outside the main actor.
    static func inbox(_ service: any FeedbackTransport, _ store: F4Store, attest: F4Attest? = nil, log: FeedbackFailureLog? = nil,
                      gate: FeedbackCallGate? = nil, clock: F4Clock? = nil,
                      route: @escaping @MainActor () -> FeedbackRoute = { .inApp(F4.base) }) -> FeedbackInbox {
        let attest = attest ?? F4Attest()
        let log = log ?? FeedbackFailureLog()
        let gate = gate ?? FeedbackCallGate()
        let clock = clock ?? F4Clock()
        return FeedbackInbox(store: store, route: route, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: attest, store: store, failures: log, now: { clock.now }, gate: gate)
        }, gate: gate, now: { clock.now })
    }

    static func sha(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    static func thread(_ reference: String, status: String = "received", replies: [[String: Any]] = [], locked: Bool? = nil) -> [String: Any] {
        var thread: [String: Any] = ["reference": reference, "status": status, "replies": replies]
        if let locked { thread["locked"] = locked }
        return thread
    }
}

@MainActor
final class FeedbackThreadsTests: XCTestCase {

    // MARK: - the request

    func testTheReadSendsEveryKeptTokenInTheHeaderAndSignsItsValue() async throws {
        let service = F4Service()
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1")])(request) }
        let attest = F4Attest()
        let inbox = F4.inbox(service, F4.store([F4.request(1), F4.request(2), F4.request(3)]), attest: attest)

        let asked = await inbox.refresh(.opened)
        XCTAssertTrue(asked)
        XCTAssertEqual(service.requests.map { $0.url!.path }, ["/feedback/threads"], "one call for every kept request")
        let request = try XCTUnwrap(service.requests.first)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertNil(request.httpBody)
        let header = try XCTUnwrap(request.value(forHTTPHeaderField: "X-Feedback-Tokens"))
        XCTAssertEqual(header, "token-3,token-2,token-1", "each kept token, separated by commas")
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Attest-Key-Id"), "kept-key")
        let expected = F4.sha(Data(("GET /feedback/threads\n" + header).utf8))
        XCTAssertEqual(attest.asserted, [expected], "signed over the route, a line feed and the header's value")
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Attest-Assertion"), expected.base64EncodedString())
    }

    func testMoreThanFiftyTokensAreAskedForInPagesOfFifty() async throws {
        let service = F4Service()
        service.answer = { _, _ in (200, ["threads": []]) }
        let attest = F4Attest()
        let requests = (1...120).map { F4.request($0) }
        let inbox = F4.inbox(service, F4.store(requests), attest: attest)

        await inbox.refresh(.opened)
        let headers = service.requests.compactMap { $0.value(forHTTPHeaderField: FeedbackSender.tokensHeader) }
        XCTAssertEqual(headers.map { $0.split(separator: ",").count }, [50, 50, 20])
        XCTAssertEqual(Set(headers.flatMap { $0.split(separator: ",").map(String.init) }), Set(requests.map(\.token)))
        XCTAssertEqual(attest.asserted, headers.map { F4.sha(Data(("GET /feedback/threads\n" + $0).utf8)) }, "each page signed over its own header")
        XCTAssertEqual(FeedbackThreadsPage.pages(["a", "b", "a", ""]), [["a", "b"]], "no token twice, none empty")
        XCTAssertEqual(FeedbackThreadsPage.pages([]), [])
    }

    func testNothingIsSentWhenNoRequestIsKept() async {
        let service = F4Service()
        let inbox = F4.inbox(service, F4.store([]))
        let asked = await inbox.refresh(.opened)
        XCTAssertFalse(asked)
        let read = await FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: F4.store([]),
                                        failures: FeedbackFailureLog(), gate: FeedbackCallGate()).threads(tokens: [])
        XCTAssertEqual(read, FeedbackThreadsRead())
        XCTAssertEqual(service.requests.count, 0)
    }

    func testNothingIsSentWhileFeedbackCannotBeSentFromTheApp() async {
        let service = F4Service()
        service.answer = { _, _ in (200, ["threads": []]) }
        var route = FeedbackRoute.emailOnly(.organizationTurnedOff)
        let inbox = F4.inbox(service, F4.store([F4.request(1)]), route: { route })
        for reason in [FeedbackEmailReason.organizationTurnedOff, .notInThisBuild, .attestUnsupported] {
            route = .emailOnly(reason)
            let asked = await inbox.refresh(.opened)
            XCTAssertFalse(asked, "\(reason)")
        }
        XCTAssertEqual(service.requests.count, 0, "never while feedback.disabled is on, the address is empty or App Attest is missing")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-1"], "the kept list still shows")

        // The organization's setting is read at each ask: turned back on, it asks.
        route = .inApp(F4.base)
        let asked = await inbox.refresh(.opened)
        XCTAssertTrue(asked)
        XCTAssertEqual(service.requests.count, 1)
    }

    func testOpeningAlwaysAsksAndTheDailyAskIsAtMostOnceADay() async {
        let service = F4Service()
        service.answer = { _, _ in (200, ["threads": []]) }
        let clock = F4Clock()
        let inbox = F4.inbox(service, F4.store([F4.request(1)]), clock: clock)

        let first = await inbox.refresh(.daily)
        XCTAssertTrue(first, "never asked yet")
        let again = await inbox.refresh(.daily)
        XCTAssertFalse(again)
        clock.now += FeedbackInbox.day - 60
        let almost = await inbox.refresh(.daily)
        XCTAssertFalse(almost, "not yet a day")
        let opened = await inbox.refresh(.opened)
        XCTAssertTrue(opened, "opening Help or Send Feedback asks each time")
        clock.now += FeedbackInbox.day - 60
        let stillNot = await inbox.refresh(.daily)
        XCTAssertFalse(stillNot, "a day from the last ask, the opening included")
        clock.now += 60
        let day = await inbox.refresh(.daily)
        XCTAssertTrue(day)
        XCTAssertEqual(service.requests.count, 3)
    }

    func testAnOpenerThatGoesAwayLeavesNoFailureAndAnotherOpenerGetsItsRead() async throws {
        // Help's `.task` starts a read, Send Feedback opens before it is answered, and Help's
        // task is cancelled as its row leaves the screen (review finding R1-1).
        let service = F4HeldService(threads: ["token-1": F4.thread("TK-1", status: "planned")])
        let log = FeedbackFailureLog()
        let inbox = F4.inbox(service, F4.store([F4.request(1)]), log: log)

        let help = Task { await inbox.refresh(.opened) }
        for _ in 0..<2000 where service.calls == 0 { try await Task.sleep(nanoseconds: 1_000_000) }
        XCTAssertEqual(service.calls, 1, "the read is out")
        let sendFeedback = Task { () -> (Bool, String) in
            let asked = await inbox.refresh(.opened)
            return (asked, inbox.statusWords("TK-1"))
        }
        for _ in 0..<20 { await Task.yield() }
        help.cancel()
        try await Task.sleep(nanoseconds: 20_000_000)
        service.release()

        let helpAsked = await help.value
        let (sendAsked, statusSeen) = await sendFeedback.value
        XCTAssertTrue(helpAsked)
        XCTAssertFalse(sendAsked, "no second call while one is out")
        XCTAssertEqual(statusSeen, "Planned", "the second opener waits for the read that was out and ends with its statuses")
        XCTAssertEqual(service.calls, 1)
        XCTAssertNil(inbox.listLine, "a read whose opener went away is not a failure")
        let entries = await log.entries
        XCTAssertEqual(entries, [], "and nothing is recorded")
        XCTAssertFalse(inbox.reading)
    }

    // MARK: - one call at a time (review finding R1-3)

    func testAReadWaitsForTheCallBeforeIt() async {
        let service = F4Service()
        service.answer = { _, _ in (200, ["threads": []]) }
        let gate = FeedbackCallGate()
        let inbox = F4.inbox(service, F4.store([F4.request(1)]), gate: gate)

        await gate.enter() // another call is out
        let read = Task { await inbox.refresh(.opened) }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(service.requests.count, 0, "waits for the call before it")
        gate.leave()
        let asked = await read.value
        XCTAssertTrue(asked)
        XCTAssertEqual(service.requests.count, 1)
    }

    func testASendWaitsForTheCallBeforeIt() async {
        let service = F4Service()
        service.answer = { _, _ in (201, ["reference": "TK-9"]) }
        let gate = FeedbackCallGate()
        let store = F4.store([])
        let sender = FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: store,
                                    failures: FeedbackFailureLog(), gate: gate)

        await gate.enter() // a read from My Requests is out
        let send = Task { await sender.send(FeedbackDraft(kind: .bug, text: "The list is empty after sign-in", report: nil, email: "")) }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(service.requests.count, 0, "waits for the call before it")
        XCTAssertEqual(store.record.requests.count, 0)
        gate.leave()
        let outcome = await send.value
        XCTAssertEqual(outcome, .sent(reference: "TK-9", kept: true))
        XCTAssertEqual(service.requests(to: "/feedback").count, 1)
    }

    func testAnAnswerWaitsForTheCallBeforeIt() async {
        let service = F4Service()
        service.answer = { request, _ in
            request.url!.path == "/feedback/threads"
                ? F4Service.threadsAnswer(["token-1": F4.thread("TK-1")])(request) : (201, ["reference": "TK-1"])
        }
        let gate = FeedbackCallGate()
        let inbox = F4.inbox(service, F4.store([F4.request(1)]), gate: gate)
        await inbox.refresh(.opened)

        await gate.enter() // a send from Send Feedback is out
        let answer = Task { await inbox.answer("TK-1", text: "Still happens") }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(service.requests(to: "/feedback/threads/TK-1/reply").count, 0, "waits for the call before it")
        gate.leave()
        let sent = await answer.value
        XCTAssertTrue(sent)
        XCTAssertEqual(service.requests(to: "/feedback/threads/TK-1/reply").count, 1)
    }

    func testMarkingSeenAndRemovingWaitForTheCallBeforeThem() async {
        let service = F4Service()
        service.answer = { request, _ in
            F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: [["from": "kainor", "text": "Hello", "at": "2026-12-08T10:00:00Z"]])])(request)
        }
        let gate = FeedbackCallGate()
        let store = F4.store([F4.request(1), F4.request(2)])
        let inbox = F4.inbox(service, store, gate: gate)
        await inbox.refresh(.opened)
        XCTAssertTrue(inbox.offersRemoval("TK-2"), "left out of the read")

        await gate.enter() // a send keeps the item while it waits for its answer
        let seen = Task { await inbox.markSeen("TK-1") }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(inbox.unseen("TK-1"), 0, "the badge clears at once")
        XCTAssertNil(store.record.requests.first { $0.reference == "TK-1" }?.seen, "the item is not written while the call is out")
        gate.leave()
        await seen.value
        XCTAssertEqual(store.record.requests.first { $0.reference == "TK-1" }?.seen,
                       FeedbackSeenMark(through: F4.time("2026-12-08T10:00:00Z"), atThatTime: 1))

        await gate.enter()
        let remove = Task { await inbox.remove("TK-2") }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(store.record.requests.map(\.reference).sorted(), ["TK-1", "TK-2"], "the item is not written while the call is out")
        gate.leave()
        await remove.value
        XCTAssertEqual(store.record.requests.map(\.reference), ["TK-1"])
    }

    // MARK: - what comes back

    func testStatusWordsForEachServiceStatus() {
        let words = Dictionary(uniqueKeysWithValues: FeedbackStatus.allCases.map { ($0.rawValue, $0.words) })
        XCTAssertEqual(words, ["received": "Received", "planned": "Planned", "inProgress": "In Progress",
                               "done": "Done", "wontDo": "Won't Do", "unavailable": "Unavailable"])
        XCTAssertEqual(FeedbackStatus(service: "duplicate"), .received, "a status a later service adds promises nothing")
        XCTAssertEqual(FeedbackStatus(service: nil), .received)
    }

    func testEachRequestShowsItsStatusOnceRead() async {
        let service = F4Service()
        let statuses = ["received", "planned", "inProgress", "done", "wontDo", "unavailable"]
        var threads: [String: [String: Any]] = [:]
        for (index, status) in statuses.enumerated() { threads["token-" + String(index + 1)] = F4.thread("TK-" + String(index + 1), status: status) }
        service.answer = { request, _ in F4Service.threadsAnswer(threads)(request) }
        let inbox = F4.inbox(service, F4.store((1...7).map { F4.request($0) }))
        XCTAssertEqual(inbox.statusWords("TK-1"), "Not Checked Yet")

        await inbox.refresh(.opened)
        XCTAssertEqual((1...6).map { inbox.statusWords("TK-" + String($0)) },
                       ["Received", "Planned", "In Progress", "Done", "Won't Do", "Unavailable"])
        XCTAssertEqual(inbox.statusWords("TK-7"), "No Longer on Record", "left out of an answered read: the service no longer has it")
        XCTAssertNil(inbox.listLine)
    }

    func testRepliesAreKainorsAndYoursInTheServicesOrderWithTheirTimes() throws {
        let body = try JSONSerialization.data(withJSONObject: ["threads": [
            ["reference": "TK-9", "status": "planned", "replies": [
                ["from": "kainor", "text": "First, from Kainor", "at": "2026-12-08T10:00:00+00:00"],
                ["from": "you", "text": "My answer", "at": "2026-12-08T11:30:00.1234567+00:00"],
                ["from": "someone", "text": "Not shown", "at": "2026-12-08T12:00:00+00:00"],
                ["from": "kainor", "text": "", "at": "2026-12-08T12:00:00+00:00"],
                ["from": "kainor", "text": "Second, from Kainor", "at": "2026-12-08T13:00:00Z"],
            ]],
            ["status": "done", "replies": []],
        ]])
        let threads = try XCTUnwrap(FeedbackThread.parse(body))
        XCTAssertEqual(threads.map(\.reference), ["TK-9"], "a thread with no reference is left out")
        let replies = try XCTUnwrap(threads.first).replies
        XCTAssertEqual(replies.map(\.from), [.kainor, .you, .kainor])
        XCTAssertEqual(replies.map(\.text), ["First, from Kainor", "My answer", "Second, from Kainor"])
        XCTAssertEqual(replies.map(\.author), ["Kainor", "You", "Kainor"])
        XCTAssertEqual(replies.map { $0.at?.timeIntervalSince1970 }, [1_796_724_000, 1_796_729_400, 1_796_734_800])
        XCTAssertEqual(threads.first?.kainorReplies, 2)
        XCTAssertNil(FeedbackThread.parse(Data("[]".utf8)), "not the service's shape")
    }

    // MARK: - a failed read

    func testAFailedReadIsRecordedByKindAndStatusNeverATokenOrAReply() async {
        let cases: [(answer: (URLRequest, Int) throws -> (Int, Any), failure: FeedbackFailure, http: Int?)] = [
            ({ _, _ in (503, ["error": "unavailable"]) }, .service, 503),
            ({ _, _ in (429, ["error": "rate_limited"]) }, .rateLimited, 429),
            ({ _, _ in (401, ["error": "not_genuine"]) }, .attestRefused, 401),
            ({ _, _ in throw URLError(.notConnectedToInternet) }, .network, nil),
            ({ _, _ in (200, ["unexpected": true]) }, .service, 200),
        ]
        for item in cases {
            let service = F4Service()
            service.answer = item.answer
            let log = FeedbackFailureLog()
            let inbox = F4.inbox(service, F4.store([F4.request(1)]), log: log)
            await inbox.refresh(.opened)
            let entries = await log.entries
            XCTAssertEqual(entries.map(\.operation), [.read], "\(item.failure)")
            XCTAssertEqual(entries.map(\.failure), [item.failure])
            XCTAssertEqual(entries.map(\.httpStatus), [item.http])
            let lines = await log.reportLines().joined(separator: "\n")
            XCTAssertTrue(lines.contains("  read  " + item.failure.rawValue), lines)
            XCTAssertFalse(lines.contains("token-1"))
            XCTAssertEqual(inbox.listLine, item.failure.readLine)
            XCTAssertEqual(inbox.statusWords("TK-1"), "Not Checked Yet", "a failed read says nothing about the request")
        }
    }

    func testAPageThatFailsKeepsWhatEarlierPagesReturned() async {
        let service = F4Service()
        service.answer = { request, count in
            count == 1 ? F4Service.threadsAnswer(["token-60": F4.thread("TK-60", status: "planned")])(request) : (503, ["error": "unavailable"])
        }
        let inbox = F4.inbox(service, F4.store((1...60).map { F4.request($0) }))
        await inbox.refresh(.opened)
        XCTAssertEqual(service.requests.count, 2)
        XCTAssertEqual(inbox.statusWords("TK-60"), "Planned", "newest first, so in the first page")
        XCTAssertEqual(inbox.statusWords("TK-59"), "No Longer on Record", "answered in the first page without a thread")
        XCTAssertEqual(inbox.statusWords("TK-1"), "Not Checked Yet", "its page failed")
        XCTAssertEqual(inbox.listLine, FeedbackFailure.service.readLine)
    }

    func testAnUnreadableKeychainListsNothingAndSaysSo() async {
        let service = F4Service()
        let store = F4.store([F4.request(1)])
        store.failLoad = true
        let inbox = F4.inbox(service, store)
        let asked = await inbox.refresh(.opened)
        XCTAssertFalse(asked)
        XCTAssertEqual(service.requests.count, 0)
        XCTAssertEqual(inbox.listLine, "This phone couldn't read where it keeps your requests.")
    }
}
