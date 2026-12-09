import XCTest
@testable import TenantKeepOnCall

// Find my requests (release 2.1, loop F5): `POST /feedback/recover/start` and `/finish` run
// against a stand-in for the feedback service through `FeedbackRecoveryModel` and
// `FeedbackInbox`, as Find My Requests uses them. What is sent and signed, the requests found
// merged into the Keychain item (a reference already held takes its new token and keeps its
// kind and seen mark), each failure's words, and each failure recorded by kind and status,
// never the address or the code. The stand-ins are in FeedbackThreadsTests.swift.

@MainActor
final class FeedbackRecoveryTests: XCTestCase {

    private let email = "person@example.invalid"
    private let newToken142 = String(repeating: "n", count: 43)
    private let newToken7 = String(repeating: "s", count: 43)

    /// A service that takes the start, and answers the finish with TK-142 and TK-7 and new tokens.
    private func recoveringService(found: [[String: Any]]? = nil) -> F4Service {
        let service = F4Service()
        let found = found ?? [
            ["reference": "TK-142", "sent": "2026-11-01T09:00:00+00:00", "token": newToken142],
            ["reference": "TK-7", "sent": "2026-10-02T08:30:00.1234567+00:00", "token": newToken7],
        ]
        service.answer = { request, _ in
            switch request.url!.path {
            case "/feedback/recover/start": return (202, ["accepted": true])
            case "/feedback/recover/finish": return (200, ["requests": found])
            case "/feedback/threads": return (200, ["threads": []])
            default: return (500, [String: Any]())
            }
        }
        return service
    }

    private func model(_ inbox: FeedbackInbox) -> FeedbackRecoveryModel {
        FeedbackRecoveryModel(inbox: inbox)
    }

    private func body(_ request: URLRequest) -> [String: String] {
        (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: String]) ?? [:]
    }

    // MARK: - the two calls

    func testTheEmailAndThenTheCodeAreSentEachWithAnAssertionOverItsRoute() async throws {
        let service = recoveringService()
        let attest = F4Attest()
        let inbox = F4.inbox(service, F4.store([]), attest: attest)
        let recovery = model(inbox)

        recovery.email = "  " + email + " "
        XCTAssertTrue(recovery.canSendCode)
        await recovery.sendCode()
        XCTAssertEqual(recovery.step, .code)
        XCTAssertNil(recovery.line)
        let start = try XCTUnwrap(service.requests(to: "/feedback/recover/start").first)
        XCTAssertEqual(start.httpMethod, "POST")
        XCTAssertEqual(body(start), ["email": email], "trimmed, and nothing else")
        XCTAssertEqual(start.value(forHTTPHeaderField: "X-Attest-Key-Id"), "kept-key")

        recovery.code = "123 456"
        XCTAssertTrue(recovery.canFind)
        await recovery.find()
        let finish = try XCTUnwrap(service.requests(to: "/feedback/recover/finish").first)
        XCTAssertEqual(body(finish), ["email": email, "code": "123456"], "the code without its space")

        XCTAssertEqual(Array(attest.asserted.prefix(2)), [
            F4.sha(Data("POST /feedback/recover/start\n".utf8) + start.httpBody!),
            F4.sha(Data("POST /feedback/recover/finish\n".utf8) + finish.httpBody!),
        ], "each signed over its route, a line feed and its body")
    }

    func testNothingIsSentForAnAddressOrCodeTheServiceWouldRefuse() async {
        let service = recoveringService()
        let recovery = model(F4.inbox(service, F4.store([])))
        for bad in ["", "person", "person@example", "per son@example.invalid"] {
            recovery.email = bad
            XCTAssertFalse(recovery.canSendCode, bad)
            await recovery.sendCode()
        }
        XCTAssertTrue(service.requests.isEmpty)

        recovery.email = email
        await recovery.sendCode()
        for bad in ["", "12345", "1234567", "12345a", "１２３４５６"] {
            recovery.code = bad
            XCTAssertFalse(recovery.canFind, bad)
            await recovery.find()
        }
        XCTAssertTrue(service.requests(to: "/feedback/recover/finish").isEmpty)
    }

    // MARK: - the merge

    func testFoundRequestsAreMergedIntoTheKeychainItemAndOneAlreadyHeldKeepsItsKindAndMark() async throws {
        let service = recoveringService()
        let mark = FeedbackSeenMark(through: Date(timeIntervalSince1970: 1_750_000_000), atThatTime: 1)
        let held = F4.request(142, kind: .feature, seen: mark)
        let other = F4.request(9, kind: .bug)
        let store = F4.store([held, other])
        let inbox = F4.inbox(service, store)
        let recovery = model(inbox)

        recovery.email = email
        await recovery.sendCode()
        recovery.code = "123456"
        await recovery.find()

        XCTAssertEqual(recovery.step, .done(2))
        let requests = store.record.requests
        XCTAssertEqual(requests.count, 3, "no request twice")
        let kept142 = try XCTUnwrap(requests.first { $0.reference == "TK-142" })
        XCTAssertEqual(kept142.token, newToken142, "the old token no longer works, so the new one replaces it")
        XCTAssertEqual(kept142.kind, FeedbackKind.feature.rawValue)
        XCTAssertEqual(kept142.seen, mark)
        XCTAssertEqual(kept142.sent, held.sent)
        let added = try XCTUnwrap(requests.first { $0.reference == "TK-7" })
        XCTAssertEqual(added.token, newToken7)
        XCTAssertNil(added.kind, "the service keeps no kind")
        XCTAssertEqual(added.sent, F4.time("2026-10-02T08:30:00+00:00"))
        XCTAssertEqual(requests.first { $0.reference == "TK-9" }, other, "a request the service did not find is left as it was")
        XCTAssertEqual(store.record.attestKeyId, "kept-key")

        XCTAssertEqual(Set(inbox.requests.map(\.reference)), ["TK-142", "TK-7", "TK-9"], "listed at once")
        let threads = try XCTUnwrap(service.requests(to: "/feedback/threads").last)
        XCTAssertTrue((threads.value(forHTTPHeaderField: "X-Feedback-Tokens") ?? "").contains(newToken7), "and their threads asked for")
        XCTAssertEqual(recovery.doneLine, "Found 2 requests. They're in My Requests. A phone that had them before can no longer check them for replies.")
    }

    /// A threads read that took the old tokens while the finish was out (it waits behind the
    /// finish for the one-call gate) answers nothing for them. The finish then reads again
    /// with the new tokens rather than leaving the requests found unchecked (review finding R1-5).
    func testARecoveryReadsWithTheNewTokensWhenAnOldReadWasOutAcrossIt() async throws {
        let inner = recoveringService(found: [["reference": "TK-142", "sent": "2026-11-01T09:00:00+00:00", "token": newToken142]])
        let threads = F4Service.threadsAnswer([newToken142: F4.thread("TK-142", status: "planned")])
        let answerFinish = inner.answer
        inner.answer = { request, count in
            request.url!.path == "/feedback/threads" ? threads(request) : try answerFinish(request, count)
        }
        let service = HeldFinish(inner)
        let store = F4.store([F4.request(142)])
        let inbox = F4.inbox(service, store)
        let recovery = model(inbox)
        recovery.email = email
        await recovery.sendCode()
        recovery.code = "123456"

        let finding = Task { await recovery.find() }
        while !service.finishOut { await Task.yield() }
        let oldRead = Task { await inbox.refresh(.opened) }
        while !inbox.reading { await Task.yield() }
        service.release()
        await finding.value
        await oldRead.value

        let reads = service.inner.requests(to: "/feedback/threads")
        XCTAssertEqual(reads.count, 2, "the old read, then one with the new token")
        XCTAssertEqual(reads.first?.value(forHTTPHeaderField: FeedbackSender.tokensHeader), "token-142")
        XCTAssertEqual(reads.last?.value(forHTTPHeaderField: FeedbackSender.tokensHeader), newToken142)
        XCTAssertNotEqual(inbox.statusWords("TK-142"), "Not Checked Yet")
        XCTAssertEqual(inbox.statusWords("TK-142"), FeedbackStatus.planned.words)
    }

    func testTheMergeTakesNewTokensForHeldReferencesWhateverTheirCase() {
        var record = FeedbackKeychainRecord(requests: [F4.request(142, kind: .question)])
        record.merge(recovered: [FeedbackRecoveredRequest(reference: "tk-142", token: newToken142, sent: Date(timeIntervalSince1970: 1))])
        XCTAssertEqual(record.requests.count, 1)
        XCTAssertEqual(record.requests[0].token, newToken142)
        XCTAssertEqual(record.requests[0].kind, FeedbackKind.question.rawValue)
        XCTAssertEqual(record.requests[0].reference, "TK-142")
    }

    func testAnAnswerWithAReferenceOrTokenNotInTheServicesFormIsLeftOut() {
        let body = try! JSONSerialization.data(withJSONObject: ["requests": [
            ["reference": "TK-1/../x", "token": newToken142],
            ["reference": "TK-2", "token": "short"],
            ["reference": "TK-3", "token": String(repeating: "a", count: 42) + "/"],
            ["reference": "TK-4", "token": newToken7],
        ]])
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(FeedbackRecoveredRequest.parse(body, now: now), [FeedbackRecoveredRequest(reference: "TK-4", token: newToken7, sent: now)])
        XCTAssertNil(FeedbackRecoveredRequest.parse(Data("{}".utf8), now: now))
    }

    func testNoRequestFoundSaysSoAndKeepsWhatWasThere() async {
        let service = recoveringService(found: [])
        let store = F4.store([F4.request(9)])
        let recovery = model(F4.inbox(service, store))
        recovery.email = email
        await recovery.sendCode()
        recovery.code = "123456"
        await recovery.find()
        XCTAssertEqual(recovery.step, .done(0))
        XCTAssertEqual(recovery.doneLine, "No requests were found for that email.")
        XCTAssertEqual(store.record.requests, [F4.request(9)])
        XCTAssertTrue(service.requests(to: "/feedback/threads").isEmpty)
    }

    func testOneRequestFoundSaysSo() async {
        let recovery = model(F4.inbox(recoveringService(found: [["reference": "TK-5", "token": newToken7]]), F4.store([])))
        recovery.email = email
        await recovery.sendCode()
        recovery.code = "123456"
        await recovery.find()
        XCTAssertEqual(recovery.doneLine, "Found 1 request. It's in My Requests. A phone that had it before can no longer check it for replies.")
    }

    // MARK: - each failure's words, and what is recorded

    func testEachRefusalOfTheStartSaysItsLineAndIsRecordedByKindOnly() async {
        let cases: [(status: Int, body: [String: Any], failure: FeedbackRecoveryFailure, line: String)] = [
            (503, ["error": "recovery_unavailable"], .notAvailable, "Finding requests by email isn't available yet."),
            (400, ["error": "bad_email"], .badEmail, "That isn't an email address. Check it and try again."),
            (429, ["error": "rate_limited"], .rateLimited, "Too many tries for now. Wait a few minutes and try again."),
            (401, ["error": "not_genuine"], .attestRefused, "The feedback service couldn't confirm this is the genuine app."),
            (503, ["error": "unavailable"], .service, "The feedback service couldn't finish just now. Try again shortly."),
        ]
        for item in cases {
            let service = F4Service()
            service.answer = { _, _ in (item.status, item.body) }
            let log = FeedbackFailureLog()
            let recovery = model(F4.inbox(service, F4.store([]), log: log))
            recovery.email = email
            await recovery.sendCode()
            XCTAssertEqual(recovery.step, .email, "\(item.failure)")
            XCTAssertEqual(recovery.failure, item.failure)
            XCTAssertEqual(recovery.line, item.line)
            let entries = await log.entries
            XCTAssertEqual(entries.map(\.recovery), [.some(item.failure)])
            XCTAssertEqual(entries.map(\.operation), [.recoverStart])
            XCTAssertEqual(entries.map(\.httpStatus), [item.status])
            let lines = await log.reportLines().joined(separator: "\n")
            XCTAssertTrue(lines.contains("  recoverStart  " + item.failure.rawValue + "  http=" + String(item.status)), lines)
            XCTAssertFalse(lines.contains("example.invalid"), "never the address")
        }
    }

    func testEachRefusalOfTheCodeSaysItsLineAndIsRecordedWithoutTheCode() async {
        let cases: [(status: Int, body: [String: Any], failure: FeedbackRecoveryFailure, line: String)] = [
            (403, ["error": "code_refused"], .codeRefused, "That code wasn't accepted. Check it, or send a new code. If you've tried several times today, try again tomorrow."),
            (503, ["error": "recovery_unavailable"], .notAvailable, "Finding requests by email isn't available yet."),
            (429, ["error": "rate_limited"], .rateLimited, "Too many tries for now. Wait a few minutes and try again."),
            (200, ["unexpected": true], .service, "The feedback service couldn't finish just now. Try again shortly."),
        ]
        for item in cases {
            let service = F4Service()
            service.answer = { request, _ in
                request.url!.path == "/feedback/recover/start" ? (202, ["accepted": true]) : (item.status, item.body)
            }
            let log = FeedbackFailureLog()
            let store = F4.store([F4.request(9)])
            let recovery = model(F4.inbox(service, store, log: log))
            recovery.email = email
            await recovery.sendCode()
            recovery.code = "482913"
            await recovery.find()
            XCTAssertEqual(recovery.step, .code, "\(item.failure)")
            XCTAssertEqual(recovery.line, item.line)
            XCTAssertEqual(store.record.requests, [F4.request(9)], "nothing changed")
            let entries = await log.entries
            XCTAssertEqual(entries.map(\.recovery), [.some(item.failure)])
            XCTAssertEqual(entries.map(\.operation), [.recoverFinish])
            let lines = await log.reportLines().joined(separator: "\n")
            XCTAssertTrue(lines.contains("  recoverFinish  " + item.failure.rawValue), lines)
            XCTAssertFalse(lines.contains("482913"), "never the code")
            XCTAssertFalse(lines.contains("example.invalid"), "never the address")
        }
    }

    func testNoConnectionSaysItsLine() async {
        let service = F4Service()
        service.answer = { _, _ in throw URLError(.notConnectedToInternet) }
        let log = FeedbackFailureLog()
        let recovery = model(F4.inbox(service, F4.store([]), log: log))
        recovery.email = email
        await recovery.sendCode()
        XCTAssertEqual(recovery.line, "The feedback service couldn't be reached. Check the connection and try again.")
        let entries = await log.entries
        XCTAssertEqual(entries.map(\.recovery), [.some(.network)])
        XCTAssertEqual(entries.map(\.httpStatus), [nil])
    }

    func testAKeychainThatCannotBeReadSendsNothing() async {
        let service = recoveringService()
        let store = F4.store([])
        store.failLoad = true
        let recovery = model(F4.inbox(service, store))
        recovery.email = email
        await recovery.sendCode()
        XCTAssertEqual(recovery.line, "This phone couldn't read where it keeps your requests, so nothing was sent.")
        XCTAssertTrue(service.requests.isEmpty)
    }

    func testRequestsFoundThatTheKeychainWillNotTakeSaySo() async {
        let service = recoveringService()
        let store = F4.store([])
        let log = FeedbackFailureLog()
        let recovery = model(F4.inbox(service, store, log: log))
        recovery.email = email
        await recovery.sendCode()
        store.failSave = true
        recovery.code = "123456"
        await recovery.find()
        XCTAssertEqual(recovery.step, .code)
        XCTAssertEqual(recovery.line, "Your requests were found, but this phone couldn't keep them. Send a new code and try again.")
        let entries = await log.entries
        XCTAssertEqual(entries.map(\.recovery), [.some(.notKept)])
    }

    func testAnotherEmailGoesBackAndClearsTheLine() async {
        let service = F4Service()
        service.answer = { request, _ in
            request.url!.path == "/feedback/recover/start" ? (202, ["accepted": true]) : (403, ["error": "code_refused"])
        }
        let recovery = model(F4.inbox(service, F4.store([])))
        recovery.email = email
        await recovery.sendCode()
        recovery.code = "111111"
        await recovery.find()
        XCTAssertNotNil(recovery.line)
        recovery.useAnotherEmail()
        XCTAssertEqual(recovery.step, .email)
        XCTAssertNil(recovery.line)
        XCTAssertEqual(recovery.code, "")
        XCTAssertEqual(recovery.email, email, "kept to correct it")
    }

    // MARK: - where it is offered

    func testItIsOfferedOnlyWhereSendFeedbackSendsFromTheAppAndNeverInTheDemo() async {
        let service = recoveringService()
        let inApp = F4.inbox(service, F4.store([]))
        XCTAssertTrue(inApp.offersRecovery, "a new phone with nothing kept still has it")

        let off = F4.inbox(service, F4.store([]), route: { .emailOnly(.organizationTurnedOff) })
        XCTAssertFalse(off.offersRecovery)
        let refused = await off.startRecovery(email: email)
        XCTAssertEqual(refused, .failed(.notAvailable))

        XCTAssertFalse(FeedbackInbox.sample(now: Date()).offersRecovery)
        XCTAssertTrue(service.requests.isEmpty, "nothing is sent where it is not offered")
    }

    func testTheCodeStepSaysWhereTheCodeWentAndThatKainorNeverAsksForIt() async {
        let recovery = model(F4.inbox(recoveringService(), F4.store([])))
        recovery.email = email
        await recovery.sendCode()
        XCTAssertEqual(recovery.codeExplanation, "If requests were sent with person@example.invalid, Kainor has emailed a six-digit code to it. "
                       + "It expires in 10 minutes. Kainor never asks for this code by phone or by email reply.")
        for words in FeedbackRecoveryFailure.allCases.map(\.line) + [recovery.codeExplanation, FeedbackRecoveryModel.emailExplanation] {
            XCTAssertFalse(words.contains("\u{2014}"), words)
            XCTAssertFalse(words.contains("!"), words)
        }
    }
}

/// The service's stand-in, with the finish held until released, so a test can start a threads
/// read while the finish is out.
private final class HeldFinish: FeedbackTransport, @unchecked Sendable {
    let inner: F4Service
    private let lock = NSLock()
    private var out = false
    private let (released, releasing) = AsyncStream<Void>.makeStream()

    init(_ inner: F4Service) { self.inner = inner }

    var finishOut: Bool { lock.lock(); defer { lock.unlock() }; return out }
    func release() { releasing.finish() }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        if request.url!.path == "/feedback/recover/finish" {
            lock.lock(); out = true; lock.unlock()
            for await _ in released {}
        }
        return try await inner.perform(request)
    }
}
