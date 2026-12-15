import XCTest
@testable import TenantKeepOnCall

// Answering from a request's thread (release 2.1, loop F4): `POST /feedback/threads/{ref}/reply`
// with the assertion the service expects, run against a stand-in for the service through
// `FeedbackInbox`. Each refusal's line, the box closing, the offer to remove a request the
// service no longer has, and a failure recorded by kind and status, never the text or token.
// The stand-ins are in FeedbackThreadsTests.swift.

@MainActor
final class FeedbackRepliesTests: XCTestCase {

    private let answerText = "It still happens after the update"

    /// An inbox whose one request, TK-142, has been read with one reply from Kainor.
    private func readInbox(_ service: F4Service, store: F4Store? = nil, attest: F4Attest? = nil,
                           log: FeedbackFailureLog? = nil, status: String = "received",
                           replyAnswer: @escaping (URLRequest) -> (Int, Any)) async -> (FeedbackInbox, F4Store) {
        let store = store ?? F4.store([F4.request(142)])
        service.answer = { request, _ in
            if request.url!.path == "/feedback/threads" {
                return F4Service.threadsAnswer(["token-142": F4.thread("TK-142", status: status, replies: [
                    ["from": "kainor", "text": "Which version?", "at": "2026-12-08T10:00:00+00:00"]])])(request)
            }
            return replyAnswer(request)
        }
        let inbox = F4.inbox(service, store, attest: attest, log: log)
        await inbox.refresh(.opened)
        return (inbox, store)
    }

    func testAnAnswerPostsTheTextAndTokenWithAnAssertionOverItsRoute() async throws {
        let service = F4Service()
        let attest = F4Attest()
        let (inbox, _) = await readInbox(service, attest: attest) { _ in (201, ["reference": "TK-142"]) }
        XCTAssertTrue(inbox.canAnswer("TK-142"))

        let sent = await inbox.answer("TK-142", text: answerText)
        XCTAssertTrue(sent)
        let posts = service.requests(to: "/feedback/threads/TK-142/reply")
        XCTAssertEqual(posts.count, 1)
        let post = try XCTUnwrap(posts.first)
        XCTAssertEqual(post.httpMethod, "POST")
        let body = try XCTUnwrap(post.httpBody)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: String])
        let replyId = try XCTUnwrap(object.removeValue(forKey: "replyId"))
        XCTAssertEqual(object, ["text": answerText, "token": "token-142"])
        XCTAssertEqual(replyId.count, 43, "32 random bytes, base64url, as the service takes a reply token")
        XCTAssertTrue(replyId.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }, replyId)
        XCTAssertEqual(post.value(forHTTPHeaderField: "X-Attest-Key-Id"), "kept-key")
        let expected = F4.sha(Data("POST /feedback/threads/TK-142/reply\n".utf8) + body)
        XCTAssertEqual(attest.asserted.last, expected, "signed over the route with the reference as in the path, a line feed and the body")
        XCTAssertEqual(post.value(forHTTPHeaderField: "X-Attest-Assertion"), expected.base64EncodedString())

        XCTAssertEqual(inbox.replies("TK-142").map(\.from), [.kainor, .you], "the answer shows after Kainor's reply")
        XCTAssertEqual(inbox.replies("TK-142").last?.text, answerText)
        XCTAssertNil(inbox.answerLine("TK-142"))
        XCTAssertTrue(inbox.canAnswer("TK-142"))
    }

    func testThreadClosedAndThreadGoneEachSayOneLineAndCloseTheBox() async {
        let cases: [(status: Int, code: String, block: FeedbackAnswerBlock, line: String)] = [
            (409, "thread_closed", .closed, "This request no longer takes answers."),
            (410, "thread_gone", .gone, "Kainor no longer keeps this request, so it can't take answers."),
        ]
        for item in cases {
            let service = F4Service()
            let (inbox, _) = await readInbox(service) { _ in (item.status, ["error": item.code]) }
            let sent = await inbox.answer("TK-142", text: answerText)
            XCTAssertFalse(sent)
            XCTAssertEqual(inbox.answerBlock("TK-142"), item.block)
            XCTAssertEqual(inbox.answerLine("TK-142"), item.line)
            XCTAssertFalse(inbox.canAnswer("TK-142"), "the box is disabled")
            XCTAssertEqual(inbox.removalMessage("TK-142"), FeedbackInbox.removalMessageOnRecord, "still on record (FS6: removal is offered for any request)")
            let again = await inbox.answer("TK-142", text: answerText)
            XCTAssertFalse(again)
            XCTAssertEqual(service.requests(to: "/feedback/threads/TK-142/reply").count, 1, "nothing more is sent")
        }
    }

    // MARK: - a refusal lifted by a later read (F4b, review note R2-1 of F4)

    func testAClosedOrGoneRefusalIsLiftedWhenALaterReadShowsTheIssueOpen() async {
        let cases: [(status: Int, code: String, block: FeedbackAnswerBlock)] = [
            (409, "thread_closed", .closed), (410, "thread_gone", .gone),
        ]
        for item in cases {
            let service = F4Service()
            var threadStatus = "received"
            var replyAnswer: (Int, Any) = (item.status, ["error": item.code])
            service.answer = { request, _ in
                if request.url!.path == "/feedback/threads" {
                    return F4Service.threadsAnswer(["token-142": F4.thread("TK-142", status: threadStatus)])(request)
                }
                return replyAnswer
            }
            let inbox = F4.inbox(service, F4.store([F4.request(142)]))
            await inbox.refresh(.opened)
            await inbox.answer("TK-142", text: answerText)
            XCTAssertEqual(inbox.answerBlock("TK-142"), item.block)

            if item.block == .gone {
                // Still gone in the read: the box stays closed, from the status.
                threadStatus = "unavailable"
                await inbox.refresh(.opened)
                XCTAssertEqual(inbox.answerBlock("TK-142"), .gone)
                XCTAssertFalse(inbox.canAnswer("TK-142"))
            }

            // Kainor opens the issue again.
            threadStatus = "planned"
            await inbox.refresh(.opened)
            XCTAssertNil(inbox.answerBlock("TK-142"), "\(item.code)")
            XCTAssertNil(inbox.answerLine("TK-142"))
            XCTAssertTrue(inbox.canAnswer("TK-142"))
            replyAnswer = (201, ["reference": "TK-142"])
            let sent = await inbox.answer("TK-142", text: answerText)
            XCTAssertTrue(sent, "\(item.code)")
        }
    }

    // MARK: - a locked issue (F4c, review note R1-2 of F4b)

    func testALockedIssueKeepsTheBoxClosedAndAReadThatIsNotLockedLiftsIt() async {
        let service = F4Service()
        var locked: Bool? = true
        var replyAnswer: (Int, Any) = (409, ["error": "thread_closed"])
        service.answer = { request, _ in
            if request.url!.path == "/feedback/threads" {
                return F4Service.threadsAnswer(["token-142": F4.thread("TK-142", locked: locked)])(request)
            }
            return replyAnswer
        }
        let inbox = F4.inbox(service, F4.store([F4.request(142)]))

        // Locked at the first read, before any answer was tried.
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.answerBlock("TK-142"), .closed)
        XCTAssertEqual(inbox.answerLine("TK-142"), "This request no longer takes answers.")
        XCTAssertFalse(inbox.canAnswer("TK-142"))
        let refused = await inbox.answer("TK-142", text: answerText)
        XCTAssertFalse(refused)
        XCTAssertTrue(service.requests(to: "/feedback/threads/TK-142/reply").isEmpty, "nothing is sent while it is locked")

        // Unlocked, then refused as closed, then a read that still says locked keeps it closed.
        locked = false
        await inbox.refresh(.opened)
        XCTAssertNil(inbox.answerBlock("TK-142"))
        await inbox.answer("TK-142", text: answerText)
        XCTAssertEqual(inbox.answerBlock("TK-142"), .closed)
        locked = true
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.answerBlock("TK-142"), .closed, "a read that says locked does not lift the refusal")
        XCTAssertFalse(inbox.canAnswer("TK-142"))

        // A service that does not say reads as not locked.
        locked = nil
        await inbox.refresh(.opened)
        XCTAssertNil(inbox.answerBlock("TK-142"))
        replyAnswer = (201, ["reference": "TK-142"])
        let sent = await inbox.answer("TK-142", text: answerText)
        XCTAssertTrue(sent)
    }

    func testAReadThatFailsLiftsNoRefusal() async {
        let service = F4Service()
        let (inbox, _) = await readInbox(service) { _ in (409, ["error": "thread_closed"]) }
        await inbox.answer("TK-142", text: answerText)
        service.answer = { _, _ in (503, ["error": "unavailable"]) }
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.answerBlock("TK-142"), .closed)
    }

    // MARK: - only the service's own 410 (F4b, review note R2-2 of F4)

    func testA410ThatIsNotTheServicesKeepsTheBoxOpenAndSaysWhatItIs() async {
        for body in [[String: Any](), ["error": "gone_elsewhere"]] {
            let service = F4Service()
            let log = FeedbackFailureLog()
            let (inbox, _) = await readInbox(service, log: log) { _ in (410, body) }
            let sent = await inbox.answer("TK-142", text: answerText)
            XCTAssertFalse(sent)
            XCTAssertNil(inbox.answerBlock("TK-142"), "\(body)")
            XCTAssertTrue(inbox.canAnswer("TK-142"))
            XCTAssertEqual(inbox.removalMessage("TK-142"), FeedbackInbox.removalMessageOnRecord, "not taken as no longer on record")
            XCTAssertEqual(inbox.answerLine("TK-142"), FeedbackFailure.service.answerLine)
            let entries = await log.entries
            XCTAssertEqual(entries.map(\.failure), [.service])
            XCTAssertEqual(entries.map(\.httpStatus), [410])
        }
    }

    // MARK: - an answer tried again is not posted twice (F4b, review note R1-8 of F4)

    private static func replyId(_ request: URLRequest) -> String? {
        request.httpBody.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: String] }?["replyId"]
    }

    func testAnAnswerTriedAgainAfterALostResponseGoesWithTheSameReplyIdAndIsNotPostedTwice() async {
        // The service as built: posts an answer once per reply ID, and answers a second try
        // `409 reply_used`. The first try's answer is lost on the way back.
        let service = F4Service()
        let log = FeedbackFailureLog()
        var posted: [String] = []
        var loseNextAnswer = true
        let (inbox, _) = await readInbox(service, log: log) { request in
            let id = Self.replyId(request) ?? ""
            if posted.contains(id) { return (409, ["error": "reply_used"]) }
            posted.append(id)
            return (201, ["reference": "TK-142"])
        }
        let reply = service.answer
        service.answer = { request, count in
            let answer = try reply(request, count)
            if request.url!.path != "/feedback/threads", loseNextAnswer {
                loseNextAnswer = false
                throw URLError(.networkConnectionLost)
            }
            return answer
        }

        let first = await inbox.answer("TK-142", text: answerText)
        XCTAssertFalse(first)
        XCTAssertEqual(inbox.answerLine("TK-142"), FeedbackFailure.network.answerLine)
        XCTAssertEqual(posted.count, 1, "the service took it")

        let again = await inbox.answer("TK-142", text: answerText)
        XCTAssertTrue(again, "reply_used is taken as sent")
        let posts = service.requests(to: "/feedback/threads/TK-142/reply")
        XCTAssertEqual(posts.count, 2)
        XCTAssertEqual(Set(posts.compactMap(Self.replyId)).count, 1, "the same reply ID on both tries")
        XCTAssertEqual(posted.count, 1, "posted once")
        XCTAssertEqual(inbox.replies("TK-142").filter { $0.from == .you }.map(\.text), [answerText], "shown once")
        XCTAssertNil(inbox.answerLine("TK-142"))
        let entries = await log.entries
        XCTAssertEqual(entries.map(\.failure), [.network], "only the lost answer is a failure")

        // The next answer, even in the same words, is a new one.
        let next = await inbox.answer("TK-142", text: answerText)
        XCTAssertTrue(next)
        XCTAssertEqual(posted.count, 2)
        let ids = service.requests(to: "/feedback/threads/TK-142/reply").compactMap(Self.replyId)
        XCTAssertEqual(ids.count, 3)
        XCTAssertNotEqual(ids[2], ids[0])
    }

    func testAnAnswerChangedAfterAFailureGoesWithANewReplyId() async {
        let service = F4Service()
        let (inbox, _) = await readInbox(service) { _ in (503, ["error": "unavailable"]) }
        await inbox.answer("TK-142", text: answerText)
        await inbox.answer("TK-142", text: answerText)
        await inbox.answer("TK-142", text: answerText + ", every time")
        let ids = service.requests(to: "/feedback/threads/TK-142/reply").compactMap(Self.replyId)
        XCTAssertEqual(ids.count, 3)
        XCTAssertEqual(ids[0], ids[1], "the same text, the same reply ID")
        XCTAssertNotEqual(ids[1], ids[2], "other words are another answer")
    }

    func testNotFoundSaysTheRequestIsNoLongerOnRecordAndOffersToRemoveIt() async {
        let service = F4Service()
        let store = F4.store([F4.request(142), F4.request(7)])
        let (inbox, _) = await readInbox(service, store: store) { _ in (404, ["error": "not_found"]) }
        let sent = await inbox.answer("TK-142", text: answerText)
        XCTAssertFalse(sent)
        XCTAssertEqual(inbox.answerLine("TK-142"), "This request is no longer on record.")
        XCTAssertTrue(inbox.offersRemoval("TK-142"))
        XCTAssertEqual(inbox.removalMessage("TK-142"), FeedbackInbox.removalMessageNotOnRecord)
        XCTAssertFalse(inbox.canAnswer("TK-142"))

        await inbox.remove("TK-142")
        XCTAssertEqual(store.record.requests.map(\.reference), ["TK-7"], "gone from the Keychain item")
        XCTAssertEqual(store.record.attestKeyId, "kept-key", "and nothing else changed there")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-7"], "and from My Requests")
    }

    func testA404ThatIsNotTheServicesKeepsTheBoxOpenAndOffersNoRemoval() async {
        // A host without the route, or something in front of the service (review finding R1-2).
        let bodies: [[String: Any]] = [[:], ["error": "route_missing"]]
        for body in bodies {
            let service = F4Service()
            let log = FeedbackFailureLog()
            let (inbox, store) = await readInbox(service, log: log) { _ in (404, body) }
            let sent = await inbox.answer("TK-142", text: answerText)
            XCTAssertFalse(sent)
            XCTAssertNil(inbox.answerBlock("TK-142"), "\(body)")
            XCTAssertEqual(inbox.removalMessage("TK-142"), FeedbackInbox.removalMessageOnRecord, "not taken as no longer on record, so the message says the service still has it")
            XCTAssertTrue(inbox.canAnswer("TK-142"))
            XCTAssertEqual(inbox.answerLine("TK-142"), FeedbackFailure.service.answerLine)
            XCTAssertEqual(inbox.statusWords("TK-142"), "Received")
            XCTAssertEqual(store.record.requests.map(\.reference), ["TK-142"])
            let entries = await log.entries
            XCTAssertEqual(entries.map(\.failure), [.service])
            XCTAssertEqual(entries.map(\.httpStatus), [404])
        }
    }

    func testARequestRefusedAsNotOnRecordCanBeAnsweredOnceAReadReturnsIt() async {
        let service = F4Service()
        let (inbox, _) = await readInbox(service) { _ in (404, ["error": "not_found"]) }
        await inbox.answer("TK-142", text: answerText)
        XCTAssertEqual(inbox.removalMessage("TK-142"), FeedbackInbox.removalMessageNotOnRecord)
        await inbox.refresh(.opened) // the read still returns TK-142
        XCTAssertNil(inbox.answerBlock("TK-142"))
        XCTAssertEqual(inbox.removalMessage("TK-142"), FeedbackInbox.removalMessageOnRecord)
        XCTAssertTrue(inbox.canAnswer("TK-142"))
    }

    func testARemovalTheKeychainWillNotTakeSaysSoAndKeepsTheRequest() async {
        let service = F4Service()
        let store = F4.store([F4.request(142), F4.request(7)])
        let (inbox, _) = await readInbox(service, store: store) { _ in (404, ["error": "not_found"]) }
        await inbox.answer("TK-142", text: answerText)
        XCTAssertNil(inbox.removalLine("TK-142"))

        store.failSave = true
        await inbox.remove("TK-142")
        XCTAssertEqual(inbox.removalLine("TK-142"), "This phone couldn't remove it from My Requests. Try again.")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-142", "TK-7"])

        store.failSave = false
        store.failLoad = true
        await inbox.remove("TK-142")
        XCTAssertEqual(inbox.removalLine("TK-142"), "This phone couldn't remove it from My Requests. Try again.", "an item that will not read says so on the thread too")

        store.failLoad = false
        await inbox.remove("TK-142")
        XCTAssertNil(inbox.removalLine("TK-142"))
        XCTAssertEqual(store.record.requests.map(\.reference), ["TK-7"])
    }

    func testARequestTheServiceNoLongerHasOrADeletedIssueCannotBeAnswered() async {
        let service = F4Service()
        service.answer = { request, _ in F4Service.threadsAnswer(["token-2": F4.thread("TK-2", status: "unavailable")])(request) }
        let inbox = F4.inbox(service, F4.store([F4.request(1), F4.request(2)]))
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.answerBlock("TK-1"), .notOnRecord, "left out of the read")
        XCTAssertTrue(inbox.offersRemoval("TK-1"))
        XCTAssertEqual(inbox.answerBlock("TK-2"), .gone, "its issue was deleted")
        let sent = await inbox.answer("TK-2", text: answerText)
        XCTAssertFalse(sent)
        XCTAssertEqual(service.requests.filter { $0.httpMethod == "POST" }.count, 0)
    }

    func testOtherFailuresKeepTheBoxOpenWithTheirLine() async {
        let cases: [(answer: (URLRequest) -> (Int, Any), failure: FeedbackFailure)] = [
            ({ _ in (429, ["error": "rate_limited"]) }, .rateLimited),
            ({ _ in (503, ["error": "unavailable"]) }, .service),
            ({ _ in (401, ["error": "not_genuine"]) }, .attestRefused),
            ({ _ in (413, ["error": "text_too_long"]) }, .service),
        ]
        for item in cases {
            let service = F4Service()
            let (inbox, _) = await readInbox(service, replyAnswer: item.answer)
            let sent = await inbox.answer("TK-142", text: answerText)
            XCTAssertFalse(sent)
            XCTAssertEqual(inbox.answerLine("TK-142"), item.failure.answerLine)
            XCTAssertTrue(inbox.canAnswer("TK-142"), "\(item.failure): trying again is open")
        }

        let service = F4Service()
        let (inbox, _) = await readInbox(service) { _ in (201, [:]) }
        service.answer = { _, _ in throw URLError(.networkConnectionLost) }
        let sent = await inbox.answer("TK-142", text: answerText)
        XCTAssertFalse(sent)
        XCTAssertEqual(inbox.answerLine("TK-142"), "The feedback service couldn't be reached, so the answer wasn't sent. Check the connection and try again.")
        service.answer = { _, _ in (201, ["reference": "TK-142"]) }
        let retried = await inbox.answer("TK-142", text: answerText)
        XCTAssertTrue(retried)
        XCTAssertNil(inbox.answerLine("TK-142"), "the line goes once an answer is sent")
    }

    func testAFailedAnswerIsRecordedByKindAndStatusNeverTheTextOrTheToken() async {
        let cases: [(status: Int, code: String, failure: FeedbackFailure)] = [
            (409, "thread_closed", .service), (410, "thread_gone", .service), (404, "not_found", .service),
            (429, "rate_limited", .rateLimited), (503, "unavailable", .service),
        ]
        for item in cases {
            let service = F4Service()
            let log = FeedbackFailureLog()
            let (inbox, _) = await readInbox(service, log: log) { _ in (item.status, ["error": item.code]) }
            await inbox.answer("TK-142", text: answerText)
            let entries = await log.entries
            XCTAssertEqual(entries.map(\.operation), [.answer], "\(item.status)")
            XCTAssertEqual(entries.map(\.failure), [item.failure])
            XCTAssertEqual(entries.map(\.httpStatus), [item.status])
            let lines = await log.reportLines().joined(separator: "\n")
            XCTAssertTrue(lines.contains("  answer  " + item.failure.rawValue + "  http=" + String(item.status)), lines)
            for secret in [answerText, "token-142", "Which version?"] {
                XCTAssertFalse(lines.contains(secret), secret)
            }
        }

        let service = F4Service()
        let log = FeedbackFailureLog()
        let (inbox, _) = await readInbox(service, log: log) { _ in (201, ["reference": "TK-142"]) }
        await inbox.answer("TK-142", text: answerText)
        let entries = await log.entries
        XCTAssertEqual(entries.count, 0, "an answer that went is not a failure")
    }

    func testTheAnswerBoxHasTheSameLimitAsARequest() async {
        XCTAssertTrue(FeedbackAnswerText.canSend(String(repeating: "a", count: FeedbackLimits.textCharacters)))
        XCTAssertFalse(FeedbackAnswerText.canSend(String(repeating: "a", count: FeedbackLimits.textCharacters + 1)))
        XCTAssertFalse(FeedbackAnswerText.canSend("   "))
        let service = F4Service()
        let (inbox, _) = await readInbox(service) { _ in (201, ["reference": "TK-142"]) }
        let sent = await inbox.answer("TK-142", text: String(repeating: "a", count: FeedbackLimits.textCharacters + 1))
        XCTAssertFalse(sent)
        XCTAssertEqual(service.requests.filter { $0.httpMethod == "POST" }.count, 0)
    }

    func testOnlyAReferenceAsTheServiceHandsThemOutIsPutInThePath() async {
        XCTAssertEqual(FeedbackPath.reply("TK-142"), "feedback/threads/TK-142/reply")
        for bad in ["TK-", "TK-1/../../feedback", "tk-1", "TK-1?x=1", "TK-١٢", "142"] {
            XCTAssertNil(FeedbackPath.reply(bad), bad)
        }
        let service = F4Service()
        let sender = FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: F4.store([]),
                                    failures: FeedbackFailureLog(), gate: FeedbackCallGate())
        let outcome = await sender.reply(reference: "TK-1/../x", token: "token-1", text: answerText)
        XCTAssertEqual(outcome, .notOnRecord)
        XCTAssertEqual(service.requests.count, 0)
    }

    func testAnAnswerIsNotSentWhileFeedbackCannotBeSentFromTheApp() async {
        let service = F4Service()
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1")])(request) }
        var route = FeedbackRoute.inApp(F4.base)
        let inbox = F4.inbox(service, F4.store([F4.request(1)]), route: { route })
        await inbox.refresh(.opened)
        route = .emailOnly(.organizationTurnedOff)
        XCTAssertEqual(inbox.answerLine("TK-1"), "Your organization has turned off feedback from the app, so answers can't be sent.")
        let sent = await inbox.answer("TK-1", text: answerText)
        XCTAssertFalse(sent)
        XCTAssertEqual(service.requests.filter { $0.httpMethod == "POST" }.count, 0)
    }
}
