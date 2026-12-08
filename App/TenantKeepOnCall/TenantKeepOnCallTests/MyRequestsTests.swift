import XCTest
@testable import TenantKeepOnCall

// My Requests (release 2.1, loop F4): the list as kept in the seventh Keychain item, newest
// first with its reference, kind, when sent and status; the badge on a request and on the Help
// row, cleared by opening the thread and kept with the request; a send listed at once; and
// the demo's sample. The stand-ins are in FeedbackThreadsTests.swift.

@MainActor
final class MyRequestsTests: XCTestCase {

    private static func kainor(_ text: String) -> [String: Any] { ["from": "kainor", "text": text, "at": "2026-12-08T10:00:00Z"] }
    private static func you(_ text: String) -> [String: Any] { ["from": "you", "text": text, "at": "2026-12-08T11:00:00Z"] }

    func testTheListIsNewestFirstWithReferenceKindSentAndStatus() async {
        let service = F4Service()
        service.answer = { request, _ in F4Service.threadsAnswer(["token-2": F4.thread("TK-2", status: "inProgress")])(request) }
        let store = F4.store([F4.request(1, kind: .question), F4.request(3, kind: nil), F4.request(2, kind: .feature)])
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)

        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-3", "TK-2", "TK-1"])
        let sent = F4.request(2).sent.formatted(date: .abbreviated, time: .omitted)
        XCTAssertEqual(inbox.rowLabel(inbox.requests[1]), "TK-2, Feature request, sent " + sent + ", status In Progress")
        XCTAssertEqual(FeedbackInbox.kindLabel(inbox.requests[2]), "Question")
        XCTAssertNil(FeedbackInbox.kindLabel(inbox.requests[0]), "a request kept before kinds were kept says none")
    }

    func testTheBadgeCountsKainorsUnopenedRepliesAndOpeningTheThreadClearsItInTheKeychain() async {
        let service = F4Service()
        var replies = [Self.kainor("One"), Self.you("Mine"), Self.kainor("Two")]
        service.answer = { request, _ in
            F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: replies), "token-2": F4.thread("TK-2", replies: [Self.kainor("Hello")])])(request)
        }
        let store = F4.store([F4.request(1), F4.request(2)])
        let inbox = F4.inbox(service, store)
        XCTAssertEqual(inbox.unseenTotal, 0, "nothing read yet")
        await inbox.refresh(.opened)

        XCTAssertEqual(inbox.unseen("TK-1"), 2, "Kainor's replies only, not the person's own answers")
        XCTAssertEqual(inbox.unseen("TK-2"), 1)
        XCTAssertEqual(inbox.unseenTotal, 3, "the Help row's count")
        XCTAssertEqual(SettingsHelpSection.unreadValue(inbox.unseenTotal), "3 unread replies")
        XCTAssertTrue(inbox.rowLabel(inbox.request("TK-1")!).hasSuffix(", 2 unread replies"), "told in words, not by the badge alone")

        await inbox.markSeen("TK-1")
        XCTAssertEqual(inbox.unseen("TK-1"), 0)
        XCTAssertEqual(inbox.unseenTotal, 1)
        XCTAssertEqual(store.record.requests.first { $0.reference == "TK-1" }?.seenReplies, 2, "kept with the request")
        XCTAssertEqual(store.record.requests.first { $0.reference == "TK-2" }?.seenReplies, 0)

        // Another launch, on the same item: still seen.
        let later = F4.inbox(service, store)
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 0)
        XCTAssertEqual(later.unseenTotal, 1)

        // A new reply from Kainor.
        replies.append(Self.kainor("Three"))
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 1)
        XCTAssertEqual(SettingsHelpSection.unreadValue(1), "1 unread reply")
        XCTAssertNil(SettingsHelpSection.unreadValue(0))
    }

    func testASentRequestIsKeptWithItsKindAndListedAtOnce() async {
        let service = F4Service()
        service.answer = { request, _ in
            request.url!.path == "/feedback" ? (201, ["reference": "TK-55", "reportAttached": false]) : (404, ["error": "not_found"])
        }
        let store = F4.store([])
        let inbox = F4.inbox(service, store)
        let sender = FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: store,
                                    failures: FeedbackFailureLog(), gate: FeedbackCallGate())
        let model = SendFeedbackModel(route: .inApp(F4.base), sender: sender, inbox: inbox)
        model.kind = .feature
        model.text = "Show the serial number on the device list"
        await model.send()

        XCTAssertEqual(model.state, .sent(reference: "TK-55", kept: true))
        XCTAssertEqual(store.record.requests.map(\.kind), ["feature"])
        XCTAssertEqual(store.record.requests.map(\.seenReplies), [0])
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-55"], "My Requests lists it without opening again")
        XCTAssertEqual(inbox.statusWords("TK-55"), "Received", "which the service's answer said (review note R1-8)")
        XCTAssertEqual(service.requests(to: "/feedback/threads").count, 0, "without asking")
    }

    func testTheSameReferenceAddedAgainKeepsWhatWasSeen() {
        // The 409 token_used lookup adds the request it finds again (review note R1-6).
        var record = FeedbackKeychainRecord(requests: [F4.request(3, seen: 2)])
        record.add(.init(reference: "TK-3", token: "token-3", sent: Date(timeIntervalSince1970: 1_800_000_000), kind: "bug"))
        XCTAssertEqual(record.requests.count, 1)
        XCTAssertEqual(record.requests.first?.seenReplies, 2)
        XCTAssertEqual(record.requests.first?.sent, Date(timeIntervalSince1970: 1_800_000_000))
    }

    func testARequestKeptByAnEarlierBuildReadsWithNoKindAndNothingSeen() throws {
        let json = #"{"requests":[{"reference":"TK-4","token":"t","sent":0}],"attestKeyId":"k","attestKeyAttested":true}"#
        let record = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(json.utf8))
        XCTAssertEqual(record.requests, [.init(reference: "TK-4", token: "t", sent: Date(timeIntervalSinceReferenceDate: 0))])
        XCTAssertNil(record.requests.first?.kind)
        XCTAssertEqual(record.requests.first?.seenReplies, 0)
        let round = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: JSONEncoder().encode(
            FeedbackKeychainRecord(requests: [.init(reference: "TK-5", token: "u", sent: Date(timeIntervalSinceReferenceDate: 0), kind: "bug", seenReplies: 3)])))
        XCTAssertEqual(round.requests.first?.kind, "bug")
        XCTAssertEqual(round.requests.first?.seenReplies, 3)
    }

    func testTheDemoShowsOneSampleRequestWithOneReplyAndMakesNoCall() async {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        // Its sender, were one ever made, would stop the test: the demo makes none.
        let demo = FeedbackInbox.sample(now: now)
        XCTAssertTrue(demo.isDemo)
        XCTAssertEqual(demo.requests.map(\.reference), [FeedbackInbox.sampleReference])
        XCTAssertEqual(demo.requests.first.flatMap(FeedbackInbox.kindLabel), "Feature request")
        XCTAssertEqual(demo.statusWords(FeedbackInbox.sampleReference), "Planned")
        XCTAssertEqual(demo.replies(FeedbackInbox.sampleReference).map(\.from), [.kainor])
        XCTAssertEqual(demo.replies(FeedbackInbox.sampleReference).map(\.text), [FeedbackInbox.sampleReply])
        XCTAssertEqual(demo.unseenTotal, 1, "the Help row shows the sample's reply")

        let asked = await demo.refresh(.opened)
        XCTAssertFalse(asked, "no call")
        let daily = await demo.refresh(.daily)
        XCTAssertFalse(daily)
        XCTAssertEqual(demo.replies(FeedbackInbox.sampleReference).count, 1, "the sample survives a refresh")

        XCTAssertEqual(demo.answerBlock(FeedbackInbox.sampleReference), .demo)
        XCTAssertEqual(demo.answerLine(FeedbackInbox.sampleReference), "This is a sample request, so answers aren't sent.")
        let sent = await demo.answer(FeedbackInbox.sampleReference, text: "An answer")
        XCTAssertFalse(sent)

        await demo.markSeen(FeedbackInbox.sampleReference)
        XCTAssertEqual(demo.unseenTotal, 0, "opening the sample clears its badge")
        XCTAssertIdentical(FeedbackInbox.demo, FeedbackInbox.demo, "one demo inbox, so the cleared badge stays cleared")
        XCTAssertNotIdentical(FeedbackInbox.demo, FeedbackInbox.shared)
    }
}
