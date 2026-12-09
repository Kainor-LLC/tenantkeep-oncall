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
        // Both of Kainor's replies carry the same second, so the mark counts two there.
        XCTAssertEqual(store.record.requests.first { $0.reference == "TK-1" }?.seen,
                       FeedbackSeenMark(through: F4.time("2026-12-08T10:00:00Z"), atThatTime: 2), "kept with the request")
        XCTAssertNil(store.record.requests.first { $0.reference == "TK-2" }?.seen)

        // Another launch, on the same item: still seen.
        let later = F4.inbox(service, store)
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 0)
        XCTAssertEqual(later.unseenTotal, 1)

        // A new reply from Kainor, in the same second as the two already opened.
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
        XCTAssertEqual(store.record.requests.map(\.seen), [nil])
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-55"], "My Requests lists it without opening again")
        XCTAssertEqual(inbox.statusWords("TK-55"), "Received", "which the service's answer said (review note R1-8)")
        XCTAssertEqual(service.requests(to: "/feedback/threads").count, 0, "without asking")
    }

    func testTheSameReferenceAddedAgainKeepsWhatWasSeen() {
        // The 409 token_used lookup adds the request it finds again (review note R1-6).
        let mark = FeedbackSeenMark(through: F4.time("2026-12-08T10:00:00Z"), atThatTime: 1)
        var record = FeedbackKeychainRecord(requests: [F4.request(3, seen: mark), F4.request(4, legacySeenCount: 2)])
        record.add(.init(reference: "TK-3", token: "token-3", sent: Date(timeIntervalSince1970: 1_800_000_000), kind: "bug"))
        record.add(.init(reference: "TK-4", token: "token-4", sent: Date(timeIntervalSince1970: 1_800_000_000), kind: "bug"))
        XCTAssertEqual(record.requests.count, 2)
        XCTAssertEqual(record.requests.first { $0.reference == "TK-3" }?.seen, mark)
        XCTAssertEqual(record.requests.first { $0.reference == "TK-3" }?.sent, Date(timeIntervalSince1970: 1_800_000_000))
        XCTAssertEqual(record.requests.first { $0.reference == "TK-4" }?.legacySeenCount, 2, "a count not yet turned into a mark is kept too")
    }

    func testARequestKeptByAnEarlierBuildReadsWithNoKindAndNothingSeen() throws {
        let json = #"{"requests":[{"reference":"TK-4","token":"t","sent":0}],"attestKeyId":"k","attestKeyAttested":true}"#
        let record = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(json.utf8))
        XCTAssertEqual(record.requests, [.init(reference: "TK-4", token: "t", sent: Date(timeIntervalSinceReferenceDate: 0))])
        XCTAssertNil(record.requests.first?.kind)
        XCTAssertNil(record.requests.first?.seen)
        XCTAssertNil(record.requests.first?.legacySeenCount)
        let mark = FeedbackSeenMark(through: F4.time("2026-12-08T10:00:00Z"), atThatTime: 2)
        let round = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: JSONEncoder().encode(
            FeedbackKeychainRecord(requests: [.init(reference: "TK-5", token: "u", sent: Date(timeIntervalSinceReferenceDate: 0), kind: "bug", seen: mark)])))
        XCTAssertEqual(round.requests.first?.kind, "bug")
        XCTAssertEqual(round.requests.first?.seen, mark)
        XCTAssertNil(round.requests.first?.legacySeenCount)
    }

    func testACountKeptByF4sBuildReadsAsLegacyAndGoesOnceMarked() throws {
        let json = #"{"requests":[{"reference":"TK-6","token":"t","sent":0,"kind":"bug","seenReplies":3}]}"#
        var record = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(json.utf8))
        XCTAssertEqual(record.requests.first?.legacySeenCount, 3)
        XCTAssertNil(record.requests.first?.seen)
        record.markSeen("tk-6", through: .opened)
        let written = try XCTUnwrap(String(data: JSONEncoder().encode(record), encoding: .utf8))
        XCTAssertFalse(written.contains("seenReplies"), written)
        XCTAssertEqual(try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(written.utf8)).requests.first?.seen, .opened)
    }

    // MARK: - the badge by time, not count (F4b, review note R1-6 of F4)

    func testANewReplyAfterADeletedOneShowsOnTheBadge() async {
        let service = F4Service()
        var replies = [F4.kainor("One", at: "2026-12-08T10:00:00Z"), F4.kainor("Two", at: "2026-12-08T11:00:00Z")]
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: replies)])(request) }
        let store = F4.store([F4.request(1)])
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 2)
        await inbox.markSeen("TK-1")
        XCTAssertEqual(inbox.unseen("TK-1"), 0)

        // Kainor deletes the first reply and posts another: still two replies, one new.
        replies = [F4.kainor("Two", at: "2026-12-08T11:00:00Z"), F4.kainor("Three", at: "2026-12-08T12:00:00Z")]
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.thread("TK-1")?.kainorReplies, 2, "the count is as it was")
        XCTAssertEqual(inbox.unseen("TK-1"), 1, "the new reply shows")
        await inbox.markSeen("TK-1")
        XCTAssertEqual(inbox.unseen("TK-1"), 0)

        // Kainor deletes both, then posts one: fewer replies than were opened, and one new.
        replies = []
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 0)
        replies = [F4.kainor("Four", at: "2026-12-08T13:00:00Z")]
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 1, "the new reply shows")

        // Another launch on the same item.
        let later = F4.inbox(service, store)
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 1)
        XCTAssertEqual(later.unseenTotal, 1)
    }

    func testAThreadViewMarksAgainWhenAReplyIsReplacedThoughTheCountIsTheSame() throws {
        func thread(_ replies: [[String: Any]]) throws -> FeedbackThread {
            let body = try JSONSerialization.data(withJSONObject: ["threads": [F4.thread("TK-1", replies: replies)]])
            return try XCTUnwrap(FeedbackThread.parse(body)?.first)
        }
        let before = try thread([F4.kainor("One", at: "2026-12-08T10:00:00Z"), F4.kainor("Two", at: "2026-12-08T11:00:00Z")])
        let after = try thread([F4.kainor("Two", at: "2026-12-08T11:00:00Z"), F4.kainor("Three", at: "2026-12-08T12:00:00Z")])
        XCTAssertEqual(before.kainorReplies, after.kainorReplies)
        XCTAssertNotEqual(before.kainorTimes, after.kainorTimes, "what the thread view's task watches")
    }

    // A reply whose time the app cannot read (F4c, review note R1-4 of F4b).

    func testAReplyWithoutATimeCountsUntilOpenedAndOneThatArrivesAfterwardCountsToo() async throws {
        let service = F4Service()
        var replies: [[String: Any]] = [["from": "kainor", "text": "No time", "at": "not a time"], F4.kainor("Dated", at: "2026-12-08T10:00:00Z")]
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: replies)])(request) }
        let store = F4.store([F4.request(1)])
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 2)
        await inbox.markSeen("TK-1")
        XCTAssertEqual(inbox.unseen("TK-1"), 0, "opening clears it")

        // Kainor replies again, and the app cannot read that reply's time either.
        replies.append(["from": "kainor", "text": "Also no time"])
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 1, "the new reply shows")

        // Another launch on the same item: still unread until opened, then cleared and kept.
        let later = F4.inbox(service, store)
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 1)
        await later.markSeen("TK-1")
        XCTAssertEqual(later.unseen("TK-1"), 0)
        XCTAssertEqual(store.record.requests.first?.seen,
                       FeedbackSeenMark(through: F4.time("2026-12-08T10:00:00Z"), atThatTime: 1,
                                        undatedSeen: [FeedbackReply.identity("No time"), FeedbackReply.identity("Also no time")]))
        let kept = try XCTUnwrap(String(data: JSONEncoder().encode(store.record), encoding: .utf8))
        XCTAssertFalse(kept.contains("No time"), "an identity, never the text")

        // Only undated replies: the first opens as a mark with one, the next shows.
        let undatedOnly = try XCTUnwrap(FeedbackThread.parse(JSONSerialization.data(withJSONObject: ["threads": [F4.thread("TK-1", replies: [
            ["from": "kainor", "text": "No time"]])]]))?.first)
        XCTAssertEqual(undatedOnly.unseen(after: undatedOnly.newestMark), 0)
        let twoUndated = try XCTUnwrap(FeedbackThread.parse(JSONSerialization.data(withJSONObject: ["threads": [F4.thread("TK-1", replies: [
            ["from": "kainor", "text": "No time"], ["from": "kainor", "text": "Again"]])]]))?.first)
        XCTAssertEqual(twoUndated.unseen(after: undatedOnly.newestMark), 1)
    }

    // Replies without a readable time, told apart by identity (F4d, review notes R1-2 and R1-3 of F4c).

    func testAMarkKeptByF4bsBuildDoesNotBringBackAnUndatedReplyAndOneThatArrivesLaterShows() async throws {
        let service = F4Service()
        var replies: [[String: Any]] = [["from": "kainor", "text": "No time"], F4.kainor("Dated", at: "2026-12-08T10:00:00Z")]
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: replies)])(request) }
        // F4b's build opened this thread: its mark has the dated reply's time and nothing for the undated one.
        let through = F4.time("2026-12-08T10:00:00Z").timeIntervalSinceReferenceDate
        let json = #"{"requests":[{"reference":"TK-1","token":"token-1","sent":0,"seen":{"through":"# + String(through) + #","atThatTime":1}}],"attestKeyId":"kept-key","attestKeyAttested":true}"#
        let store = F4Store(try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(json.utf8)))
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)

        XCTAssertEqual(inbox.unseen("TK-1"), 0, "F4b showed the undated reply as opened, so it stays opened")
        XCTAssertEqual(store.record.requests.first?.seen,
                       FeedbackSeenMark(through: F4.time("2026-12-08T10:00:00Z"), atThatTime: 1, undatedSeen: [FeedbackReply.identity("No time")]),
                       "kept as identities without opening the thread")

        // Another launch on the same item, and then a new undated reply.
        let later = F4.inbox(service, store)
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 0)
        replies.append(["from": "kainor", "text": "Also no time"])
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 1, "a reply after the update shows")
    }

    func testAMarkKeptByAnEarlierBuildIsNotKeptFromAThreadReadAsUnavailable() async throws {
        // F4d, review notes R1-1 and R1-2: a thread the service answers as unavailable carries no replies.
        let service = F4Service()
        var unavailable = true
        let tk1: [[String: Any]] = [["from": "kainor", "text": "No time"], F4.kainor("Dated", at: "2026-12-08T10:00:00Z")]
        let tk2: [[String: Any]] = [["from": "kainor", "text": "One"], ["from": "kainor", "text": "Two"]]
        let tk3: [[String: Any]] = [F4.kainor("Opened", at: "2026-12-08T10:00:00Z")]
        service.answer = { request, _ in
            F4Service.threadsAnswer([
                "token-1": unavailable ? F4.thread("TK-1", status: "unavailable") : F4.thread("TK-1", replies: tk1),
                "token-2": unavailable ? F4.thread("TK-2", status: "unavailable") : F4.thread("TK-2", replies: tk2),
                "token-3": unavailable ? F4.thread("TK-3", status: "unavailable") : F4.thread("TK-3", replies: tk3),
            ])(request)
        }
        // TK-1 opened by F4b's build, TK-2 by F4c's with both undated replies counted, TK-3 counted by F4's.
        let through = String(F4.time("2026-12-08T10:00:00Z").timeIntervalSinceReferenceDate)
        let json = #"{"requests":["#
            + #"{"reference":"TK-1","token":"token-1","sent":0,"seen":{"through":"# + through + #","atThatTime":1}},"#
            + #"{"reference":"TK-2","token":"token-2","sent":0,"seen":{"through":0,"atThatTime":0,"undated":2}},"#
            + #"{"reference":"TK-3","token":"token-3","sent":0,"seenReplies":1}"#
            + #"],"attestKeyId":"kept-key","attestKeyAttested":true}"#
        let original = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(json.utf8))
        let store = F4Store(original)
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.thread("TK-1")?.status, .unavailable)
        XCTAssertEqual(store.record, original, "nothing kept from a thread with no replies to read")

        unavailable = false
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 0, "F4b showed the undated reply as opened")
        XCTAssertEqual(inbox.unseen("TK-2"), 0, "F4c counted both as opened")
        XCTAssertEqual(inbox.unseen("TK-3"), 0, "F4 counted the one reply as opened")
        XCTAssertEqual(store.record.requests.first { $0.reference == "TK-1" }?.seen?.undatedSeen, [FeedbackReply.identity("No time")])
        XCTAssertEqual(store.record.requests.first { $0.reference == "TK-2" }?.seen?.undatedSeen,
                       [FeedbackReply.identity("One"), FeedbackReply.identity("Two")])
        XCTAssertNil(store.record.requests.first { $0.reference == "TK-3" }?.legacySeenCount)
    }

    func testAnUndatedReplyDeletedAndAnotherPostedShowsOnTheBadge() async throws {
        let service = F4Service()
        var replies: [[String: Any]] = [["from": "kainor", "text": "First"]]
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: replies)])(request) }
        let store = F4.store([F4.request(1)])
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)
        let before = try XCTUnwrap(inbox.thread("TK-1"))
        await inbox.markSeen("TK-1")
        XCTAssertEqual(inbox.unseen("TK-1"), 0)

        // Kainor deletes it and posts another, whose time the app cannot read either: the count is as it was.
        replies = [["from": "kainor", "text": "Second", "at": "not a time"]]
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.thread("TK-1")?.kainorReplies, 1)
        XCTAssertEqual(inbox.unseen("TK-1"), 1, "the new reply shows")
        XCTAssertNotEqual(before.kainorTimes, inbox.thread("TK-1")?.kainorTimes, "what the thread view's task watches")

        // Another launch on the same item: still unread until opened.
        let later = F4.inbox(service, store)
        await later.refresh(.opened)
        XCTAssertEqual(later.unseen("TK-1"), 1)
        await later.markSeen("TK-1")
        XCTAssertEqual(later.unseen("TK-1"), 0)
    }

    func testAMarkKeptByF4csBuildCountsItsUndatedRepliesOnceThenKeepsThemAsIdentities() async throws {
        let service = F4Service()
        let replies: [[String: Any]] = [["from": "kainor", "text": "One"], ["from": "kainor", "text": "Two"]]
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: replies)])(request) }
        let json = #"{"requests":[{"reference":"TK-1","token":"token-1","sent":0,"seen":{"through":0,"atThatTime":0,"undated":1}}],"attestKeyId":"kept-key","attestKeyAttested":true}"#
        let store = F4Store(try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(json.utf8)))
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)

        XCTAssertEqual(inbox.unseen("TK-1"), 1, "one was opened, as F4c counted")
        let kept = try XCTUnwrap(store.record.requests.first?.seen)
        XCTAssertEqual(kept.undatedSeen, [FeedbackReply.identity("One")])
        XCTAssertNil(kept.undatedCount)
        let written = try XCTUnwrap(String(data: JSONEncoder().encode(store.record), encoding: .utf8))
        XCTAssertFalse(written.contains("\"undated\""), written)
    }

    func testACountKeptByF4sBuildIsKeptAsTheMarkItStandsForAtTheNextRead() async throws {
        let service = F4Service()
        var replies = [F4.kainor("One", at: "2026-12-08T10:00:00Z"), F4.kainor("Two", at: "2026-12-08T11:00:00Z")]
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1", replies: replies)])(request) }
        // F4's build kept that one of Kainor's replies was opened.
        let json = #"{"requests":[{"reference":"TK-1","token":"token-1","sent":0,"kind":"bug","seenReplies":1}],"attestKeyId":"kept-key","attestKeyAttested":true}"#
        let store = F4Store(try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(json.utf8)))
        let inbox = F4.inbox(service, store)
        await inbox.refresh(.opened)

        XCTAssertEqual(inbox.unseen("TK-1"), 1, "the first was opened, the second was not")
        let kept = try XCTUnwrap(store.record.requests.first)
        XCTAssertEqual(kept.seen, FeedbackSeenMark(through: F4.time("2026-12-08T10:00:00Z"), atThatTime: 1), "kept as a mark without opening the thread")
        XCTAssertNil(kept.legacySeenCount)

        // The opened reply is deleted and another posted, before the thread is opened.
        replies = [F4.kainor("Two", at: "2026-12-08T11:00:00Z"), F4.kainor("Three", at: "2026-12-08T12:00:00Z")]
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 2, "neither was opened")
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
