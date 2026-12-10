import XCTest
import AuthKit
@testable import TenantKeepOnCall

// Send Feedback kept-draft leftovers, items 3 to 5 (release 2.1, loop F3d-b, from F3c's review
// notes R2-3, R2-4 and R1-5): an old link showing the Sent page while a draft is kept, a second
// window's failed send while another is kept, a send started before the report finished, and
// a failed send's token kept across a relaunch in the seventh Keychain item.

/// The feedback service, as told. Records each request.
private final class KeptService: FeedbackTransport, @unchecked Sendable {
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
}

private final class KeptAttest: FeedbackAttesting, @unchecked Sendable {
    var isSupported = true
    func generateKey() async throws -> String { "key" }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("attestation".utf8) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { clientDataHash }
}

/// The seventh Keychain item, as told. Survives a "relaunch": a new sender given the same store.
private final class KeptStore: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    /// Refuse every write, as a Keychain that will not take one.
    var refuseWrites = false
    init(_ value: FeedbackKeychainRecord) { self.value = value }
    var record: FeedbackKeychainRecord { lock.lock(); defer { lock.unlock() }; return value }
    func load() throws -> FeedbackKeychainRecord { record }
    func save(_ record: FeedbackKeychainRecord) throws {
        lock.lock(); defer { lock.unlock() }
        if refuseWrites { throw FeedbackKeychainError.writeFailed(-1) }
        value = record
    }
}

@MainActor
final class SendFeedbackKeptDraftTests: XCTestCase {

    private let base = URL(string: "https://feedback.example.test")!
    private let text = "The device list stops at the second page"
    private static let attested = FeedbackKeychainRecord(attestKeyId: "kept-key", attestKeyAttested: true)

    private func json(_ request: URLRequest) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody)) as? [String: Any])
    }

    private func tokens(_ service: KeptService) throws -> [String] {
        try service.requests(to: "/feedback").map { try XCTUnwrap(json($0)["token"] as? String) }
    }

    private func sender(_ service: KeptService, _ store: KeptStore) -> FeedbackSender {
        FeedbackSender(base: base, transport: service, attest: KeptAttest(), store: store,
                       failures: FeedbackFailureLog(), now: { Date(timeIntervalSince1970: 1_800_000_000) })
    }

    /// The screen opening, as the app opens it: the kept model, or a new one with its own sender.
    private func open(_ shelf: UnansweredFeedback, _ service: KeptService, _ store: KeptStore) -> SendFeedbackModel {
        SendFeedbackModel.opened(buildRoute: .inApp(base), organizationTurnedOff: { false }, shelf: shelf) { _ in
            sender(service, store)
        }
    }

    private let lost: (URLRequest, Int) throws -> (Int, Any) = { _, _ in throw URLError(.networkConnectionLost) }

    // MARK: - item 3: an old link showing the Sent page

    func testAnOldLinkShowingTheSentPageOpensTheKeptDraft() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = KeptService()
        let store = KeptStore(Self.attested)
        // A request sent and kept in My Requests; its link stays on the screen beneath.
        service.answer = { _, _ in (201, ["reference": "TK-1", "reportAttached": false]) }
        let sentLink = open(shelf, service, store)
        sentLink.text = "An earlier request"
        await sentLink.send()
        XCTAssertEqual(sentLink.state, .sent(reference: "TK-1", kept: true))

        // Another way in: a send whose answer was lost, kept.
        service.answer = lost
        let kept = open(shelf, service, store)
        kept.text = text
        await kept.send()
        XCTAssertEqual(kept.state, .failed(.network))

        // The old link appears again.
        XCTAssertIdentical(sentLink.reopened(), kept, "the kept draft, not the Sent page of a request already in My Requests")
    }

    func testAnOldLinkShowingAReferenceThePhoneCouldNotKeepStaysOnIt() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = KeptService()
        let store = KeptStore(Self.attested)
        store.refuseWrites = true
        service.answer = { _, _ in (201, ["reference": "TK-2", "reportAttached": false]) }
        let sentLink = open(shelf, service, store)
        sentLink.text = "An earlier request"
        await sentLink.send()
        XCTAssertEqual(sentLink.state, .sent(reference: "TK-2", kept: false))

        service.answer = lost
        let kept = open(shelf, service, store)
        kept.text = text
        await kept.send()
        XCTAssertIdentical(shelf.model, kept)
        XCTAssertIdentical(sentLink.reopened(), sentLink, "the only place the reference it could not keep is shown")
    }

    // MARK: - item 3: a second window's failed send

    func testASecondWindowsFailedSendIsKeptBehindTheFirstWithItsToken() async throws {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = KeptService()
        let store = KeptStore(Self.attested)
        service.answer = lost
        // Two iPad windows, each with a screen made before either sent.
        let first = open(shelf, service, store)
        weak var second: SendFeedbackModel?
        do {
            let other = open(shelf, service, store)
            second = other
            first.text = text
            await first.send()
            other.text = "Something else"
            await other.send()
            XCTAssertEqual(other.state, .failed(.network))
            XCTAssertIdentical(shelf.model, first, "the first keeps its place")
        }
        // The second window's screen is closed: its model is still held, by the shelf.
        XCTAssertNotNil(second, "kept too, with its token")

        // The first is answered; the screen then opens the second's draft.
        service.answer = { request, _ in
            request.url!.path == "/feedback" ? (201, ["reference": "TK-3", "reportAttached": false]) : (404, [:])
        }
        await first.send()
        XCTAssertEqual(first.state, .sent(reference: "TK-3", kept: true))
        let reopened = open(shelf, service, store)
        XCTAssertIdentical(reopened, second)
        XCTAssertEqual(reopened.text, "Something else")

        // Sent again: the token its first try went with.
        service.answer = { request, _ in
            request.url!.path == "/feedback" ? (409, ["error": "token_used"])
                : (200, ["threads": [["reference": "TK-4", "status": "received", "replies": []]]])
        }
        await reopened.send()
        XCTAssertEqual(reopened.state, .sent(reference: "TK-4", kept: true))
        let sent = try tokens(service)
        XCTAssertEqual(sent.count, 4)
        guard sent.count == 4 else { return }
        XCTAssertNotEqual(sent[0], sent[1], "two requests, two tokens")
        XCTAssertEqual(sent[3], sent[1], "the second window's token, kept with it")
        XCTAssertNil(shelf.model)
    }

    // MARK: - item 4: a send started before the report finished

    func testASendStartedBeforeTheReportFinishedReusesItsTokenOnRetry() async throws {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = KeptService()
        let store = KeptStore(Self.attested)
        service.answer = lost
        let model = open(shelf, service, store)
        model.text = text
        XCTAssertNil(model.report, "the report is still building")
        await model.send()
        XCTAssertEqual(model.state, .failed(.network))

        model.setReport("REPORT")
        service.answer = { request, _ in
            request.url!.path == "/feedback" ? (409, ["error": "token_used"])
                : (200, ["threads": [["reference": "TK-5", "status": "received", "replies": []]]])
        }
        await model.send()
        XCTAssertEqual(model.state, .sent(reference: "TK-5", kept: true), "found by its token, not filed again")
        let sent = try tokens(service)
        XCTAssertEqual(sent.count, 2)
        guard sent.count == 2 else { return }
        XCTAssertEqual(sent[1], sent[0], "the same token once the report arrived")
        XCTAssertNil(try json(service.requests(to: "/feedback")[0])["report"])
        XCTAssertEqual(try json(service.requests(to: "/feedback")[1])["report"] as? String, "REPORT")
    }

    // MARK: - item 5: the token kept across a relaunch

    func testARelaunchBetweenTheFailureAndTheRetryReusesTheToken() async throws {
        let store = KeptStore(Self.attested)
        let service = KeptService()
        service.answer = lost
        let draft = FeedbackDraft(kind: .feature, text: text, report: "REPORT", email: "someone@example.com")
        let beforeQuitting = await sender(service, store).send(draft)
        XCTAssertEqual(beforeQuitting, .failed(.network))
        XCTAssertEqual(store.record.pendingSends.count, 1)

        // What is kept: the token and a hash, never the text, the email or the report.
        let written = String(decoding: try JSONEncoder().encode(store.record), as: UTF8.self)
        XCTAssertFalse(written.contains("second page"), written)
        XCTAssertFalse(written.contains("someone@example.com"), written)
        XCTAssertFalse(written.contains("REPORT"), written)

        // A relaunch: a new sender on the same item, the same request typed again, and a
        // report built again in the new launch.
        service.answer = { request, _ in
            request.url!.path == "/feedback" ? (409, ["error": "token_used"])
                : (200, ["threads": [["reference": "TK-6", "status": "received", "replies": []]]])
        }
        let again = FeedbackDraft(kind: .feature, text: text, report: "REPORT, built again", email: "someone@example.com")
        let afterRelaunch = await sender(service, store).send(again)
        XCTAssertEqual(afterRelaunch, .sent(reference: "TK-6", kept: true), "filed once")
        let sent = try tokens(service)
        XCTAssertEqual(sent.count, 2)
        guard sent.count == 2 else { return }
        XCTAssertEqual(sent[1], sent[0], "the token kept across the relaunch")
        XCTAssertEqual(service.requests(to: "/feedback/threads").first?.value(forHTTPHeaderField: FeedbackSender.tokensHeader), sent[0])
        XCTAssertEqual(store.record.pendingSends, [], "the lookup found its reference, so it is removed")
        XCTAssertEqual(store.record.requests.map(\.token), [sent[0]])
    }

    func testAnotherRequestAfterARelaunchGetsItsOwnToken() async throws {
        let store = KeptStore(Self.attested)
        let service = KeptService()
        service.answer = lost
        _ = await sender(service, store).send(FeedbackDraft(kind: .bug, text: text, report: nil, email: ""))

        service.answer = { _, _ in (201, ["reference": "TK-7", "reportAttached": false]) }
        let other = await sender(service, store).send(FeedbackDraft(kind: .bug, text: "Something else", report: nil, email: ""))
        XCTAssertEqual(other, .sent(reference: "TK-7", kept: true))
        let sent = try tokens(service)
        XCTAssertEqual(sent.count, 2)
        guard sent.count == 2 else { return }
        XCTAssertNotEqual(sent[1], sent[0], "a different request is not taken for the one that failed")
        XCTAssertEqual(store.record.pendingSends.map(\.token), [sent[0]], "the failed one's token is still kept")
    }

    func testASuccessfulSendRemovesTheKeptToken() async throws {
        let store = KeptStore(Self.attested)
        let service = KeptService()
        service.answer = lost
        let draft = FeedbackDraft(kind: .bug, text: text, report: nil, email: "")
        _ = await sender(service, store).send(draft)
        XCTAssertEqual(store.record.pendingSends.count, 1)

        service.answer = { _, _ in (201, ["reference": "TK-8", "reportAttached": false]) }
        let outcome = await sender(service, store).send(draft)
        XCTAssertEqual(outcome, .sent(reference: "TK-8", kept: true))
        let sent = try tokens(service)
        XCTAssertEqual(sent.count, 2)
        guard sent.count == 2 else { return }
        XCTAssertEqual(sent[1], sent[0])
        XCTAssertEqual(store.record.pendingSends, [])
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(store.record), as: UTF8.self).contains("pendingSends"))
    }

    // A sign-out, an organization's erase and Microsoft's end each end the session in the
    // process's ledger (`SharedSessionLedger.endSession`), which is what the shelf hears.
    func testASessionEndRemovesTheKeptToken() async {
        let ledger = SharedSessionLedger()
        let store = KeptStore(Self.attested)
        let shelf = UnansweredFeedback(ledger: ledger, store: store)
        let service = KeptService()
        service.answer = lost
        let model = open(shelf, service, store)
        model.text = text
        await model.send()
        XCTAssertEqual(store.record.pendingSends.count, 1)

        ledger.endSession()
        await waitFor(within: .seconds(2)) { store.record.pendingSends.isEmpty }
        XCTAssertEqual(store.record.pendingSends, [], "nothing kept for a relaunch after the session ended")
        XCTAssertEqual(store.record.attestKeyId, "kept-key", "the rest of the item stays")
    }

    func testAShelfMadeAfterASessionEndedRemovesTheKeptToken() async {
        let ledger = SharedSessionLedger()
        let store = KeptStore(Self.attested)
        let service = KeptService()
        service.answer = lost
        _ = await sender(service, store).send(FeedbackDraft(kind: .bug, text: text, report: nil, email: ""))
        XCTAssertEqual(store.record.pendingSends.count, 1)

        ledger.endSession()
        _ = UnansweredFeedback(ledger: ledger, store: store)
        await waitFor(within: .seconds(2)) { store.record.pendingSends.isEmpty }
        XCTAssertEqual(store.record.pendingSends, [])
    }

    func testAnotherLedgersSessionEndKeepsTheToken() async {
        let store = KeptStore(Self.attested)
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store)
        let service = KeptService()
        service.answer = lost
        let model = open(shelf, service, store)
        model.text = text
        await model.send()
        SharedSessionLedger().endSession()
        try? await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(store.record.pendingSends.count, 1)
    }

    func testAnItemWrittenBeforeReadsWithNoPendingSend() throws {
        let earlier = Data(#"{"requests":[{"reference":"TK-3","token":"tok","sent":0}],"attestKeyAttested":false}"#.utf8)
        let record = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: earlier)
        XCTAssertEqual(record.pendingSends, [])
        var kept = record
        let draft = FeedbackDraft(kind: .bug, text: "d", report: nil, email: "")
        kept.keepPending(token: "t", draft: draft)
        let back = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: JSONEncoder().encode(kept))
        XCTAssertEqual(back.pendingSends, [.init(token: "t", draft: draft.retryMatch(token: "t"))])
    }
}
