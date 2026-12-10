import XCTest
import CryptoKit
import AuthKit
@testable import TenantKeepOnCall

// Send Feedback pending token leftovers (release 2.1, loop F3e, from F3d-b's review notes):
// the retry hash salted with its own token and taken over trimmed text and a trimmed,
// lowercased email (R1-3, R1-4, decided by Connor 2026-12-09); the app's own shelf removing a
// kept token from the real item at a session end (R1-1); a second window's draft reachable
// while the first stays unanswered, and the demo left (R1-5); and the removal written before
// a session end returns, so a process ended straight after leaves no token (R1-2).

/// The feedback service, as told. Records each request.
private final class PendingService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [URLRequest] = []
    var answer: (URLRequest) throws -> (Int, Any) = { _ in (500, [String: Any]()) }

    var requests: [URLRequest] { lock.lock(); defer { lock.unlock() }; return recorded }
    func requests(to path: String) -> [URLRequest] { requests.filter { $0.url!.path == path } }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        lock.lock()
        recorded.append(request)
        lock.unlock()
        let (status, body) = try answer(request)
        return (try JSONSerialization.data(withJSONObject: body), status)
    }
}

private final class PendingAttest: FeedbackAttesting, @unchecked Sendable {
    var isSupported = true
    func generateKey() async throws -> String { "key" }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("attestation".utf8) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { clientDataHash }
}

/// The seventh Keychain item, as told. A new sender given the same store is a relaunch.
private final class PendingStore: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    init(_ value: FeedbackKeychainRecord) { self.value = value }
    var record: FeedbackKeychainRecord { lock.lock(); defer { lock.unlock() }; return value }
    func load() throws -> FeedbackKeychainRecord { record }
    func save(_ record: FeedbackKeychainRecord) throws {
        lock.lock(); defer { lock.unlock() }
        value = record
    }
}

@MainActor
final class SendFeedbackPendingTokenTests: XCTestCase {

    private let base = URL(string: "https://feedback.example.test")!
    private let text = "The device list stops at the second page"
    private static let attested = FeedbackKeychainRecord(attestKeyId: "kept-key", attestKeyAttested: true)

    private func tokens(_ service: PendingService) throws -> [String] {
        try service.requests(to: "/feedback").map {
            let body = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap($0.httpBody)) as? [String: Any])
            return try XCTUnwrap(body["token"] as? String)
        }
    }

    private func sender(_ service: PendingService, _ store: PendingStore) -> FeedbackSender {
        FeedbackSender(base: base, transport: service, attest: PendingAttest(), store: store,
                       failures: FeedbackFailureLog(), now: { Date(timeIntervalSince1970: 1_800_000_000) })
    }

    private func open(_ shelf: UnansweredFeedback, _ service: PendingService, _ store: PendingStore) -> SendFeedbackModel {
        SendFeedbackModel.opened(buildRoute: .inApp(base), organizationTurnedOff: { false }, shelf: shelf) { _ in
            sender(service, store)
        }
    }

    private let lost: (URLRequest) throws -> (Int, Any) = { _ in throw URLError(.networkConnectionLost) }
    private let created: (URLRequest) throws -> (Int, Any) = { _ in (201, ["reference": "TK-1", "reportAttached": false]) }

    /// A send whose answer is lost, then a relaunch and `again` sent: the tokens the two went with.
    private func tokensAcrossARelaunch(first: FeedbackDraft, again: FeedbackDraft) async throws -> (String, String) {
        let store = PendingStore(Self.attested)
        let service = PendingService()
        service.answer = lost
        _ = await sender(service, store).send(first)
        XCTAssertEqual(store.record.pendingSends.count, 1)
        service.answer = created
        _ = await sender(service, store).send(again)
        let sent = try tokens(service)
        XCTAssertEqual(sent.count, 2)
        guard sent.count == 2 else { throw XCTSkip("no second send") }
        return (sent[0], sent[1])
    }

    // MARK: - item 1: salted, over trimmed text and a trimmed, lowercased email

    func testARetypedDraftDifferingOnlyInTrailingWhitespaceReusesTheToken() async throws {
        let (first, second) = try await tokensAcrossARelaunch(
            first: FeedbackDraft(kind: .bug, text: text, report: nil, email: "someone@example.com"),
            again: FeedbackDraft(kind: .bug, text: text + " \n", report: nil, email: "someone@example.com"))
        XCTAssertEqual(second, first, "the same request, typed again with a space and a new line after it")
    }

    func testLeadingWhitespaceAndTheEmailsCaseAndSpacesAlsoMatch() async throws {
        let (first, second) = try await tokensAcrossARelaunch(
            first: FeedbackDraft(kind: .bug, text: text, report: nil, email: "someone@example.com"),
            again: FeedbackDraft(kind: .bug, text: "\n  " + text, report: nil, email: " Someone@Example.com "))
        XCTAssertEqual(second, first)
    }

    func testADifferentEmailGetsANewToken() async throws {
        let (first, second) = try await tokensAcrossARelaunch(
            first: FeedbackDraft(kind: .bug, text: text, report: nil, email: "someone@example.com"),
            again: FeedbackDraft(kind: .bug, text: text, report: nil, email: "someone.else@example.com"))
        XCTAssertNotEqual(second, first)
    }

    func testADifferentKindOrTextGetsANewToken() async throws {
        let (first, second) = try await tokensAcrossARelaunch(
            first: FeedbackDraft(kind: .bug, text: text, report: nil, email: ""),
            again: FeedbackDraft(kind: .question, text: text, report: nil, email: ""))
        XCTAssertNotEqual(second, first)
        let (third, fourth) = try await tokensAcrossARelaunch(
            first: FeedbackDraft(kind: .bug, text: text, report: nil, email: ""),
            again: FeedbackDraft(kind: .bug, text: text + " too", report: nil, email: ""))
        XCTAssertNotEqual(fourth, third)
    }

    func testTheSameTextUnderAnotherTokenIsStoredAsAnotherValue() throws {
        let draft = FeedbackDraft(kind: .bug, text: text, report: "REPORT", email: "someone@example.com")
        var one = FeedbackKeychainRecord()
        one.keepPending(token: "token-one", draft: draft)
        var two = FeedbackKeychainRecord()
        two.keepPending(token: "token-two", draft: draft)
        let stored = [one, two].compactMap { $0.pendingSends.first?.draft }
        XCTAssertEqual(stored.count, 2)
        XCTAssertNotEqual(stored.first, stored.last, "salted with each entry's own token")
        XCTAssertNotEqual(stored.first, Self.unsalted(draft), "not the hash the earlier build kept")
        // Each still finds its own token, and nothing of the request is written.
        XCTAssertEqual(one.pendingToken(for: draft), "token-one")
        XCTAssertEqual(two.pendingToken(for: draft), "token-two")
        let written = String(decoding: try JSONEncoder().encode(one), as: UTF8.self)
        for part in ["second page", "someone@example.com", "REPORT"] { XCTAssertFalse(written.contains(part), written) }
    }

    func testAnUnsaltedHashKeptByTheEarlierBuildMatchesNothing() async throws {
        let draft = FeedbackDraft(kind: .bug, text: text, report: nil, email: "")
        var earlier = Self.attested
        earlier.pendingSends = [.init(token: "earlier-token", draft: Self.unsalted(draft))]
        let store = PendingStore(earlier)
        let service = PendingService()
        service.answer = created
        let outcome = await sender(service, store).send(draft)
        XCTAssertEqual(outcome, .sent(reference: "TK-1", kept: true))
        let sent = try tokens(service)
        XCTAssertEqual(sent.count, 1)
        XCTAssertNotEqual(sent.first, "earlier-token", "a new token, not the one the earlier build kept")
    }

    /// `sendIdentity` as the F3d-b build worked it out: no salt, the text as typed.
    private static func unsalted(_ draft: FeedbackDraft) -> String {
        let parts = (try? JSONEncoder().encode([draft.kind.rawValue, draft.text, draft.sentEmail ?? ""])) ?? Data()
        return SHA256.hash(data: parts).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - item 2: the app's own shelf, on the real item

    /// The launch made the app's shelf, which is what hears a session end in a launch where
    /// Send Feedback never opens. The test host has launched as the app does, through
    /// `didFinishLaunching`; take the call out of `FeedbackPush.live()` and this fails.
    func testTheLaunchStartedTheAppsShelf() {
        XCTAssertTrue(UnansweredFeedback.listening)
    }

    /// The app's shelf removes a token kept in the real seventh Keychain item (the simulator's)
    /// when the process's ledger ends a session, as a sign-out, an erase or Microsoft's end
    /// does. Take `store:` off `UnansweredFeedback.shared`, or the launch's call, and the
    /// token stays. What the item held before is put back after.
    func testTheAppsShelfRemovesATokenFromTheRealItemAtASessionEnd() async throws {
        let ledger = SharedSessionLedger.process
        try XCTSkipIf(ledger.anyoneActs || ledger.person != nil,
                      "someone is signed in in the test host, and their session is not ended for a test")
        let real = KeychainFeedbackStore()
        let before: FeedbackKeychainRecord
        do { before = try real.load() } catch { throw XCTSkip("the test host's item cannot be read: \(error)") }
        defer {
            if before == FeedbackKeychainRecord() { real.remove() } else { try? real.save(before) }
        }
        var record = before
        record.keepPending(token: "pending-token-test", draft: FeedbackDraft(kind: .bug, text: text, report: nil, email: ""))
        try real.save(record)
        XCTAssertEqual(try real.load().pendingSends.map(\.token).last, "pending-token-test")

        ledger.endSession()
        XCTAssertEqual(try real.load().pendingSends, [], "removed before the session end returned")
        // The pass through the gate after it, so it does not land on what is put back.
        await FeedbackCallGate.shared.enter()
        FeedbackCallGate.shared.leave()
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(try real.load().pendingSends, [])
    }

    // MARK: - item 3: a second window's draft, and the demo left

    func testASecondWindowsKeptDraftIsOfferedWhileTheFirstStaysUnanswered() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = PendingService()
        let store = PendingStore(Self.attested)
        service.answer = lost
        let first = open(shelf, service, store)
        let second = open(shelf, service, store)
        XCTAssertNil(first.otherUnsent, "nothing is kept yet")
        first.text = text
        await first.send()
        XCTAssertNil(first.otherUnsent, "the only one kept")
        second.text = "Something else"
        await second.send()
        XCTAssertEqual(second.state, .failed(.network))

        // The second window's screen is closed and opened again: the first's draft opens,
        // and offers the second's, which offers the first's back.
        let reopened = open(shelf, service, store)
        XCTAssertIdentical(reopened, first)
        XCTAssertIdentical(reopened.otherUnsent, second)
        XCTAssertEqual(reopened.otherUnsent?.text, "Something else")
        XCTAssertIdentical(second.otherUnsent, first)
        XCTAssertNil(SendFeedbackModel(route: .inApp(base), sender: nil).otherUnsent, "a screen with no shelf")

        // The first is answered: nothing else waits beside the second.
        service.answer = created
        await first.send()
        XCTAssertEqual(first.state, .sent(reference: "TK-1", kept: true))
        XCTAssertNil(first.otherUnsent)
        XCTAssertNil(second.otherUnsent)
        XCTAssertIdentical(open(shelf, service, store), second)
    }

    func testAThirdKeptDraftIsReachedInTurn() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = PendingService()
        let store = PendingStore(Self.attested)
        service.answer = lost
        let models = (0..<3).map { _ in open(shelf, service, store) }
        for (index, model) in models.enumerated() {
            model.text = "Request \(index)"
            await model.send()
        }
        XCTAssertIdentical(models[0].otherUnsent, models[1])
        XCTAssertIdentical(models[1].otherUnsent, models[2])
        XCTAssertIdentical(models[2].otherUnsent, models[0])
    }

    func testLeavingTheDemoLetsGoAndRemovesTheKeptToken() async {
        let store = PendingStore(Self.attested)
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store)
        let service = PendingService()
        service.answer = lost
        let model = open(shelf, service, store)
        model.text = text
        await model.send()
        XCTAssertIdentical(shelf.model, model)
        XCTAssertEqual(store.record.pendingSends.count, 1)

        shelf.demoLeft()
        XCTAssertNil(shelf.model, "the draft is let go")
        XCTAssertEqual(store.record.pendingSends, [], "and its token removed from the item")
        XCTAssertEqual(store.record.attestKeyId, "kept-key", "the rest of the item stays")
        XCTAssertFalse(open(shelf, service, store) === model)
    }

    // MARK: - item 4: written before the session end returns

    /// A call to the service is out and holds the gate when the session ends, as a send
    /// waiting on its 30-second timeout would. The token is gone from the item before
    /// `endSession()` returns, not only once the call is done, so a process ended straight
    /// after (an erase, say) leaves none for the next launch.
    func testASessionEndRemovesTheKeptTokenBeforeItReturnsWhileACallIsOut() async {
        let ledger = SharedSessionLedger()
        let gate = FeedbackCallGate()
        var record = Self.attested
        record.keepPending(token: "pending", draft: FeedbackDraft(kind: .bug, text: text, report: nil, email: ""))
        let store = PendingStore(record)
        let shelf = UnansweredFeedback(ledger: ledger, store: store, gate: gate)
        await gate.enter()

        ledger.endSession()
        XCTAssertEqual(store.record.pendingSends, [], "written at once, with the gate still held")
        XCTAssertEqual(store.record.attestKeyId, "kept-key")

        // The call out ends and writes the item as it read it, token and all: the pass
        // through the gate removes it again.
        try? store.save(record)
        gate.leave()
        await waitFor(within: .seconds(2)) { store.record.pendingSends.isEmpty }
        _ = shelf
    }
}
