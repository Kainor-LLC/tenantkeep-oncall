import XCTest
import CryptoKit
import Observation
import AuthKit
import ManagedConfigKit
@testable import TenantKeepOnCall

// Send Feedback leftovers (release 2.1, loop F3c, from F3's review notes R1-5 to R1-7):
// a send with no answer is not filed twice when the screen is left and opened again, a
// `feedback.disabled` that arrives while the screen is open applies at once, and a service
// address with a path signs what the service checks.

/// The feedback service, as told. Records each request, and whether the screen's model was
/// on the shelf while the request was out.
private final class Service: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [URLRequest] = []
    private var shelvedDuringCall: [Bool] = []
    var answer: (URLRequest, Int) throws -> (Int, Any) = { _, _ in (500, [String: Any]()) }
    var shelf: UnansweredFeedback?

    var requests: [URLRequest] { lock.lock(); defer { lock.unlock() }; return recorded }
    var paths: [String] { requests.map { $0.url!.path } }
    var shelved: [Bool] { lock.lock(); defer { lock.unlock() }; return shelvedDuringCall }
    func requests(to path: String) -> [URLRequest] { requests.filter { $0.url!.path == path } }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        if let shelf {
            let onShelf = await MainActor.run { shelf.model != nil }
            lock.lock(); shelvedDuringCall.append(onShelf); lock.unlock()
        }
        lock.lock()
        recorded.append(request)
        let count = recorded.filter { $0.url!.path == request.url!.path }.count
        lock.unlock()
        let (status, body) = try answer(request, count)
        return (try JSONSerialization.data(withJSONObject: body), status)
    }
}

/// App Attest, as told. Each assertion is the client data hash it signed.
private final class Attest: FeedbackAttesting, @unchecked Sendable {
    private let lock = NSLock()
    var isSupported = true
    private var next = 1
    private var signed: [Data] = []

    var asserted: [Data] { lock.lock(); defer { lock.unlock() }; return signed }

    func generateKey() async throws -> String {
        lock.lock(); defer { lock.unlock() }
        let key = "key-" + String(next)
        next += 1
        return key
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data(("attestation-of-" + keyId).utf8) }

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        lock.lock(); defer { lock.unlock() }
        signed.append(clientDataHash)
        return clientDataHash
    }
}

private final class Store: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    init(_ value: FeedbackKeychainRecord = FeedbackKeychainRecord()) { self.value = value }
    var record: FeedbackKeychainRecord { lock.lock(); defer { lock.unlock() }; return value }
    func load() throws -> FeedbackKeychainRecord { record }
    func save(_ record: FeedbackKeychainRecord) throws { lock.lock(); value = record; lock.unlock() }
}

@MainActor
final class SendFeedbackLeftoversTests: XCTestCase {

    private let base = URL(string: "https://feedback.example.test")!
    private let text = "The device list stops at the second page"
    private let attestedRecord = FeedbackKeychainRecord(attestKeyId: "kept-key", attestKeyAttested: true)

    override func setUp() async throws {
        await resetManagedConfiguration()
    }

    override func tearDown() async throws {
        await resetManagedConfiguration()
    }

    private func json(_ request: URLRequest) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody)) as? [String: Any])
    }

    private func sha(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    private func sender(_ service: Service) -> FeedbackSender {
        FeedbackSender(base: base, transport: service, attest: Attest(), store: Store(attestedRecord),
                       failures: FeedbackFailureLog(), now: { Date(timeIntervalSince1970: 1_800_000_000) })
    }

    /// The screen opening, as the app opens it, with a sender made for this test. `made`
    /// counts the senders made, so a test can tell a new token holder from the kept one.
    private func open(_ shelf: UnansweredFeedback, _ service: Service, made: inout Int,
                      turnedOff: @escaping @MainActor () -> Bool = { false }) -> SendFeedbackModel {
        var count = 0
        let model = SendFeedbackModel.opened(buildRoute: .inApp(base), organizationTurnedOff: turnedOff, shelf: shelf) { _ in
            count += 1
            return sender(service)
        }
        made += count
        return model
    }

    // MARK: - 1. leaving the screen does not file a request twice

    func testLeavingAfterADroppedConnectionAndComingBackSendsTheSameTokenAndFilesItOnce() async throws {
        let service = Service()
        service.answer = { request, count in
            switch (request.url!.path, count) {
            case ("/feedback", 1): throw URLError(.networkConnectionLost) // it landed, the answer did not
            case ("/feedback", _): return (409, ["error": "token_used"])
            case ("/feedback/threads", _): return (200, ["threads": [["reference": "TK-7", "status": "received", "replies": []]]])
            default: return (404, [:])
            }
        }
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        var made = 0

        weak var firstScreen: SendFeedbackModel?
        do {
            let first = open(shelf, service, made: &made)
            firstScreen = first
            first.kind = .feature
            first.text = text
            first.email = "someone@example.com"
            first.setReport("REPORT")
            await first.send()
            XCTAssertEqual(first.state, .failed(.network))
        }
        // The screen is gone; the model is still held, by the shelf alone.
        XCTAssertNotNil(firstScreen, "kept while its send has no answer")

        let second = open(shelf, service, made: &made)
        XCTAssertIdentical(second, firstScreen, "the screen opened again is the same request")
        XCTAssertEqual(made, 1, "no second sender, so no second token")
        XCTAssertEqual(second.text, text)
        XCTAssertEqual(second.kind, .feature)
        XCTAssertEqual(second.email, "someone@example.com")
        XCTAssertEqual(second.report, "REPORT")
        XCTAssertEqual(second.emailReason, .sendFailed(.network), "it says why it was not sent")

        await second.send()
        XCTAssertEqual(second.state, .sent(reference: "TK-7", kept: true))
        let sends = service.requests(to: "/feedback")
        XCTAssertEqual(sends.count, 2, "no third send with a new token")
        guard sends.count == 2 else { return }
        let token = try XCTUnwrap(json(sends[0])["token"] as? String)
        XCTAssertEqual(try json(sends[1])["token"] as? String, token, "the same token, so the service answers token_used")
        XCTAssertEqual(service.requests(to: "/feedback/threads").first?.value(forHTTPHeaderField: "X-Feedback-Tokens"), token)

        XCTAssertNil(shelf.model, "answered with a reference, so no longer kept")
        let third = open(shelf, service, made: &made)
        XCTAssertNotIdentical(third, second)
        XCTAssertEqual(third.text, "", "a new screen after a request was sent")
        XCTAssertEqual(made, 2)
    }

    func testASendIsKeptFromTheMomentItGoesUntilItIsAnswered() async {
        // Leaving the screen while the send is out brings back the same send, still going.
        let service = Service()
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        service.shelf = shelf
        service.answer = { _, _ in (201, ["reference": "TK-8", "reportAttached": false]) }
        var made = 0
        let model = open(shelf, service, made: &made)
        model.text = text
        await model.send()
        XCTAssertEqual(service.shelved, [true], "kept while the request was out")
        XCTAssertEqual(model.state, .sent(reference: "TK-8", kept: true))
        XCTAssertNil(shelf.model)
    }

    func testTheAppOpensTheKeptScreen() {
        // `live()` reads the same shelf a send from the app puts itself on.
        let kept = SendFeedbackModel(route: .inApp(base), sender: nil)
        UnansweredFeedback.shared.keep(kept)
        defer { UnansweredFeedback.shared.release(kept) }
        XCTAssertIdentical(SendFeedbackModel.live(), kept)
        XCTAssertIdentical(SendFeedbackModel.live(config: ManagedConfiguration()), kept)
    }

    /// A screen with a send that failed after its token was made, left behind on `shelf`.
    private func leftAfterAFailedSend(_ shelf: UnansweredFeedback, _ service: Service, made: inout Int) async -> SendFeedbackModel {
        service.answer = { _, _ in throw URLError(.networkConnectionLost) }
        let model = open(shelf, service, made: &made)
        model.text = text
        model.email = "someone@example.com"
        model.setReport("REPORT")
        await model.send()
        XCTAssertEqual(model.state, .failed(.network))
        return model
    }

    // R1-1 of F3c: what was typed does not outlive the session it was typed in.
    func testASessionEndingLetsGoOfTheKeptScreenAndItsDraft() async {
        let ledger = SharedSessionLedger()
        let shelf = UnansweredFeedback(ledger: ledger)
        let service = Service()
        var made = 0
        weak var left: SendFeedbackModel?
        do {
            let model = await leftAfterAFailedSend(shelf, service, made: &made)
            left = model
            XCTAssertIdentical(shelf.model, model)
        }
        XCTAssertNotNil(left, "kept while its send has no answer")

        // A sign-out, an organization's erase or Microsoft's end: each ends the session in the ledger.
        ledger.endSession()
        XCTAssertNil(shelf.model, "nothing kept from the session that ended")
        let next = open(shelf, service, made: &made)
        XCTAssertNotIdentical(next, left)
        XCTAssertEqual(next.text, "")
        XCTAssertEqual(next.email, "")
        XCTAssertNil(next.report)
        XCTAssertEqual(made, 2, "a new sender, so the old token went with the old model")
    }

    func testTheEndOfASessionLetsGoOfTheKeptModelWithoutTheScreenOpening() async {
        let ledger = SharedSessionLedger()
        let shelf = UnansweredFeedback(ledger: ledger)
        var made = 0
        weak var left: SendFeedbackModel?
        do { left = await leftAfterAFailedSend(shelf, Service(), made: &made) }
        XCTAssertNotNil(left)
        ledger.endSession()
        // The ledger's announcement arrives on the main queue; nothing reads the shelf here.
        await waitFor(within: .seconds(2)) { left == nil }
        XCTAssertNil(left, "the person's text, email, report and token are not held in memory after the session")
    }

    func testAnotherSessionsEndOnAnotherLedgerDoesNotLetGo() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        var made = 0
        let model = await leftAfterAFailedSend(shelf, Service(), made: &made)
        SharedSessionLedger().endSession()
        XCTAssertIdentical(shelf.model, model)
    }

    // R1-2 of F3c: a screen whose view was made before another way in kept a send.
    func testAScreenMadeBeforeASendWasKeptOpensTheKeptOne() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = Service()
        var made = 0
        // Settings drawn: the Help link's screen made, with nothing kept yet.
        let fromHelp = open(shelf, service, made: &made)
        // Diagnostics, Send Feedback: a send whose answer was lost.
        let fromDiagnostics = await leftAfterAFailedSend(shelf, service, made: &made)
        XCTAssertNotIdentical(fromHelp, fromDiagnostics)

        // Help's link, made before, now appears.
        let shown = fromHelp.reopened()
        XCTAssertIdentical(shown, fromDiagnostics, "the kept request, with its token")
        XCTAssertEqual(shown.text, text)

        // Sent again from there: the same token, once.
        service.answer = { request, _ in
            request.url!.path == "/feedback" ? (409, ["error": "token_used"])
                : (200, ["threads": [["reference": "TK-3", "status": "received", "replies": []]]])
        }
        await shown.send()
        XCTAssertEqual(shown.state, .sent(reference: "TK-3", kept: true))
        let sends = service.requests(to: "/feedback")
        XCTAssertEqual(sends.count, 2)
        guard sends.count == 2 else { return }
        let firstToken = try? json(sends[0])["token"] as? String
        XCTAssertNotNil(firstToken)
        XCTAssertEqual(try? json(sends[1])["token"] as? String, firstToken)
    }

    func testAScreenWithADraftIsNotReplacedByTheKeptOne() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = Service()
        var made = 0
        let other = open(shelf, service, made: &made)
        other.text = "Something else"
        let kept = await leftAfterAFailedSend(shelf, service, made: &made)
        XCTAssertIdentical(other.reopened(), other, "what was typed here stays")
        XCTAssertIdentical(kept.reopened(), kept)
        XCTAssertIdentical(open(shelf, service, made: &made).reopened(), kept)
    }

    // R1-4 of F3c: a second model's send does not push out the kept one and its token.
    func testASecondSendDoesNotReplaceTheKeptOne() async {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let service = Service()
        var made = 0
        // Two screens made before either sent, as two iPad windows are.
        let second = open(shelf, service, made: &made)
        let first = await leftAfterAFailedSend(shelf, service, made: &made)
        XCTAssertNotIdentical(second, first)

        second.text = "Something else"
        await second.send()
        XCTAssertEqual(second.state, .failed(.network))
        XCTAssertIdentical(shelf.model, first, "the first unanswered request keeps its place")

        service.answer = { _, _ in (201, ["reference": "TK-4", "reportAttached": false]) }
        await second.send()
        XCTAssertEqual(second.state, .sent(reference: "TK-4", kept: true))
        XCTAssertIdentical(shelf.model, first, "another model's answer does not let go of it")
    }

    // MARK: - 2. feedback.disabled while the screen is open

    private func setFeedbackDisabled(_ disabled: Bool) async {
        if disabled {
            UserDefaults.standard.set(["feedback.disabled": true], forKey: ManagedConfiguration.userDefaultsKey)
        } else {
            UserDefaults.standard.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        }
        await waitFor(within: .seconds(4)) { ManagedConfigStore.shared.config.feedbackDisabled == disabled }
        XCTAssertEqual(ManagedConfigStore.shared.config.feedbackDisabled, disabled, "the organization's settings did not arrive")
    }

    func testFeedbackDisabledArrivingWhileTheScreenIsOpenTakesEffectAtOnce() async {
        let service = Service()
        service.answer = { _, _ in (201, ["reference": "TK-9", "reportAttached": false]) }
        var made = 0
        let model = open(UnansweredFeedback(ledger: SharedSessionLedger()), service, made: &made, turnedOff: SendFeedbackModel.organizationSetting)
        model.text = text
        XCTAssertEqual(model.route, .inApp(base))
        XCTAssertTrue(model.canSend)

        var redrawn = false
        withObservationTracking { _ = model.route } onChange: { redrawn = true }

        await setFeedbackDisabled(true)
        XCTAssertTrue(redrawn, "the screen is told to draw again")
        XCTAssertEqual(model.route, .emailOnly(.organizationTurnedOff))
        XCTAssertFalse(model.sendOffered)
        XCTAssertFalse(model.canSend)
        XCTAssertEqual(model.emailReason, .organizationTurnedOff)
        XCTAssertFalse(model.showsReplyEmail)
        XCTAssertEqual(model.previewChannel, .email)
        await model.send()
        XCTAssertTrue(service.requests.isEmpty, "nothing goes to the service once the organization says no")
        XCTAssertEqual(model.state, .editing)

        await setFeedbackDisabled(false)
        XCTAssertEqual(model.route, .inApp(base), "and back on when the organization allows it again")
        XCTAssertTrue(model.canSend)
    }

    func testTheAppsScreenReadsTheOrganizationsSettingLive() async {
        // The build carries the service's address (loop FS1) and the simulator has no App
        // Attest, so the device's reason is the one left when the organization allows it.
        let model = SendFeedbackModel.live()
        let deviceReason = model.route
        XCTAssertNotEqual(deviceReason, .emailOnly(.organizationTurnedOff))
        XCTAssertNotEqual(deviceReason, .emailOnly(.notInThisBuild))
        await setFeedbackDisabled(true)
        XCTAssertEqual(model.route, .emailOnly(.organizationTurnedOff), "the organization's choice is the reason, as soon as it arrives")
        await setFeedbackDisabled(false)
        XCTAssertEqual(model.route, deviceReason)
    }

    // MARK: - 3. a service address with a path

    func testAnAddressWithAPathSendsUnderItAndSignsTheServicesRoutes() async throws {
        let base = try XCTUnwrap(FeedbackRoute.serviceURL("https://feedback.example.test/api/"))
        XCTAssertEqual(base.absoluteString, "https://feedback.example.test/api")
        XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: "https://feedback.example.test/api/", attestSupported: true),
                       .inApp(base))

        let service = Service()
        service.answer = { request, count in
            switch (request.url!.path, count) {
            case ("/api/feedback/attest/challenge", _): return (200, ["challenge": "Y2hhbGxlbmdl", "expiresIn": 300])
            case ("/api/feedback/attest", _): return (201, ["attested": true])
            case ("/api/feedback", 1): return (409, ["error": "token_used"])
            case ("/api/feedback/threads", _): return (200, ["threads": [["reference": "TK-5", "status": "received", "replies": []]]])
            default: return (404, ["error": "not_found"])
            }
        }
        let attest = Attest()
        let feedback = FeedbackSender(base: base, transport: service, attest: attest, store: Store(),
                                      failures: FeedbackFailureLog(), now: { Date(timeIntervalSince1970: 1_800_000_000) })
        let outcome = await feedback.send(FeedbackDraft(kind: .bug, text: text, report: nil, email: ""))
        XCTAssertEqual(outcome, .sent(reference: "TK-5", kept: true))
        XCTAssertEqual(service.paths, ["/api/feedback/attest/challenge", "/api/feedback/attest", "/api/feedback", "/api/feedback/threads"])
        guard service.paths.count == 4 else { return }

        let send = try XCTUnwrap(service.requests(to: "/api/feedback").first)
        let body = try XCTUnwrap(send.httpBody)
        let token = try XCTUnwrap(json(send)["token"] as? String)
        // The service checks "POST /feedback" and "GET /feedback/threads" whatever it is
        // reached under (feedback/function/FeedbackHandler.cs), so the address's path is not signed.
        XCTAssertEqual(attest.asserted, [sha(Data("POST /feedback\n".utf8) + body),
                                         sha(Data(("GET /feedback/threads\n" + token).utf8))])
    }
}
