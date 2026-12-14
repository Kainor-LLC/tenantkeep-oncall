import XCTest
import CryptoKit
import Security
import ManagedConfigKit
@testable import TenantKeepOnCall

// Send Feedback (release 2.1, loop F3). These run the request the phone builds, the App Attest
// exchange and the send against a stand-in for the feedback service, the seventh Keychain item
// in the simulator's real Keychain, the 409 lookup, the email fallback and `feedback.disabled`.
// `DCAppAttestService` itself is not run: the simulator does not support it.

/// The feedback service, as told: each request is recorded and answered by `answer`.
private final class ServiceStandIn: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [URLRequest] = []
    var answer: (URLRequest, Int) throws -> (Int, Any) = { _, _ in (500, [String: Any]()) }

    var requests: [URLRequest] { lock.lock(); defer { lock.unlock() }; return recorded }
    var paths: [String] { requests.map { $0.url!.path } }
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

/// App Attest, as told. Each assertion is the client data hash it signed, so a test can read
/// what was signed.
private final class AttestStandIn: FeedbackAttesting, @unchecked Sendable {
    private let lock = NSLock()
    var isSupported = true
    var keys = ["key-1", "key-2", "key-3"]
    var gone: Set<String> = []
    /// As App Attest is expected to: a key attested once answers `invalidKey` after.
    var refusesASecondAttestation = false
    /// Every attestation fails this way.
    var attestFails: FeedbackAttestError?
    private(set) var generated: [String] = []
    private(set) var attested: [(key: String, hash: Data)] = []
    private(set) var asserted: [(key: String, hash: Data)] = []

    func generateKey() async throws -> String {
        lock.lock(); defer { lock.unlock() }
        let key = keys.removeFirst()
        generated.append(key)
        return key
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        lock.lock(); defer { lock.unlock() }
        if gone.contains(keyId) { throw FeedbackAttestError.invalidKey }
        if let attestFails { throw attestFails }
        if refusesASecondAttestation, attested.contains(where: { $0.key == keyId }) { throw FeedbackAttestError.invalidKey }
        attested.append((keyId, clientDataHash))
        return Data(("attestation-of-" + keyId).utf8)
    }

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        lock.lock(); defer { lock.unlock() }
        if gone.contains(keyId) { throw FeedbackAttestError.invalidKey }
        asserted.append((keyId, clientDataHash))
        return clientDataHash
    }
}

private final class MemoryStore: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    var failLoad = false
    init(_ value: FeedbackKeychainRecord = FeedbackKeychainRecord()) { self.value = value }
    var record: FeedbackKeychainRecord { lock.lock(); defer { lock.unlock() }; return value }
    func load() throws -> FeedbackKeychainRecord {
        if failLoad { throw FeedbackKeychainError.readFailed(errSecInteractionNotAllowed) }
        return record
    }
    func save(_ record: FeedbackKeychainRecord) throws { lock.lock(); value = record; lock.unlock() }
}

@MainActor
final class SendFeedbackTests: XCTestCase {

    private let base = URL(string: "https://feedback.example.test")!
    private let challenge = "Y2hhbGxlbmdlLWZyb20tdGhlLXNlcnZpY2U"
    private let secretText = "The printer on floor three jams when I reveal a password"
    private let attestedRecord = FeedbackKeychainRecord(attestKeyId: "kept-key", attestKeyAttested: true)

    private func draft(email: String = "", report: String? = nil, text: String? = nil) -> FeedbackDraft {
        FeedbackDraft(kind: .bug, text: text ?? secretText, report: report, email: email)
    }

    private func json(_ request: URLRequest) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody)) as? [String: Any])
    }

    private func sha(_ text: String) -> Data { Data(SHA256.hash(data: Data(text.utf8))) }
    private func sha(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    /// A service that issues a challenge, takes the attestation and files the send as TK-142.
    private func happyService() -> ServiceStandIn {
        let service = ServiceStandIn()
        service.answer = { [challenge] request, _ in
            switch request.url!.path {
            case "/feedback/attest/challenge": return (200, ["challenge": challenge, "expiresIn": 300])
            case "/feedback/attest": return (201, ["attested": true])
            case "/feedback": return (201, ["reference": "TK-142", "reportAttached": true])
            default: return (404, ["error": "not_found"])
            }
        }
        return service
    }

    private func sender(_ service: ServiceStandIn, _ attest: AttestStandIn, _ store: MemoryStore, log: FeedbackFailureLog = FeedbackFailureLog()) -> FeedbackSender {
        FeedbackSender(base: base, transport: service, attest: attest, store: store, failures: log, now: { Date(timeIntervalSince1970: 1_800_000_000) })
    }

    // MARK: - the request

    func testTheBodyHoldsWhatWasTypedAndLeavesOutAnEmailNobodyGave() throws {
        let data = try FeedbackSendBody(draft: draft(), token: "t").encoded()
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["kind", "text", "token"], "no email and no report key when none was given")
        XCTAssertEqual(object["kind"] as? String, "bug")
        XCTAssertEqual(object["text"] as? String, secretText)

        let withBoth = try FeedbackSendBody(draft: draft(email: "  someone@example.com ", report: "REPORT"), token: "t").encoded()
        let both = try XCTUnwrap(JSONSerialization.jsonObject(with: withBoth) as? [String: Any])
        XCTAssertEqual(both["email"] as? String, "someone@example.com")
        XCTAssertEqual(both["report"] as? String, "REPORT")
        XCTAssertEqual(Set(FeedbackKind.allCases.map(\.rawValue)), ["bug", "feature", "question", "security"])
    }

    func testTheScreenStartsWithNoEmailAndAttachesTheReportForBugsOnly() {
        let model = SendFeedbackModel(route: .inApp(base), sender: nil)
        XCTAssertEqual(model.email, "", "never filled in from the signed-in account")
        XCTAssertEqual(model.kind, .bug)
        XCTAssertTrue(model.attachReport)
        model.setReport("REPORT")
        XCTAssertEqual(model.draft.report, "REPORT")
        model.kind = .question
        XCTAssertFalse(model.attachReport)
        XCTAssertNil(model.draft.report, "a report not attached is not in the draft")
        model.kind = .bug
        XCTAssertTrue(model.attachReport)
        XCTAssertNil(model.draft.sentEmail)
        XCTAssertEqual(model.previewFields(.app, appVersion: "2.1").map(\.title), ["Kind", "Text", "Reply Email", "Diagnostic Report"])
        XCTAssertEqual(model.previewFields(.app, appVersion: "2.1")[2].value, "None")
    }

    func testTheDraftChecksTheServicesLimits() {
        XCTAssertFalse(draft(text: "  \n ").canSend)
        XCTAssertTrue(draft(text: String(repeating: "a", count: 5_000)).canSend)
        XCTAssertFalse(draft(text: String(repeating: "a", count: 5_001)).canSend)
        // 5,000 characters, but over 20,000 UTF-16 units.
        XCTAssertFalse(draft(text: String(repeating: "👩‍👩‍👧‍👦", count: 2_000)).canSend)
        XCTAssertTrue(draft(email: "someone@example.com").canSend)
        for bad in ["someone", "@example.com", "someone@", "a@b@c.com", "someone@example", "some one@example.com", "a@.com", "a@b.com."] {
            XCTAssertFalse(draft(email: bad).canSend, bad)
        }
    }

    func testATokenIsBase64URLOf256Bits() throws {
        let token = try XCTUnwrap(FeedbackToken.make())
        XCTAssertEqual(token.count, 43)
        XCTAssertNotNil(token.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression))
        XCTAssertNotEqual(token, FeedbackToken.make())
    }

    // MARK: - App Attest and the send

    func testTheFirstSendAttestsTheKeyThenAssertsOverTheBody() async throws {
        let service = happyService()
        let attest = AttestStandIn()
        let store = MemoryStore()
        let outcome = await sender(service, attest, store).send(draft(email: "someone@example.com"))

        XCTAssertEqual(outcome, .sent(reference: "TK-142", kept: true))
        XCTAssertEqual(service.paths, ["/feedback/attest/challenge", "/feedback/attest", "/feedback"])
        XCTAssertEqual(attest.generated, ["key-1"])
        XCTAssertEqual(attest.attested.first?.hash, sha(challenge), "attested over SHA-256 of the challenge")
        let attestation = try json(service.requests(to: "/feedback/attest")[0])
        XCTAssertEqual(attestation["keyId"] as? String, "key-1")
        XCTAssertEqual(attestation["challenge"] as? String, challenge)
        XCTAssertEqual(attestation["attestation"] as? String, Data("attestation-of-key-1".utf8).base64EncodedString())

        let send = service.requests(to: "/feedback")[0]
        let body = try XCTUnwrap(send.httpBody)
        XCTAssertEqual(send.httpMethod, "POST")
        XCTAssertEqual(send.value(forHTTPHeaderField: "X-Attest-Key-Id"), "key-1")
        let signed = sha(Data("POST /feedback\n".utf8) + body)
        XCTAssertEqual(attest.asserted.map(\.hash), [signed], "the assertion signs the method, the path and the exact body")
        XCTAssertEqual(send.value(forHTTPHeaderField: "X-Attest-Assertion"), signed.base64EncodedString())
        let sent = try json(send)
        XCTAssertEqual(sent["email"] as? String, "someone@example.com")

        let record = store.record
        XCTAssertEqual(record.attestKeyId, "key-1")
        XCTAssertTrue(record.attestKeyAttested)
        XCTAssertEqual(record.requests, [.init(reference: "TK-142", token: sent["token"] as! String, sent: Date(timeIntervalSince1970: 1_800_000_000), kind: "bug")], "with its kind, for My Requests")

        // The next send goes straight to POST /feedback with the same key.
        _ = await sender(service, attest, store).send(draft(text: "Another one"))
        XCTAssertEqual(service.paths.suffix(1), ["/feedback"])
        XCTAssertEqual(attest.generated, ["key-1"])
        XCTAssertEqual(attest.attested.count, 1)
    }

    func testARetriedSendThatGetsTokenUsedLooksTheReferenceUpInsteadOfFilingItTwice() async throws {
        let service = ServiceStandIn()
        service.answer = { request, count in
            switch (request.url!.path, count) {
            case ("/feedback", 1): throw URLError(.networkConnectionLost)
            case ("/feedback", _): return (409, ["error": "token_used", "message": "This reply token is already in use. Make a new one."])
            case ("/feedback/threads", _): return (200, ["threads": [["reference": "TK-7", "status": "received", "replies": []]]])
            default: return (404, [:])
            }
        }
        let attest = AttestStandIn()
        let store = MemoryStore(attestedRecord)
        let feedback = sender(service, attest, store)

        let first = await feedback.send(draft())
        XCTAssertEqual(first, .failed(.network))
        let second = await feedback.send(draft())
        XCTAssertEqual(second, .sent(reference: "TK-7", kept: true))

        let sends = service.requests(to: "/feedback")
        XCTAssertEqual(sends.count, 2, "no third send with a new token")
        let token = try XCTUnwrap(json(sends[0])["token"] as? String)
        XCTAssertEqual(try json(sends[1])["token"] as? String, token, "the retry sends the same token")
        let lookup = try XCTUnwrap(service.requests(to: "/feedback/threads").first)
        XCTAssertEqual(lookup.httpMethod, "GET")
        XCTAssertEqual(lookup.value(forHTTPHeaderField: "X-Feedback-Tokens"), token)
        XCTAssertEqual(lookup.value(forHTTPHeaderField: "X-Attest-Key-Id"), "kept-key")
        XCTAssertEqual(attest.asserted.last?.hash, sha("GET /feedback/threads\n" + token))
        XCTAssertEqual(store.record.requests.map(\.reference), ["TK-7"])
        XCTAssertEqual(store.record.requests.first?.token, token)
    }

    func testAChangedDraftAfterADroppedConnectionGetsANewToken() async throws {
        let service = ServiceStandIn()
        service.answer = { request, count in
            if count == 1 { throw URLError(.networkConnectionLost) }
            return (201, ["reference": "TK-8", "reportAttached": false])
        }
        let feedback = sender(service, AttestStandIn(), MemoryStore(attestedRecord))
        _ = await feedback.send(draft())
        _ = await feedback.send(draft(text: "Changed my mind about the words"))
        let sends = service.requests(to: "/feedback")
        XCTAssertNotEqual(try json(sends[0])["token"] as? String, try json(sends[1])["token"] as? String)
    }

    func testTokenUsedWithNoRequestBehindItMakesOneNewToken() async throws {
        let service = ServiceStandIn()
        service.answer = { request, count in
            switch (request.url!.path, count) {
            case ("/feedback", 1): return (409, ["error": "token_used"])
            case ("/feedback", _): return (201, ["reference": "TK-9", "reportAttached": true])
            case ("/feedback/threads", _): return (200, ["threads": []])
            default: return (404, [:])
            }
        }
        let store = MemoryStore(attestedRecord)
        let outcome = await sender(service, AttestStandIn(), store).send(draft())
        XCTAssertEqual(outcome, .sent(reference: "TK-9", kept: true))
        let sends = service.requests(to: "/feedback")
        XCTAssertEqual(sends.count, 2)
        let second = try XCTUnwrap(json(sends[1])["token"] as? String)
        XCTAssertNotEqual(try json(sends[0])["token"] as? String, second)
        XCTAssertEqual(store.record.requests.map(\.token), [second])
    }

    func testNotGenuineGetsOneNewAssertion() async {
        let service = ServiceStandIn()
        service.answer = { _, count in count == 1 ? (401, ["error": "not_genuine"]) : (201, ["reference": "TK-10", "reportAttached": true]) }
        let attest = AttestStandIn()
        let outcome = await sender(service, attest, MemoryStore(attestedRecord)).send(draft())
        XCTAssertEqual(outcome, .sent(reference: "TK-10", kept: true))
        XCTAssertEqual(attest.asserted.count, 2)
    }

    func testARefusedChallengeGetsANewOne() async {
        let service = happyService()
        let happy = service.answer
        service.answer = { request, count in
            if request.url!.path == "/feedback/attest", count == 1 { return (401, ["error": "challenge_refused"]) }
            return try happy(request, count)
        }
        let attest = AttestStandIn()
        let outcome = await sender(service, attest, MemoryStore()).send(draft())
        XCTAssertEqual(outcome, .sent(reference: "TK-142", kept: true))
        XCTAssertEqual(service.requests(to: "/feedback/attest/challenge").count, 2)
    }

    func testARefusedChallengeOnANewKeyThatAppAttestWillNotAttestAgainMakesAnotherKey() async {
        // Review R1-3: the first attestation of a new key was genuine, the service refused its
        // challenge, and App Attest will not attest the same key twice.
        let service = happyService()
        let happy = service.answer
        service.answer = { request, count in
            if request.url!.path == "/feedback/attest", count == 1 { return (401, ["error": "challenge_refused"]) }
            return try happy(request, count)
        }
        let attest = AttestStandIn()
        attest.refusesASecondAttestation = true
        let store = MemoryStore()
        let outcome = await sender(service, attest, store).send(draft())
        XCTAssertEqual(outcome, .sent(reference: "TK-142", kept: true))
        XCTAssertEqual(attest.generated, ["key-1", "key-2"])
        XCTAssertEqual(attest.attested.map(\.key), ["key-1", "key-2"])
        XCTAssertEqual(store.record.attestKeyId, "key-2")
        XCTAssertTrue(store.record.attestKeyAttested)
    }

    func testANewKeyRefusedOnItsFirstAttestationStopsWithoutMakingMore() async {
        let service = happyService()
        let attest = AttestStandIn()
        attest.gone = ["key-1"]
        let outcome = await sender(service, attest, MemoryStore()).send(draft())
        XCTAssertEqual(outcome, .failed(.attestRefused))
        XCTAssertEqual(attest.generated, ["key-1"])
        XCTAssertTrue(service.requests(to: "/feedback").isEmpty)
    }

    func testAnAttestationRefusedForAnyOtherReasonForgetsTheKeyAndAnOutageKeepsIt() async {
        let attest = AttestStandIn()
        attest.attestFails = .failed
        let store = MemoryStore()
        let refused = await sender(happyService(), attest, store).send(draft())
        XCTAssertEqual(refused, .failed(.attestRefused))
        XCTAssertNil(store.record.attestKeyId, "Apple's guidance: discard the key")

        attest.attestFails = .unavailable
        let outage = await sender(happyService(), attest, store).send(draft())
        XCTAssertEqual(outage, .failed(.network))
        XCTAssertEqual(store.record.attestKeyId, "key-2", "kept for the next try while Apple's server is away")
        XCTAssertFalse(store.record.attestKeyAttested)
    }

    func testAKeyAppAttestNoLongerKnowsIsMadeAgain() async {
        // The app was deleted and installed again: the Keychain item stayed, the key did not.
        let service = happyService()
        let attest = AttestStandIn()
        attest.gone = ["kept-key"]
        let store = MemoryStore(attestedRecord)
        let outcome = await sender(service, attest, store).send(draft())
        XCTAssertEqual(outcome, .sent(reference: "TK-142", kept: true))
        XCTAssertEqual(attest.generated, ["key-1"])
        XCTAssertEqual(store.record.attestKeyId, "key-1")
        XCTAssertTrue(store.record.attestKeyAttested)
    }

    func testFailuresAreRecordedByKindAndNeverTheText() async throws {
        let cases: [(answer: (URLRequest, Int) throws -> (Int, Any), failure: FeedbackFailure, http: Int?)] = [
            ({ _, _ in (429, ["error": "rate_limited"]) }, .rateLimited, 429),
            ({ _, _ in (503, ["error": "unavailable"]) }, .service, 503),
            ({ _, _ in (413, ["error": "text_too_long"]) }, .service, 413),
            ({ _, _ in throw URLError(.notConnectedToInternet) }, .network, nil),
            ({ _, _ in (401, ["error": "not_genuine"]) }, .attestRefused, 401),
        ]
        for item in cases {
            let service = ServiceStandIn()
            service.answer = item.answer
            let log = FeedbackFailureLog()
            let store = MemoryStore(attestedRecord)
            let outcome = await sender(service, AttestStandIn(), store, log: log).send(draft(email: "someone@example.com", report: "REPORT-BODY"))
            XCTAssertEqual(outcome, .failed(item.failure))
            let entries = await log.entries
            XCTAssertEqual(entries.map(\.failure), [item.failure])
            XCTAssertEqual(entries.map(\.httpStatus), [item.http])
            let lines = await log.reportLines().joined(separator: "\n")
            XCTAssertTrue(lines.hasPrefix("Send Feedback failures\n  "), lines)
            XCTAssertTrue(lines.contains(item.failure.rawValue))
            let token = try XCTUnwrap(service.requests.compactMap { try? json($0)["token"] as? String }.first)
            for secret in [secretText, "someone@example.com", "REPORT-BODY", token] {
                XCTAssertFalse(lines.contains(secret), "\(item.failure): \(secret)")
            }
            if item.failure == .attestRefused {
                XCTAssertFalse(store.record.attestKeyAttested, "attested again at the next send")
            }
        }
    }

    func testAnUnreadableKeychainSendsNothing() async {
        let service = happyService()
        let store = MemoryStore()
        store.failLoad = true
        let outcome = await sender(service, AttestStandIn(), store).send(draft())
        XCTAssertEqual(outcome, .failed(.keychain))
        XCTAssertEqual(service.requests.count, 0)
    }

    // MARK: - the seventh Keychain item

    func testTheKeychainItemRoundTripsAfterFirstUnlockThisDeviceOnlyNotSynchronized() throws {
        XCTAssertEqual(KeychainFeedbackStore.service, "com.kainor.tenantkeep.oncall.feedback")
        let store = KeychainFeedbackStore(service: KeychainFeedbackStore.service + ".tests", account: "round-trip")
        store.remove()
        defer { store.remove() }

        XCTAssertEqual(try store.load(), FeedbackKeychainRecord(), "no item yet reads as empty")
        var record = FeedbackKeychainRecord(attestKeyId: "key-1", attestKeyAttested: true)
        record.add(.init(reference: "TK-1", token: "token-one", sent: Date(timeIntervalSince1970: 1_800_000_000)))
        try store.save(record)
        XCTAssertEqual(try store.load(), record)

        record.add(.init(reference: "TK-2", token: "token-two", sent: Date(timeIntervalSince1970: 1_800_000_100)))
        record.add(.init(reference: "TK-1", token: "token-one", sent: Date(timeIntervalSince1970: 1_800_000_000)))
        try store.save(record)
        let loaded = try store.load()
        XCTAssertEqual(loaded.requests.map(\.reference), ["TK-2", "TK-1"], "one entry for each reference")
        XCTAssertEqual(loaded.attestKeyId, "key-1")

        var query = store.baseQuery
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var items: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &items), errSecSuccess)
        let attributes = try XCTUnwrap(items as? [[String: Any]])
        XCTAssertEqual(attributes.count, 1, "one item, updated in place")
        XCTAssertEqual(attributes[0][kSecAttrAccessible as String] as? String, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        let synchronizable = attributes[0][kSecAttrSynchronizable as String]
        XCTAssertTrue(synchronizable == nil || (synchronizable as? Bool) == false || (synchronizable as? NSNumber)?.boolValue == false)
    }

    func testAKeychainItemThatWillNotDecodeIsNotOverwritten() throws {
        let store = KeychainFeedbackStore(service: KeychainFeedbackStore.service + ".tests", account: "unreadable")
        store.remove()
        defer { store.remove() }
        var insert = store.baseQuery
        insert[kSecValueData as String] = Data("not json".utf8)
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        XCTAssertEqual(SecItemAdd(insert as CFDictionary, nil), errSecSuccess)
        XCTAssertThrowsError(try store.load()) { XCTAssertEqual($0 as? FeedbackKeychainError, .unreadable) }
    }

    func testARecordFromAnotherBuildStillReads() throws {
        let earlier = Data(#"{"requests":[{"reference":"TK-3","token":"tok","sent":0}]}"#.utf8)
        let record = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: earlier)
        XCTAssertEqual(record.requests.map(\.reference), ["TK-3"])
        XCTAssertNil(record.attestKeyId)
        XCTAssertFalse(record.attestKeyAttested)
    }

    // MARK: - email instead

    func testEmailIsOfferedWithOneReasonEach() {
        let address = "https://feedback.example.test/"
        XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: address, attestSupported: true), .inApp(base),
                       "the trailing slash is dropped")
        XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: true, serviceAddress: address, attestSupported: true), .emailOnly(.organizationTurnedOff))
        XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: true, serviceAddress: "", attestSupported: false), .emailOnly(.organizationTurnedOff),
                       "the organization's choice is the reason given first")
        for empty in [nil, "", "  ", "$(TK_FEEDBACK_SERVICE_URL)", "http://feedback.example.test", "https://", "https://feedback.example.test?x=1", "feedback.example.test"] {
            XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: empty, attestSupported: true), .emailOnly(.notInThisBuild), empty ?? "nil")
        }
        XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: address, attestSupported: false), .emailOnly(.attestUnsupported))

        let reasons: [FeedbackEmailReason] = [.organizationTurnedOff, .notInThisBuild, .attestUnsupported] + FeedbackFailure.allCases.map { .sendFailed($0) }
        let lines = reasons.map(\.line)
        XCTAssertEqual(Set(lines).count, lines.count, "each reason says its own why")
        for line in lines {
            XCTAssertFalse(line.contains("\n"), line)
            XCTAssertFalse(line.contains("\u{2014}"), line)
            XCTAssertFalse(line.contains("!"), line)
        }
    }

    /// Loop FS1: the shipped Info.plist names the published service, and it reads as a valid
    /// base address, so a device with App Attest sends from the app. The simulator has no App
    /// Attest, so here the screen offers email for that reason and never for the build's.
    func testThisBuildCarriesThePublishedServiceAddress() throws {
        let shipped = "https://kainor-feedback-prod-func.azurewebsites.net"
        let inPlist = Bundle.main.object(forInfoDictionaryKey: FeedbackRoute.infoKey) as? String
        XCTAssertEqual(inPlist, shipped, "the Info.plist key names the published service")
        XCTAssertEqual(FeedbackRoute.address(bundled: inPlist, hostsTests: false), shipped, "outside a test host the app sends to it")
        let base = try XCTUnwrap(FeedbackRoute.serviceURL(inPlist), "the shipped address parses")
        XCTAssertEqual(base.absoluteString, shipped)
        XCTAssertEqual(base.scheme, "https")
        XCTAssertEqual(base.host, "kainor-feedback-prod-func.azurewebsites.net")
        XCTAssertEqual(base.path, "", "routes at the root, no /api")
        XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: inPlist, attestSupported: true),
                       .inApp(base), "with App Attest, Send Feedback sends from the app")

        let model = SendFeedbackModel.live(config: ManagedConfiguration())
        XCTAssertNotEqual(model.route, .emailOnly(.notInThisBuild), "the screen no longer says this build can't send")
        if !DeviceAppAttest().isSupported {
            XCTAssertEqual(model.route, .emailOnly(.attestUnsupported))
            XCTAssertFalse(model.sendOffered)
        }
    }

    /// Loop FS3 (FS1's review note R2-2): the privacy manifest in the built app declares what
    /// a send from the app gives Kainor's feedback service: the request's text, the optional
    /// reply email and the optional diagnostic report, each linked, not tracking, for App
    /// Functionality. It reads the manifest Xcode copied into the host app, so a manifest that
    /// loses one of them, or is left out of the app, fails it.
    ///
    /// Loop FS3b (FS3's review note R1-1): it also declares Device ID, for the push address the
    /// feedback service keeps while Notify me of replies is on and the alert service keeps
    /// while Instant alerts is on, so exactly four types.
    func testThePrivacyManifestDeclaresExactlyTheCollectedTypes() throws {
        let url = try XCTUnwrap(Bundle.main.url(forResource: "PrivacyInfo", withExtension: "xcprivacy"),
                                "the app carries its privacy manifest")
        let data = try Data(contentsOf: url)
        let manifest = try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        XCTAssertEqual(manifest["NSPrivacyTracking"] as? Bool, false, "no tracking")
        let collected = try XCTUnwrap(manifest["NSPrivacyCollectedDataTypes"] as? [[String: Any]])
        let expected = ["NSPrivacyCollectedDataTypeCustomerSupport",
                        "NSPrivacyCollectedDataTypeEmailAddress",
                        "NSPrivacyCollectedDataTypeOtherDiagnosticData",
                        "NSPrivacyCollectedDataTypeDeviceID"]
        let declared = collected.compactMap { $0["NSPrivacyCollectedDataType"] as? String }
        XCTAssertEqual(declared.sorted(), expected.sorted(), "exactly the three Send Feedback types and Device ID")
        XCTAssertEqual(Set(declared).count, declared.count, "each declared once")
        for entry in collected {
            let type = entry["NSPrivacyCollectedDataType"] as? String ?? "?"
            XCTAssertEqual(entry["NSPrivacyCollectedDataTypeLinked"] as? Bool, true, type + " is linked")
            XCTAssertEqual(entry["NSPrivacyCollectedDataTypeTracking"] as? Bool, false, type + " is not tracking")
            XCTAssertEqual(entry["NSPrivacyCollectedDataTypePurposes"] as? [String],
                           ["NSPrivacyCollectedDataTypePurposeAppFunctionality"], type + " is for App Functionality")
        }
    }

    /// Loop FS1b (FS1's review note R2-1): nothing in the test host reaches the published
    /// service, whether or not the device has App Attest. The live routes of Send Feedback,
    /// My Requests and Notify me of replies all read `FeedbackRoute.bundledAddress`, which in
    /// this process is the test address, so with App Attest the one sender they can build is
    /// at that address. The screen's own model is checked whenever the device has App Attest.
    func testTheTestHostNeverHasThePublishedServiceAddress() throws {
        let published = try XCTUnwrap(URL(string: "https://kainor-feedback-prod-func.azurewebsites.net"))
        XCTAssertTrue(FeedbackRoute.processHostsTests, "the app's test host is seen as one")
        XCTAssertEqual(FeedbackRoute.bundledAddress, FeedbackRoute.testHostAddress)
        let base = try XCTUnwrap(FeedbackRoute.serviceURL(FeedbackRoute.bundledAddress))
        XCTAssertNotEqual(base.host, published.host)
        let withAttest = FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: FeedbackRoute.bundledAddress, attestSupported: true)
        XCTAssertEqual(withAttest, .inApp(base), "with App Attest, the only sender is at the test address")
        XCTAssertNotEqual(withAttest, .inApp(published))
        if DeviceAppAttest().isSupported {
            XCTAssertEqual(SendFeedbackModel.live(config: ManagedConfiguration()).route, .inApp(base))
        }
    }

    /// Loop FS1c (FS1b's review note R1-2): the routes `FeedbackInbox.live()` and
    /// `FeedbackPush.live()` build themselves, with App Attest given as supported, hand their
    /// sender the test address and never the published one: My Requests' read, a switch
    /// turned off (the push route) and an owed off (the push service base). A live route that
    /// read `TKFeedbackServiceURL` itself would hand its sender the published address here,
    /// and this fails. Only the item, App Attest and the sender are the test's.
    ///
    /// Loop FS1d (FS1c's review note R1-1): the test sets the organization's switch itself
    /// and never skips. The first two stages run with `feedback.disabled` cleared; the owed off
    /// runs with it on, since the service base ignores it; the settings are cleared afterwards.
    func testTheLiveInboxAndPushRoutesHandTheirSenderTheTestAddress() async throws {
        await resetManagedConfiguration()
        addTeardownBlock { await resetManagedConfiguration() }
        XCTAssertFalse(ManagedConfigStore.shared.config.feedbackDisabled, "the first two stages run with feedback on")
        let expected = try XCTUnwrap(FeedbackRoute.serviceURL(FeedbackRoute.testHostAddress))
        let published = try XCTUnwrap(URL(string: "https://kainor-feedback-prod-func.azurewebsites.net"))
        let service = F4Service()
        service.answer = { request, _ in
            if request.url!.path == "/feedback/threads" { return F4Service.threadsAnswer(["token-1": F4.thread("TK-1")])(request) }
            return (200, ["reference": "TK-1", "push": false])
        }
        let attest = F4Attest()
        attest.isSupported = true
        let bases = BasesSeen()
        func recording(_ store: F4Store) -> @MainActor (URL) -> FeedbackSender {
            { base in
                bases.list.append(base)
                return FeedbackSender(base: base, transport: service, attest: attest, store: store,
                                      failures: FeedbackFailureLog(), gate: FeedbackCallGate())
            }
        }

        // My Requests: the read on opening.
        let inboxStore = F4.store([F4.request(1)])
        let inbox = FeedbackInbox.live(store: inboxStore, attest: attest, makeSender: recording(inboxStore))
        let read = await inbox.refresh(.opened)
        XCTAssertTrue(read, "the live route sends from the app with App Attest")

        // Notify me of replies: turning a switch off goes by the route.
        var on = F4.request(1)
        on.push = true
        let switchStore = F4.store([on])
        let switched = FeedbackPush.live(store: switchStore, attest: attest, makeSender: recording(switchStore))
        await switched.set("TK-1", on: false)
        XCTAssertFalse(switched.isOn("TK-1"), "the off was taken")

        // An owed off goes by the service base, whatever the organization says: here the
        // organization has turned feedback off.
        UserDefaults.standard.set(["feedback.disabled": true], forKey: ManagedConfiguration.userDefaultsKey)
        await waitFor(within: .seconds(4)) { ManagedConfigStore.shared.config.feedbackDisabled }
        var owed = F4.request(1)
        owed.pushOffOwed = 1
        let owedStore = F4.store([owed])
        let owing = FeedbackPush.live(store: owedStore, attest: attest, makeSender: recording(owedStore))
        XCTAssertTrue(ManagedConfigStore.shared.config.feedbackDisabled, "the owed off runs with the switch on")
        owing.followOrganization()
        let deadline = Date().addingTimeInterval(10)
        while service.requests(to: "/feedback/push").count < 2, Date() < deadline {
            try await Task.sleep(nanoseconds: 20_000_000)
        }

        XCTAssertEqual(bases.list, [expected, expected, expected], "each live route built one sender, at the test address")
        XCTAssertEqual(service.requests(to: "/feedback/threads").count, 1)
        XCTAssertEqual(service.requests(to: "/feedback/push").count, 2)
        XCTAssertFalse(service.requests.isEmpty)
        for request in service.requests {
            XCTAssertEqual(request.url?.host, expected.host)
            XCTAssertNotEqual(request.url?.host, published.host)
        }
    }

    func testFeedbackDisabledLeavesEmailOnly() {
        let config = ManagedConfiguration.parse(["feedback.disabled": true])
        let model = SendFeedbackModel.live(config: config)
        XCTAssertEqual(model.route, .emailOnly(.organizationTurnedOff))
        XCTAssertFalse(model.sendOffered)
        XCTAssertEqual(model.emailReason?.line, FeedbackEmailReason.organizationTurnedOff.line)
    }

    func testAFailedSendOffersEmailAndTryingAgain() async {
        let service = ServiceStandIn()
        service.answer = { _, _ in throw URLError(.timedOut) }
        let model = SendFeedbackModel(route: .inApp(base), sender: sender(service, AttestStandIn(), MemoryStore(attestedRecord)))
        model.text = secretText
        XCTAssertNil(model.emailReason)
        XCTAssertTrue(model.canSend)
        await model.send()
        XCTAssertEqual(model.state, .failed(.network))
        XCTAssertEqual(model.emailReason, .sendFailed(.network))
        XCTAssertTrue(model.sendOffered, "Try again stays")
    }

    func testASentRequestShowsItsReference() async {
        let model = SendFeedbackModel(route: .inApp(base), sender: sender(happyService(), AttestStandIn(), MemoryStore()))
        model.text = secretText
        await model.send()
        XCTAssertEqual(model.state, .sent(reference: "TK-142", kept: true))
        XCTAssertFalse(model.sendOffered)
    }

    func testTheEmailPreviewShowsWhatTheEmailCarriesAndNoReplyEmail() {
        // Review R1-1: on the email route the preview is the email's, field by field.
        let model = SendFeedbackModel(route: .emailOnly(.notInThisBuild), sender: nil)
        model.text = secretText
        model.email = "someone@example.com"
        let longReport = "TenantKeep On-Call diagnostic report\n== Recent events" + String(repeating: "X[S] graph read ok", count: 400).replacingOccurrences(of: "X", with: "\n")
        model.setReport(longReport)
        XCTAssertEqual(model.previewChannel, .email)
        XCTAssertFalse(model.showsReplyEmail, "an email is answered at the address it comes from")

        let fields = model.previewFields(model.previewChannel, appVersion: "2.1")
        XCTAssertEqual(fields.map(\.title), ["To", "Subject", "Kind", "Text", "Diagnostic Report"])
        let value = Dictionary(uniqueKeysWithValues: fields.map { ($0.title, $0.value) })
        XCTAssertEqual(value["To"], DiagnosticsExport.supportAddress)
        XCTAssertEqual(value["Subject"], FeedbackEmail.subject(kind: .bug, appVersion: "2.1"))
        XCTAssertEqual(value["Diagnostic Report"], DiagnosticsExport.trimmedForEmail(longReport))
        XCTAssertNotEqual(value["Diagnostic Report"], longReport, "the email carries the report trimmed, and so does its preview")
        XCTAssertEqual("Kind: " + value["Kind"]! + "\n\n" + value["Text"]! + "\n\n" + value["Diagnostic Report"]!,
                       FeedbackEmail.body(model.draft), "the preview's fields are the email's body")
        XCTAssertFalse(fields.contains { $0.value.contains("someone@example.com") })
        XCTAssertFalse(SendFeedbackModel.alsoSent(.email).contains("Sent with it"))

        model.attachReport = false
        XCTAssertEqual(model.previewFields(.email, appVersion: "2.1").last?.value, "Not attached")
        XCTAssertEqual(FeedbackEmail.body(model.draft), "Kind: Bug\n\n" + secretText)
    }

    func testAfterAFailedSendPreviewIsTheSendFromTheAppAndTheEmailHasItsOwn() async {
        let service = ServiceStandIn()
        service.answer = { _, _ in throw URLError(.timedOut) }
        let model = SendFeedbackModel(route: .inApp(base), sender: sender(service, AttestStandIn(), MemoryStore(attestedRecord)))
        model.text = secretText
        XCTAssertEqual(model.previewChannel, .app)
        XCTAssertTrue(model.showsReplyEmail)
        await model.send()
        XCTAssertNotNil(model.emailReason)
        XCTAssertEqual(model.previewChannel, .app, "Try again is on offer, so Preview is still the send from the app")
        XCTAssertTrue(model.showsReplyEmail)
        XCTAssertEqual(SendFeedbackModel.previewTitle(.app), "This Is Exactly What Is Sent")
        XCTAssertEqual(SendFeedbackModel.previewTitle(.email), "This Is What the Email Holds")
    }

    func testTheEmailCarriesTheTextAndTheReportTrimmed() throws {
        let body = FeedbackEmail.body(draft(report: "TenantKeep On-Call diagnostic report\nline"))
        XCTAssertTrue(body.hasPrefix("Kind: Bug\n\n" + secretText + "\n\n"), body)
        XCTAssertTrue(body.contains("TenantKeep On-Call diagnostic report"))
        XCTAssertFalse(FeedbackEmail.body(draft(email: "someone@example.com")).contains("someone@example.com"))
        let url = try XCTUnwrap(DiagnosticsExport.mailtoURL(subject: FeedbackEmail.subject(kind: .bug, appVersion: "2.1"), body: body))
        XCTAssertEqual(url.scheme, "mailto")
        XCTAssertTrue(url.absoluteString.hasPrefix("mailto:support@kainor.com?"))
    }

    func testTheAttachedReportCarriesFailedSendsByKindAndNoTenant() async {
        await FeedbackFailureLog.shared.record(.rateLimited, httpStatus: 429)
        let report = await FeedbackReport.build(lastAuthFailure: nil)
        XCTAssertTrue(report.hasPrefix("TenantKeep On-Call diagnostic report"), String(report.prefix(80)))
        XCTAssertTrue(report.contains("\n\nSend Feedback failures\n"), report)
        XCTAssertTrue(report.contains("rateLimited  http=429"), report)
        XCTAssertTrue(report.contains("\nTenant: not included\n"), "the tenant ID is never attached")
    }

    func testTheAttachedReportFitsTheService() {
        let big = String(repeating: "x", count: FeedbackLimits.reportBytes + 10)
        XCTAssertLessThanOrEqual(FeedbackReport.fitted(big).utf8.count, FeedbackLimits.reportBytes)
        XCTAssertEqual(FeedbackReport.fitted("small"), "small")
    }
}

/// The addresses the live routes handed their sender (loop FS1c).
@MainActor
private final class BasesSeen {
    var list: [URL] = []
}
