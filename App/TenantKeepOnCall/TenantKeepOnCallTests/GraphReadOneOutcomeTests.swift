import XCTest
import AuthKit
import ConditionalAccessKit
import DiagnosticsKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
@testable import TenantKeepOnCall

// Loop task 42. Build 18's report had Graph reads refused at a session's end recorded as
// `graphRead transportError` with no status and no URL code, and a module's own line for a
// failed read could say transportError where the shared client's line beside it said
// badRequest. These run a real GraphClient over a stand-in for Microsoft Graph, read through the
// Conditional Access screen, and compare what the client's call record becomes in the report
// (`GraphDiagnostics.event(for:)`) with what the screen recorded for the same read.

/// Answers each request as told: a status, or the URL system's own failure.
private final class OneOutcomeGraph: URLProtocol {
    enum Answer {
        case status(Int)
        case fail(URLError.Code)
        /// 200 with an empty list for a request without `$expand`, the URL failure for one
        /// with it: Security's lean list answers and its full list is cut off.
        case failExpanded(URLError.Code)
    }
    nonisolated(unsafe) static var answer: Answer = .status(200)
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var answer = Self.lock.withLock({ Self.answer })
        if case .failExpanded(let code) = answer {
            let expanded = request.url?.query?.removingPercentEncoding?.contains("$expand") == true
            answer = expanded ? .fail(code) : .status(200)
        }
        switch answer {
        case .failExpanded:
            preconditionFailure("resolved above")
        case .fail(let code):
            client?.urlProtocol(self, didFailWithError: URLError(code))
        case .status(let status):
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(#"{"value":[]}"#.utf8))
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    override func stopLoading() {}

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [OneOutcomeGraph.self]
        return URLSession(configuration: cfg)
    }
}

private struct AnyToken: AuthManaging {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// A sign-in that refuses every token as told.
private struct RefusingToken: AuthManaging {
    let refusal: AuthError
    let account = AnyToken().account
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw refusal }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

private final class Records: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [GraphCallRecord] = []
    var all: [GraphCallRecord] { lock.withLock { list } }
    func add(_ record: GraphCallRecord) { lock.withLock { list.append(record) } }
}

@MainActor
final class GraphReadOneOutcomeTests: XCTestCase {

    private static let endpoint = "/v1.0" + ConditionalAccessService.policiesPath

    /// Where Microsoft's end of a session is kept, this test's own, so nothing another test
    /// kept in the app's record is read (loop task 42b).
    private var sessionEnds: SessionEndRecord!
    private var sessionEndsSuite: String!

    override func setUp() {
        super.setUp()
        freshRecord()
    }

    override func tearDown() {
        UserDefaults().removePersistentDomain(forName: sessionEndsSuite)
        super.tearDown()
    }

    /// A record of the end that has kept nothing, for each case of a test that runs several.
    private func freshRecord() {
        if let sessionEndsSuite { UserDefaults().removePersistentDomain(forName: sessionEndsSuite) }
        sessionEndsSuite = "GraphReadOneOutcomeTests." + UUID().uuidString
        sessionEnds = SessionEndRecord(defaults: UserDefaults(suiteName: sessionEndsSuite)!)
    }

    /// A client over the stand-in for Graph, its connection, and its records.
    /// `auth` stands in for the sign-in; `duringWait` runs in each wait the client takes (a
    /// 429's), with the connection, the ledger and the record of the end, to end any there.
    private func client(_ answer: OneOutcomeGraph.Answer, endedFirst: Bool,
                        auth: any AuthManaging,
                        duringWait: (@Sendable (SessionConnection, SharedSessionLedger, SessionEndRecord) -> Void)?)
        -> (graph: GraphClient, records: Records) {
        OneOutcomeGraph.lock.withLock { OneOutcomeGraph.answer = answer }
        let records = Records()
        let connection = SessionConnection(OneOutcomeGraph.session())
        let ledger = SharedSessionLedger()
        let sessionEnds = self.sessionEnds!
        let graph = GraphClient(auth: auth, connection: connection, observer: { records.add($0) },
                                sleep: { _ in duringWait?(connection, ledger, sessionEnds) }, jitter: { _ in 0 },
                                ledger: ledger, sessionEnds: sessionEnds)
        if endedFirst { connection.end() }
        return (graph, records)
    }

    /// What one read through the Conditional Access screen left: the client's record as the
    /// report has it, the screen's own event, and the screen's model.
    private func readPolicies(_ answer: OneOutcomeGraph.Answer, endedFirst: Bool = false,
                              auth: any AuthManaging = AnyToken(),
                              duringWait: (@Sendable (SessionConnection, SharedSessionLedger, SessionEndRecord) -> Void)? = nil)
        async -> (client: DiagnosticEvent?, screen: [DiagnosticEvent], model: ConditionalAccessListModel) {
        let (graph, records) = client(answer, endedFirst: endedFirst, auth: auth, duringWait: duringWait)
        let model = ConditionalAccessListModel(provider: ConditionalAccessService(graph: graph))
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        await model.load()
        let screen = await DiagnosticsRecorder.shared.recentEvents()
            .filter { !before.contains($0.id) && $0.endpointTemplate == Self.endpoint }
        return (records.all.last.map(GraphDiagnostics.event(for:)), screen, model)
    }

    private func read(_ answer: OneOutcomeGraph.Answer, endedFirst: Bool = false,
                      auth: any AuthManaging = AnyToken(),
                      duringWait: (@Sendable (SessionConnection, SharedSessionLedger) -> Void)? = nil)
        async -> (client: DiagnosticEvent?, screen: [DiagnosticEvent]) {
        let read = await readPolicies(answer, endedFirst: endedFirst, auth: auth,
                                      duringWait: duringWait.map { wait in { connection, ledger, _ in wait(connection, ledger) } })
        return (read.client, read.screen)
    }

    /// The same through the Security screen's incident list.
    private func readIncidents(_ answer: OneOutcomeGraph.Answer, auth: any AuthManaging = AnyToken(),
                               duringWait: (@Sendable (SessionConnection, SharedSessionLedger, SessionEndRecord) -> Void)? = nil)
        async -> (client: DiagnosticEvent?, screen: [DiagnosticEvent], model: SecurityListModel) {
        let (graph, records) = client(answer, endedFirst: false, auth: auth, duringWait: duringWait)
        let model = SecurityListModel(provider: SecurityService(graph: graph))
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        await model.load()
        let screen = await DiagnosticsRecorder.shared.recentEvents()
            .filter { !before.contains($0.id) && $0.endpointTemplate == "/v1.0" + SecurityService.incidentsPath }
        return (records.all.last.map(GraphDiagnostics.event(for:)), screen, model)
    }

    /// Microsoft ends the session the read's token belongs to while it waits, heard by some
    /// other request: the answer kept for that session, then the session ended in the
    /// ledger. The read's connection still stands.
    private static func microsoftEnds(_ standing: SessionStanding)
        -> @Sendable (SessionConnection, SharedSessionLedger, SessionEndRecord) -> Void {
        { _, ledger, sessionEnds in
            sessionEnds.keep(standing, endingSession: ledger.ended)
            ledger.endSession()
        }
    }

    /// A read cut off while it was out: a cancellation in both lines, the client's with -999.
    func testACutOffReadIsACancellationInBothLines() async {
        let (client, screen) = await read(.fail(.cancelled))
        XCTAssertEqual(client?.outcome, .userCancelled)
        XCTAssertEqual(client?.urlErrorCode, -999)
        XCTAssertNil(client?.httpStatus)
        XCTAssertTrue(client?.reportLine.contains("  graphRead  userCancelled  urlError=-999  endpoint=" + Self.endpoint) == true,
                      client?.reportLine ?? "no record")
        XCTAssertEqual(screen.map(\.outcome), [.userCancelled])
    }

    /// A read refused because the session's connection had ended: a cancellation in both
    /// lines, with no code, where it was a transport error.
    func testAReadRefusedAfterTheEndIsACancellationInBothLines() async {
        let (client, screen) = await read(.status(200), endedFirst: true)
        XCTAssertEqual(client?.outcome, .userCancelled)
        XCTAssertNil(client?.urlErrorCode)
        XCTAssertNil(client?.httpStatus)
        XCTAssertEqual(screen.map(\.outcome), [.userCancelled])
    }

    /// The ledger moved while a read waits out a 429, its connection still standing, with no
    /// answer from Microsoft kept for that session (a sign-out or an erase elsewhere): a
    /// cancellation, as a read whose session's connection had already ended is. Each screen
    /// says exactly what it says for that cancelled read, nothing about a permission and
    /// nothing about Microsoft ending the session, and both lines record userCancelled, where
    /// the screen said the organization hadn't granted a permission and both lines said
    /// consent required (loop task 42c, Connor's "Treat as cancelled"). The window whose
    /// ledger moved then ends its own session, so what the other window did is what shows.
    /// Microsoft's end is the next test (42b).
    func testAReadRefusedByTheLedgerInA429sWaitIsACancellationAsAnyCancelledReadIs() async {
        let signOutElsewhere: @Sendable (SessionConnection, SharedSessionLedger, SessionEndRecord) -> Void = { _, ledger, _ in
            ledger.endSession()
        }
        // Conditional Access.
        let cancelledToday = await readPolicies(.status(200), endedFirst: true)
        freshRecord()
        let policies = await readPolicies(.status(429), duringWait: signOutElsewhere)
        XCTAssertEqual(policies.model.errorMessage, cancelledToday.model.errorMessage, "the cancelled read's words")
        XCTAssertEqual(policies.model.errorMessage, ConditionalAccessListModel.describe(ConditionalAccessError.cancelled),
                       "an empty screen with no answer yet says the cancelled line, with Try again (review R1-2)")
        XCTAssertNotEqual(policies.model.errorMessage,
                          "This organization hasn't granted TenantKeep permission to read Conditional Access policies yet.")
        XCTAssertFalse(policies.model.lastFailureWasConsent, "no permission request")
        XCTAssertNil(policies.model.signInAgain.endHeard, "nothing said of an end Microsoft did not give")
        XCTAssertEqual(policies.client?.outcome, .userCancelled)
        XCTAssertEqual(policies.client?.httpStatus, 429)
        XCTAssertEqual(policies.screen.map(\.outcome), [.userCancelled])

        // Security.
        freshRecord()
        let incidents = await readIncidents(.status(429), duringWait: signOutElsewhere)
        XCTAssertNotEqual(incidents.model.errorMessage,
                          "This organization hasn't granted TenantKeep permission to read security incidents yet.")
        XCTAssertEqual(incidents.model.errorMessage, SecurityListModel.describe(SecurityError.cancelled),
                       "the cancelled read's words: an empty screen with no answer yet (review R1-2)")
        XCTAssertFalse(incidents.model.lastFailureWasConsent)
        XCTAssertNil(incidents.model.signInAgain.endHeard)
        XCTAssertEqual(incidents.client?.outcome, .userCancelled)
        XCTAssertEqual(incidents.screen.map(\.outcome), [.userCancelled])
    }

    /// Item 18e: a read cancelled under the screen while its load was still the screen's says
    /// nothing, as the device list does, where Conditional Access and Security said
    /// "Cancelled.": the screen keeps what it said before, offers neither Sign in nor a
    /// permission request, and the screen's line still records it as cancelled.
    func testACancelledReadKeepsWhatTheScreenSaidBefore() async {
        // Conditional Access: refused first, then cut off.
        freshRecord()
        let (graph, _) = client(.status(403), endedFirst: false, auth: AnyToken(), duringWait: nil)
        let policies = ConditionalAccessListModel(provider: ConditionalAccessService(graph: graph))
        await policies.load()
        let refused = ConditionalAccessListModel.describe(ConditionalAccessError.notAuthorized)
        XCTAssertEqual(policies.errorMessage, refused)
        OneOutcomeGraph.lock.withLock { OneOutcomeGraph.answer = .fail(.cancelled) }
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        await policies.load()
        let screen = await DiagnosticsRecorder.shared.recentEvents()
            .filter { !before.contains($0.id) && $0.endpointTemplate == Self.endpoint }
        XCTAssertEqual(policies.errorMessage, refused, "what it said before, not Cancelled.")
        XCTAssertNotEqual(policies.errorMessage, ConditionalAccessListModel.describe(ConditionalAccessError.cancelled))
        XCTAssertFalse(policies.lastFailureWasConsent)
        XCTAssertNil(policies.signInAgain.endHeard)
        XCTAssertEqual(screen.map(\.outcome), [.userCancelled])

        // Conditional Access answered with no policies, then cut off: the empty list stays,
        // with no line.
        let (answered, _) = client(.status(200), endedFirst: false, auth: AnyToken(), duringWait: nil)
        let empty = ConditionalAccessListModel(provider: ConditionalAccessService(graph: answered))
        await empty.load()
        OneOutcomeGraph.lock.withLock { OneOutcomeGraph.answer = .fail(.cancelled) }
        await empty.load()
        XCTAssertNil(empty.errorMessage, "the empty list's answer stays")
        XCTAssertFalse(empty.showsLoading)

        // Conditional Access with nothing said yet (review R1-2): never left loading with no
        // read in flight, and never an empty list's words. It says the cancelled line, which
        // the error state shows with Try again.
        let (fresh, _) = client(.fail(.cancelled), endedFirst: false, auth: AnyToken(), duringWait: nil)
        let unanswered = ConditionalAccessListModel(provider: ConditionalAccessService(graph: fresh))
        await unanswered.load()
        XCTAssertFalse(unanswered.isLoading)
        XCTAssertFalse(unanswered.showsLoading, "nothing in flight, so not loading")
        XCTAssertEqual(unanswered.errorMessage, ConditionalAccessListModel.describe(ConditionalAccessError.cancelled))
        XCTAssertTrue(unanswered.policies.isEmpty)

        // Security: refused first, then cut off.
        let (securityGraph, _) = client(.status(403), endedFirst: false, auth: AnyToken(), duringWait: nil)
        let incidents = SecurityListModel(provider: SecurityService(graph: securityGraph))
        await incidents.load()
        let securityRefused = SecurityListModel.describe(SecurityError.notAuthorized)
        XCTAssertEqual(incidents.errorMessage, securityRefused)
        OneOutcomeGraph.lock.withLock { OneOutcomeGraph.answer = .fail(.cancelled) }
        let securityBefore = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        await incidents.load()
        let securityScreen = await DiagnosticsRecorder.shared.recentEvents()
            .filter { !securityBefore.contains($0.id) && $0.endpointTemplate == "/v1.0" + SecurityService.incidentsPath }
        XCTAssertEqual(incidents.errorMessage, securityRefused, "what it said before, not Cancelled.")
        XCTAssertFalse(incidents.lastFailureWasConsent)
        XCTAssertNil(incidents.signInAgain.endHeard)
        XCTAssertTrue(incidents.needsLoad, "read again at the next appearance")
        XCTAssertEqual(securityScreen.map(\.outcome), [.userCancelled])

        // Security with nothing said yet (review R1-2): the cancelled line, not left loading.
        let (securityFresh, _) = client(.fail(.cancelled), endedFirst: false, auth: AnyToken(), duringWait: nil)
        let securityUnanswered = SecurityListModel(provider: SecurityService(graph: securityFresh))
        await securityUnanswered.load()
        XCTAssertFalse(securityUnanswered.isLoading)
        XCTAssertFalse(securityUnanswered.showsLoading, "nothing in flight, so not loading")
        XCTAssertEqual(securityUnanswered.errorMessage, SecurityListModel.describe(SecurityError.cancelled))
        XCTAssertTrue(securityUnanswered.needsLoad)

        // Security with nothing said yet whose lean list answers empty and whose full list is
        // cut off (review R3-1): no rows were painted, so nothing on screen is an answer to
        // keep. The cancelled line, not left loading.
        let (securityLeanEmpty, _) = client(.failExpanded(.cancelled), endedFirst: false, auth: AnyToken(), duringWait: nil)
        let leanEmpty = SecurityListModel(provider: SecurityService(graph: securityLeanEmpty))
        await leanEmpty.load()
        XCTAssertFalse(leanEmpty.isLoading)
        XCTAssertTrue(leanEmpty.incidents.isEmpty)
        XCTAssertFalse(leanEmpty.hasLoaded)
        XCTAssertFalse(leanEmpty.showsLoading, "nothing in flight, so not loading")
        XCTAssertEqual(leanEmpty.errorMessage, SecurityListModel.describe(SecurityError.cancelled))
        XCTAssertTrue(leanEmpty.needsLoad)

        // Security answered under one filter, then cut off reading the same filter: the
        // empty answer is still true of it, so it stays with no line.
        let savedOpenOnly = UserDefaults.standard.object(forKey: SecurityListModel.openOnlyKey)
        let savedSeverity = UserDefaults.standard.object(forKey: SecurityListModel.severityKey)
        defer {
            UserDefaults.standard.set(savedOpenOnly, forKey: SecurityListModel.openOnlyKey)
            UserDefaults.standard.set(savedSeverity, forKey: SecurityListModel.severityKey)
        }
        let (securityAnswered, _) = client(.status(200), endedFirst: false, auth: AnyToken(), duringWait: nil)
        let filtered = SecurityListModel(provider: SecurityService(graph: securityAnswered))
        filtered.openOnly = true
        filtered.severity = .all
        await filtered.load()
        XCTAssertTrue(filtered.hasLoaded)
        XCTAssertNil(filtered.errorMessage)
        OneOutcomeGraph.lock.withLock { OneOutcomeGraph.answer = .fail(.cancelled) }
        await filtered.load()
        XCTAssertNil(filtered.errorMessage, "the same filter's answer stays")

        // Then "Open only" turned off, and the read the change starts cut off (review R2-1):
        // the open-only answer is not the answer for every incident, so the screen says the
        // cancelled line with Try again instead of showing it as the new filter's.
        // Waited for by what the read leaves (review R3-2): only a load that ends sets the
        // line, and the screen said none before the change.
        XCTAssertNil(filtered.errorMessage)
        filtered.openOnly = false
        let deadline = ContinuousClock.now + .seconds(5)
        while filtered.isLoading || filtered.errorMessage == nil, ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertFalse(filtered.isLoading)
        XCTAssertFalse(filtered.isFiltered)
        XCTAssertEqual(filtered.errorMessage, SecurityListModel.describe(SecurityError.cancelled))
        XCTAssertFalse(filtered.showsLoading)
    }

    /// Microsoft's end heard in the ledger while a Conditional Access read waits out a 429,
    /// its connection still standing: the screen says the sign-in ended, with Sign in, as for
    /// an end the read's own token request met, and both lines record not authorized, where
    /// the screen said the organization hadn't granted a permission and both lines said
    /// consent required (loop task 42b).
    func testConditionalAccessSaysTheSignInEndedWhenTheLedgerHeardItInA429sWait() async {
        for (standing, heard) in [(SessionStanding.ended, SessionEndHeard.home), (.endedInCustomer, .customer(nil))] {
            freshRecord()
            let (client, screen, model) = await readPolicies(.status(429), duringWait: Self.microsoftEnds(standing))
            XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: heard), "\(standing)")
            XCTAssertEqual(model.signInAgain.endHeard, heard, "Sign in is offered")
            XCTAssertFalse(model.lastFailureWasConsent, "not a missing permission")
            XCTAssertEqual(ReadProblemOffer.after(model.signInAgain, consentRequired: model.lastFailureWasConsent,
                                                  canRequestPermission: true, canSignInAfterEnd: true), .signInAfterEnd)
            XCTAssertEqual(client?.outcome, .notAuthorized, "\(standing)")
            XCTAssertEqual(client?.httpStatus, 429)
            XCTAssertEqual(screen.map(\.outcome), [.notAuthorized], "\(standing)")
        }
    }

    /// The same through the Security screen: the ended sentence, Sign in, and not authorized
    /// in both lines (loop task 42b).
    func testSecuritySaysTheSignInEndedWhenTheLedgerHeardItInA429sWait() async {
        let (client, screen, model) = await readIncidents(.status(429), duringWait: Self.microsoftEnds(.ended))
        XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence)
        XCTAssertEqual(model.signInAgain.endHeard, .home)
        XCTAssertFalse(model.lastFailureWasConsent)
        XCTAssertEqual(client?.outcome, .notAuthorized)
        XCTAssertEqual(screen.map(\.outcome), [.notAuthorized])
    }

    /// A real consent refusal at the token, with no end anywhere, keeps each screen's consent
    /// line and its permission request (loop task 42b).
    func testARealConsentRefusalStillSaysThePermissionIsMissing() async {
        let policies = await readPolicies(.status(200), auth: RefusingToken(refusal: .consentRequired))
        XCTAssertEqual(policies.model.errorMessage,
                       "This organization hasn't granted TenantKeep permission to read Conditional Access policies yet.")
        XCTAssertTrue(policies.model.lastFailureWasConsent)
        XCTAssertNil(policies.model.signInAgain.endHeard)
        XCTAssertEqual(policies.client?.outcome, .consentRequired)
        XCTAssertEqual(policies.screen.map(\.outcome), [.consentRequired])

        let incidents = await readIncidents(.status(200), auth: RefusingToken(refusal: .consentRequired))
        XCTAssertEqual(incidents.model.errorMessage,
                       "This organization hasn't granted TenantKeep permission to read security incidents yet.")
        XCTAssertTrue(incidents.model.lastFailureWasConsent)
        XCTAssertNil(incidents.model.signInAgain.endHeard)
    }

    /// A sign-out during that wait ends the connection before the ledger: a cancellation in
    /// both lines (review R1-1).
    func testASignOutDuringA429sWaitIsACancellationInBothLines() async {
        let (client, screen) = await read(.status(429)) { connection, ledger in
            connection.end()
            ledger.endSession()
        }
        XCTAssertEqual(client?.outcome, .userCancelled)
        XCTAssertEqual(screen.map(\.outcome), [.userCancelled])
    }

    /// A token the sign-in refuses: the client's line says what the screen's says, where it
    /// was a transport error with no status and no code (review R1-2).
    func testARefusedTokenIsTheSameOutcomeInBothLines() async {
        let cases: [(AuthError, DiagnosticOutcome)] = [
            (.consentRequired, .consentRequired),
            (.noAccount, .consentRequired),
            (.sessionEnded(.home), .notAuthorized),
            (.underlying("library"), .transportError),
        ]
        for (refusal, outcome) in cases {
            let (client, screen) = await read(.status(200), auth: RefusingToken(refusal: refusal))
            XCTAssertEqual(client?.outcome, outcome, "\(refusal)")
            XCTAssertNil(client?.httpStatus)
            XCTAssertEqual(screen.map(\.outcome), [outcome], "\(refusal)")
        }
    }

    /// A dropped connection stays a transport error in both lines, the client's with -1005.
    func testADroppedConnectionStaysATransportErrorInBothLines() async {
        let (client, screen) = await read(.fail(.networkConnectionLost))
        XCTAssertEqual(client?.outcome, .transportError)
        XCTAssertEqual(client?.urlErrorCode, -1005)
        XCTAssertEqual(screen.map(\.outcome), [.transportError])
    }

    /// A 409 is a refused request in both lines, and so is a 404 not found in both, where the
    /// screen said transportError.
    func testARefusalGraphAnsweredIsTheSameOutcomeInBothLines() async {
        for (status, outcome) in [(409, DiagnosticOutcome.badRequest), (404, .notFound), (400, .badRequest)] {
            let (client, screen) = await read(.status(status))
            XCTAssertEqual(client?.outcome, outcome, "\(status)")
            XCTAssertEqual(client?.httpStatus, status)
            XCTAssertEqual(screen.map(\.outcome), [outcome], "\(status)")
        }
    }

    /// Every screen that reads through the shared client takes its `.transport(status:)` by
    /// the client's own mapping, and -1 (nothing arrived) stays a transport error.
    func testEveryModuleScreenMapsATransportStatusAsTheClientDoes() {
        for status in [-1, 0, 400, 404, 405, 408, 409, 412, 422, 500, 502] {
            let expected = status < 100 ? DiagnosticOutcome.transportError : GraphDiagnostics.outcome(for: status)
            XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: status), expected, "\(status)")
            XCTAssertEqual(SecurityListModel.outcome(for: SecurityError.transport(status: status)), expected, "\(status)")
            XCTAssertEqual(ConditionalAccessListModel.outcome(for: ConditionalAccessError.transport(status: status)), expected, "\(status)")
            XCTAssertEqual(SignInTriageModel.outcome(for: SignInTriageError.transport(status: status)), expected, "\(status)")
            XCTAssertEqual(TenantPulseModel.outcome(for: TenantPulseError.transport(status: status)), expected, "\(status)")
        }
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: 409), .badRequest)
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: -1), .transportError)
    }

    /// A record of a call the client ended itself takes its outcome from why, whatever status
    /// an earlier attempt met; one that was not keeps the status's outcome.
    func testTheRecordsRefusalDecidesItsOutcome() {
        let expected: [(GraphCallRefusal, DiagnosticOutcome)] = [
            (.cancelled, .userCancelled),
            (.consentRequired, .consentRequired),
            (.tokensSessionEnded, .notAuthorized),
            (.signInSessionEnded, .notAuthorized),
        ]
        for (refusal, outcome) in expected {
            let ended = GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: 429,
                                        durationMs: 3, retries: 1, refusal: refusal)
            XCTAssertEqual(GraphDiagnostics.event(for: ended).outcome, outcome, "\(refusal)")
        }
        let dropped = GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: nil,
                                      durationMs: 3, retries: 0, urlErrorCode: -1005)
        XCTAssertEqual(GraphDiagnostics.event(for: dropped).outcome, .transportError)
        let writeCutOff = GraphCallRecord(template: "/x", version: .v1_0, method: .post, httpStatus: nil,
                                          durationMs: 3, retries: 0, urlErrorCode: -999)
        XCTAssertEqual(GraphDiagnostics.event(for: writeCutOff).outcome, .transportError,
                       "a write cut off may have arrived: no answer, not cancelled")
    }
}
