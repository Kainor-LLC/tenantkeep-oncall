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
    }
    nonisolated(unsafe) static var answer: Answer = .status(200)
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        switch Self.lock.withLock({ Self.answer }) {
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

    /// What one read through the Conditional Access screen left: the client's record as the
    /// report has it, and the screen's own event.
    /// `auth` stands in for the sign-in; `duringWait` runs in each wait the client takes (a
    /// 429's), with the connection and the ledger, to end either there.
    private func read(_ answer: OneOutcomeGraph.Answer, endedFirst: Bool = false,
                      auth: any AuthManaging = AnyToken(),
                      duringWait: (@Sendable (SessionConnection, SharedSessionLedger) -> Void)? = nil)
        async -> (client: DiagnosticEvent?, screen: [DiagnosticEvent]) {
        OneOutcomeGraph.lock.withLock { OneOutcomeGraph.answer = answer }
        let records = Records()
        let connection = SessionConnection(OneOutcomeGraph.session())
        let ledger = SharedSessionLedger()
        let graph = GraphClient(auth: auth, connection: connection, observer: { records.add($0) },
                                sleep: { _ in duringWait?(connection, ledger) }, jitter: { _ in 0 }, ledger: ledger)
        if endedFirst { connection.end() }
        let model = ConditionalAccessListModel(provider: ConditionalAccessService(graph: graph))
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        await model.load()
        let screen = await DiagnosticsRecorder.shared.recentEvents()
            .filter { !before.contains($0.id) && $0.endpointTemplate == Self.endpoint }
        return (records.all.last.map(GraphDiagnostics.event(for:)), screen)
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

    /// Microsoft's end heard in the ledger while a read waits out a 429, its connection still
    /// standing: consent required in both lines, as the error thrown says, where the client's
    /// line said throttled (review R1-1).
    func testAReadRefusedByTheLedgerInA429sWaitIsTheSameOutcomeInBothLines() async {
        let (client, screen) = await read(.status(429)) { _, ledger in ledger.endSession() }
        XCTAssertEqual(client?.outcome, .consentRequired)
        XCTAssertEqual(client?.httpStatus, 429)
        XCTAssertEqual(screen.map(\.outcome), [.consentRequired])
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
            (.tokensSessionEnded, .consentRequired),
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
