import XCTest
import AuthKit
import ConditionalAccessKit
import DiagnosticsKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
@testable import TenantKeepOnCall

// C2, MASTER-TODO "After 2.1" items 8 and 18f, decided by Connor on 2026-12-07: one failure,
// one outcome. A real GraphClient over a stand-in for Graph, its records turned into report
// lines as the app's session does (`GraphDiagnostics.event(for:)` into the shared recorder,
// from a task of its own), and a real module screen reading through it. The report's text is
// compared by value: the screen's line is the outcome and carries the HTTP status, the URL
// system's code, Graph's request id or that nothing was sent; the client's line for the call
// is listed under it, saying `call-for=F1`; the failure summary counts it once.

/// Answers every request as told: a status with headers and a body, or the URL system's own
/// failure.
private final class RecordedGraph: URLProtocol {
    enum Answer {
        case status(Int, headers: [String: String], body: String)
        case fail(URLError.Code)
    }
    nonisolated(unsafe) static var answer: Answer = .status(200, headers: [:], body: #"{"value":[]}"#)
    /// An answer for one path instead of `answer`, by the request URL's path.
    nonisolated(unsafe) static var answerForPath: [String: Answer] = [:]
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let path = request.url?.path ?? ""
        switch Self.lock.withLock({ Self.answerForPath[path] ?? Self.answer }) {
        case .fail(let code):
            client?.urlProtocol(self, didFailWithError: URLError(code))
        case .status(let status, let headers, let body):
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(body.utf8))
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    override func stopLoading() {}

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [RecordedGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// A sign-in that hands out a token, or refuses as told.
private struct TokenOrRefusal: AuthManaging {
    var refusal: AuthError?
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        if let refusal { throw refusal }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// One token request for `scope` hears Microsoft's end, the first to ask; every other finds
/// nobody signed in, as the sign-in is left once the end is heard. The Service Health card's
/// two reads ask for the same scope at once, so which of them hears it is the race the
/// card's line must not depend on (C2's second review, R2-1).
private final class OneReadHearsTheEnd: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let scope: String
    init(at scope: String) { self.scope = scope }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let hears = lock.withLock {
            guard !told, scopes.contains(scope) else { return false }
            told = true
            return true
        }
        throw hears ? AuthError.sessionEnded(.home) : AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Set once, read from any task.
private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.withLock { value } }
    func set() { lock.withLock { value = true } }
}

/// The first token request hears Microsoft's end, but only once the other read, which is
/// handed a token, has been refused by Graph, so which read meets which does not depend on
/// a race (L6, R3-3).
private final class HearsTheEndOnceTheOtherIsRefused: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let refused: Flag
    init(refused: Flag) { self.refused = refused }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let hears = lock.withLock {
            guard !told else { return false }
            told = true
            return true
        }
        guard hears else { return "token" }
        // Fails the test with a reason at its deadline, rather than hearing the end anyway
        // with the other read not yet refused (T6's review, R1-1).
        let refused = self.refused
        await waitFor(within: .seconds(5)) { refused.isSet }
        throw AuthError.sessionEnded(.home)
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Tenant Pulse with the Expiring card read through Graph, its extras beside it, and the
/// other three refused as cancelled without a call.
private struct ExpiringThroughGraph: TenantPulseProviding {
    let service: TenantPulseService
    func health() async throws -> ServiceHealthReport { throw TenantPulseError.cancelled }
    func messages() async throws -> [ServiceMessage] { throw TenantPulseError.cancelled }
    func expiringItems() async throws -> [ExpiringItem] { try await service.expiringItems() }
    func secureScore() async throws -> SecureScoreSummary? { throw TenantPulseError.cancelled }
}

/// Tenant Pulse with the Service Health card read through Graph, its two reads side by side,
/// and the other three refused as cancelled without a call.
private struct HealthThroughGraph: TenantPulseProviding {
    let service: TenantPulseService
    func health() async throws -> ServiceHealthReport { try await service.health() }
    func messages() async throws -> [ServiceMessage] { throw TenantPulseError.cancelled }
    func expiringItems() async throws -> [ExpiringItem] { throw TenantPulseError.cancelled }
    func secureScore() async throws -> SecureScoreSummary? { throw TenantPulseError.cancelled }
}

/// Tenant Pulse with one card read through Graph, Message Center, and the other three
/// refused as cancelled without a call, which the load's line passes over: the line is then
/// the outcome of the Message Center card.
private struct MessagesThroughGraph: TenantPulseProviding {
    let service: TenantPulseService
    func health() async throws -> ServiceHealthReport { throw TenantPulseError.cancelled }
    func messages() async throws -> [ServiceMessage] { try await service.messages() }
    func expiringItems() async throws -> [ExpiringItem] { throw TenantPulseError.cancelled }
    func secureScore() async throws -> SecureScoreSummary? { throw TenantPulseError.cancelled }
}

@MainActor
final class GraphCallRecordTests: XCTestCase {

    private static let requestId = "aaaabbbb-cccc-dddd-eeee-ffff00001111"
    private static let policies = "/v1.0" + ConditionalAccessService.policiesPath
    private static let incidents = "/v1.0" + SecurityService.incidentsPath
    private static let signIns = "/v1.0" + SignInTriageService.signInsPath
    private static let directory = "/v1.0" + SignInTriageService.usersPath + "?directory"
    private static let pulse = "/v1.0/admin/serviceAnnouncement"
    private static let messages = "/v1.0" + TenantPulseService.messagesPath + "?worthShowing&select"

    private var sessionEndsSuite: String!

    override func setUp() async throws {
        try await super.setUp()
        sessionEndsSuite = "GraphCallRecordTests." + UUID().uuidString
        await DiagnosticsRecorder.shared.clear()
    }

    override func tearDown() async throws {
        RecordedGraph.lock.withLock { RecordedGraph.answerForPath = [:] }
        UserDefaults().removePersistentDomain(forName: sessionEndsSuite)
        await DiagnosticsRecorder.shared.clear()
        try await super.tearDown()
    }

    /// A client whose records go to the shared recorder exactly as the signed-in session's do.
    private func graph(_ answer: RecordedGraph.Answer, refusal: AuthError? = nil, auth: AuthManaging? = nil) -> GraphClient {
        RecordedGraph.lock.withLock { RecordedGraph.answer = answer }
        let sessionEnds = SessionEndRecord(defaults: UserDefaults(suiteName: sessionEndsSuite)!)
        return GraphClient(auth: auth ?? TokenOrRefusal(refusal: refusal), connection: SessionConnection(RecordedGraph.session()),
                           observer: { record in
                               Task { await DiagnosticsRecorder.shared.record(GraphDiagnostics.event(for: record)) }
                           },
                           sleep: { _ in }, jitter: { _ in 0 }, ledger: SharedSessionLedger(), sessionEnds: sessionEnds)
    }

    /// Waits for the client's line, recorded from its own task, to reach the recorder: until
    /// every screen line names a call whose line is listed under it. Fails at the line that
    /// waited when two seconds pass first.
    private func settle(file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(2), every: .milliseconds(10), file: file, line: line) {
            let events = await DiagnosticsRecorder.shared.recentEvents()
            var settled = true
            for event in events where event.outcomeOfGraphCall != nil {
                if await DiagnosticsRecorder.shared.calls(under: event.id).isEmpty { settled = false }
            }
            return settled && !events.isEmpty
        }
    }

    private func time(_ event: DiagnosticEvent) -> String {
        ISO8601DateFormatter().string(from: event.timestamp)
    }

    /// The report from the failure summary to its end, with the screen's line and the client's.
    private func report() async -> (lines: [String], screen: DiagnosticEvent?, call: DiagnosticEvent?) {
        await settle()
        let text = await DiagnosticsRecorder.shared.buildReport(environment: DiagnosticsExport.environment(tenantId: nil),
                                                                includeTenantId: false)
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let start = lines.firstIndex { $0.hasPrefix("== Failure summary") } ?? lines.count
        let screen = await DiagnosticsRecorder.shared.recentEvents().last
        var call: DiagnosticEvent?
        if let screen { call = await DiagnosticsRecorder.shared.calls(under: screen.id).first }
        return (Array(lines[start...]), screen, call)
    }

    private func readPolicies(_ graph: GraphClient) async -> ConditionalAccessListModel {
        let model = ConditionalAccessListModel(provider: ConditionalAccessService(graph: graph))
        await model.load()
        return model
    }

    /// A 401 with a claims challenge: one failure, the screen's claims challenge with the
    /// status and the request id, the client's line under it. The client's line said not
    /// authorized as a failure of its own.
    func testAClaimsChallengeIsOneFailureCarryingTheStatusAndTheRequestId() async {
        let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1700000000"}}}"#
        let challenge = "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""
        _ = await readPolicies(graph(.status(401, headers: ["WWW-Authenticate": challenge, "request-id": Self.requestId], body: "{}")))
        let (lines, screen, call) = await report()
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  claimsChallenge  http=401  endpoint=" + Self.policies + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  claimsChallenge  http=401  endpoint=" + Self.policies
                + "  ms=" + String(screen.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
            "[>F1] " + time(call) + "  graphRead  call-for=F1  http=401  endpoint=" + Self.policies
                + "  ms=" + String(call.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
        ])
    }

    /// A 200 that would not decode: one failure with the 200 and its request id, and the
    /// client's answer listed under it, not counted as a success.
    func testAnAnswerThatWouldNotDecodeIsOneFailureAndNoSuccess() async {
        _ = await readPolicies(graph(.status(200, headers: ["request-id": Self.requestId], body: #"{"value":"not a list"}"#)))
        let (lines, screen, call) = await report()
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  decodeFailure  http=200  endpoint=" + Self.policies + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  decodeFailure  http=200  endpoint=" + Self.policies
                + "  ms=" + String(screen.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
            "[>F1] " + time(call) + "  graphRead  call-for=F1  http=200  endpoint=" + Self.policies
                + "  ms=" + String(call.durationMs ?? -1),
        ])
    }

    /// A token the sign-in refused before anything was sent: one failure, said as not sent.
    func testATokenRefusedBeforeSendingIsOneFailureSaidAsNotSent() async {
        let model = await readPolicies(graph(.status(200, headers: [:], body: #"{"value":[]}"#), refusal: .consentRequired))
        XCTAssertTrue(model.lastFailureWasConsent)
        let (lines, screen, call) = await report()
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  consentRequired  sent=no  endpoint=" + Self.policies + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  consentRequired  sent=no  endpoint=" + Self.policies
                + "  ms=" + String(screen.durationMs ?? -1),
            "[>F1] " + time(call) + "  graphRead  call-for=F1  sent=no  endpoint=" + Self.policies
                + "  ms=" + String(call.durationMs ?? -1),
        ])
    }

    /// A dropped connection through Conditional Access, Security and a person's sign-ins is
    /// one failure for each call, the screen's line with the URL system's code, where each was
    /// two kinds, the screen's without the code and the client's with it (item 8). Security
    /// also asks for its lean list first, outside the read its line is for: that call failed
    /// too, and keeps its own line, under its own endpoint.
    func testADroppedConnectionIsRecordedOnceByEachScreen() async {
        let dropped = RecordedGraph.Answer.fail(.networkConnectionLost)
        _ = await readPolicies(graph(dropped))

        let security = SecurityListModel(provider: SecurityService(graph: graph(dropped)))
        await security.load()

        let person = SignInTriageModel(provider: SignInTriageService(graph: graph(dropped)))
        person.select(DirectoryUser(id: "u1", displayName: "Tech", userPrincipalName: "tech@example.com"))
        await person.refreshSignIns()

        await settle()
        // The lean list's line names no screen's, so settling does not wait for it.
        await waitFor(within: .seconds(2), every: .milliseconds(10)) {
            await DiagnosticsRecorder.shared.recentEvents().count >= 4
        }
        let text = await DiagnosticsRecorder.shared.buildReport(environment: DiagnosticsExport.environment(tenantId: nil),
                                                                includeTenantId: false)
        let lines = text.split(separator: "\n").map(String.init)
        let summary = lines.filter { $0.hasPrefix("== Failure summary") || $0.hasPrefix("[G") }
            .map { line -> String in
                guard let newest = line.range(of: "  newest=") else { return line }
                return String(line[..<newest.lowerBound])
            }
        XCTAssertEqual(summary.first, "== Failure summary: 4 failures of 4 kinds, most frequent first ==", text)
        // Each group without its marker: the lean list's line is recorded from a task of its
        // own, so where it falls among the others is not fixed.
        let groups = summary.dropFirst().map { line -> String in
            guard let space = line.firstIndex(of: " ") else { return line }
            return String(line[line.index(after: space)...])
        }
        XCTAssertEqual(groups.count, 4, text)
        XCTAssertEqual(Set(groups), [
            "1x  graphRead  transportError  urlError=-1005  endpoint=" + Self.signIns,
            "1x  graphRead  transportError  urlError=-1005  endpoint=" + Self.incidents,
            "1x  graphRead  transportError  urlError=-1005  endpoint=" + Self.incidents + "?summaries",
            "1x  graphRead  transportError  urlError=-1005  endpoint=" + Self.policies,
        ], text)
        XCTAssertEqual(lines.filter { $0.hasPrefix("[>F") }.count, 3, "each client line under its screen's line")
        XCTAssertFalse(lines.contains { $0.hasPrefix("[S") }, text)
    }

    /// The People directory's fill refused with a 403: one failure, the screen's line with the
    /// status and the request id, the client's under it. (A dropped page is asked for again by
    /// the fill itself, after real waits; each of those is a call of its own, with its own line.)
    func testTheDirectoryFillsRefusalIsOneFailure() async {
        let directory = PeopleDirectoryModel(provider: SignInTriageService(graph: graph(
            .status(403, headers: ["request-id": Self.requestId], body: "{}"))))
        await directory.refresh()
        let (lines, screen, call) = await report()
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  notAuthorized  http=403  endpoint=" + Self.directory + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  notAuthorized  http=403  endpoint=" + Self.directory
                + "  ms=" + String(screen.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
            "[>F1] " + time(call) + "  graphRead  call-for=F1  http=403  endpoint=" + call.endpointTemplate!
                + "  ms=" + String(call.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
        ])
    }

    /// The screen's line takes its fields from the call it names and from nothing else; a
    /// read that succeeded names none.
    func testTheScreensLineCarriesTheCallItNames() {
        let call = GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: 503, durationMs: 1,
                                   retries: 1, requestId: Self.requestId, callId: 42)
        let line = GraphDiagnostics.screenEvent(.serviceUnavailable, endpointTemplate: "/v1.0/x", durationMs: 9,
                                                urlErrorCode: -1009, call: call)
        XCTAssertEqual(line.httpStatus, 503)
        XCTAssertEqual(line.graphRequestId, Self.requestId)
        XCTAssertNil(line.urlErrorCode, "the call's code, which it had none of, not the screen's")
        XCTAssertEqual(line.outcomeOfGraphCall, 42)
        XCTAssertNil(line.sentToGraph)

        let alone = GraphDiagnostics.screenEvent(.transportError, endpointTemplate: "/v1.0/x", durationMs: 9,
                                                 urlErrorCode: -1009)
        XCTAssertEqual(alone.urlErrorCode, -1009)
        XCTAssertNil(alone.outcomeOfGraphCall)

        let watch = GraphCallWatch()
        XCTAssertNil(GraphDiagnostics.call(behind: .success, in: watch))
    }

    /// The client's line names its call; a success's request id is left off as before; a
    /// token request that failed on the network is a transport error, not sent.
    func testTheClientsLineNamesItsCall() {
        let answered = GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: 200, durationMs: 1,
                                       retries: 0, requestId: Self.requestId, callId: 7)
        XCTAssertEqual(GraphDiagnostics.event(for: answered).graphCallId, 7)
        XCTAssertNil(GraphDiagnostics.event(for: answered).graphRequestId)

        let tokenDropped = GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: nil, durationMs: 1,
                                           retries: 0, urlErrorCode: -1005, refusal: .signInFailed, callId: 8)
        let event = GraphDiagnostics.event(for: tokenDropped)
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.urlErrorCode, -1005)
        XCTAssertEqual(event.sentToGraph, false)
        XCTAssertTrue(event.reportLine.contains("  graphRead  transportError  urlError=-1005  sent=no  endpoint=/v1.0/x"),
                      event.reportLine)
    }

    // MARK: Tenant Pulse (C2's first review, R1-2)

    private func readPulse(_ graph: GraphClient) async -> TenantPulseModel {
        let model = TenantPulseModel(provider: MessagesThroughGraph(service: TenantPulseService(graph: graph)))
        await model.load()
        return model
    }

    /// A claims challenge on the card the load's line is for: one failure, the line's claims
    /// challenge with the status and the request id, the client's line under it. It was the
    /// screen's claims challenge with neither, and the client's not authorized beside it.
    func testTenantPulsesClaimsChallengeIsOneFailureCarryingTheStatusAndTheRequestId() async {
        let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1700000000"}}}"#
        let challenge = "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""
        _ = await readPulse(graph(.status(401, headers: ["WWW-Authenticate": challenge, "request-id": Self.requestId], body: "{}")))
        let (lines, screen, call) = await report()
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  claimsChallenge  http=401  endpoint=" + Self.pulse + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  claimsChallenge  http=401  endpoint=" + Self.pulse
                + "  ms=" + String(screen.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
            "[>F1] " + time(call) + "  graphRead  call-for=F1  http=401  endpoint=" + Self.messages
                + "  ms=" + String(call.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
        ])
    }

    /// A card's 200 that would not decode: one failure with the 200 and its request id, and
    /// the client's answer under it, not counted as a success.
    func testTenantPulsesAnswerThatWouldNotDecodeIsOneFailureAndNoSuccess() async {
        _ = await readPulse(graph(.status(200, headers: ["request-id": Self.requestId], body: #"{"value":"not a list"}"#)))
        let (lines, screen, call) = await report()
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  decodeFailure  http=200  endpoint=" + Self.pulse + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  decodeFailure  http=200  endpoint=" + Self.pulse
                + "  ms=" + String(screen.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
            "[>F1] " + time(call) + "  graphRead  call-for=F1  http=200  endpoint=" + Self.messages
                + "  ms=" + String(call.durationMs ?? -1),
        ])
    }

    /// A card's token refused before anything was sent: one failure, said as not sent.
    func testTenantPulsesTokenRefusedBeforeSendingIsOneFailureSaidAsNotSent() async {
        let model = await readPulse(graph(.status(200, headers: [:], body: #"{"value":[]}"#), refusal: .consentRequired))
        XCTAssertTrue(model.needsConsent)
        let (lines, screen, call) = await report()
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  consentRequired  sent=no  endpoint=" + Self.pulse + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  consentRequired  sent=no  endpoint=" + Self.pulse
                + "  ms=" + String(screen.durationMs ?? -1),
            "[>F1] " + time(call) + "  graphRead  call-for=F1  sent=no  endpoint=" + Self.messages
                + "  ms=" + String(call.durationMs ?? -1),
        ])
    }

    /// The whole screen over a dropped connection, every card through Graph: the load's line
    /// is the Service Health card's outcome with the URL system's code, and names one of that
    /// card's calls, whose line is listed under it. Each other call that dropped keeps its own
    /// line: it is a failure of its own (one failure, one outcome, per call).
    func testTenantPulsesDroppedLoadNamesACallOfTheCardItIsFor() async {
        let model = TenantPulseModel(provider: TenantPulseService(graph: graph(.fail(.networkConnectionLost))))
        await model.load()
        await settle()
        // The screen's line is the one that names a call; the client's lines arrive from
        // tasks of their own, so it need not be the last recorded.
        let screen = await DiagnosticsRecorder.shared.recentEvents().first { $0.outcomeOfGraphCall != nil }
        guard let screen else { return XCTFail("no line names a call") }
        let call = await DiagnosticsRecorder.shared.calls(under: screen.id).first
        guard let call else { return XCTFail("no call under the screen's line") }
        XCTAssertEqual(screen.outcome, .transportError)
        XCTAssertEqual(screen.urlErrorCode, -1005)
        XCTAssertEqual(screen.endpointTemplate, Self.pulse)
        XCTAssertEqual(screen.outcomeOfGraphCall, call.graphCallId)
        XCTAssertEqual(call.urlErrorCode, -1005)
        let health = ["/v1.0" + TenantPulseService.healthOverviewsPath, "/v1.0" + TenantPulseService.issuesPath + "?unresolved&select"]
        XCTAssertTrue(health.contains(call.endpointTemplate ?? ""), call.endpointTemplate ?? "none")
    }

    // MARK: Tenant Pulse's Service Health card, two reads side by side (C2's second review, R2-1)

    private static let overviews = "/v1.0" + TenantPulseService.healthOverviewsPath
    private static let issues = "/v1.0" + TenantPulseService.issuesPath + "?unresolved&select"

    private func readHealth(_ graph: GraphClient) async {
        let model = TenantPulseModel(provider: HealthThroughGraph(service: TenantPulseService(graph: graph)))
        await model.load()
    }

    /// The report once `count` lines stand in the rings, every client line having arrived
    /// from its own task, with the load's line (the one that names a call) and that call's.
    private func healthReport(count: Int, file: StaticString = #filePath, line: UInt = #line) async -> (lines: [String], events: [DiagnosticEvent],
                                                    screen: DiagnosticEvent?, call: DiagnosticEvent?) {
        await waitFor(within: .seconds(2), every: .milliseconds(10), file: file, line: line) {
            await DiagnosticsRecorder.shared.recentEvents().count >= count
        }
        let (lines, _, _) = await report()
        let events = await DiagnosticsRecorder.shared.recentEvents()
        let screen = events.first { $0.outcomeOfGraphCall != nil }
        var call: DiagnosticEvent?
        if let screen { call = await DiagnosticsRecorder.shared.calls(under: screen.id).first }
        return (lines, events, screen, call)
    }

    /// The overviews answer will not decode while the issues read beside it answers: one
    /// failure with the undecodable answer's status and request id, that answer's line under
    /// it and not counted as a success, and the issues answer a success of its own. The
    /// load's line had no status and no request id, and the undecodable answer was counted as
    /// a success, because two calls had ended on a 200.
    func testTheHealthCardsAnswerThatWouldNotDecodeIsTheOneNamed() async {
        RecordedGraph.lock.withLock {
            RecordedGraph.answerForPath = [
                "/v1.0" + TenantPulseService.healthOverviewsPath:
                    .status(200, headers: ["request-id": Self.requestId], body: #"{"value":"not a list"}"#),
            ]
        }
        let issuesRequestId = "99998888-7777-6666-5555-444433332222"
        await readHealth(graph(.status(200, headers: ["request-id": issuesRequestId], body: #"{"value":[]}"#)))
        let (lines, events, screen, call) = await healthReport(count: 2)
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        let success = events.first { $0.outcome == .success }
        guard let success else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  decodeFailure  http=200  endpoint=" + Self.pulse + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 1 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  decodeFailure  http=200  endpoint=" + Self.pulse
                + "  ms=" + String(screen.durationMs ?? -1) + "  graph-request-id=" + Self.requestId,
            "[>F1] " + time(call) + "  graphRead  call-for=F1  http=200  endpoint=" + Self.overviews
                + "  ms=" + String(call.durationMs ?? -1),
            "== Successes, newest first ==",
            "[S1] " + time(success) + "  graphRead  success  http=200  endpoint=" + Self.issues
                + "  ms=" + String(success.durationMs ?? -1),
        ])
    }

    /// The session ended, heard by one of the card's two reads, whichever asked first; the
    /// other found nobody signed in. One failure: the load's line is the end, said as not
    /// sent, and both reads are listed under it, the line carrying the one that heard the
    /// end. The other read's line said consent required, a failure of its own, while the
    /// screen said the sign-in ended (C2's third review, R3-1; L6).
    func testTheHealthCardsEndedSessionIsOneFailureNamingBothReads() async {
        for _ in 0..<3 {
            await DiagnosticsRecorder.shared.clear()
            await readHealth(graph(.status(200, headers: [:], body: #"{"value":[]}"#),
                                   auth: OneReadHearsTheEnd(at: TenantPulseScopes.health)))
            var screen: DiagnosticEvent?
            var under: [DiagnosticEvent] = []
            await waitFor(within: .seconds(2), every: .milliseconds(10)) {
                screen = await DiagnosticsRecorder.shared.recentEvents().first { $0.outcomeOfGraphCall != nil }
                if let screen { under = await DiagnosticsRecorder.shared.calls(under: screen.id) }
                return under.count == 2
            }
            let (lines, _, _) = await report()
            guard let screen else { return XCTFail(lines.joined(separator: "\n")) }
            XCTAssertEqual(under.count, 2, lines.joined(separator: "\n"))
            XCTAssertEqual(Set(under.map(\.endpointTemplate)), [Self.overviews, Self.issues])
            XCTAssertEqual(under.filter { $0.outcome == .notAuthorized }.count, 1, "the read that heard the end")
            XCTAssertEqual(under.filter { $0.outcome == .consentRequired }.count, 1, "the read beside it")
            XCTAssertEqual(screen.outcomeOfGraphCall, under.first { $0.outcome == .notAuthorized }?.graphCallId,
                           "the line carries the read that heard the end")
            XCTAssertEqual(lines, [
                "== Failure summary: 1 failure of 1 kind, most frequent first ==",
                "[G1] 1x  graphRead  notAuthorized  sent=no  endpoint=" + Self.pulse + "  newest=" + time(screen),
                "",
                "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
                "== Failures, newest first ==",
                "[F1] " + time(screen) + "  graphRead  notAuthorized  sent=no  endpoint=" + Self.pulse
                    + "  ms=" + String(screen.durationMs ?? -1),
            ] + under.map {
                "[>F1] " + time($0) + "  graphRead  call-for=F1  sent=no  endpoint=" + ($0.endpointTemplate ?? "")
                    + "  ms=" + String($0.durationMs ?? -1)
            })
        }
    }

    /// One read heard the end and the other was answered with a 403. The load's line is the
    /// end, with the read that heard it under it; the 403 is a failure of its own, with its
    /// status and request id. Both record as not authorized, and the line named no call
    /// (C2's third review, R3-3; L6).
    func testTheHealthCardsEndBesideA403NamesTheReadThatHeardIt() async {
        let forbiddenId = "12121212-3434-5656-7878-909090909090"
        RecordedGraph.lock.withLock { RecordedGraph.answer = .status(403, headers: ["request-id": forbiddenId], body: "{}") }
        let refused = Flag()
        let sessionEnds = SessionEndRecord(defaults: UserDefaults(suiteName: sessionEndsSuite)!)
        let client = GraphClient(auth: HearsTheEndOnceTheOtherIsRefused(refused: refused),
                                 connection: SessionConnection(RecordedGraph.session()),
                                 observer: { record in
                                     if record.httpStatus == 403 { refused.set() }
                                     Task { await DiagnosticsRecorder.shared.record(GraphDiagnostics.event(for: record)) }
                                 },
                                 sleep: { _ in }, jitter: { _ in 0 }, ledger: SharedSessionLedger(), sessionEnds: sessionEnds)
        await readHealth(client)
        let (lines, events, screen, call) = await healthReport(count: 2)
        guard let screen, let call else { return XCTFail(lines.joined(separator: "\n")) }
        let forbidden = events.first { $0.graphCallId != nil }
        guard let forbidden else { return XCTFail(lines.joined(separator: "\n")) }
        XCTAssertEqual(Set([call.endpointTemplate, forbidden.endpointTemplate]), [Self.overviews, Self.issues])
        let screenFirst = events.reversed().first?.id == screen.id
        let screenSummary = "graphRead  notAuthorized  sent=no  endpoint=" + Self.pulse + "  newest=" + time(screen)
        let forbiddenSummary = "graphRead  notAuthorized  http=403  endpoint=" + (forbidden.endpointTemplate ?? "")
            + "  newest=" + time(forbidden)
        func screenLines(_ marker: String) -> [String] {
            ["[" + marker + "] " + time(screen) + "  graphRead  notAuthorized  sent=no  endpoint=" + Self.pulse
                + "  ms=" + String(screen.durationMs ?? -1),
             "[>" + marker + "] " + time(call) + "  graphRead  call-for=" + marker + "  sent=no  endpoint="
                + (call.endpointTemplate ?? "") + "  ms=" + String(call.durationMs ?? -1)]
        }
        let forbiddenLine: (String) -> String = {
            "[" + $0 + "] " + self.time(forbidden) + "  graphRead  notAuthorized  http=403  endpoint="
                + (forbidden.endpointTemplate ?? "") + "  ms=" + String(forbidden.durationMs ?? -1)
                + "  graph-request-id=" + forbiddenId
        }
        XCTAssertEqual(lines, [
            "== Failure summary: 2 failures of 2 kinds, most frequent first ==",
            "[G1] 1x  " + (screenFirst ? screenSummary : forbiddenSummary),
            "[G2] 1x  " + (screenFirst ? forbiddenSummary : screenSummary),
            "",
            "== Recent events: 2 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
        ] + (screenFirst ? screenLines("F1") + [forbiddenLine("F2")] : [forbiddenLine("F1")] + screenLines("F2")))
    }

    /// The Expiring card's registrations refused with a 403, its extras refused the same way
    /// with a request id of their own: the load's line carries the registrations' request id
    /// and lists that call alone under it. An extra's call could be the one named, its
    /// request id on the line (C2's second review, R2-2; L6).
    func testTheExpiringCardsLineCarriesTheRegistrationsAndNoExtra() async {
        let registrationsId = "34343434-5656-7878-9090-121212121212"
        RecordedGraph.lock.withLock {
            RecordedGraph.answerForPath = [
                "/v1.0" + TenantPulseService.applicationsPath: .status(403, headers: ["request-id": registrationsId], body: "{}"),
            ]
        }
        let graph = graph(.status(403, headers: ["request-id": Self.requestId], body: "{}"))
        let model = TenantPulseModel(provider: ExpiringThroughGraph(service: TenantPulseService(graph: graph)))
        await model.load()
        await settle()
        let screen = await DiagnosticsRecorder.shared.recentEvents().first { $0.outcomeOfGraphCall != nil }
        guard let screen else { return XCTFail("no line names a call") }
        let under = await DiagnosticsRecorder.shared.calls(under: screen.id)
        XCTAssertEqual(screen.reportLine, time(screen) + "  graphRead  notAuthorized  http=403  endpoint=" + Self.pulse
                       + "  ms=" + String(screen.durationMs ?? -1) + "  graph-request-id=" + registrationsId)
        XCTAssertEqual(under.count, 1)
        XCTAssertEqual(under.map { $0.callLine(outcomeOn: "F1") }, under.map {
            time($0) + "  graphRead  call-for=F1  http=403  endpoint=/v1.0" + TenantPulseService.applicationsPath
                + "  ms=" + String($0.durationMs ?? -1) + "  graph-request-id=" + registrationsId
        })
    }

    /// A prompt the person cancelled sent nothing to Graph, and its line says so, as every
    /// other refusal at the sign-in does. It said only that it was cancelled, as a send cut
    /// off does (C2's first review, R1-4; L6).
    func testACancelledPromptsLineSaysItWasNotSent() async {
        let graph = graph(.status(200, headers: [:], body: #"{"value":[]}"#), refusal: .userCancelled)
        _ = try? await graph.send(GraphRequest(path: ConditionalAccessService.policiesPath, scopes: ["Policy.Read.All"]))
        var events: [DiagnosticEvent] = []
        await waitFor(within: .seconds(2), every: .milliseconds(10)) {
            events = await DiagnosticsRecorder.shared.recentEvents()
            return !events.isEmpty
        }
        guard let line = events.first else { return XCTFail("no line") }
        let (lines, _, _) = await report()
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  userCancelled  sent=no  endpoint=" + Self.policies + "  newest=" + time(line),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(line) + "  graphRead  userCancelled  sent=no  endpoint=" + Self.policies
                + "  ms=" + String(line.durationMs ?? -1),
        ])
    }

    /// A call refused by its ended connection after its token was handed out sent nothing
    /// either, and its line says so. It said only that it was cancelled (L6's review, R1-4;
    /// L7). The package's `GraphCallRecordTests` run each way a call ends before its send.
    func testACallRefusedBeforeItsSendSaysItWasNotSent() async {
        let connection = SessionConnection(RecordedGraph.session())
        let sessionEnds = SessionEndRecord(defaults: UserDefaults(suiteName: sessionEndsSuite)!)
        let graph = GraphClient(auth: TokenOrRefusal(refusal: nil), connection: connection,
                                observer: { record in
                                    Task { await DiagnosticsRecorder.shared.record(GraphDiagnostics.event(for: record)) }
                                },
                                sleep: { _ in }, jitter: { _ in 0 }, ledger: SharedSessionLedger(), sessionEnds: sessionEnds)
        connection.end()
        _ = try? await graph.send(GraphRequest(path: ConditionalAccessService.policiesPath, scopes: ["Policy.Read.All"]))
        var events: [DiagnosticEvent] = []
        await waitFor(within: .seconds(2), every: .milliseconds(10)) {
            events = await DiagnosticsRecorder.shared.recentEvents()
            return !events.isEmpty
        }
        guard let line = events.first else { return XCTFail("no line") }
        XCTAssertEqual(line.reportLine, time(line) + "  graphRead  userCancelled  sent=no  endpoint=" + Self.policies
                       + "  ms=" + String(line.durationMs ?? -1))
    }
}
