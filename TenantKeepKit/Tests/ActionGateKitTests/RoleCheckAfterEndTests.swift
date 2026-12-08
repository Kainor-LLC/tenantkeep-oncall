import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import ActionGateKit

// Loop task C6, item 18c: a role check that met Microsoft's end of the session put the check
// aside for the runner's life, as if the PIM opt-in were missing. Once signed in again, a write
// whose role is eligible but not active went to Graph unchecked instead of offering to
// activate it. Now the end leaves the check in place.

/// The role check meets the end the first time it is asked, then reads normally: nothing
/// active, the Intune Administrator role eligible.
private final class EndThenEligibleGate: RoleGateChecking, @unchecked Sendable {
    static let eligible = EligibleAccess(
        id: "schedule-1",
        kind: .directoryRole(roleDefinitionId: "3A2C62DB-5318-420D-8D74-23AFFEE5D9D5", directoryScopeId: "/"),
        displayName: "Intune Administrator", eligibilityEndsAt: nil)
    private let lock = NSLock()
    private var count = 0
    var calls: Int { lock.withLock { count } }
    func activeRoleTemplateIds() async throws -> Set<String> {
        let n = lock.withLock { count += 1; return count }
        if n == 1 { throw GraphError.sessionEnded(.customer("Contoso")) }
        return []
    }
    func eligibleAccess() async -> [EligibleAccess] { [Self.eligible] }
}

/// The write's token meets the end until `signedInAgain` is set.
private final class EndUntilSignedInAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var ended = true
    private var asked = 0
    var tokenRequests: Int { lock.withLock { asked } }
    func signedInAgain() { lock.withLock { ended = false } }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "a.b", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let isEnded = lock.withLock { asked += 1; return ended }
        if isEnded { throw AuthError.sessionEnded(.customer("Contoso")) }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Counts every request that reaches it and answers 204.
private final class CountingGraph: URLProtocol {
    nonisolated(unsafe) static var count = 0
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.count += 1 }
        let response = HTTPURLResponse(url: request.url!, statusCode: 204, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: Int { lock.withLock { count } }
}

// MARK: - the real gate (review R1-1)

/// The sign-in as `MSALAuthManager` behaves at Microsoft's end: the request that hears it
/// keeps the answer, drops the person (the ledger's session ends, as `dropSession` does) and
/// throws the end; every request after finds nobody signed in, until the person signs in again.
private final class DropsAtTheEndAuth: AuthManaging, @unchecked Sendable {
    enum State { case live, dropped, signedInAgain }
    private let lock = NSLock()
    private let ledger: SharedSessionLedger
    private let record: SessionEndRecord
    private var state = State.live
    private var asked: [[String]] = []
    init(ledger: SharedSessionLedger, record: SessionEndRecord) {
        self.ledger = ledger
        self.record = record
        _ = ledger.began(for: "p", holder: UUID())
    }
    var requests: [[String]] { lock.withLock { asked } }
    func signedInAgain() {
        lock.withLock { state = .signedInAgain }
        _ = ledger.began(for: "p", holder: UUID())
    }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "a.b", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let now = lock.withLock { asked.append(scopes); return state }
        switch now {
        case .live:
            record.keep(.ended, endingSession: ledger.ended)
            ledger.endSession()
            lock.withLock { state = .dropped }
            throw AuthError.sessionEnded(.home)
        case .dropped:
            throw AuthError.noAccount
        case .signedInAgain:
            return "token"
        }
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Nothing active and the Intune Administrator role eligible, for the real gate.
private struct EligibleIntuneAdmin: PrivilegedAccessProviding {
    func eligibleAccess() async throws -> [EligibleAccess] { [EndThenEligibleGate.eligible] }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?, duration: String,
                  policy: ActivationPolicy?) async throws -> ActivationOutcome { throw GraphError.notAuthorized }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw GraphError.notAuthorized
    }
}

/// Answers the role read with no active roles and anything else 204, keeping each path.
private final class RoleReadGraph: URLProtocol {
    nonisolated(unsafe) static var paths: [String] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let path = request.url!.path
        Self.lock.withLock { Self.paths.append(path) }
        let isRead = path.contains("roleAssignmentScheduleInstances")
        let response = HTTPURLResponse(url: request.url!, statusCode: isRead ? 200 : 204, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if isRead { client?.urlProtocol(self, didLoad: Data("{\"value\":[]}".utf8)) }
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: [String] { lock.withLock { paths } }
}

final class RoleCheckAfterEndTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let intuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"
    private let writeScope = "DeviceManagementManagedDevices.PrivilegedOperations.All"

    override func setUp() {
        super.setUp()
        CountingGraph.lock.withLock { CountingGraph.count = 0 }
    }

    private func restart() -> WriteAction {
        WriteAction(
            id: "device.restart",
            title: "Restart",
            tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow", scopes: [writeScope]),
            requiredRoleTemplateIds: [intuneAdmin],
            successCopy: "Restart requested.")
    }

    /// The first write meets the end at its role check and at its token: the end, sent
    /// nowhere. Signed in again, the next write's role check runs and finds the role eligible
    /// but not active: it offers activation and sends nothing, where it went to Graph.
    func testAfterTheEndTheRoleCheckStillOffersActivation() async {
        let auth = EndUntilSignedInAuth()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountingGraph.self]
        let graph = GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                                tracer: GraphResponseTracer(), sleep: { _ in })
        let gate = EndThenEligibleGate()
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: gate, log: log, tenantId: { [tenant] in tenant })

        let first = await runner.run(restart())
        XCTAssertEqual(first, .failed(.sessionEnded(.customer("Contoso"))))

        auth.signedInAgain()
        let second = await runner.run(restart())
        XCTAssertEqual(second, .needsActivation(eligible: [EndThenEligibleGate.eligible]))
        XCTAssertEqual(gate.calls, 2)
        XCTAssertEqual(auth.tokenRequests, 1, "the second write asked for no token")
        XCTAssertEqual(CountingGraph.sent, 0, "nothing reached Graph")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.count, 2)
        XCTAssertTrue(entries.map(\.outcome).contains("not sent: session ended"), "\(entries.map(\.outcome))")
    }

    /// Review R1-1: through the real `GraphRoleGate`, the role check's first scope hears the
    /// end, and the gate's fallback scope then finds nobody signed in, which reads as consent
    /// required. That is the end too: once signed in again, the next write's role check is
    /// asked for its scope again, finds the role eligible but not active, and offers
    /// activation, sending nothing. It went to Graph unchecked.
    func testThroughTheRealGateAnEndThenNobodySignedInLeavesTheCheckInPlace() async throws {
        let name = "RoleCheckAfterEndTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let ledger = SharedSessionLedger()
        let record = SessionEndRecord(defaults: defaults)
        let auth = DropsAtTheEndAuth(ledger: ledger, record: record)
        RoleReadGraph.lock.withLock { RoleReadGraph.paths = [] }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [RoleReadGraph.self]
        let graph = GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                                tracer: GraphResponseTracer(), sleep: { _ in }, ledger: ledger, sessionEnds: record)
        let gate = GraphRoleGate(graph: graph, privileged: EligibleIntuneAdmin())
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: gate, log: log, tenantId: { [tenant] in tenant })

        let first = await runner.run(restart())
        if case .requested = first { XCTFail("nothing can be sent with nobody signed in") }
        XCTAssertEqual(auth.requests, [[GraphRoleGate.scope], [GraphRoleGate.fallbackScope], [writeScope]])
        XCTAssertEqual(graph.sessionEndHeardInProcess, .home)

        auth.signedInAgain()
        let second = await runner.run(restart())
        XCTAssertEqual(second, .needsActivation(eligible: [EndThenEligibleGate.eligible]))
        XCTAssertEqual(auth.requests.dropFirst(3).map { $0 }, [[GraphRoleGate.scope]],
                       "the role check was asked again, and the write asked for no token")
        XCTAssertEqual(RoleReadGraph.sent.count, 1, "\(RoleReadGraph.sent)")
        XCTAssertTrue(RoleReadGraph.sent.allSatisfy { $0.contains("roleAssignmentScheduleInstances") },
                      "only the role read reached Graph")
    }
}
