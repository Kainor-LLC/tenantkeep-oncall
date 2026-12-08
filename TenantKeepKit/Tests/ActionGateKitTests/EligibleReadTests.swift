import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import ActionGateKit

// L5: the write gate kept "the eligible roles could not be read" apart from "there are none".
// Until then `GraphRoleGate.eligibleAccess()` turned every failed read into [], and a write
// Microsoft refused said the account could not do this when the read was cut off or failed.

private final class SignedInAuth: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? {
        get async {
            AdminAccount(id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
                         tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com",
                         objectId: "aaaaaaaa-1111-2222-3333-444455556666")
        }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// What the PIM read does: answers with a list, or throws.
private struct ScriptedEligibility: PrivilegedAccessProviding {
    let answer: Result<[EligibleAccess], Error>
    func eligibleAccess() async throws -> [EligibleAccess] { try answer.get() }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?, duration: String,
                  policy: ActivationPolicy?) async throws -> ActivationOutcome { throw GraphError.notAuthorized }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw GraphError.notAuthorized
    }
}

/// No active roles for the role read; 403 for any write. Keeps each method and path.
private final class RefusingGraph: URLProtocol {
    nonisolated(unsafe) static var sent: [String] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let path = request.url!.path
        Self.lock.withLock { Self.sent.append((request.httpMethod ?? "GET") + " " + path) }
        let isRead = path.contains("roleAssignmentScheduleInstances")
        let response = HTTPURLResponse(url: request.url!, statusCode: isRead ? 200 : 403, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((isRead ? "{\"value\":[]}" : "{\"error\":{\"code\":\"Forbidden\"}}").utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var writes: [String] { lock.withLock { sent.filter { $0.hasPrefix("POST ") } } }
    static func reset() { lock.withLock { sent = [] } }
}

/// The two PIM surfaces, each answering with its own status; an empty list for a 200.
private final class TwoSurfaces: URLProtocol {
    nonisolated(unsafe) static var roles = 200
    nonisolated(unsafe) static var groups = 200
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let path = request.url!.path
        let status = Self.lock.withLock { path.contains("roleEligibilitySchedules") ? Self.roles : Self.groups }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((status == 200 ? #"{"value":[]}"# : #"{"error":{"code":"Failed"}}"#).utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func set(roles: Int, groups: Int) { lock.withLock { Self.roles = roles; Self.groups = groups } }
    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [TwoSurfaces.self]
        return URLSession(configuration: config)
    }
}

/// A token for every scope but the ones named, which a silent request has no consent for.
private final class UnconsentedAuth: AuthManaging, @unchecked Sendable {
    let unconsented: Set<String>
    init(unconsented: Set<String>) { self.unconsented = unconsented }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        if scopes.contains(where: unconsented.contains) { throw AuthError.interactionRequired }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

final class EligibleReadTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let intuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"

    override func setUp() {
        super.setUp()
        RefusingGraph.reset()
    }

    private var eligibleIntune: EligibleAccess {
        EligibleAccess(id: "elig-1", kind: .directoryRole(roleDefinitionId: intuneAdmin, directoryScopeId: "/"),
                       displayName: "Intune Administrator", eligibilityEndsAt: nil)
    }

    private func graph() -> GraphClient {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [RefusingGraph.self]
        return GraphClient(auth: SignedInAuth(), session: URLSession(configuration: config), retryPolicy: .none,
                           tracer: GraphResponseTracer(), sleep: { _ in })
    }

    private func gate(_ answer: Result<[EligibleAccess], Error>) -> GraphRoleGate {
        GraphRoleGate(graph: graph(), privileged: ScriptedEligibility(answer: answer))
    }

    private func restart() -> WriteAction {
        WriteAction(
            id: "device.restart", title: "Restart", tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                  scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"]),
            requiredRoleTemplateIds: [intuneAdmin],
            successCopy: "Restart requested.")
    }

    // MARK: - the real gate's read

    func test_theGateTellsAReadCutOffFromOneThatFailedAndFromNothingEligible() async {
        let cases: [(Result<[EligibleAccess], Error>, EligibleAccessRead)] = [
            (.failure(PrivilegedAccessError.cancelled), .cutOff),
            (.failure(CancellationError()), .cutOff),
            (.failure(GraphError.cancelled), .cutOff),
            (.failure(URLError(.cancelled)), .cutOff),
            (.failure(PrivilegedAccessError.transport), .failed),
            (.failure(PrivilegedAccessError.serviceError(status: 503, code: nil)), .failed),
            (.failure(PrivilegedAccessError.notAuthorized), .failed),
            (.failure(PrivilegedAccessError.sessionEnded(scopes: [], heard: .home)), .failed),
            (.failure(URLError(.notConnectedToInternet)), .failed),
            // Answers: nothing eligible, and a tenant that has not opted in to PIM.
            (.failure(PrivilegedAccessError.noEligibleAccess), .answered([])),
            (.failure(PrivilegedAccessError.consentRequired), .answered([])),
            (.success([eligibleIntune]), .answered([eligibleIntune])),
        ]
        for (answer, expected) in cases {
            let read = await gate(answer).readEligibleAccess()
            XCTAssertEqual(read, expected, "for \(answer)")
            // The list the role check uses before sending is what it was: empty unless answered.
            let list = await gate(answer).eligibleAccess()
            XCTAssertEqual(list, expected.eligible, "for \(answer)")
        }
    }

    func test_aGateWithoutItsOwnReadAnswersWithItsList() async {
        let read = await NoRoleGate().readEligibleAccess()
        XCTAssertEqual(read, .answered([]))
    }

    // MARK: - the runner, through the real gate

    /// Nothing active, the eligible read not answered: the write is still sent once and
    /// Microsoft's 403 is the answer (no gate step changes), and the outcome says the read
    /// was not answered, rather than nothing eligible.
    func test_aRefusedWriteCarriesWhetherTheEligibleReadWasAnswered() async {
        let cases: [(Result<[EligibleAccess], Error>, ActionOutcome)] = [
            (.failure(PrivilegedAccessError.cancelled), .notAuthorized(eligible: [], eligibleRead: .cutOff)),
            (.failure(PrivilegedAccessError.transport), .notAuthorized(eligible: [], eligibleRead: .failed)),
            (.failure(PrivilegedAccessError.noEligibleAccess), .notAuthorized(eligible: [], eligibleRead: .answered)),
        ]
        for (answer, expected) in cases {
            RefusingGraph.reset()
            let log = InMemoryShiftLog()
            let runner = ActionRunner(graph: graph(), gate: gate(answer), log: log, tenantId: { [tenant] in tenant })
            let outcome = await runner.run(restart())
            XCTAssertEqual(outcome, expected, "for \(answer)")
            XCTAssertEqual(RefusingGraph.writes, ["POST /v1.0/deviceManagement/managedDevices/dev-1/rebootNow"], "for \(answer)")
            let entries = await log.entries(tenantId: tenant)
            XCTAssertEqual(entries.map(\.outcome), ["notAuthorized"], "for \(answer)")
        }
    }

    /// Eligible but not active, answered: activation is offered before anything is sent, as before.
    func test_anAnsweredEligibleRoleStillStopsTheWriteBeforeSending() async {
        let runner = ActionRunner(graph: graph(), gate: gate(.success([eligibleIntune])), log: InMemoryShiftLog(),
                                  tenantId: { [tenant] in tenant })
        let outcome = await runner.run(restart())
        XCTAssertEqual(outcome, .needsActivation(eligible: [eligibleIntune]))
        XCTAssertEqual(RefusingGraph.writes, [])
    }

    // MARK: - the real PIM read, one surface at a time

    /// The gate over the real `PrivilegedAccessService`: one surface failed and the other
    /// empty is not nothing eligible (review 1, R1-1). A surface whose permission is not
    /// approved is an answer, as before.
    func test_oneSurfaceFailedAndTheOtherEmptyIsAFailedReadNotNothingEligible() async {
        let roleScope = PrivilegedAccessGraph.roleReadScope
        let groupScope = PrivilegedAccessGraph.groupReadScope
        let cases: [(roles: Int, groups: Int, unconsented: Set<String>, expected: EligibleAccessRead)] = [
            (503, 200, [], .failed),
            (200, 503, [], .failed),
            (403, 200, [], .failed),
            (200, 403, [], .failed),
            (503, 200, [groupScope], .failed),
            (200, 200, [], .answered([])),
            (200, 200, [roleScope], .answered([])),
            (200, 200, [groupScope], .answered([])),
            (200, 200, [roleScope, groupScope], .answered([])),
        ]
        for c in cases {
            TwoSurfaces.set(roles: c.roles, groups: c.groups)
            let service = PrivilegedAccessService(auth: UnconsentedAuth(unconsented: c.unconsented),
                                                  session: TwoSurfaces.session())
            let read = await GraphRoleGate(graph: graph(), privileged: service).readEligibleAccess()
            XCTAssertEqual(read, c.expected, "roles \(c.roles), groups \(c.groups), unconsented \(c.unconsented)")
        }
    }

    /// The same through the runner: Microsoft's 403 for the write says the read failed.
    func test_aRefusedWriteAfterOneSurfaceFailedSaysTheReadFailed() async {
        TwoSurfaces.set(roles: 503, groups: 200)
        let service = PrivilegedAccessService(auth: UnconsentedAuth(unconsented: []), session: TwoSurfaces.session())
        let runner = ActionRunner(graph: graph(), gate: GraphRoleGate(graph: graph(), privileged: service),
                                  log: InMemoryShiftLog(), tenantId: { [tenant] in tenant })
        let outcome = await runner.run(restart())
        XCTAssertEqual(outcome, .notAuthorized(eligible: [], eligibleRead: .failed))
        XCTAssertEqual(RefusingGraph.writes, ["POST /v1.0/deviceManagement/managedDevices/dev-1/rebootNow"])
    }

    // MARK: - the words

    func test_aReadNotAnsweredSaysSoAndOffersTryAgain() {
        XCTAssertNil(EligibleRead.answered.refusedLine)
        for read in [EligibleRead.cutOff, .failed] {
            let line = read.refusedLine ?? ""
            XCTAssertTrue(line.hasSuffix("Try again."), line)
            XCTAssertFalse(line.contains("can't do this"), line)
            XCTAssertFalse(line.contains("\u{2014}"), line)
        }
        XCTAssertNotEqual(EligibleRead.cutOff.refusedLine, EligibleRead.failed.refusedLine)
    }
}
