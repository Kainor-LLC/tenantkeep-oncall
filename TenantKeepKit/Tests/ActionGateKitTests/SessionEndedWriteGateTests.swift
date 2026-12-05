import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import ActionGateKit

// M4: `GraphClient` now carries Microsoft's end of the session through as its own case,
// where it was consent required. The write gate reads it exactly as it read consent
// required before: a write that meets it fails as consent required, is sent nowhere and is
// logged as before, the role check that meets it is not tried again until the opt-in, and
// the role check's read falls back to the activation permission as it did.

private final class EndingAuth: AuthManaging, @unchecked Sendable {
    /// The scopes whose token request meets the end; every other scope gets a token.
    let ending: Set<String>
    let heard: SessionEndHeard
    private let lock = NSLock()
    private var recorded: [[String]] = []
    init(ending: Set<String>, heard: SessionEndHeard) { self.ending = ending; self.heard = heard }
    var calls: [[String]] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "a.b", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(scopes) }
        if scopes.contains(where: ending.contains) { throw AuthError.sessionEnded(heard) }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers every request with one active Intune Administrator role, and counts them.
private final class Answering: URLProtocol {
    nonisolated(unsafe) static var paths: [String] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.paths.append(request.url?.path ?? "") }
        let body = #"{"value":[{"roleDefinitionId":"3A2C62DB-5318-420D-8D74-23AFFEE5D9D5","assignmentType":"Activated"}]}"#
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

/// Counts the role checks, and fails each with `error`.
private final class CountingGate: RoleGateChecking, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let error: Error
    init(error: Error) { self.error = error }
    var calls: Int { lock.withLock { count } }
    func activeRoleTemplateIds() async throws -> Set<String> {
        lock.withLock { count += 1 }
        throw error
    }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class SessionEndedWriteGateTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let intuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"
    private let writeScope = "DeviceManagementManagedDevices.PrivilegedOperations.All"

    override func setUp() {
        super.setUp()
        Answering.lock.withLock { Answering.paths = [] }
    }

    private func graph(_ auth: EndingAuth) -> GraphClient {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [Answering.self]
        return GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                           tracer: GraphResponseTracer(), sleep: { _ in })
    }

    private func restart(required: [String] = []) -> WriteAction {
        WriteAction(
            id: "device.restart",
            title: "Restart",
            tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow", scopes: [writeScope]),
            requiredRoleTemplateIds: required,
            successCopy: "Restart requested.")
    }

    func testAWriteThatMeetsTheEndFailsAsConsentRequiredAsBeforeAndIsSentNowhere() async {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let auth = EndingAuth(ending: [writeScope], heard: heard)
            let log = InMemoryShiftLog()
            let runner = ActionRunner(graph: graph(auth), gate: CountingGate(error: ActionGateError.gateUnavailable),
                                      log: log, tenantId: { [tenant] in tenant })
            let outcome = await runner.run(restart(), checkingRoles: false)
            XCTAssertEqual(outcome, .failed(.consentRequired), "\(heard)")
            XCTAssertEqual(auth.calls, [[writeScope]], "asked for once, never again")
            let entries = await log.entries(tenantId: tenant)
            XCTAssertEqual(entries.map(\.outcome), ["failed: consent required"])
        }
        XCTAssertTrue(Answering.lock.withLock { Answering.paths.isEmpty }, "nothing sent")
        XCTAssertEqual(ActionRunner.failure(for: .sessionEnded(.customer(nil))), .consentRequired)
        XCTAssertTrue(GraphError.sessionEnded(.home).isConsentAsBefore)
    }

    func testARoleCheckThatMeetsTheEndIsNotTriedAgainUntilTheOptIn() async {
        let auth = EndingAuth(ending: [writeScope], heard: .home)
        let gate = CountingGate(error: GraphError.sessionEnded(.home))
        let runner = ActionRunner(graph: graph(auth), gate: gate, log: InMemoryShiftLog(), tenantId: { [tenant] in tenant })
        _ = await runner.run(restart(required: [intuneAdmin]))
        _ = await runner.run(restart(required: [intuneAdmin]))
        XCTAssertEqual(gate.calls, 1, "read as consent required: no silent token attempt for every write")
    }

    func testTheRoleChecksReadFallsBackToTheActivationPermissionAsBefore() async throws {
        let auth = EndingAuth(ending: [GraphRoleGate.scope], heard: .customer("Contoso"))
        let gate = GraphRoleGate(graph: graph(auth), privileged: PrivilegedAccessService(auth: auth))
        let roles = try await gate.activeRoleTemplateIds()
        XCTAssertEqual(roles, [intuneAdmin])
        XCTAssertEqual(auth.calls, [[GraphRoleGate.scope], [GraphRoleGate.fallbackScope]])
    }
}
