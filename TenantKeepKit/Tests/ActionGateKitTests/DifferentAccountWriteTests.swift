import XCTest
import AuthKit
@testable import ActionGateKit

// Loop task 43: GraphClient carries a sign-in that answered for another account through as
// `GraphError.differentAccount`, where it was `cancelled`. A write that meets it fails as it
// did before: cancelled, sent nowhere, its token asked for once and never again, and the
// shift log says "cancelled". No gate step changes.

private final class DifferentAccountAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var asked: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { count += 1 }
        throw AuthError.differentAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class CountsWrites: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

final class DifferentAccountWriteTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"

    func testAWriteThatMeetsADifferentAccountFailsAsCancelledAsBefore() async {
        CountsWrites.count = 0
        let auth = DifferentAccountAuth()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountsWrites.self]
        let graph = GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                                tracer: GraphResponseTracer(), sleep: { _ in })
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRoleGate(), log: log, tenantId: { [tenant] in tenant })
        let action = WriteAction(
            id: "device.restart", title: "Restart", tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                  scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"]),
            successCopy: "Restart requested.")
        let outcome = await runner.run(action, checkingRoles: false)
        XCTAssertEqual(outcome, .failed(.cancelled))
        XCTAssertEqual(auth.asked, 1, "asked for once, never again")
        XCTAssertEqual(CountsWrites.count, 0, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["cancelled"])
        XCTAssertEqual(ActionRunner.failure(for: .differentAccount), .cancelled)
        XCTAssertFalse(GraphError.differentAccount.isConsentAsBefore, "the role check reads it as it read cancelled")
    }
}
