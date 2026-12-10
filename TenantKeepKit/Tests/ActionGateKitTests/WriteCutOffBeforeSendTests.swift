import XCTest
import AuthKit
@testable import ActionGateKit

// L2 R1-3, folded into Q1 (Q1 review R1-5): a write whose task is cut off after its token and
// before its first send sends nothing. The Graph client records it as never sent and throws
// `GraphError.cancelled`, and the runner ends it as a cancellation, which the screen words as
// "Cancelled. Nothing was sent." (Z1; "Cancelled." until then) and the shift log as
// "cancelled", neither of which may have happened. Until Q1
// it was a transport failure with status 0, which the screen worded as "The request may still
// have arrived" and the shift log as "not known: no answer".

/// Answers every token request with a token, cutting off the task that asked as it does.
private final class CutsOffAtTheToken: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        withUnsafeCurrentTask { $0?.cancel() }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class CountsSends: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

final class WriteCutOffBeforeSendTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"

    override func setUp() {
        super.setUp()
        CountsSends.count = 0
    }

    private var restart: WriteAction {
        WriteAction(
            id: "device.restart", title: "Restart", tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                  scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"]),
            successCopy: "Restart requested.")
    }

    func testTheRunnerEndsAWriteCutOffBeforeItsFirstSendAsCancelled() async {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountsSends.self]
        let graph = GraphClient(auth: CutsOffAtTheToken(), session: URLSession(configuration: cfg),
                                retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRoleGate(), log: log, tenantId: { [tenant] in tenant })
        let action = restart
        let outcome = await Task { await runner.run(action, checkingRoles: false) }.value

        XCTAssertEqual(outcome, .failed(.cancelled), "not transport(0), which says it may have arrived")
        guard case .failed(let failure) = outcome else { return XCTFail("not a failure") }
        XCTAssertFalse(failure.mayHaveHappened, "nothing was sent")
        XCTAssertFalse(failure.description.contains("may still have arrived"))
        // Z1: the screen says nothing was sent, not "Cancelled." alone.
        XCTAssertEqual(failure.description, "Cancelled. Nothing was sent.")
        XCTAssertEqual(CountsSends.count, 0, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["cancelled"])
        XCTAssertNil(entries.first?.requestId, "nothing reached Microsoft")
    }
}
