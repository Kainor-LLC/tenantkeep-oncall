import XCTest
import AuthKit
import ActionGateKit
@testable import DeviceActionsKit

// Loop task 43: a sign-in that answered for another account (`AuthError.differentAccount`)
// reaches this module through GraphClient as its own `differentAccount`, not as cancelled, so
// the screen records it as a tenant mismatch as the sign-in does. Nothing is sent.

private final class RefusingAuth: AuthManaging, @unchecked Sendable {
    let refusal: AuthError
    private let lock = NSLock()
    private var count = 0
    init(_ refusal: AuthError) { self.refusal = refusal }
    var asked: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { count += 1 }
        throw refusal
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

private func refusingGraph(_ auth: RefusingAuth) -> GraphClient {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.protocolClasses = [CountsSends.self]
    return GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none)
}

private func failure<E: Error>(_ type: E.Type, _ read: () async throws -> Void) async -> E? {
    do {
        try await read()
        XCTFail("expected the read to fail")
        return nil
    } catch {
        return error as? E
    }
}

final class DeviceActionsDifferentAccountTests: XCTestCase {
    func testADifferentAccountIsThisModulesDifferentAccountNotCancelled() async {
        CountsSends.count = 0
        let graph = refusingGraph(RefusingAuth(.differentAccount))
        let service = DeviceActionsService(graph: graph, runner: ActionRunner(graph: graph, gate: NoRoleGate(), log: InMemoryShiftLog(), tenantId: { "t" }),
                                           log: InMemoryShiftLog(), tenantId: { "t" })
        let record = await failure(DeviceActionsError.self) { _ = try await service.record(managedDeviceId: "dev-1") }
        XCTAssertEqual(record, .differentAccount)
        XCTAssertEqual(CountsSends.count, 0, "nothing sent")
        XCTAssertEqual(DeviceActionsError(GraphError.cancelled), .cancelled, "a cancelled read is unchanged")
    }
}

