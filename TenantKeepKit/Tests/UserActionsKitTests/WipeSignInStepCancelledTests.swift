import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import UserActionsKit

// Z2, from Z1's review, R1-7: a resumed sign-in method wipe whose sign-in step is closed
// fails as `ActionFailure.signInStepCancelled` (the runner's resumed cancellation), whose line
// says the action was not carried out, not "Cancelled. Nothing was sent." The wipe still stops
// there: no removal is sent and no sign-in is asked for again.

/// Interactive token requests are closed by the person; silent ones get a token.
private final class ClosedWhenInteractive: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "a.t", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com", objectId: "a")
    private let lock = NSLock()
    private var recorded: [Bool] = []
    var interactive: [Bool] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? { get async { account } }
    private func next(_ allowInteractive: Bool) throws -> String {
        lock.withLock { recorded.append(allowInteractive) }
        if allowInteractive { throw AuthError.userCancelled }
        return "token"
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { try next(allowInteractive) }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { try next(allowInteractive) }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers the listing; counts every request.
private final class ClosedListingStub: URLProtocol {
    nonisolated(unsafe) static var sent: [String] = []
    static let lock = NSLock()
    static let methods = ##"{"value":[{"id":"pw","@odata.type":"#microsoft.graph.passwordAuthenticationMethod"},{"id":"m1","@odata.type":"#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"},{"id":"p1","@odata.type":"#microsoft.graph.phoneAuthenticationMethod"}]}"##
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let method = request.httpMethod ?? ""
        Self.lock.withLock { Self.sent.append(method) }
        let listing = method == "GET"
        let response = HTTPURLResponse(url: request.url!, statusCode: listing ? 200 : 204, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((listing ? Self.methods : "").utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ClosedListingStub.self]
        return URLSession(configuration: cfg)
    }
    static func count(_ method: String) -> Int { lock.withLock { sent.filter { $0 == method }.count } }
}

private struct HoldsTheWipeRole: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> {
        Set(UserActionKind.authenticationWipe.requiredRoles.map { $0.lowercased() })
    }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class WipeSignInStepCancelledTests: XCTestCase {
    private let jane = UserActionTarget(userId: "u-1", userPrincipalName: "jane.okafor@demo.example", displayName: "Jane Okafor")
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"

    override func setUp() {
        super.setUp()
        ClosedListingStub.lock.withLock { ClosedListingStub.sent = [] }
    }

    func test_aResumedWipeWhoseSignInStepIsClosedSaysSoAndStops() async throws {
        let auth = ClosedWhenInteractive()
        let log = InMemoryShiftLog()
        let graph = GraphClient(auth: auth, session: ClosedListingStub.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: HoldsTheWipeRole(), log: log, tenantId: { [tenant] in tenant })
        let service = UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))

        let result = await service.authenticationWipe(jane, satisfying: challenge, confirmedAt: Date())

        XCTAssertEqual(result.outcome, .failed(.signInStepCancelled), "the closed sign-in step, not Nothing was sent")
        guard case .failed(let failure) = result.outcome else { return XCTFail("not a failure") }
        XCTAssertFalse(failure.description.contains("Nothing was sent"))
        XCTAssertEqual(auth.interactive, [false, true], "the listing, then the first removal's sign-in; nothing asked after it")
        XCTAssertEqual(ClosedListingStub.count("DELETE"), 0, "no removal sent: the wipe stopped at the closed step")
        XCTAssertTrue(result.removed.isEmpty && result.failed.isEmpty && result.uncertain.isEmpty)
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["cancelled: sign-in step not finished"], "one line, for the first removal")
    }
}
