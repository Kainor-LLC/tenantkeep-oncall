import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import UserActionsKit

// Loop task 43b, item 7: the sign-in method wipe whose resumed sign-in answers for another
// account comes back as that refusal (`ActionFailure.differentAccount`), not as cancelled:
// the screen says Microsoft answered for a different account where it said "Cancelled.".
// The change stops there; nothing after it is asked for or sent. Since C8 (a3af1d6) a
// resumed sign-in that answers for another account always stops the wipe at once, so there
// is no part-way outcome for it to name.

/// Interactive token requests answer for another account; silent ones get a token.
private final class OtherAccountWhenInteractive: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "a.t", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com", objectId: "a")
    private let lock = NSLock()
    private var recorded: [Bool] = []
    var interactive: [Bool] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? { get async { account } }
    private func next(_ allowInteractive: Bool) throws -> String {
        lock.withLock { recorded.append(allowInteractive) }
        if allowInteractive { throw AuthError.differentAccount }
        return "token"
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { try next(allowInteractive) }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { try next(allowInteractive) }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers the listing; counts every request.
private final class ListingStub: URLProtocol {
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
        cfg.protocolClasses = [ListingStub.self]
        return URLSession(configuration: cfg)
    }
    static func count(_ method: String) -> Int { lock.withLock { sent.filter { $0 == method }.count } }
}

private struct HoldsTheRole: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> {
        Set(UserActionKind.authenticationWipe.requiredRoles.map { $0.lowercased() })
    }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class WipeDifferentAccountTests: XCTestCase {
    private let jane = UserActionTarget(userId: "u-1", userPrincipalName: "jane.okafor@demo.example", displayName: "Jane Okafor")
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"

    override func setUp() {
        super.setUp()
        ListingStub.lock.withLock { ListingStub.sent = [] }
    }

    func test_aResumedWipeWhoseSignInAnswersForAnotherAccountIsThatRefusalAndStops() async throws {
        let auth = OtherAccountWhenInteractive()
        let log = InMemoryShiftLog()
        let graph = GraphClient(auth: auth, session: ListingStub.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: HoldsTheRole(), log: log, tenantId: { [tenant] in tenant })
        let service = UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))

        let result = await service.authenticationWipe(jane, satisfying: challenge, confirmedAt: Date())

        XCTAssertEqual(result.outcome, .failed(.differentAccount), "a refusal, not Cancelled.")
        XCTAssertEqual(auth.interactive, [false, true], "the listing, then the first removal's sign-in; nothing asked after it")
        XCTAssertEqual(ListingStub.count("DELETE"), 0, "nothing removed")
        XCTAssertTrue(result.removed.isEmpty && result.failed.isEmpty && result.uncertain.isEmpty)
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: different account"], "one line, saying what it was")
    }
}
