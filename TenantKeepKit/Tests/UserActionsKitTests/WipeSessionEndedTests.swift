import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import UserActionsKit

// Loop task 42c, review R1-1: the sign-in method wipe that meets Microsoft's end of the
// session, at its listing or at a removal, comes back as that end, so the screen says the
// sign-in ended and offers the sign-in. Nothing after the first end is asked for or sent.

/// Token requests from call `endsFrom` on (counted from 1, with or without claims) meet
/// Microsoft's end of the session, heard at `heard`.
private final class EndingFromAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "a.t", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com", objectId: "a")
    private let lock = NSLock()
    private var count = 0
    let endsFrom: Int
    let heard: SessionEndHeard
    init(endsFrom: Int, heard: SessionEndHeard = .home) { self.endsFrom = endsFrom; self.heard = heard }
    var calls: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { account } }
    private func next() throws -> String {
        let n: Int = lock.withLock { count += 1; return count }
        if n >= endsFrom { throw AuthError.sessionEnded(heard) }
        return "token"
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { try next() }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { try next() }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Replies keyed by "METHOD|path suffix"; counts what was sent.
private final class WipeStub: URLProtocol {
    struct Reply { var status: Int; var body: String }
    nonisolated(unsafe) static var replies: [String: [Reply]] = [:]
    nonisolated(unsafe) static var sent: [String] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock()
        let line = (request.httpMethod ?? "") + "|" + (request.url?.path ?? "")
        Self.sent.append(line)
        let key = Self.replies.keys.first { key in
            let parts = key.split(separator: "|", maxSplits: 1).map(String.init)
            return line.hasPrefix(parts[0] + "|") && line.hasSuffix(parts[1])
        }
        let reply = key.flatMap { k -> Reply? in
            guard var queue = Self.replies[k], !queue.isEmpty else { return nil }
            let next = queue.removeFirst(); Self.replies[k] = queue; return next
        } ?? Reply(status: 599, body: "{}")
        Self.lock.unlock()
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func reset() { lock.withLock { replies = [:]; sent = [] } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [WipeStub.self]
        return URLSession(configuration: cfg)
    }
    static func count(_ prefix: String) -> Int { lock.withLock { sent.filter { $0.hasPrefix(prefix) }.count } }
}

private struct HoldsTheRole: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> {
        Set(UserActionKind.authenticationWipe.requiredRoles.map { $0.lowercased() })
    }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class WipeSessionEndedTests: XCTestCase {

    private let jane = UserActionTarget(userId: "u-1", userPrincipalName: "jane.okafor@demo.example", displayName: "Jane Okafor")
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let methods = ##"{"value":[{"id":"pw","@odata.type":"#microsoft.graph.passwordAuthenticationMethod"},{"id":"m1","@odata.type":"#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"},{"id":"p1","@odata.type":"#microsoft.graph.phoneAuthenticationMethod"},{"id":"f1","@odata.type":"#microsoft.graph.fido2AuthenticationMethod"}]}"##

    override func setUp() {
        super.setUp()
        WipeStub.reset()
        WipeStub.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 204, body: "")],
            "DELETE|phoneMethods/p1": [.init(status: 204, body: "")],
            "DELETE|fido2Methods/f1": [.init(status: 204, body: "")],
        ]
    }

    private func service(_ auth: EndingFromAuth, log: InMemoryShiftLog) -> UserActionsService {
        let graph = GraphClient(auth: auth, session: WipeStub.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: HoldsTheRole(), log: log, tenantId: { [tenant] in tenant })
        return UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
    }

    func test_aListingThatMeetsTheEndIsTheEndAndSendsNothing() async {
        let auth = EndingFromAuth(endsFrom: 1, heard: .customer("Contoso"))
        let log = InMemoryShiftLog()
        let result = await service(auth, log: log).authenticationWipe(jane, satisfying: nil, confirmedAt: Date())
        XCTAssertEqual(result.outcome, .failed(.sessionEnded(.customer("Contoso"))))
        XCTAssertEqual(auth.calls, 1, "one token request, the listing's")
        XCTAssertEqual(WipeStub.count(""), 0, "nothing reached Microsoft")
        XCTAssertTrue(result.removed.isEmpty && result.failed.isEmpty && result.uncertain.isEmpty)
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"])
        XCTAssertEqual(entries.first?.targetId, jane.userId)
    }

    func test_theFirstRemovalThatMeetsTheEndStopsTheRest() async {
        let auth = EndingFromAuth(endsFrom: 2)
        let log = InMemoryShiftLog()
        let result = await service(auth, log: log).authenticationWipe(jane, satisfying: nil, confirmedAt: Date())
        XCTAssertEqual(result.outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 2, "the listing and the first removal; none asked after the end")
        XCTAssertEqual(WipeStub.count("DELETE|"), 0)
        XCTAssertTrue(result.removed.isEmpty && result.failed.isEmpty, "nothing went before it, so nothing is named")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"], "one line, not one per method")
    }

    func test_anEndPartWayNamesWhatWentAndWhatDidNot() async {
        let auth = EndingFromAuth(endsFrom: 3)
        let log = InMemoryShiftLog()
        let result = await service(auth, log: log).authenticationWipe(jane, satisfying: nil, confirmedAt: Date())
        XCTAssertEqual(result.outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 3)
        XCTAssertEqual(WipeStub.count("DELETE|"), 1)
        XCTAssertEqual(result.removed, ["Microsoft Authenticator"])
        XCTAssertEqual(result.failed, ["Phone", "FIDO2 security key"])
        XCTAssertEqual(result.uncertain, [], "nothing of the stopped ones was sent")
        XCTAssertEqual(result.kept, ["Password"])
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(Set(entries.map(\.outcome)), ["requested", "not sent: session ended"])
        XCTAssertEqual(entries.count, 2)
    }

    func test_aResumeThatMeetsTheEndIsTheEndAndAsksNothingMore() async throws {
        let auth = EndingFromAuth(endsFrom: 2)
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))
        let result = await service(auth, log: InMemoryShiftLog()).authenticationWipe(jane, satisfying: challenge, confirmedAt: Date())
        XCTAssertEqual(result.outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 2)
        XCTAssertEqual(WipeStub.count("DELETE|"), 0)
    }
}
