import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import UserActionsKit

// The sign-in method wipe against a stub network (OPTIMIZATION-PLAN.md, step G, DEV-8 b):
// one role check for the whole change, every DELETE sent once and logged, and the first
// refusal stopping the rest.

/// Counts the sign-ins a claims challenge asks for, and cancels the ones it is told to.
private final class ClaimsCountingAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "a.t", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com", objectId: "a")
    private let lock = NSLock()
    private var calls = 0
    var cancelCall: Int?
    var claimsCalls: Int { lock.withLock { calls } }
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        guard let claims, !claims.isEmpty else { return "token" }
        let n: Int = lock.withLock { calls += 1; return calls }
        if n == cancelCall { throw AuthError.userCancelled }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

private final class RecordingAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Replies keyed by "METHOD|path suffix".
private final class StubProtocol: URLProtocol {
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
    static func reset() { replies = [:]; sent = [] }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubProtocol.self]
        return URLSession(configuration: cfg)
    }
    static func count(_ prefix: String) -> Int { lock.withLock { sent.filter { $0.hasPrefix(prefix) }.count } }
}

private final class CountingGate: RoleGateChecking, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let active: Set<String>
    init(active: Set<String>) { self.active = active }
    var calls: Int { lock.withLock { count } }
    func activeRoleTemplateIds() async throws -> Set<String> {
        lock.withLock { count += 1 }
        return active
    }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class UserActionsServiceTests: XCTestCase {

    private let jane = UserActionTarget(userId: "u-1", userPrincipalName: "jane.okafor@demo.example", displayName: "Jane Okafor")
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let methods = ##"{"value":[{"id":"pw","@odata.type":"#microsoft.graph.passwordAuthenticationMethod"},{"id":"m1","@odata.type":"#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"},{"id":"p1","@odata.type":"#microsoft.graph.phoneAuthenticationMethod"},{"id":"f1","@odata.type":"#microsoft.graph.fido2AuthenticationMethod"}]}"##

    override func setUp() {
        super.setUp()
        StubProtocol.reset()
    }

    private func service(_ gate: CountingGate, log: InMemoryShiftLog) -> UserActionsService {
        let graph = GraphClient(auth: RecordingAuth(), session: StubProtocol.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: gate, log: log, tenantId: { [tenant] in tenant })
        return UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
    }

    private var holdsTheRole: CountingGate {
        CountingGate(active: Set(UserActionKind.authenticationWipe.requiredRoles.map { $0.lowercased() }))
    }

    func test_theWipeChecksTheRoleOnceAndLogsEveryRemoval() async {
        StubProtocol.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 204, body: "")],
            "DELETE|phoneMethods/p1": [.init(status: 204, body: "")],
            "DELETE|fido2Methods/f1": [.init(status: 204, body: "")],
        ]
        let gate = holdsTheRole
        let log = InMemoryShiftLog()
        let result = await service(gate, log: log).authenticationWipe(jane, satisfying: nil, confirmedAt: Date())
        XCTAssertEqual(result.outcome, .requested(requestId: nil))
        XCTAssertEqual(result.removed.count, 3)
        XCTAssertEqual(result.kept, ["Password"])
        XCTAssertEqual(gate.calls, 1, "one role check for the change, not one per method")
        XCTAssertEqual(StubProtocol.count("DELETE|"), 3)
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.count, 3, "each removal still logged")
    }

    func test_aRefusalPartWayStopsTheRest() async {
        StubProtocol.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 204, body: "")],
            "DELETE|phoneMethods/p1": [.init(status: 403, body: "{}")],
            "DELETE|fido2Methods/f1": [.init(status: 204, body: "")],
        ]
        let gate = holdsTheRole
        let result = await service(gate, log: InMemoryShiftLog()).authenticationWipe(jane, satisfying: nil, confirmedAt: Date())
        XCTAssertEqual(result.removed.count, 1)
        if case .notAuthorized = result.outcome {} else { XCTFail("expected the refusal, got \(String(describing: result.outcome))") }
        XCTAssertEqual(StubProtocol.count("DELETE|"), 2, "nothing is sent after the refusal")
        XCTAssertEqual(gate.calls, 1)
    }

    // MARK: - a wipe that did not remove everything (second review, R2-4)

    func test_aRemovalMicrosoftRefusesLeavesTheWipeIncomplete() async {
        StubProtocol.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 204, body: "")],
            "DELETE|phoneMethods/p1": [.init(status: 400, body: #"{"error":{"code":"invalidRequest"}}"#)],
            "DELETE|fido2Methods/f1": [.init(status: 204, body: "")],
        ]
        let result = await service(holdsTheRole, log: InMemoryShiftLog()).authenticationWipe(jane, satisfying: nil, confirmedAt: Date())
        XCTAssertEqual(result.removed.count, 2)
        XCTAssertEqual(result.failed.count, 1)
        XCTAssertEqual(result.uncertain, [])
        guard case .failed(.incomplete(let detail)) = result.outcome else {
            return XCTFail("expected incomplete, got \(String(describing: result.outcome))")
        }
        XCTAssertTrue(detail.contains("Not removed: " + result.failed[0] + "."), detail)
        XCTAssertTrue(detail.contains("Run it again"), detail)
        XCTAssertFalse(detail.contains("\u{2014}"))
    }

    func test_removalsLostOnTheNetworkAreNotKnownAndNotDone() async {
        StubProtocol.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 503, body: "{}")],
            "DELETE|phoneMethods/p1": [.init(status: 503, body: "{}")],
            "DELETE|fido2Methods/f1": [.init(status: 503, body: "{}")],
        ]
        let result = await service(holdsTheRole, log: InMemoryShiftLog()).authenticationWipe(jane, satisfying: nil, confirmedAt: Date())
        XCTAssertEqual(result.removed, [])
        XCTAssertEqual(result.uncertain.count, 3)
        guard case .failed(.incomplete(let detail)) = result.outcome else {
            return XCTFail("expected incomplete, got \(String(describing: result.outcome))")
        }
        XCTAssertTrue(detail.hasPrefix("Removed: nothing."), detail)
        XCTAssertTrue(detail.contains("Not known"), detail)
    }

    // MARK: - a resumed wipe (second review, R2-20)

    private func service(auth: any AuthManaging, log: InMemoryShiftLog) -> UserActionsService {
        let graph = GraphClient(auth: auth, session: StubProtocol.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: holdsTheRole, log: log, tenantId: { [tenant] in tenant })
        return UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
    }

    func test_aResumedWipeAsksForOneSignInForEveryMethod() async throws {
        StubProtocol.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 204, body: "")],
            "DELETE|phoneMethods/p1": [.init(status: 204, body: "")],
            "DELETE|fido2Methods/f1": [.init(status: 204, body: "")],
        ]
        let auth = ClaimsCountingAuth()
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))
        let result = await service(auth: auth, log: InMemoryShiftLog()).authenticationWipe(jane, satisfying: challenge, confirmedAt: Date())
        XCTAssertEqual(auth.claimsCalls, 1, "one sign-in answers the challenge for the change")
        XCTAssertEqual(StubProtocol.count("DELETE|"), 3)
        XCTAssertEqual(result.outcome, .requested(requestId: nil))
    }

    func test_cancellingTheSignInStopsTheWipe() async throws {
        StubProtocol.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 204, body: "")],
            "DELETE|phoneMethods/p1": [.init(status: 204, body: "")],
            "DELETE|fido2Methods/f1": [.init(status: 204, body: "")],
        ]
        let auth = ClaimsCountingAuth()
        auth.cancelCall = 1
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))
        let result = await service(auth: auth, log: InMemoryShiftLog()).authenticationWipe(jane, satisfying: challenge, confirmedAt: Date())
        XCTAssertEqual(auth.claimsCalls, 1, "not asked again for the next method")
        XCTAssertEqual(StubProtocol.count("DELETE|"), 0)
        // The resumed removal's closed sign-in, worded as not carried out, not "Nothing was
        // sent" (Z2, from Z1's review, R1-7). It still stops the wipe.
        XCTAssertEqual(result.outcome, .failed(.signInStepCancelled))
    }

    // MARK: - a resumed wipe stays good for five minutes from its confirmation (D3)

    private let confirmedAt = Date(timeIntervalSince1970: 1_800_000_000)

    private func service(auth: any AuthManaging, log: InMemoryShiftLog, now: @escaping @Sendable () -> Date) -> UserActionsService {
        let graph = GraphClient(auth: auth, session: StubProtocol.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: holdsTheRole, log: log, tenantId: { [tenant] in tenant }, now: now)
        return UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
    }

    private func everyMethodRemovable() {
        StubProtocol.replies = [
            "GET|/authentication/methods": [.init(status: 200, body: methods)],
            "DELETE|microsoftAuthenticatorMethods/m1": [.init(status: 204, body: "")],
            "DELETE|phoneMethods/p1": [.init(status: 204, body: "")],
            "DELETE|fido2Methods/f1": [.init(status: 204, body: "")],
        ]
    }

    func test_aResumedWipeAtFourMinutesFiftyRemovesEveryMethod() async throws {
        everyMethodRemovable()
        let auth = ClaimsCountingAuth()
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))
        let at = confirmedAt.addingTimeInterval(4 * 60 + 50)
        let result = await service(auth: auth, log: InMemoryShiftLog(), now: { at })
            .authenticationWipe(jane, satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(result.outcome, .requested(requestId: nil))
        XCTAssertEqual(StubProtocol.count("DELETE|"), 3)
    }

    func test_aResumedWipeAtFiveMinutesTenListsNothingSendsNothingAndIsLoggedNotSent() async throws {
        everyMethodRemovable()
        let auth = ClaimsCountingAuth()
        let log = InMemoryShiftLog()
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))
        let at = confirmedAt.addingTimeInterval(5 * 60 + 10)
        let result = await service(auth: auth, log: log, now: { at })
            .authenticationWipe(jane, satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(result.outcome, .failed(.confirmationExpired))
        XCTAssertEqual(StubProtocol.count(""), 0, "not even the methods are read")
        XCTAssertEqual(auth.claimsCalls, 0, "no sign-in opened")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.first?.outcome, "not sent: confirmation expired")
        XCTAssertEqual(entries.first?.targetId, jane.userId)
    }

    /// The first removal's sign-in took the wipe past five minutes: that removal is not
    /// sent, and neither is any after it.
    func test_aWipeWhoseSignInRunsPastFiveMinutesRemovesNothing() async throws {
        everyMethodRemovable()
        let clock = WipeClock(confirmedAt.addingTimeInterval(4 * 60 + 50))
        let auth = SlowSignIn(clock: clock, takes: 20)
        let challenge = try XCTUnwrap(ClaimsChallenge(json: UserActionClaims.freshMFA))
        let result = await service(auth: auth, log: InMemoryShiftLog(), now: { clock.now })
            .authenticationWipe(jane, satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(result.outcome, .failed(.confirmationExpired))
        XCTAssertEqual(StubProtocol.count("DELETE|"), 0)
        XCTAssertTrue(result.removed.isEmpty)
    }

    /// A first run carries no challenge, and its confirmation time is not a deadline.
    func test_aFirstWipeIsNotAResumeAndHasNoDeadline() async {
        everyMethodRemovable()
        let at = confirmedAt.addingTimeInterval(60 * 60)
        let result = await service(auth: RecordingAuth(), log: InMemoryShiftLog(), now: { at })
            .authenticationWipe(jane, satisfying: nil, confirmedAt: confirmedAt)
        XCTAssertEqual(result.outcome, .requested(requestId: nil))
        XCTAssertEqual(StubProtocol.count("DELETE|"), 3)
    }
}

private final class WipeClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    init(_ start: Date) { current = start }
    var now: Date { lock.withLock { current } }
    func advance(_ seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
}

/// The sign-in a claims challenge asks for takes `takes` seconds on the clock.
private final class SlowSignIn: AuthManaging, @unchecked Sendable {
    let clock: WipeClock
    let takes: TimeInterval
    init(clock: WipeClock, takes: TimeInterval) { self.clock = clock; self.takes = takes }
    var currentAccount: AdminAccount? { get async { AdminAccount(id: "a.t", tenantId: "t", username: "admin@example.com", objectId: "a") } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        if let claims, !claims.isEmpty { clock.advance(takes) }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account() }
    func signOut(account: AdminAccount) async throws {}
    private func account() -> AdminAccount { AdminAccount(id: "a.t", tenantId: "t", username: "admin@example.com", objectId: "a") }
}
