import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import ActionGateKit

// Fix 2 of the session-ended fixes changes no write. A claims challenge on a read became its
// own error; the role check in front of every write reads one exactly as it did when it
// arrived as consent required, and a write that meets one is sent once and handed back.

private let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
private let challengeHeader = ["WWW-Authenticate": "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""]

/// Hands out a token naming its scope, so the stub can answer per scope, and keeps each ask.
private final class NamingAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [(scopes: [String], claims: String?, interactive: Bool)] = []
    var calls: [(scopes: [String], claims: String?, interactive: Bool)] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "a.b", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append((scopes, claims, allowInteractive)) }
        return "token-" + (scopes.first ?? "")
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Refuses a request sent with a token for `refused` with `status` and a claims challenge,
/// answers the role list otherwise, and counts what was sent.
private final class ScopeStub: URLProtocol {
    nonisolated(unsafe) static var refused = ""
    nonisolated(unsafe) static var status = 401
    /// False: the refusal carries no claims challenge, a plain 401 or 403.
    nonisolated(unsafe) static var challenges = true
    nonisolated(unsafe) static var sent = 0
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let (refuse, status, challenges): (Bool, Int, Bool) = Self.lock.withLock {
            Self.sent += 1
            let bearer = request.value(forHTTPHeaderField: "Authorization") ?? ""
            return (!Self.refused.isEmpty && bearer.hasSuffix("-" + Self.refused), Self.status, Self.challenges)
        }
        let body = refuse ? "{}" : #"{"value":[{"roleDefinitionId":"3A2C62DB-5318-420D-8D74-23AFFEE5D9D5","assignmentType":"Activated"}]}"#
        let response = HTTPURLResponse(url: request.url!, statusCode: refuse ? status : 200, httpVersion: "HTTP/1.1",
                                       headerFields: refuse && challenges ? challengeHeader : nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func reset(refusing scope: String = "", status: Int = 401, challenged: Bool = true) {
        lock.withLock { refused = scope; self.status = status; challenges = challenged; sent = 0 }
    }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ScopeStub.self]
        return URLSession(configuration: cfg)
    }
}

/// Counts the role checks and throws `error` from each.
private final class ThrowingGate: RoleGateChecking, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let error: Error
    init(_ error: Error) { self.error = error }
    var calls: Int { lock.withLock { count } }
    func activeRoleTemplateIds() async throws -> Set<String> {
        lock.withLock { count += 1 }
        throw error
    }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class SignInRenewalGateTests: XCTestCase {

    private let intuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"

    override func tearDown() { ScopeStub.reset(); super.tearDown() }

    private func gate(_ auth: NamingAuth) -> GraphRoleGate {
        GraphRoleGate(graph: GraphClient(auth: auth, session: ScopeStub.session(), retryPolicy: .none),
                      privileged: PrivilegedAccessService(auth: auth))
    }

    private func renewal(status: Int) throws -> GraphError {
        .signInRenewal(SignInRenewal(challenge: try XCTUnwrap(ClaimsChallenge(json: claims)),
                                     scopes: [GraphRoleGate.scope], status: status, auth: NamingAuth()))
    }

    private func restart() -> WriteAction {
        WriteAction(id: "device.restart", title: "Restart", tier: .confirm,
                    target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
                    request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                          scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"]),
                    requiredRoleTemplateIds: [intuneAdmin], successCopy: "Restart requested.")
    }

    private func runner(_ gate: any RoleGateChecking, auth: NamingAuth = NamingAuth()) -> ActionRunner {
        ActionRunner(graph: GraphClient(auth: auth, session: ScopeStub.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in }),
                     gate: gate, log: InMemoryShiftLog(), tenantId: { "4470dc21-a4b7-4729-a232-56d4c0eedf73" })
    }

    /// A 401 carrying a challenge on the read-only scope was consent required, and the role
    /// check tried the activation scope next. It still does.
    func testTheRoleChecksFallbackIsTakenForA401ChallengeAsBefore() async throws {
        ScopeStub.reset(refusing: GraphRoleGate.scope, status: 401)
        let auth = NamingAuth()
        let roles = try await gate(auth).activeRoleTemplateIds()
        XCTAssertEqual(roles, [intuneAdmin])
        XCTAssertEqual(auth.calls.map(\.scopes), [[GraphRoleGate.scope], [GraphRoleGate.fallbackScope]])
        XCTAssertTrue(auth.calls.allSatisfy { $0.claims == nil && !$0.interactive }, "the gate never asks with the claims")
    }

    /// A 403 carrying one was not authorized, which the fallback never caught. Still not.
    func testA403ChallengeIsNotTakenForConsentAsBefore() async {
        ScopeStub.reset(refusing: GraphRoleGate.scope, status: 403)
        let auth = NamingAuth()
        do {
            _ = try await gate(auth).activeRoleTemplateIds()
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(SignInRenewal.carried(by: error)?.status, 403)
        }
        XCTAssertEqual(auth.calls.map(\.scopes), [[GraphRoleGate.scope]])
    }

    /// The runner stopped checking roles after consent required, until the opt-in. A 401
    /// challenge on the check does the same; a 403 one is tried again, as before.
    func testTheRunnerReadsAChallengedRoleCheckAsItDidBefore() async throws {
        ScopeStub.reset()
        let consentLike = ThrowingGate(try renewal(status: 401))
        let first = runner(consentLike)
        _ = await first.run(restart())
        _ = await first.run(restart())
        XCTAssertEqual(consentLike.calls, 1, "not checked again, as for consent required")

        let refusedLike = ThrowingGate(try renewal(status: 403))
        let second = runner(refusedLike)
        _ = await second.run(restart())
        _ = await second.run(restart())
        XCTAssertEqual(refusedLike.calls, 2, "checked again, as for any other failure")
    }

    /// Fix 3: a read's 401 without a challenge is `unauthorized` now, not consent required.
    /// The role check in front of every write still takes the fallback for it, as it did for
    /// every 401.
    func testTheRoleChecksFallbackIsTakenForAPlain401AsBefore() async throws {
        ScopeStub.reset(refusing: GraphRoleGate.scope, status: 401, challenged: false)
        let auth = NamingAuth()
        let roles = try await gate(auth).activeRoleTemplateIds()
        XCTAssertEqual(roles, [intuneAdmin])
        XCTAssertEqual(auth.calls.map(\.scopes), [[GraphRoleGate.scope], [GraphRoleGate.fallbackScope]])
    }

    /// And the runner stops checking roles after one, as it did after consent required.
    func testTheRunnerReadsAPlain401RoleCheckAsItDidBefore() async {
        ScopeStub.reset()
        let gate = ThrowingGate(GraphError.unauthorized)
        let runner = runner(gate)
        _ = await runner.run(restart())
        _ = await runner.run(restart())
        XCTAssertEqual(gate.calls, 1, "not checked again, as for consent required")
        XCTAssertEqual(ActionRunner.failure(for: .unauthorized), .consentRequired, "a write's 401 fails as before")
    }

    /// A write that meets a claims challenge is handed back as `.challenged`, sent once, and
    /// nothing is asked with the claims until the person taps.
    func testAWriteThatMeetsAChallengeIsSentOnceAndNotResent() async throws {
        ScopeStub.reset(refusing: "DeviceManagementManagedDevices.PrivilegedOperations.All", status: 401)
        let auth = NamingAuth()
        let outcome = await runner(ThrowingGate(ActionGateError.gateUnavailable), auth: auth).run(restart())
        guard case .challenged(let challenge) = outcome else { return XCTFail("expected challenged, got \(outcome)") }
        XCTAssertEqual(challenge.json, claims)
        XCTAssertEqual(ScopeStub.sent, 1)
        XCTAssertTrue(auth.calls.allSatisfy { $0.claims == nil }, "nothing asked with the claims")
    }
}
