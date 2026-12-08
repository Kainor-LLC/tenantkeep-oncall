import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// 2.2 loop C3. An activation stopped before it was sent (the session's connection had ended,
// or the task was cancelled while its sign-in was asked for) is `notSent`, and says nothing
// reached Microsoft; one cut off while out stays `cancelled`, which says it may have. A read
// of what can be activated with one surface cut off and the other empty is `cancelled`, not
// "nothing eligible"; the Mac's Roles view says such a read was interrupted when it lists
// nothing yet. Runs the real service over a real URLSession.

/// Fails the role eligibility read with `URLError.cancelled`, answers the group one with an
/// empty list, and the rest with an empty 500. Counts what was sent.
private final class HalfCutOffProtocol: URLProtocol {
    nonisolated(unsafe) static var requests: [(path: String, method: String)] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let path = request.url?.path ?? ""
        Self.lock.withLock { Self.requests.append((path, request.httpMethod ?? "")) }
        if path.contains("roleEligibilitySchedules") {
            client?.urlProtocol(self, didFailWithError: URLError(.cancelled))
            return
        }
        let empty = path.contains("group/eligibilitySchedules")
        let response = HTTPURLResponse(url: request.url!, statusCode: empty ? 200 : 500, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((empty ? #"{"value":[]}"# : "{}").utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset() { lock.withLock { requests = [] } }
    static var count: Int { lock.withLock { requests.count } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [HalfCutOffProtocol.self]
        return URLSession(configuration: cfg)
    }
}

/// Gives a token for the reads; the activation's sign-in throws the task's cancellation.
private final class CancelledSignInAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")
    var currentAccount: AdminAccount? { get async { account } }
    var operatingTenantId: String? { get async { account.tenantId } }
    func objectId(inTenant tenantId: String) async -> String? { account.objectId }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        if allowInteractive { throw CancellationError() }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Gives a token for anything, and runs `onSignIn` while the activation's sign-in is asked
/// for: the session ending while Microsoft's sign-in is up.
private final class EndingSignInAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")
    var onSignIn: () -> Void = {}
    var currentAccount: AdminAccount? { get async { account } }
    var operatingTenantId: String? { get async { account.tenantId } }
    func objectId(inTenant tenantId: String) async -> String? { account.objectId }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        if allowInteractive { onSignIn() }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

final class PrivilegedAccessNotSentTests: XCTestCase {

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)
    private let policy = ActivationPolicy(maximumDuration: "PT8H", justificationRequired: true)

    override func setUp() { super.setUp(); HalfCutOffProtocol.reset() }
    override func tearDown() { HalfCutOffProtocol.reset(); super.tearDown() }

    // MARK: - the activation

    func testAnActivationAfterTheSessionEndedIsNotSent() async {
        let connection = SessionConnection(HalfCutOffProtocol.session())
        let service = PrivilegedAccessService(auth: RecordingAuth(), connection: connection)
        connection.end()
        do {
            _ = try await service.activate(role, justification: "INC-1", ticketNumber: nil, duration: "PT1H", policy: policy)
            XCTFail("an ended session activates nothing")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .notSent)
        }
        XCTAssertEqual(HalfCutOffProtocol.count, 0, "nothing sent")
    }

    /// The session ends while the activation's sign-in is up: the connection refuses the
    /// request before anything is created, and it is said as not sent.
    func testAnActivationWhoseSessionEndsDuringItsSignInIsNotSent() async {
        let connection = SessionConnection(HalfCutOffProtocol.session())
        let auth = EndingSignInAuth()
        auth.onSignIn = { connection.end() }
        let service = PrivilegedAccessService(auth: auth, connection: connection)
        do {
            _ = try await service.activate(role, justification: "INC-1", ticketNumber: nil, duration: "PT1H", policy: policy)
            XCTFail("an ended session activates nothing")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .notSent)
        }
        XCTAssertEqual(HalfCutOffProtocol.count, 0, "nothing sent")
    }

    func testAnActivationWhoseSignInIsCancelledIsNotSent() async {
        let service = PrivilegedAccessService(auth: CancelledSignInAuth(), session: HalfCutOffProtocol.session())
        do {
            _ = try await service.activate(role, justification: "INC-1", ticketNumber: nil, duration: "PT1H", policy: policy)
            XCTFail("no token, no activation")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .notSent)
        }
        XCTAssertEqual(HalfCutOffProtocol.count, 0, "nothing sent")
    }

    // MARK: - the Mac menu bar app

    @MainActor
    func testTheMacSaysAnActivationAfterTheSessionEndedWasNotSent() async {
        let connection = SessionConnection(HalfCutOffProtocol.session())
        let service = PrivilegedAccessService(auth: RecordingAuth(), connection: connection)
        connection.end()
        let line = await MenuBarActivation.activate(role, justification: "INC-1", duration: "PT1H", through: service,
                                                    signIn: {}, check: { .go })
        XCTAssertEqual(line, "TenantKeep stopped before sending the activation, so Microsoft did not receive it. Nothing was activated.")
        XCTAssertEqual(line, MenuBarActivation.notSentLine)
        XCTAssertNotEqual(line, MenuBarActivation.cutOffLine)
        XCTAssertEqual(HalfCutOffProtocol.count, 0)
    }

    // MARK: - the read of what can be activated

    func testOneSurfaceCutOffAndTheOtherEmptyIsCancelledNotNothingEligible() async {
        let service = PrivilegedAccessService(auth: RecordingAuth(), session: HalfCutOffProtocol.session())
        do {
            _ = try await service.eligibleAccess()
            XCTFail("the role surface was cut off")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .cancelled)
        }
    }

    func testTheMacRolesViewSaysACutOffReadWithNothingListedWasInterrupted() async {
        let service = PrivilegedAccessService(auth: RecordingAuth(), session: HalfCutOffProtocol.session())
        do {
            _ = try await service.eligibleAccess()
            XCTFail("cut off")
        } catch {
            // Through the Roles view's own state, the one path a cut-off read takes (L1).
            var roles = MenuBarRoles()
            roles.failed(error) { nil }
            XCTAssertEqual(roles.line,
                           "Checking what you can activate was cut off before Microsoft answered, so TenantKeep doesn't know yet. Try again.")
            XCTAssertFalse(roles.saysNothingToActivate, "never nothing to activate for a check that did not answer")
            roles.answered([role])
            roles.failed(error) { nil }
            XCTAssertNil(roles.line, "over a list already read, nothing")
        }
    }

    func testTheNewWordsFollowTheRules() {
        for line in [MenuBarActivation.notSentLine, MenuBarActivation.interruptedReadLine] {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
            XCTAssertFalse(line.contains("may have"), line)
        }
    }
}
