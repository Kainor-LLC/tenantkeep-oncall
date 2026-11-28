import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import ActionGateKit

// A resumed write stays good for five minutes from its confirmation (V2.1-PLAN.md, item 5,
// D3). Before it, a write that stopped for a sign-in step could be resumed at any time while
// the app stayed in front. These run the runner against a stand-in Graph on a clock the test
// moves: the first send is challenged, then the resume is tapped some time later.

/// The test's clock. The sign-in and the first send can each be told to take time.
private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    init(_ start: Date) { current = start }
    var now: Date { lock.withLock { current } }
    func set(_ date: Date) { lock.withLock { current = date } }
    func advance(_ seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
}

/// A silent token takes `silentTakes` seconds, an interactive one with claims takes
/// `signInTakes`: the time Microsoft's sign-in sheet was up.
private final class TimedAuth: AuthManaging, @unchecked Sendable {
    let clock: TestClock
    var silentTakes: TimeInterval = 0
    var signInTakes: TimeInterval = 0
    private let lock = NSLock()
    private var signIns = 0
    var claimsSignIns: Int { lock.withLock { signIns } }
    init(clock: TestClock) { self.clock = clock }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "a.t", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com", objectId: "a") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        clock.advance(silentTakes)
        return "token"
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        guard claims != nil else { return try await token(scopes: scopes, allowInteractive: allowInteractive) }
        lock.withLock { signIns += 1 }
        clock.advance(signInTakes)
        return "token-with-claims"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// The first request is answered with a claims challenge, every later one with 204.
private final class ChallengeOnce: URLProtocol {
    nonisolated(unsafe) static var sent = 0
    static let lock = NSLock()
    static let claims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let n: Int = Self.lock.withLock { Self.sent += 1; return Self.sent }
        var headers: [String: String] = ["request-id": "req-" + String(n)]
        let status: Int
        if n == 1 {
            status = 401
            headers["WWW-Authenticate"] = "Bearer realm=\"\", error=\"insufficient_claims\", claims=\"" + Data(Self.claims.utf8).base64EncodedString() + "\""
        } else {
            status = 204
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data())
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var count: Int { lock.withLock { sent } }
    static func reset() { lock.withLock { sent = 0 } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ChallengeOnce.self]
        return URLSession(configuration: cfg)
    }
}

private struct NoRoleCheck: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { throw ActionGateError.gateUnavailable }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class ResumeWindowTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let confirmedAt = Date(timeIntervalSince1970: 1_800_000_000)
    private var clock: TestClock!
    private var auth: TimedAuth!
    private var log: InMemoryShiftLog!
    private var runner: ActionRunner!

    override func setUp() {
        super.setUp()
        ChallengeOnce.reset()
        clock = TestClock(confirmedAt)
        auth = TimedAuth(clock: clock)
        log = InMemoryShiftLog()
        let graph = GraphClient(auth: auth, session: ChallengeOnce.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        runner = ActionRunner(graph: graph, gate: NoRoleCheck(), log: log, tenantId: { [tenant] in tenant }, now: { [clock] in clock!.now })
    }

    private func restart() -> WriteAction {
        WriteAction(
            id: "device.restart", title: "Restart", tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                  scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"]),
            successCopy: "Restart requested.")
    }

    /// The person confirms at `confirmedAt` and the first send meets a challenge.
    private func confirmAndMeetTheChallenge() async throws -> ClaimsChallenge {
        let first = await runner.run(restart())
        guard case .challenged(let challenge) = first else {
            XCTFail("expected a challenge, got \(first)")
            throw XCTSkip("no challenge")
        }
        XCTAssertEqual(ChallengeOnce.count, 1)
        return challenge
    }

    private func lastLogLine() async -> String? {
        await log.entries(tenantId: tenant).first?.outcome
    }

    func test_aResumeAtFourMinutesFiftySends() async throws {
        let challenge = try await confirmAndMeetTheChallenge()
        clock.set(confirmedAt.addingTimeInterval(4 * 60 + 50))
        let outcome = await runner.resume(restart(), satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(outcome, .requested(requestId: "req-2"))
        XCTAssertEqual(ChallengeOnce.count, 2, "sent once more")
        XCTAssertEqual(auth.claimsSignIns, 1)
        let line = await lastLogLine()
        XCTAssertEqual(line, "requested")
    }

    func test_aResumeAtFiveMinutesTenSendsNothingAsksForNoSignInAndIsLoggedNotSent() async throws {
        let challenge = try await confirmAndMeetTheChallenge()
        clock.set(confirmedAt.addingTimeInterval(5 * 60 + 10))
        let outcome = await runner.resume(restart(), satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(outcome, .failed(.confirmationExpired))
        XCTAssertEqual(ChallengeOnce.count, 1, "nothing sent after the first, challenged, request")
        XCTAssertEqual(auth.claimsSignIns, 0, "no sign-in opened for a confirmation that has run out")
        let line = await lastLogLine()
        XCTAssertEqual(line, "not sent: confirmation expired")
        XCTAssertTrue(ActionFailure.confirmationExpired.description.contains("Not sent"))
        XCTAssertTrue(ActionFailure.confirmationExpired.description.contains("five minutes"))
        XCTAssertFalse(ActionFailure.confirmationExpired.mayHaveHappened)
    }

    /// The challenge came back three minutes after the confirmation. Two minutes ten after
    /// the challenge is five minutes ten after the confirmation, and that is what counts.
    func test_theClockIsTheConfirmationsNotTheChallenges() async throws {
        auth.silentTakes = 3 * 60
        let challenge = try await confirmAndMeetTheChallenge()
        XCTAssertEqual(clock.now, confirmedAt.addingTimeInterval(3 * 60))
        auth.silentTakes = 0
        clock.advance(2 * 60 + 10)
        let outcome = await runner.resume(restart(), satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(outcome, .failed(.confirmationExpired))
        XCTAssertEqual(ChallengeOnce.count, 1)
    }

    /// Tapped at four minutes fifty, with a sign-in that took twenty seconds: by the time the
    /// token is in hand the confirmation is five minutes ten old, and nothing is sent.
    func test_theClockIsTheConfirmationsNotTheSignIns() async throws {
        let challenge = try await confirmAndMeetTheChallenge()
        clock.set(confirmedAt.addingTimeInterval(4 * 60 + 50))
        auth.signInTakes = 20
        let outcome = await runner.resume(restart(), satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(outcome, .failed(.confirmationExpired))
        XCTAssertEqual(auth.claimsSignIns, 1, "the sign-in was asked for, inside the five minutes")
        XCTAssertEqual(ChallengeOnce.count, 1, "and the write was not sent after it")
        let line = await lastLogLine()
        XCTAssertEqual(line, "not sent: confirmation expired", "not logged as a cancelled sign-in")
    }

    /// The same sign-in finishing inside the five minutes sends.
    func test_aSignInThatFinishesInsideTheWindowSends() async throws {
        let challenge = try await confirmAndMeetTheChallenge()
        clock.set(confirmedAt.addingTimeInterval(4 * 60))
        auth.signInTakes = 50
        let outcome = await runner.resume(restart(), satisfying: challenge, confirmedAt: confirmedAt)
        XCTAssertEqual(outcome, .requested(requestId: "req-2"))
        XCTAssertEqual(ChallengeOnce.count, 2)
    }

    func test_theWindowIsFiveMinutesAndItsEdgeIsOpen() async {
        XCTAssertEqual(ResumeWindow.seconds, 300)
        XCTAssertTrue(ResumeWindow.isOpen(confirmedAt: confirmedAt, now: confirmedAt.addingTimeInterval(300)))
        XCTAssertFalse(ResumeWindow.isOpen(confirmedAt: confirmedAt, now: confirmedAt.addingTimeInterval(300.5)))
        clock.set(confirmedAt.addingTimeInterval(299))
        let open = await runner.resumeWindowIsOpen(confirmedAt: confirmedAt)
        XCTAssertTrue(open)
        clock.set(confirmedAt.addingTimeInterval(301))
        let shut = await runner.resumeWindowIsOpen(confirmedAt: confirmedAt)
        XCTAssertFalse(shut)
    }
}
