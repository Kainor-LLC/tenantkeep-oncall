import XCTest
import AuthKit
import ActionGateKit
import UserActionsKit
import CredentialKit
import PrivilegedAccessKit
@testable import lapslock

// The leaver checklist after a sign-in step (second review, Can Wait: "the leaver checklist
// is a dead end after a challenge"). A step whose write meets a claims challenge offers
// Continue sign-in, which resumes that write once, within five minutes of its confirmation
// (D3); after five minutes it sends nothing and the step asks for its confirmation again.
// A step already done is never offered again and its write is not sent again. These run
// the screen's model through the live user actions service and the gate's runner.

/// How far the runner's clock is ahead of the phone's.
private final class Ahead: @unchecked Sendable {
    private let lock = NSLock()
    private var seconds: TimeInterval = 0
    var now: Date { lock.withLock { Date().addingTimeInterval(seconds) } }
    func by(_ value: TimeInterval) { lock.withLock { seconds = value } }
}

/// Every token answers; one asked with claims is the sign-in, and is counted.
private final class CountingAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var signIns = 0
    var claimsSignIns: Int { lock.withLock { signIns } }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        if claims != nil { lock.withLock { signIns += 1 } }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Graph: the first write to a path ending in `challengedSuffix` meets a claims challenge;
/// every other write is accepted. Each write is recorded as "METHOD path".
private final class ChallengeOnePath: URLProtocol {
    nonisolated(unsafe) static var challengedSuffix = ""
    nonisolated(unsafe) static var challenged = false
    nonisolated(unsafe) static var writes: [String] = []
    static let lock = NSLock()
    static let claims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
    static let oneMethod = ##"{"value":[{"id":"m-1","@odata.type":"#microsoft.graph.phoneAuthenticationMethod"}]}"##
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let method = request.httpMethod ?? "GET"
        // Without the API version, which the client pins per call.
        let path = (request.url?.path ?? "").replacingOccurrences(of: "/v1.0", with: "").replacingOccurrences(of: "/beta", with: "")
        let isWrite = method != "GET"
        let challengeThis: Bool = Self.lock.withLock {
            guard isWrite else { return false }
            Self.writes.append(method + " " + path)
            if !Self.challenged, path.hasSuffix(Self.challengedSuffix) {
                Self.challenged = true
                return true
            }
            return false
        }
        var headers: [String: String] = [:]
        let status: Int
        if challengeThis {
            status = 401
            headers["WWW-Authenticate"] = "Bearer realm=\"\", error=\"insufficient_claims\", claims=\"" + Data(Self.claims.utf8).base64EncodedString() + "\""
        } else {
            status = isWrite ? 204 : 200
        }
        let body = isWrite ? "" : (path.hasSuffix("/authentication/methods") ? Self.oneMethod : "{}")
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: [String] { lock.withLock { writes } }
    static func reset(challenging suffix: String) {
        lock.withLock { challengedSuffix = suffix; challenged = false; writes = [] }
    }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ChallengeOnePath.self]
        return URLSession(configuration: cfg)
    }
}

/// No role check: Graph decides, as for a tenant whose roles cannot be read.
private struct LetGraphDecide: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { throw ActionGateError.gateUnavailable }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

@MainActor
final class LeaverChallengeTests: XCTestCase {

    private var ahead: Ahead!
    private var auth: CountingAuth!
    private var log: InMemoryShiftLog!
    private let jane = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")
    private var blockPath: String { "PATCH /users/u-jane" }
    private var revokePath: String { "POST /users/u-jane/revokeSignInSessions" }

    private func model(challenging suffix: String) -> UserActionsModel {
        ChallengeOnePath.reset(challenging: suffix)
        ahead = Ahead()
        auth = CountingAuth()
        log = InMemoryShiftLog()
        let graph = GraphClient(auth: auth, session: ChallengeOnePath.session(), retryPolicy: .none)
        let runner = ActionRunner(graph: graph, gate: LetGraphDecide(), log: log, tenantId: { "tenant-1" }, now: { [ahead] in ahead!.now })
        return UserActionsModel(target: jane, provider: UserActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }),
                                tapIssuer: DemoTemporaryAccessPassService())
    }

    /// Block sign-in is done; Revoke sessions meets a challenge. The revoke step offers
    /// Continue sign-in, the done step offers nothing, and continuing sends the revoke once
    /// more and nothing else.
    func testAChallengedStepContinuesFromThatStepAndADoneStepIsNotSentAgain() async {
        let model = model(challenging: "/revokeSignInSessions")
        model.confirmed(.blockSignIn)
        await settle { model.status(of: .blockSignIn) != .pending }
        XCTAssertEqual(model.status(of: .blockSignIn), .done(UserActionKind.blockSignIn.successCopy))
        XCTAssertEqual(model.leaverControl(for: .blockSignIn), .none, "a done step offers nothing")

        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.pendingChallenge?.kind, .revokeSessions)
        XCTAssertEqual(model.status(of: .revokeSessions), .pending, "not ticked while it waits")
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .continueSignIn,
                       "the step offers the way forward, not Run again")
        XCTAssertEqual(model.leaverControl(for: .blockSignIn), .none)
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .run)

        ahead.by(4 * 60 + 50)
        await model.continueSignIn()
        XCTAssertEqual(auth.claimsSignIns, 1, "one sign-in, for the challenge")
        XCTAssertEqual(model.status(of: .revokeSessions), .done(UserActionKind.revokeSessions.successCopy))
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .none)
        XCTAssertEqual(ChallengeOnePath.sent, [blockPath, revokePath, revokePath],
                       "block once, the revoke and its one resume, nothing else")
    }

    /// Five minutes and ten seconds after the confirmation, Continue sign-in sends nothing,
    /// the step says why and offers Retry, and Retry opens the step's confirmation again.
    func testAChallengedStepAfterFiveMinutesSendsNothingAndAsksForItsConfirmationAgain() async {
        let model = model(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .continueSignIn)

        ahead.by(5 * 60 + 10)
        await model.continueSignIn()
        XCTAssertEqual(auth.claimsSignIns, 0, "no sign-in opened")
        XCTAssertEqual(ChallengeOnePath.sent, [revokePath], "nothing sent after five minutes")
        XCTAssertEqual(model.status(of: .revokeSessions), .failed(ActionFailure.confirmationExpired.description))
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .retry)

        model.tapped(.revokeSessions)
        XCTAssertEqual(model.confirming, .revokeSessions, "starting again goes through the confirmation")
        XCTAssertEqual(ChallengeOnePath.sent, [revokePath])
    }

    /// The destructive step: the removal meets a challenge, Continue sign-in removes the
    /// method within five minutes, and the step is done.
    func testAChallengedMethodWipeContinuesAndTheStepIsDone() async {
        let model = model(challenging: "/m-1")
        model.confirmed(.authenticationWipe)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.pendingChallenge?.kind, .authenticationWipe)
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .continueSignIn)

        ahead.by(4 * 60 + 50)
        await model.continueSignIn()
        XCTAssertEqual(model.wipeResult?.removed, ["Phone"])
        XCTAssertEqual(model.status(of: .removeMethods), .done(UserActionKind.authenticationWipe.successCopy))
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .none)
        XCTAssertEqual(ChallengeOnePath.sent.count, 2, "the challenged removal and its one resume")
    }

    /// After five minutes the wipe step sends nothing and Retry opens the destructive tier
    /// again: the typed address, then Face ID and the undo window.
    func testAChallengedMethodWipeAfterFiveMinutesAsksForTheTypedAddressAgain() async {
        let model = model(challenging: "/m-1")
        model.confirmed(.authenticationWipe)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .continueSignIn)
        ahead.by(5 * 60 + 10)
        await model.continueSignIn()
        XCTAssertEqual(ChallengeOnePath.sent.count, 1, "nothing sent after five minutes")
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .retry)
        model.tapped(.authenticationWipe)
        XCTAssertEqual(model.destructive, .authenticationWipe)
        XCTAssertEqual(ChallengeOnePath.sent.count, 1)
    }

    /// A step already done in the checklist is not offered again when the same action meets
    /// a challenge from Actions afterwards, so the checklist never sends it twice.
    func testADoneStepIsNotOfferedAgainWhenTheSameActionIsChallengedLater() async {
        let model = model(challenging: "/never")
        model.confirmed(.revokeSessions)
        await settle { model.status(of: .revokeSessions) != .pending }
        XCTAssertEqual(model.status(of: .revokeSessions), .done(UserActionKind.revokeSessions.successCopy))

        ChallengeOnePath.reset(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.pendingChallenge?.kind, .revokeSessions)
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .none, "done stays done in the checklist")
    }

    /// Leaving the app drops the waiting sign-in step: the step goes back to Run, which
    /// starts from the confirmation.
    func testAnAbandonedChallengeLeavesTheStepToRunFromItsConfirmation() async {
        let model = model(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        model.abandonChallenge()
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .run)
        await model.continueSignIn()
        XCTAssertEqual(ChallengeOnePath.sent, [revokePath], "nothing sent once abandoned")
    }
}
