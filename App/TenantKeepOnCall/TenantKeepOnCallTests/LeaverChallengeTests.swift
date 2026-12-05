import XCTest
import AuthKit
import ActionGateKit
import UserActionsKit
import CredentialKit
import PrivilegedAccessKit
@testable import TenantKeepOnCall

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
    static let twoMethods = ##"{"value":[{"id":"m-1","@odata.type":"#microsoft.graph.phoneAuthenticationMethod"},{"id":"m-2","@odata.type":"#microsoft.graph.emailAuthenticationMethod"}]}"##
    /// The person's methods, as Graph lists them. One unless a test asks for two.
    nonisolated(unsafe) static var methodList = oneMethod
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
        let body = isWrite ? "" : (path.hasSuffix("/authentication/methods") ? Self.lock.withLock { Self.methodList } : "{}")
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: [String] { lock.withLock { writes } }
    static func reset(challenging suffix: String) {
        lock.withLock { challengedSuffix = suffix; challenged = false; writes = []; methodList = oneMethod }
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

/// The live service, with its shift log read held until released: the moment a write has
/// answered and the model is still finishing it. Before Q15b the model offered Continue
/// sign-in in that moment, and a tap then dropped the challenge without sending anything.
private final class HeldLogRead: UserActionsProviding, @unchecked Sendable {
    private let inner: any UserActionsProviding
    private let lock = NSLock()
    private var held = true
    private var waits = 0
    init(_ inner: any UserActionsProviding) { self.inner = inner }
    var waiting: Int { lock.withLock { waits } }
    func release() { lock.withLock { held = false } }
    func hold() { lock.withLock { held = true } }
    func run(_ kind: UserActionKind, on target: UserActionTarget) async -> ActionOutcome { await inner.run(kind, on: target) }
    func resume(_ kind: UserActionKind, on target: UserActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        await inner.resume(kind, on: target, satisfying: challenge, confirmedAt: confirmedAt)
    }
    func methods(of target: UserActionTarget) async throws -> [AuthenticationMethodRef] { try await inner.methods(of: target) }
    func authenticationWipe(_ target: UserActionTarget, satisfying challenge: ClaimsChallenge?, confirmedAt: Date) async -> AuthenticationWipeResult {
        await inner.authenticationWipe(target, satisfying: challenge, confirmedAt: confirmedAt)
    }
    func checkRoles(_ kind: UserActionKind, on target: UserActionTarget) async -> ActionOutcome? { await inner.checkRoles(kind, on: target) }
    func logOffGate(_ kind: UserActionKind, on target: UserActionTarget, outcome: ActionOutcome) async {
        await inner.logOffGate(kind, on: target, outcome: outcome)
    }
    func lastLogEntry(userId: String) async -> ShiftLogEntry? {
        lock.withLock { waits += 1 }
        while lock.withLock({ held }) { try? await Task.sleep(for: .milliseconds(2)) }
        return await inner.lastLogEntry(userId: userId)
    }
    func devices(of target: UserActionTarget) async throws -> [UserDevice] { try await inner.devices(of: target) }
    func snapshot(of target: UserActionTarget) async -> PersonSnapshot { await inner.snapshot(of: target) }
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
        UserActionsModel(target: jane, provider: service(challenging: suffix), tapIssuer: DemoTemporaryAccessPassService())
    }

    private func service(challenging suffix: String) -> UserActionsService {
        ChallengeOnePath.reset(challenging: suffix)
        ahead = Ahead()
        auth = CountingAuth()
        log = InMemoryShiftLog()
        let graph = GraphClient(auth: auth, session: ChallengeOnePath.session(), retryPolicy: .none)
        let runner = ActionRunner(graph: graph, gate: LetGraphDecide(), log: log, tenantId: { "tenant-1" }, now: { [ahead] in ahead!.now })
        return UserActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" })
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

    /// Q15b: the wipe has met its challenge and the model is still finishing it (its shift
    /// log read is held). Continue sign-in is not offered until the wipe has finished, so a
    /// tap cannot reach a wipe still under way, which returned at its guard and dropped the
    /// challenge with nothing sent and nothing said (the step read Run, not Retry).
    func testAChallengedMethodWipeOffersContinueSignInOnlyOnceTheWipeHasFinished() async {
        let held = HeldLogRead(service(challenging: "/m-1"))
        let model = UserActionsModel(target: jane, provider: held, tapIssuer: DemoTemporaryAccessPassService())
        model.confirmed(.authenticationWipe)
        await settle { held.waiting > 0 }
        XCTAssertEqual(held.waiting, 1, "the wipe answered and is finishing")
        XCTAssertEqual(model.working, .authenticationWipe)
        XCTAssertNil(model.pendingChallenge, "no Continue sign-in while the wipe is still under way")
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .run)

        held.release()
        await settle { model.pendingChallenge != nil }
        XCTAssertNil(model.working, "offered only once the wipe has finished")
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .continueSignIn)
        ahead.by(5 * 60 + 10)
        await model.continueSignIn()
        XCTAssertEqual(ChallengeOnePath.sent.count, 1, "nothing sent after five minutes")
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .retry)
    }

    /// The same for a step that is not the wipe: while its write is finishing, the step
    /// does not offer Continue sign-in, so a resume never runs beside the write it resumes.
    func testAChallengedStepOffersContinueSignInOnlyOnceItsWriteHasFinished() async {
        let held = HeldLogRead(service(challenging: "/revokeSignInSessions"))
        let model = UserActionsModel(target: jane, provider: held, tapIssuer: DemoTemporaryAccessPassService())
        model.confirmed(.revokeSessions)
        await settle { held.waiting > 0 }
        XCTAssertEqual(model.working, .revokeSessions)
        XCTAssertNil(model.pendingChallenge, "no Continue sign-in while the write is still under way")

        held.release()
        await settle { model.pendingChallenge != nil }
        XCTAssertNil(model.working)
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .continueSignIn)
    }

    // MARK: - Q23 items (13) and (16)

    /// Q15b review, R1-1: the step is skipped while its write has answered with a challenge
    /// and is still finishing. The skip is kept and the challenge is dropped when the write
    /// is done, so the skipped step is never offered Continue sign-in nor resumed.
    func testASkipWhileAChallengedWriteIsFinishingDropsTheChallenge() async {
        let held = HeldLogRead(service(challenging: "/revokeSignInSessions"))
        let model = UserActionsModel(target: jane, provider: held, tapIssuer: DemoTemporaryAccessPassService())
        model.confirmed(.revokeSessions)
        await settle { held.waiting > 0 }
        XCTAssertEqual(model.working, .revokeSessions, "the answer is in hand and the write is finishing")

        model.skip(.revokeSessions)
        held.release()
        await settle { model.working == nil }
        XCTAssertNil(model.pendingChallenge, "the skip is applied to the challenge the write came back with")
        XCTAssertEqual(model.status(of: .revokeSessions), .skipped)
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .undoSkip)
        await model.continueSignIn()
        XCTAssertEqual(ChallengeOnePath.sent, [revokePath], "nothing resumed")
    }

    /// A step skipped earlier and then run from Actions keeps the sign-in step its write
    /// meets: only a skip made while that write was out drops it.
    func testAStepSkippedEarlierAndRunFromActionsKeepsItsSignInStep() async {
        let model = model(challenging: "/revokeSignInSessions")
        model.skip(.revokeSessions)
        model.confirmed(.revokeSessions)
        await settle { model.working == nil && model.errorMessage != nil }
        XCTAssertEqual(model.pendingChallenge?.kind, .revokeSessions, "Continue sign-in is offered in Actions")
        XCTAssertEqual(model.errorMessage, UserActionsModel.challengeLine)
    }

    /// The same for leaving the app: the drop is remembered and applied, and the step says
    /// that nothing was sent.
    func testLeavingTheAppWhileAChallengedWriteIsFinishingDropsTheChallenge() async {
        let held = HeldLogRead(service(challenging: "/revokeSignInSessions"))
        let model = UserActionsModel(target: jane, provider: held, tapIssuer: DemoTemporaryAccessPassService())
        model.confirmed(.revokeSessions)
        await settle { held.waiting > 0 }

        model.abandonChallenge()
        held.release()
        await settle { model.working == nil }
        XCTAssertNil(model.pendingChallenge, "dropped as one already waiting would have been")
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .run)
        XCTAssertEqual(model.error(for: .revokeSessions), UserActionsModel.notSentLine)
        await model.continueSignIn()
        XCTAssertEqual(ChallengeOnePath.sent, [revokePath], "nothing resumed")

        // The next write is not dropped for a background that came before it.
        ChallengeOnePath.reset(challenging: "/revokeSignInSessions")
        held.hold()
        model.confirmed(.revokeSessions)
        await settle { held.waiting > 1 }
        held.release()
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .continueSignIn)
    }

    /// Q9b review, R1-2: the wipe removes the first method and meets a challenge on the
    /// second; the step is then skipped. The summary says one method was removed, not only
    /// that the step was skipped.
    func testSkippingTheMethodWipeAfterSomeWereRemovedSaysHowManyInTheSummary() async {
        let model = model(challenging: "/m-2")
        ChallengeOnePath.methodList = ChallengeOnePath.twoMethods
        model.confirmed(.authenticationWipe)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.wipeResult?.removed, ["Phone"], "the first removal went")
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .continueSignIn)

        model.skip(.removeMethods)
        let summary = model.summary()
        XCTAssertTrue(summary.contains("- Remove all sign-in methods: skipped (after 1 method was removed: Phone)"), summary)
        XCTAssertTrue(summary.contains("- Revoke sessions: not done"), "other steps as before")
    }

    // MARK: - Q23 item (24): a dropped wipe says what it removed

    private var removedLine: String { UserActionsModel.notSentLine + " Removed before the sign-in step: Phone." }

    /// The wipe removes the first method and meets a challenge on the second; the app then
    /// leaves the front. The step says nothing more was sent and which method went.
    func testAnAbandonedMethodWipeSaysWhatItRemovedBesideTheNotSentLine() async {
        let model = model(challenging: "/m-2")
        ChallengeOnePath.methodList = ChallengeOnePath.twoMethods
        model.confirmed(.authenticationWipe)
        await settle { model.pendingChallenge != nil }
        model.abandonChallenge()
        XCTAssertEqual(model.leaverControl(for: .removeMethods), .run)
        XCTAssertEqual(model.error(for: .removeMethods), removedLine)
        XCTAssertEqual(model.errorMessage, removedLine, "in Actions too")
    }

    /// The same when the app left while the wipe was still finishing.
    func testAMethodWipeAbandonedWhileFinishingSaysWhatItRemoved() async {
        let held = HeldLogRead(service(challenging: "/m-2"))
        ChallengeOnePath.methodList = ChallengeOnePath.twoMethods
        let model = UserActionsModel(target: jane, provider: held, tapIssuer: DemoTemporaryAccessPassService())
        model.confirmed(.authenticationWipe)
        await settle { held.waiting > 0 }
        model.abandonChallenge()
        held.release()
        await settle { model.working == nil }
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.error(for: .removeMethods), removedLine)
    }

    /// Skipped while its sign-in step waited: the step says which method went before the skip.
    func testASkippedMethodWipeSaysWhatItRemovedBesideTheStep() async {
        let model = model(challenging: "/m-2")
        ChallengeOnePath.methodList = ChallengeOnePath.twoMethods
        model.confirmed(.authenticationWipe)
        await settle { model.pendingChallenge != nil }
        model.skip(.removeMethods)
        XCTAssertEqual(model.status(of: .removeMethods), .skipped)
        XCTAssertEqual(model.note(for: .removeMethods), "Removed before the step was skipped: Phone.")
    }

    /// Skipped while the wipe was still finishing: the same.
    func testAMethodWipeSkippedWhileFinishingSaysWhatItRemoved() async {
        let held = HeldLogRead(service(challenging: "/m-2"))
        ChallengeOnePath.methodList = ChallengeOnePath.twoMethods
        let model = UserActionsModel(target: jane, provider: held, tapIssuer: DemoTemporaryAccessPassService())
        model.confirmed(.authenticationWipe)
        await settle { held.waiting > 0 }
        model.skip(.removeMethods)
        held.release()
        await settle { model.working == nil }
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.note(for: .removeMethods), "Removed before the step was skipped: Phone.")
    }

    /// A wipe that removed nothing before its challenge keeps the plain line.
    func testAnAbandonedWipeThatRemovedNothingKeepsThePlainLine() async {
        let model = model(challenging: "/m-1")
        model.confirmed(.authenticationWipe)
        await settle { model.pendingChallenge != nil }
        model.abandonChallenge()
        XCTAssertEqual(model.error(for: .removeMethods), UserActionsModel.notSentLine)
    }

    // MARK: - L1 (1), from Q23e review R1-4: which mark each line in Actions gets

    /// A done action's note is shown in Actions with the success mark.
    func testADoneActionsNoteGetsTheSuccessMark() async {
        let model = model(challenging: "/never")
        model.confirmed(.revokeSessions)
        await settle { model.note != nil }
        XCTAssertEqual(model.actionsLines, [.init(text: UserActionKind.revokeSessions.successCopy, mark: UserActionsModel.successMark)])
    }

    /// Remove all sign-in methods skipped while its sign-in step waited, after one method
    /// went: the line saying which went is shown without the success mark, in Actions as
    /// beside the step.
    func testASkippedMethodWipesLineDoesNotGetTheSuccessMark() async {
        let model = model(challenging: "/m-2")
        ChallengeOnePath.methodList = ChallengeOnePath.twoMethods
        model.confirmed(.authenticationWipe)
        await settle { model.pendingChallenge != nil }
        model.skip(.removeMethods)
        let line = "Removed before the step was skipped: Phone."
        XCTAssertEqual(model.actionsLines, [.init(text: line, mark: UserActionsModel.notDoneMark)])
        XCTAssertNotEqual(UserActionsModel.notDoneMark, UserActionsModel.successMark)
        XCTAssertEqual(model.note(for: .removeMethods), line, "still said beside the step")
    }

    /// The same when the skip lands while the wipe is still finishing.
    func testAMethodWipeSkippedWhileFinishingDoesNotGetTheSuccessMark() async {
        let held = HeldLogRead(service(challenging: "/m-2"))
        ChallengeOnePath.methodList = ChallengeOnePath.twoMethods
        let model = UserActionsModel(target: jane, provider: held, tapIssuer: DemoTemporaryAccessPassService())
        model.confirmed(.authenticationWipe)
        await settle { held.waiting > 0 }
        model.skip(.removeMethods)
        held.release()
        await settle { model.working == nil }
        XCTAssertEqual(model.actionsLines, [.init(text: "Removed before the step was skipped: Phone.", mark: UserActionsModel.notDoneMark)])
    }
}
