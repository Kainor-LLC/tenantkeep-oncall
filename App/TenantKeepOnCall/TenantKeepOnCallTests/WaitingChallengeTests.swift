import XCTest
import AuthKit
import ActionGateKit
import DeviceActionsKit
import UserActionsKit
import CredentialKit
import PlatformSecurity
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// The leaver checklist and the device screen around a waiting sign-in step (Q9b, from Q9's
// review). A confirmed retire or wipe drops a retire or wipe waiting on a sign-in step on the
// same device, and nothing is resumed during the countdown, so the confirmed one is sent once
// and the other not at all. The checklist says beside a step what its action came to,
// including a dropped sign-in step, and offers Activate your role beside a step refused for a
// role. A waiting step can be skipped, and a skipped step is never resumed. A resume that is
// sent clears the sign-in step's sentence. These run the screens' models through the live
// services and the gate's runner.

/// Every token answers; one asked with claims is the sign-in.
private final class AnyToken: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Graph: the first write to a path ending in `challengedSuffix` meets a claims challenge;
/// every other write is accepted. Each write is recorded as "METHOD path".
private final class OnePathChallenged: URLProtocol {
    nonisolated(unsafe) static var challengedSuffix = ""
    nonisolated(unsafe) static var challenged = false
    nonisolated(unsafe) static var writes: [String] = []
    static let lock = NSLock()
    static let claims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let method = request.httpMethod ?? "GET"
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
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((isWrite ? "" : "{}").utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: [String] { lock.withLock { writes } }
    static func reset(challenging suffix: String) {
        lock.withLock { challengedSuffix = suffix; challenged = false; writes = [] }
    }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [OnePathChallenged.self]
        return URLSession(configuration: cfg)
    }
}

/// No role check: Graph decides, as for a tenant whose roles cannot be read.
private struct GraphDecides: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { throw ActionGateError.gateUnavailable }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// No role active, User Administrator eligible: a user action comes back `.needsActivation`.
private struct EligibleNotActive: RoleGateChecking {
    static let userAdministrator = EligibleAccess(
        id: "elig-1", kind: .directoryRole(roleDefinitionId: UserActionRoles.userAdministrator, directoryScopeId: "/"),
        displayName: "User Administrator", eligibilityEndsAt: nil)
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [Self.userAdministrator] }
}

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

@MainActor
final class WaitingChallengeTests: XCTestCase {

    private let device = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                            ownerType: "company", hasEntraIdentity: true)
    private let jane = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")
    private var retirePath: String { "POST /deviceManagement/managedDevices/md-1/retire" }
    private var wipePath: String { "POST /deviceManagement/managedDevices/md-1/wipe" }
    private var revokePath: String { "POST /users/u-jane/revokeSignInSessions" }

    private func runner(gate: any RoleGateChecking = GraphDecides()) -> (GraphClient, ActionRunner, InMemoryShiftLog) {
        let log = InMemoryShiftLog()
        let graph = GraphClient(auth: AnyToken(), session: OnePathChallenged.session(), retryPolicy: .none)
        let runner = ActionRunner(graph: graph, gate: gate, log: log, tenantId: { "tenant-1" })
        return (graph, runner, log)
    }

    private func deviceModel(challenging suffix: String) -> DeviceActionsModel {
        OnePathChallenged.reset(challenging: suffix)
        let (graph, runner, log) = runner()
        return DeviceActionsModel(target: device,
                                  provider: DeviceActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }),
                                  authenticate: { _ in .authenticated })
    }

    private func userModel(challenging suffix: String, gate: any RoleGateChecking = GraphDecides()) -> UserActionsModel {
        OnePathChallenged.reset(challenging: suffix)
        let (graph, runner, log) = runner(gate: gate)
        return UserActionsModel(target: jane, provider: UserActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }),
                                tapIssuer: DemoTemporaryAccessPassService())
    }

    /// The destructive tier as the person goes through it: the tap, the name typed back, the
    /// app lock (answered by the stand-in), and the countdown, left running.
    private func startDestructive(_ kind: DeviceActionKind, on model: DeviceActionsModel) async {
        model.tapped(kind)
        XCTAssertEqual(model.destructive, kind, "the typed-name sheet opens")
        model.typedName = device.deviceName
        Task { await model.destructiveConfirmed(kind) }
        await settle { model.undoing == kind }
        XCTAssertEqual(model.undoing, kind, "the undo countdown runs")
    }

    private func finishCountdown(on model: DeviceActionsModel) async {
        model.sendNow()
        await settle { model.undoing == nil && model.working == nil && (model.note != nil || model.errorMessage != nil) }
    }

    // MARK: - (a) a confirmed wipe is never dropped or doubled

    /// Retire meets a sign-in step; the person then confirms Wipe. The waiting retire is
    /// dropped at that confirmation, Continue sign-in during the countdown sends nothing, and
    /// the wipe is sent once, with its own word.
    func testConfirmingAWipeDropsAWaitingRetireAndTheWipeIsSentOnce() async {
        let model = deviceModel(challenging: "/retire")
        await startDestructive(.retire, on: model)
        await finishCountdown(on: model)
        XCTAssertEqual(model.pendingChallenge?.kind, .retire, "the retire waits on a sign-in step")

        await startDestructive(.wipe, on: model)
        XCTAssertNil(model.pendingChallenge, "the waiting retire is dropped when the wipe is confirmed")
        await model.continueSignIn()
        XCTAssertEqual(OnePathChallenged.sent, [retirePath], "nothing resumed during the countdown")

        await finishCountdown(on: model)
        XCTAssertEqual(OnePathChallenged.sent, [retirePath, wipePath], "the retire once, challenged; the wipe once")
        XCTAssertEqual(model.note, DeviceActionKind.wipe.successCopy)
        XCTAssertNil(model.errorMessage)
        XCTAssertNil(model.pendingChallenge)
    }

    /// The same the other way round: a waiting wipe is dropped when a retire is confirmed.
    func testConfirmingARetireDropsAWaitingWipe() async {
        let model = deviceModel(challenging: "/wipe")
        await startDestructive(.wipe, on: model)
        await finishCountdown(on: model)
        XCTAssertEqual(model.pendingChallenge?.kind, .wipe)

        await startDestructive(.retire, on: model)
        XCTAssertNil(model.pendingChallenge)
        await model.continueSignIn()
        await finishCountdown(on: model)
        XCTAssertEqual(OnePathChallenged.sent, [wipePath, retirePath])
        XCTAssertEqual(model.note, DeviceActionKind.retire.successCopy)
    }

    // MARK: - (e) a resume that is sent clears the sign-in step's sentence

    func testAResumedDeviceActionShowsItsNoteAndNotTheSignInSentence() async {
        let model = deviceModel(challenging: "/rebootNow")
        model.confirmed(.restart)
        await settle { model.pendingChallenge != nil }
        XCTAssertNotNil(model.errorMessage, "the sign-in step is said")
        await model.continueSignIn()
        XCTAssertEqual(model.note, DeviceActionKind.restart.successCopy)
        XCTAssertNil(model.errorMessage, "the sign-in step's sentence is gone once the resume is sent")
    }

    func testAResumedUserActionShowsItsNoteAndNotTheSignInSentence() async {
        let model = userModel(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.errorMessage, UserActionsModel.challengeLine)
        await model.continueSignIn()
        XCTAssertEqual(model.note, UserActionKind.revokeSessions.successCopy)
        XCTAssertNil(model.errorMessage, "the sign-in step's sentence is gone once the resume is sent")
        XCTAssertEqual(model.note(for: .revokeSessions), UserActionKind.revokeSessions.successCopy, "said beside the step")
        XCTAssertNil(model.error(for: .revokeSessions))
    }

    // MARK: - (b) the checklist says beside the step what its action came to

    func testADroppedSignInStepIsSaidBesideItsStepAndNoOther() async {
        let model = userModel(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.error(for: .revokeSessions), UserActionsModel.challengeLine)

        model.abandonChallenge()
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .run)
        XCTAssertEqual(model.error(for: .revokeSessions), "Not sent. Start the action again when you are ready.")
        XCTAssertNil(model.error(for: .blockSignIn))
        XCTAssertNil(model.error(for: .removeMethods))
        XCTAssertNil(model.error(for: .devices), "not a user action")
    }

    /// Q9b review, R1-1: Revoke sessions waits on a sign-in step and the person runs Block
    /// sign-in. The wait is dropped, and the checklist says so beside Revoke sessions while
    /// Block sign-in shows its own outcome. Running Revoke again clears the line.
    func testAWaitingStepDroppedBecauseAnotherStepRanSaysSoBesideIt() async {
        let model = userModel(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }

        model.confirmed(.blockSignIn)
        await settle { model.status(of: .blockSignIn) != .pending }
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .run)
        XCTAssertEqual(model.error(for: .revokeSessions), UserActionsModel.notSentLine, "said beside the dropped step")
        XCTAssertEqual(model.note(for: .blockSignIn), UserActionKind.blockSignIn.successCopy)
        XCTAssertNil(model.error(for: .blockSignIn))
        XCTAssertNil(model.error(for: .removeMethods))

        model.confirmed(.revokeSessions)
        await settle { model.status(of: .revokeSessions) != .pending }
        XCTAssertNil(model.error(for: .revokeSessions), "started again: the line goes")
        XCTAssertEqual(OnePathChallenged.sent, [revokePath, "PATCH /users/u-jane", revokePath])
    }

    // MARK: - (c) a step refused for a role offers Activate your role

    func testAStepRefusedForARoleOffersActivationBesideThatStep() async {
        let model = userModel(challenging: "/never", gate: EligibleNotActive())
        model.confirmed(.blockSignIn)
        await settle { model.status(of: .blockSignIn) != .pending }
        XCTAssertEqual(model.status(of: .blockSignIn), .failed("role not active"))
        XCTAssertEqual(model.eligibleForActivation, [EligibleNotActive.userAdministrator])
        XCTAssertTrue(model.offersActivation(for: .blockSignIn))
        XCTAssertFalse(model.offersActivation(for: .revokeSessions))
        XCTAssertFalse(model.offersActivation(for: .removeMethods))
        XCTAssertEqual(model.error(for: .blockSignIn), "Your role for this isn't active. Activate it, then try again.")
        XCTAssertEqual(OnePathChallenged.sent, [], "nothing sent")
    }

    // MARK: - (d) a waiting step can be skipped, and is then never resumed

    func testAWaitingStepCanBeSkippedAndIsNotResumed() async {
        let model = userModel(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .continueSignIn)

        model.skip(.revokeSessions)
        XCTAssertEqual(model.status(of: .revokeSessions), .skipped)
        XCTAssertNil(model.pendingChallenge, "the wait is dropped with the skip")
        await model.continueSignIn()
        XCTAssertEqual(OnePathChallenged.sent, [revokePath], "nothing resumed after the skip")

        model.skipped.remove(.revokeSessions)
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .run, "undoing the skip starts from the confirmation")
    }

    /// Skipping another step leaves the waiting one waiting.
    func testSkippingAnotherStepLeavesTheWaitingOne() async {
        let model = userModel(challenging: "/revokeSignInSessions")
        model.confirmed(.revokeSessions)
        await settle { model.pendingChallenge != nil }
        model.skip(.removeMethods)
        XCTAssertEqual(model.pendingChallenge?.kind, .revokeSessions)
        XCTAssertEqual(model.leaverControl(for: .revokeSessions), .continueSignIn)
    }

    // MARK: - Q23 item (28): an undone action is not shown as a success

    /// A retire undone in its ten seconds says it was cancelled apart from the success note,
    /// which the screen shows with the success mark, and nothing is sent.
    func testAnUndoneDeviceActionIsSaidApartFromTheSuccessNote() async {
        let model = deviceModel(challenging: "/never")
        await startDestructive(.retire, on: model)
        model.undo()
        await settle { model.undoing == nil && model.cancelled != nil }
        XCTAssertEqual(model.cancelled, "Retire cancelled. Nothing was sent.")
        XCTAssertNil(model.note, "not shown with the success mark")
        XCTAssertEqual(OnePathChallenged.sent, [], "nothing sent")

        // The next action clears it.
        model.confirmed(.restart)
        await settle { model.note != nil }
        XCTAssertNil(model.cancelled)
    }

    /// The same for a person's sign-in method wipe, in Actions and beside the checklist step.
    func testAnUndoneUserActionIsSaidApartFromTheSuccessNote() async {
        OnePathChallenged.reset(challenging: "/never")
        let (graph, runner, log) = runner()
        let model = UserActionsModel(target: jane, provider: UserActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }),
                                     tapIssuer: DemoTemporaryAccessPassService(), authenticate: { _ in .authenticated })
        model.tapped(.authenticationWipe)
        XCTAssertEqual(model.destructive, .authenticationWipe)
        model.typedUPN = jane.userPrincipalName
        let confirming = Task { await model.destructiveConfirmed(.authenticationWipe) }
        await settle { model.undoing == .authenticationWipe }
        XCTAssertEqual(model.undoing, .authenticationWipe, "the undo countdown runs")
        model.undo()
        await confirming.value
        let line = UserActionKind.authenticationWipe.title + " cancelled. Nothing was sent."
        XCTAssertEqual(model.cancelled, line)
        XCTAssertNil(model.note, "not shown with the success mark")
        XCTAssertEqual(model.actionsLines, [.init(text: line, mark: UserActionsModel.notDoneMark)],
                       "Actions shows it with the not-done mark (L1)")
        XCTAssertEqual(model.note(for: .removeMethods), line, "said beside the step")
        XCTAssertEqual(OnePathChallenged.sent, [], "nothing sent")
    }
}
