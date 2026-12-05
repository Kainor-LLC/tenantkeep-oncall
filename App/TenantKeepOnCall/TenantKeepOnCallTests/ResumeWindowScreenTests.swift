import XCTest
import AuthKit
import ActionGateKit
import DeviceActionsKit
import UserActionsKit
import GroupWritesKit
import CredentialKit
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// A resumed write stays good for five minutes from its confirmation (V2.1-PLAN.md, item 5,
// D3). The package's ResumeWindowTests run the runner's clock; these run the screens: the
// moment each one keeps is the person's confirmation, Continue sign-in after five minutes
// sends nothing and says so, and the action then asks for its confirmation again. Device
// actions and user actions go through their live services and the gate's runner, on a clock
// the test moves ahead of the phone's.

/// How far the runner's clock is ahead of the phone's.
private final class Ahead: @unchecked Sendable {
    private let lock = NSLock()
    private var seconds: TimeInterval = 0
    var now: Date { lock.withLock { Date().addingTimeInterval(seconds) } }
    func by(_ value: TimeInterval) { lock.withLock { seconds = value } }
    func more(_ value: TimeInterval) { lock.withLock { seconds += value } }
}

/// Silent tokens answer, and can be told to take time; a token with claims is the sign-in.
private final class ClockedAuth: AuthManaging, @unchecked Sendable {
    let ahead: Ahead
    private let lock = NSLock()
    private var signIns = 0
    private var firstSilentTakes: TimeInterval = 0
    private var firstSilentWaits: Duration = .zero
    private var firstTokenDone: Date?
    var claimsSignIns: Int { lock.withLock { signIns } }
    /// When, on the phone's clock, the first send had its token and went.
    var firstSendWent: Date? { lock.withLock { firstTokenDone } }
    init(ahead: Ahead) { self.ahead = ahead }
    /// The next silent token, the one the first send asks for, takes this long on the
    /// runner's clock, and `waits` of real time on the phone's.
    func firstSendTakes(_ seconds: TimeInterval, waits: Duration = .zero) {
        lock.withLock { firstSilentTakes = seconds; firstSilentWaits = waits }
    }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let (takes, waits): (TimeInterval, Duration) = lock.withLock {
            let t = (firstSilentTakes, firstSilentWaits); firstSilentTakes = 0; firstSilentWaits = .zero; return t
        }
        if waits > .zero { try? await Task.sleep(for: waits) }
        ahead.more(takes)
        lock.withLock { if firstTokenDone == nil { firstTokenDone = Date() } }
        return "token"
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        guard claims != nil else { return try await token(scopes: scopes, allowInteractive: allowInteractive) }
        lock.withLock { signIns += 1 }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Graph: the first write meets a claims challenge, every later one is accepted, and a read
/// gets an empty object.
private final class FirstWriteChallenged: URLProtocol {
    nonisolated(unsafe) static var writes = 0
    static let lock = NSLock()
    static let claims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
    static let oneMethod = ##"{"value":[{"id":"m-1","@odata.type":"#microsoft.graph.phoneAuthenticationMethod"}]}"##
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let isWrite = (request.httpMethod ?? "GET") != "GET"
        let n: Int = Self.lock.withLock {
            if isWrite { Self.writes += 1 }
            return Self.writes
        }
        var headers: [String: String] = [:]
        let status: Int
        if isWrite && n == 1 {
            status = 401
            headers["WWW-Authenticate"] = "Bearer realm=\"\", error=\"insufficient_claims\", claims=\"" + Data(Self.claims.utf8).base64EncodedString() + "\""
        } else {
            status = isWrite ? 204 : 200
        }
        // The sign-in method wipe lists one method it can remove.
        let isMethods = !isWrite && (request.url?.path ?? "").hasSuffix("/authentication/methods")
        let body = isWrite ? "" : (isMethods ? Self.oneMethod : "{}")
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sentWrites: Int { lock.withLock { writes } }
    static func reset() { lock.withLock { writes = 0 } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [FirstWriteChallenged.self]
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
final class ResumeWindowScreenTests: XCTestCase {

    private var ahead: Ahead!
    private var auth: ClockedAuth!
    private var log: InMemoryShiftLog!
    private var runner: ActionRunner!
    private var graph: GraphClient!
    private let device = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows)
    private let jane = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")

    override func setUp() {
        super.setUp()
        FirstWriteChallenged.reset()
        ahead = Ahead()
        auth = ClockedAuth(ahead: ahead)
        log = InMemoryShiftLog()
        graph = GraphClient(auth: auth, session: FirstWriteChallenged.session(), retryPolicy: .none)
        runner = ActionRunner(graph: graph, gate: LetGraphDecide(), log: log, tenantId: { "tenant-1" }, now: { [ahead] in ahead!.now })
    }

    private func deviceModel() -> DeviceActionsModel {
        DeviceActionsModel(target: device, provider: DeviceActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }))
    }

    private func userModel() -> UserActionsModel {
        UserActionsModel(target: jane, provider: UserActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }),
                         tapIssuer: DemoTemporaryAccessPassService())
    }

    private func lastLogLine() async -> String? {
        await log.entries(tenantId: "tenant-1").first?.outcome
    }

    /// A second of real time passes after the challenge, then the runner's clock is set so
    /// the kept moment is five minutes and half a second old while a moment taken at the
    /// Continue sign-in tap is not yet five minutes old. Only a resume handed the kept
    /// moment is refused; one handed any moment taken at the tap would be sent (review-1,
    /// R1-1).
    private func runOutOnlyTheKeptMoment(_ confirmedAt: Date) async {
        try? await Task.sleep(for: .seconds(1))
        ahead.by(ResumeWindow.seconds + 0.5 - Date().timeIntervalSince(confirmedAt))
    }

    // MARK: - device actions

    /// Restart is the confirm tier: its confirmation is the dialog's button.
    private func confirmRestartAndMeetTheChallenge(_ model: DeviceActionsModel) async -> Date {
        let before = Date()
        model.confirmed(.restart)
        // The challenge is on screen before the send has ended: `handle` still reads the
        // shift log, and Continue sign-in does nothing while `working` is set. Wait for both,
        // or a loaded machine taps it in that gap and the resume never runs.
        await settle { model.pendingChallenge != nil && model.working == nil }
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1)
        guard let pending = model.pendingChallenge else {
            XCTFail("expected Continue sign-in, got \(String(describing: model.errorMessage))")
            return before
        }
        XCTAssertGreaterThanOrEqual(pending.confirmedAt, before)
        XCTAssertLessThanOrEqual(pending.confirmedAt, Date())
        return pending.confirmedAt
    }

    func testADeviceActionResumedAtFourMinutesFiftySends() async {
        let model = deviceModel()
        _ = await confirmRestartAndMeetTheChallenge(model)
        ahead.by(4 * 60 + 50)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 2)
        XCTAssertEqual(model.note, DeviceActionKind.restart.successCopy)
        let line = await lastLogLine()
        XCTAssertEqual(line, "requested")
    }

    func testADeviceActionResumedAtFiveMinutesTenSendsNothingAndAsksForTheConfirmationAgain() async {
        let model = deviceModel()
        _ = await confirmRestartAndMeetTheChallenge(model)
        ahead.by(5 * 60 + 10)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1, "nothing sent")
        XCTAssertEqual(auth.claimsSignIns, 0, "no sign-in opened")
        XCTAssertNil(model.pendingChallenge, "no Continue sign-in left on screen")
        XCTAssertEqual(model.errorMessage, ActionFailure.confirmationExpired.description)
        let line = await lastLogLine()
        XCTAssertEqual(line, "not sent: confirmation expired")

        // Starting again asks for the confirmation, and sends nothing on the tap.
        model.tapped(.restart)
        XCTAssertEqual(model.confirming, .restart)
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1)
    }

    /// The first send took three minutes to meet its challenge. Two minutes ten after that
    /// is five minutes ten after the confirmation, which is the clock that counts. On the
    /// phone's clock it takes half a second, so the moment the screen keeps can be told
    /// from the challenge's.
    func testADeviceActionsClockIsItsConfirmationsNotItsChallenges() async {
        auth.firstSendTakes(3 * 60, waits: .milliseconds(500))
        let model = deviceModel()
        let confirmedAt = await confirmRestartAndMeetTheChallenge(model)
        let went = try? XCTUnwrap(auth.firstSendWent)
        XCTAssertLessThan(confirmedAt, (went ?? .distantPast).addingTimeInterval(-0.4),
                          "kept from the confirmation, not from when the challenge came back")
        ahead.more(2 * 60 + 10)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1)
        XCTAssertEqual(model.errorMessage, ActionFailure.confirmationExpired.description)
    }

    func testADeviceActionsResumeIsHandedTheKeptMomentNotTheTaps() async {
        let model = deviceModel()
        let confirmedAt = await confirmRestartAndMeetTheChallenge(model)
        await runOutOnlyTheKeptMoment(confirmedAt)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1, "nothing sent on the kept moment")
        XCTAssertEqual(model.errorMessage, ActionFailure.confirmationExpired.description)
    }

    // MARK: - user actions

    @discardableResult
    private func confirmRevokeAndMeetTheChallenge(_ model: UserActionsModel) async -> Date {
        await confirmAndMeetTheChallenge(.revokeSessions, model)
    }

    @discardableResult
    private func confirmAndMeetTheChallenge(_ kind: UserActionKind, _ model: UserActionsModel) async -> Date {
        let before = Date()
        model.confirmed(kind)
        await settle { model.pendingChallenge != nil }
        guard let pending = model.pendingChallenge else {
            XCTFail("expected Continue sign-in, got \(String(describing: model.errorMessage))")
            return before
        }
        XCTAssertEqual(pending.kind, kind)
        XCTAssertGreaterThanOrEqual(pending.confirmedAt, before)
        XCTAssertLessThanOrEqual(pending.confirmedAt, Date())
        return pending.confirmedAt
    }

    func testAUserActionResumedAtFourMinutesFiftySends() async {
        let model = userModel()
        await confirmRevokeAndMeetTheChallenge(model)
        ahead.by(4 * 60 + 50)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 2)
        XCTAssertEqual(model.note, UserActionKind.revokeSessions.successCopy)
    }

    func testAUserActionResumedAtFiveMinutesTenSendsNothingAndAsksForTheConfirmationAgain() async {
        auth.firstSendTakes(0, waits: .milliseconds(500))
        let model = userModel()
        await confirmRevokeAndMeetTheChallenge(model)
        let went = auth.firstSendWent ?? .distantPast
        XCTAssertLessThan(model.pendingChallenge?.confirmedAt ?? .distantFuture, went.addingTimeInterval(-0.4),
                          "kept from the confirmation, not from when the challenge came back")
        ahead.by(5 * 60 + 10)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1)
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.errorMessage, ActionFailure.confirmationExpired.description)
        XCTAssertEqual(model.status(of: .revokeSessions), .failed(ActionFailure.confirmationExpired.description),
                       "the leaver checklist's step is not ticked")
        let line = await lastLogLine()
        XCTAssertEqual(line, "not sent: confirmation expired")

        model.tapped(.revokeSessions)
        XCTAssertEqual(model.confirming, .revokeSessions)
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1)
    }

    func testAUserActionsResumeIsHandedTheKeptMomentNotTheTaps() async {
        let model = userModel()
        let confirmedAt = await confirmRevokeAndMeetTheChallenge(model)
        await runOutOnlyTheKeptMoment(confirmedAt)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1, "nothing sent on the kept moment")
        XCTAssertEqual(model.errorMessage, ActionFailure.confirmationExpired.description)
    }

    // MARK: - sign-in method wipe

    /// The wipe lists one method; its removal meets the challenge. `confirmed` reaches the
    /// wipe without Face ID, so no stand-in for the biometric gate is needed.
    func testAWipeResumedAtFourMinutesFiftyRemovesTheMethod() async {
        let model = userModel()
        await confirmAndMeetTheChallenge(.authenticationWipe, model)
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1)
        ahead.by(4 * 60 + 50)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 2)
        XCTAssertEqual(model.wipeResult?.removed, ["Phone"])
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.status(of: .removeMethods), .done(UserActionKind.authenticationWipe.successCopy))
    }

    func testAWipesResumeIsHandedTheKeptMomentAndSendsNothingAfterFiveMinutes() async {
        let model = userModel()
        let confirmedAt = await confirmAndMeetTheChallenge(.authenticationWipe, model)
        await runOutOnlyTheKeptMoment(confirmedAt)
        await model.continueSignIn()
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1, "nothing sent on the kept moment")
        XCTAssertEqual(auth.claimsSignIns, 0, "no sign-in opened")
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.errorMessage, ActionFailure.confirmationExpired.description)
        XCTAssertEqual(model.status(of: .removeMethods), .failed(ActionFailure.confirmationExpired.description),
                       "the leaver checklist's step is not ticked")
        let line = await lastLogLine()
        XCTAssertEqual(line, "not sent: confirmation expired")

        // Starting again opens the destructive tier's typed address, and sends nothing on the tap.
        model.tapped(.authenticationWipe)
        XCTAssertEqual(model.destructive, .authenticationWipe)
        XCTAssertEqual(FirstWriteChallenged.sentWrites, 1)
    }

    // MARK: - group writes

    func testAGroupChangeKeepsItsConfirmationsMomentAndIsNotSentAfterFiveMinutes() async {
        let provider = ChallengedGroups(ahead: ahead)
        let model = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                      provider: provider, policy: GroupWritePolicy(mode: .all))
        await model.load()
        guard let group = model.groups.first(where: { model.decision($0, adding: false)?.isAllowed ?? false })
                ?? DemoGroupWritesProvider.groups.first else { return XCTFail("no group") }
        model.wantFacts(group)
        await settle { model.decision(group, adding: false) != nil }
        model.tapped(.remove, group)
        guard let pending = model.reviewing else { return XCTFail("the review sheet did not open") }
        XCTAssertNotEqual(model.tier(pending), .destructive, "a group the confirm tier covers")
        let before = Date()
        model.reviewed(pending)
        await settle { model.pendingChallenge != nil }
        guard let waiting = model.pendingChallenge else { return XCTFail("expected Continue sign-in") }
        XCTAssertGreaterThanOrEqual(waiting.confirmedAt, before)
        let challengedAt = await provider.challengedAt ?? .distantPast
        XCTAssertLessThan(waiting.confirmedAt, challengedAt.addingTimeInterval(-0.4),
                          "kept from the confirmation, not from when the challenge came back")

        ahead.by(5 * 60 + 10)
        await model.continueSignIn()
        let asked = await provider.resumedWith
        XCTAssertEqual(asked, waiting.confirmedAt, "the confirmation's moment, not the tap's")
        let sent = await provider.resumesSent
        XCTAssertEqual(sent, 0)
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.errorMessage, ActionFailure.confirmationExpired.description)
    }
}

/// The demo's groups, with every change challenged, and a resume decided on the test's clock
/// as the runner decides it.
private actor ChallengedGroups: GroupWritesProviding {
    let ahead: Ahead
    let demo = DemoGroupWritesProvider(latency: .milliseconds(1))
    private(set) var resumedWith: Date?
    private(set) var resumesSent = 0
    private(set) var challengedAt: Date?
    init(ahead: Ahead) { self.ahead = ahead }

    func groups(of member: GroupMember) async throws -> [DirectoryGroup] { try await demo.groups(of: member) }
    func search(_ text: String) async throws -> [DirectoryGroup] { try await demo.search(text) }
    func context(administrativeUnit: String) async -> GroupWriteContext { await demo.context(administrativeUnit: administrativeUnit) }
    func facts(for group: DirectoryGroup, in context: GroupWriteContext) async -> GroupFacts { await demo.facts(for: group, in: context) }
    /// Half a second to meet the challenge, so its moment can be told from the confirmation's.
    func run(_ action: WriteAction) async -> ActionOutcome {
        try? await Task.sleep(for: .milliseconds(500))
        challengedAt = Date()
        return .challenged(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#)!)
    }
    func resume(_ action: WriteAction, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        resumedWith = confirmedAt
        guard ResumeWindow.isOpen(confirmedAt: confirmedAt, now: ahead.now) else { return .failed(.confirmationExpired) }
        resumesSent += 1
        return .requested(requestId: "r")
    }
    func lastLogEntry(userId: String) async -> ShiftLogEntry? { nil }
}
