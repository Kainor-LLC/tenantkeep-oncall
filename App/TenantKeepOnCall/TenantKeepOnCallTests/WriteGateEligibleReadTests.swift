import XCTest
import AuthKit
import ActionGateKit
import DeviceActionsKit
import UserActionsKit
import CredentialKit
import PlatformSecurity
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// L5: a write Microsoft refused, with no role active, while the read of what could be
// activated was cut off or failed. The device and person action screens say that read was
// not answered, with Try again, instead of saying the account cannot do this; a read that
// found nothing eligible still says the account cannot. No gate step changes: the write is
// sent once and refused by Microsoft, and Try again starts the action from its confirmation.
// These run the screens' models through the live services, the runner and the real
// `GraphRoleGate`, with only Graph and the PIM read stood in.

private final class AnyToken: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Graph: no active roles for the role read, 403 for every write. Each write is recorded.
/// A read whose path holds `failingRead` answers 503.
private final class RefusesEveryWrite: URLProtocol {
    nonisolated(unsafe) static var writes: [String] = []
    nonisolated(unsafe) static var failingRead: String?
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let method = request.httpMethod ?? "GET"
        let path = (request.url?.path ?? "").replacingOccurrences(of: "/v1.0", with: "").replacingOccurrences(of: "/beta", with: "")
        let isWrite = method != "GET"
        if isWrite { Self.lock.withLock { Self.writes.append(method + " " + path) } }
        let readFails = !isWrite && Self.lock.withLock { Self.failingRead.map { path.contains($0) } ?? false }
        let response = HTTPURLResponse(url: request.url!, statusCode: isWrite ? 403 : (readFails ? 503 : 200), httpVersion: nil,
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((isWrite ? "{\"error\":{\"code\":\"Forbidden\"}}" : "{\"value\":[]}").utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: [String] { lock.withLock { writes } }
    static func reset() { lock.withLock { writes = []; failingRead = nil } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [RefusesEveryWrite.self]
        return URLSession(configuration: cfg)
    }
}

/// The PIM read of what can be activated, answering or throwing as told.
private struct ScriptedEligibility: PrivilegedAccessProviding {
    let answer: Result<[EligibleAccess], PrivilegedAccessError>
    func eligibleAccess() async throws -> [EligibleAccess] { try answer.get() }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?, duration: String,
                  policy: ActivationPolicy?) async throws -> ActivationOutcome { throw GraphError.notAuthorized }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw GraphError.notAuthorized
    }
}

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

@MainActor
final class WriteGateEligibleReadTests: XCTestCase {

    private let device = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                            ownerType: "company", hasEntraIdentity: true)
    private let jane = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")
    private let restartPath = "POST /deviceManagement/managedDevices/md-1/rebootNow"
    private let revokePath = "POST /users/u-jane/revokeSignInSessions"

    private static let cutOff: Result<[EligibleAccess], PrivilegedAccessError> = .failure(.cancelled)
    private static let failed: Result<[EligibleAccess], PrivilegedAccessError> = .failure(.transport)
    private static let noneEligible: Result<[EligibleAccess], PrivilegedAccessError> = .failure(.noEligibleAccess)

    override func setUp() async throws {
        await resetManagedConfiguration()
        RefusesEveryWrite.reset()
    }

    private func live(_ answer: Result<[EligibleAccess], PrivilegedAccessError>) -> (GraphClient, ActionRunner, InMemoryShiftLog) {
        let log = InMemoryShiftLog()
        let graph = GraphClient(auth: AnyToken(), session: RefusesEveryWrite.session(), retryPolicy: .none)
        let gate = GraphRoleGate(graph: graph, privileged: ScriptedEligibility(answer: answer))
        return (graph, ActionRunner(graph: graph, gate: gate, log: log, tenantId: { "tenant-1" }), log)
    }

    /// The runner over the real PIM read of both surfaces, through the same Graph stand-in.
    private func liveWithPIM() -> (GraphClient, ActionRunner, InMemoryShiftLog) {
        let log = InMemoryShiftLog()
        let graph = GraphClient(auth: AnyToken(), session: RefusesEveryWrite.session(), retryPolicy: .none)
        let pim = PrivilegedAccessService(auth: AnyToken(), session: RefusesEveryWrite.session())
        return (graph, ActionRunner(graph: graph, gate: GraphRoleGate(graph: graph, privileged: pim), log: log,
                                    tenantId: { "tenant-1" }), log)
    }

    private func deviceModel(_ answer: Result<[EligibleAccess], PrivilegedAccessError>) -> DeviceActionsModel {
        deviceModel(live(answer))
    }

    private func deviceModel(_ parts: (GraphClient, ActionRunner, InMemoryShiftLog)) -> DeviceActionsModel {
        let (graph, runner, log) = parts
        return DeviceActionsModel(target: device,
                                  provider: DeviceActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }),
                                  authenticate: { _ in .authenticated })
    }

    private func userModel(_ answer: Result<[EligibleAccess], PrivilegedAccessError>) -> UserActionsModel {
        userModel(live(answer))
    }

    private func userModel(_ parts: (GraphClient, ActionRunner, InMemoryShiftLog)) -> UserActionsModel {
        let (graph, runner, log) = parts
        return UserActionsModel(target: jane, provider: UserActionsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" }),
                                tapIssuer: DemoTemporaryAccessPassService())
    }

    private func restart(on model: DeviceActionsModel) async {
        model.confirmed(.restart)
        await settle { model.working == nil && model.errorMessage != nil }
    }

    private func revoke(on model: UserActionsModel) async {
        model.confirmed(.revokeSessions)
        await settle { model.working == nil && model.errorMessage != nil }
    }

    // MARK: - the device screen

    func testADeviceActionRefusedWhileTheEligibleReadWasCutOffSaysSoWithTryAgain() async {
        let model = deviceModel(Self.cutOff)
        await restart(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [restartPath], "the write is sent once, and Microsoft refuses it")
        XCTAssertEqual(model.errorMessage, EligibleRead.cutOff.refusedLine)
        XCTAssertEqual(model.errorMessage, "Microsoft refused this request. Checking which roles you could activate was cut off before Microsoft answered, so TenantKeep doesn't know yet whether one would allow it. Try again.")
        XCTAssertEqual(model.tryAgainKind, .restart)
        XCTAssertEqual(model.eligibleForActivation, [])
    }

    func testADeviceActionRefusedWhileTheEligibleReadFailedSaysSoWithTryAgain() async {
        let model = deviceModel(Self.failed)
        await restart(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [restartPath])
        XCTAssertEqual(model.errorMessage, "Microsoft refused this request. TenantKeep couldn't check which roles you could activate, so it doesn't know whether one would allow it. Try again.")
        XCTAssertEqual(model.tryAgainKind, .restart)
    }

    func testADeviceActionRefusedWithNothingEligibleStillSaysTheAccountCannot() async {
        let model = deviceModel(Self.noneEligible)
        await restart(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [restartPath])
        XCTAssertEqual(model.errorMessage, "Your account can't do this. It needs a role such as Intune Administrator.")
        XCTAssertNil(model.tryAgainKind, "nothing to try again: Microsoft answered")
    }

    /// Through the real PIM read: the roles surface failed and the groups surface was empty.
    /// That is a failed read, not nothing eligible (review 1, R1-1).
    func testADeviceActionRefusedWhileOnePIMSurfaceFailedSaysTheReadFailed() async {
        RefusesEveryWrite.failingRead = "roleEligibilitySchedules"
        let model = deviceModel(liveWithPIM())
        await restart(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [restartPath])
        XCTAssertEqual(model.errorMessage, EligibleRead.failed.refusedLine)
        XCTAssertEqual(model.tryAgainKind, .restart)
    }

    /// Both surfaces read empty through the real PIM read: nothing eligible, as before.
    func testADeviceActionRefusedWithBothPIMSurfacesEmptySaysTheAccountCannot() async {
        let model = deviceModel(liveWithPIM())
        await restart(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [restartPath])
        XCTAssertEqual(model.errorMessage, "Your account can't do this. It needs a role such as Intune Administrator.")
        XCTAssertNil(model.tryAgainKind)
    }

    /// Try again opens the confirmation again and sends nothing on its own. The offer goes
    /// once another line replaces the one it belongs to.
    func testDeviceTryAgainStartsFromTheConfirmationAndSendsNothing() async {
        let model = deviceModel(Self.cutOff)
        await restart(on: model)
        XCTAssertEqual(model.tryAgainKind, .restart)
        model.tryAgain()
        XCTAssertEqual(model.confirming, .restart, "the confirmation opens again")
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(RefusesEveryWrite.sent, [restartPath], "nothing more sent until the person confirms")

        model.confirmed(.restart)
        await settle { model.working == nil && RefusesEveryWrite.sent.count == 2 }
        await settle { model.working == nil && model.errorMessage != nil }
        XCTAssertEqual(RefusesEveryWrite.sent, [restartPath, restartPath], "sent once more, on the confirmation")
        XCTAssertEqual(model.tryAgainKind, .restart)
    }

    // MARK: - a person's screen

    func testAPersonsActionRefusedWhileTheEligibleReadWasCutOffSaysSoWithTryAgain() async {
        let model = userModel(Self.cutOff)
        await revoke(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [revokePath], "the write is sent once, and Microsoft refuses it")
        XCTAssertEqual(model.errorMessage, EligibleRead.cutOff.refusedLine)
        XCTAssertEqual(model.tryAgainKind, .revokeSessions)
        XCTAssertEqual(model.eligibleForActivation, [])
        XCTAssertEqual(model.error(for: .revokeSessions), EligibleRead.cutOff.refusedLine, "the leaver checklist says the same beside the step")
    }

    func testAPersonsActionRefusedWhileTheEligibleReadFailedSaysSoWithTryAgain() async {
        let model = userModel(Self.failed)
        await revoke(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [revokePath])
        XCTAssertEqual(model.errorMessage, EligibleRead.failed.refusedLine)
        XCTAssertEqual(model.tryAgainKind, .revokeSessions)
    }

    func testAPersonsActionRefusedWithNothingEligibleStillSaysTheAccountCannot() async {
        let model = userModel(Self.noneEligible)
        await revoke(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [revokePath])
        XCTAssertEqual(model.errorMessage, "Your account can't do this to this person. Admins can only be changed by a higher role.")
        XCTAssertNil(model.tryAgainKind)
    }

    /// The mirror: the groups surface failed and the roles surface was empty.
    func testAPersonsActionRefusedWhileOnePIMSurfaceFailedSaysTheReadFailed() async {
        RefusesEveryWrite.failingRead = "group/eligibilitySchedules"
        let model = userModel(liveWithPIM())
        await revoke(on: model)
        XCTAssertEqual(RefusesEveryWrite.sent, [revokePath])
        XCTAssertEqual(model.errorMessage, EligibleRead.failed.refusedLine)
        XCTAssertEqual(model.tryAgainKind, .revokeSessions)
    }

    func testPersonTryAgainStartsFromTheConfirmationAndSendsNothing() async {
        let model = userModel(Self.failed)
        await revoke(on: model)
        model.tryAgain()
        XCTAssertEqual(model.confirming, .revokeSessions, "the confirmation opens again")
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(RefusesEveryWrite.sent, [revokePath], "nothing more sent until the person confirms")
    }
}
