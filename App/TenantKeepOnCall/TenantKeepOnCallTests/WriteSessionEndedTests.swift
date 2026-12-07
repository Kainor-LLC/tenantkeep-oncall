import XCTest
import AuthKit
import ActionGateKit
import ApprovalsKit
import CredentialKit
import DeviceActionsKit
import DiagnosticsKit
import PlatformSecurity
import PrivilegedAccessKit
import UserActionsKit
@testable import TenantKeepOnCall

// Loop task 42c (Connor, 2026-12-06, "Yes, build 19"). A write whose token request meets
// Microsoft's end of the session fails as that end (`ActionFailure.sessionEnded`), where it
// failed as consent required and the screen said the organization had not granted a
// permission. Each write screen now says what a read that met the end says,
// `SessionStanding.endedSentence(heard:)`, with the window's sign-in beside it; the shift log
// records the write as not sent; and the client's record of the call says not authorized, as
// a read's does. These run the device actions and a person's actions through the real
// services, `ActionRunner` and `GraphClient`, over a sign-in that meets the end and a Graph
// stand-in that counts what reaches it: nothing does.

/// Every token request meets Microsoft's end, heard as told.
private struct EndingSignIn: AuthManaging {
    let heard: SessionEndHeard
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.sessionEnded(heard) }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Counts every request that reaches it, and answers each with a 500.
private final class CountingGraph: URLProtocol {
    nonisolated(unsafe) static var count = 0
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.count += 1 }
        let response = HTTPURLResponse(url: request.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountingGraph.self]
        return URLSession(configuration: cfg)
    }
    static var sent: Int { lock.withLock { count } }
}

/// No role is active and none is eligible: the gate lets Graph decide, as it does for a
/// tenant whose roles come through a group.
private struct NoRolesKnown: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

private final class CallRecords: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [GraphCallRecord] = []
    var all: [GraphCallRecord] { lock.withLock { list } }
    func add(_ record: GraphCallRecord) { lock.withLock { list.append(record) } }
}

/// One approval's decision, answered as told.
private final class AnsweringApprovals: ApprovalsProviding, @unchecked Sendable {
    let outcome: ActionOutcome
    init(_ outcome: ActionOutcome) { self.outcome = outcome }
    func pending() async throws -> [PendingApproval] { [] }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome { outcome }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

@MainActor
final class WriteSessionEndedTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let device = DeviceActionTarget(managedDeviceId: "dev-1", deviceName: "LT-FIELD-207", platform: .windows)
    private let person = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")

    override func setUp() {
        super.setUp()
        CountingGraph.lock.withLock { CountingGraph.count = 0 }
    }

    /// The pieces a live session builds for writes, over the sign-in and Graph stand-ins.
    private func gate(_ heard: SessionEndHeard) -> (graph: GraphClient, runner: ActionRunner, log: InMemoryShiftLog, records: CallRecords) {
        let records = CallRecords()
        let graph = GraphClient(auth: EndingSignIn(heard: heard), session: CountingGraph.session(),
                                observer: { records.add($0) }, ledger: SharedSessionLedger(),
                                sessionEnds: SessionEndRecord(defaults: nil))
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRolesKnown(), log: log, tenantId: { [tenant] in tenant })
        return (graph, runner, log, records)
    }

    // MARK: - device actions

    /// A restart from the device screen: the ended sentence for where the end was heard, the
    /// window's sign-in beside it, the shift log's line saying it was not sent, and nothing
    /// reached Graph. The client's record says not authorized, as a read's does.
    func testTheDeviceScreenSaysTheSignInEndedAndOffersSignIn() async {
        for heard in [SessionEndHeard.home, .customer("Contoso"), .customer(nil)] {
            CountingGraph.lock.withLock { CountingGraph.count = 0 }
            let parts = gate(heard)
            let service = DeviceActionsService(graph: parts.graph, runner: parts.runner, log: parts.log, tenantId: { [tenant] in tenant })
            let model = DeviceActionsModel(target: device, provider: service, authenticate: { _ in .authenticated })

            await model.run(.restart, confirmedAt: Date())

            XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: heard), "\(heard)")
            XCTAssertNotEqual(model.errorMessage, ActionFailure.consentRequired.description, "not a missing permission")
            XCTAssertEqual(model.writeEndHeard, heard, "\(heard): Sign in is offered")
            XCTAssertNil(model.pendingChallenge, "nothing to resume")
            XCTAssertNil(model.note)
            XCTAssertEqual(model.lastEntry?.outcome, "not sent: session ended", "\(heard)")
            XCTAssertEqual(model.lastEntry?.actionId, DeviceActionKind.restart.actionId)
            XCTAssertNil(model.lastEntry?.requestId)
            let entries = await parts.log.entries(tenantId: tenant)
            XCTAssertEqual(entries.count, 1, "one line for one write")
            XCTAssertEqual(CountingGraph.sent, 0, "\(heard): nothing reached Graph")
            let write = parts.records.all.last
            XCTAssertEqual(write?.method, .post)
            XCTAssertEqual(write?.refusal, .signInSessionEnded)
            XCTAssertEqual(write.map { GraphDiagnostics.event(for: $0).outcome }, .notAuthorized,
                           "\(heard): recorded as reads record an ended session")
        }
    }

    /// The Sign in beside the line goes with it: the next line the screen sets, a write
    /// refused for its own reason, takes it away, and a real consent refusal offers none.
    func testTheDeviceScreensSignInGoesWithItsLine() async {
        let model = DeviceActionsModel(target: device,
                                       provider: AnsweringDevice([.failed(.sessionEnded(.home)), .failed(.consentRequired)]),
                                       authenticate: { _ in .authenticated })
        await model.run(.restart, confirmedAt: Date())
        XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence)
        XCTAssertEqual(model.writeEndHeard, .home)

        await model.run(.restart, confirmedAt: Date())
        XCTAssertEqual(model.errorMessage, ActionFailure.consentRequired.description)
        XCTAssertNil(model.writeEndHeard, "a real consent refusal offers no sign-in")
    }

    // MARK: - a person's actions and the leaver checklist

    /// Revoke sessions from a person's actions: the ended sentence, Sign in beside it, the
    /// same beside the leaver checklist's step, the shift log's line, and nothing sent.
    func testAPersonsActionsAndTheLeaverStepSayTheSignInEnded() async {
        let heard = SessionEndHeard.customer("Contoso Ltd.")
        let parts = gate(heard)
        let service = UserActionsService(graph: parts.graph, runner: parts.runner, log: parts.log, tenantId: { [tenant] in tenant })
        let model = UserActionsModel(target: person, provider: service, tapIssuer: DemoTemporaryAccessPassService(),
                                     authenticate: { _ in .authenticated })

        model.confirmed(.revokeSessions)
        let deadline = ContinuousClock.now + .seconds(3)
        while model.errorMessage == nil, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }

        let sentence = SessionStanding.endedSentence(heard: heard)
        XCTAssertEqual(model.errorMessage, sentence)
        XCTAssertTrue(sentence.contains("Contoso Ltd. That organization"), "one full stop after the name")
        XCTAssertEqual(model.writeEndHeard, heard)
        XCTAssertEqual(model.error(for: .revokeSessions), sentence, "beside the checklist's step")
        XCTAssertEqual(model.writeEndHeard(for: .revokeSessions), heard, "Sign in beside the step")
        XCTAssertNil(model.writeEndHeard(for: .blockSignIn), "and beside no other step")
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.lastEntry?.outcome, "not sent: session ended")
        XCTAssertEqual(model.lastEntry?.actionId, UserActionKind.revokeSessions.actionId)
        XCTAssertEqual(CountingGraph.sent, 0, "nothing reached Graph")
    }

    /// A Temporary Access Pass whose token request met the end: issued on the credential
    /// path, so its line is the person's screen's own. The read's sentence with the screen's
    /// "Nothing was issued." tail, Sign in beside it, and the shift log's not sent, where it
    /// said a pass may exist and logged no answer.
    func testAPassWhoseTokenMetTheEndSaysTheSignInEndedAndNothingWasIssued() async {
        let parts = gate(.home)
        let service = UserActionsService(graph: parts.graph, runner: parts.runner, log: parts.log, tenantId: { [tenant] in tenant })
        let model = UserActionsModel(target: person, provider: service, tapIssuer: EndedPassIssuer(heard: .home),
                                     authenticate: { _ in .authenticated })

        model.confirmed(.issueTemporaryAccessPass)
        let deadline = ContinuousClock.now + .seconds(3)
        while model.lastEntry == nil, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }

        XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence + " Nothing was issued.")
        XCTAssertNotEqual(model.errorMessage, UserActionsModel.passNotKnown)
        XCTAssertEqual(model.writeEndHeard, .home)
        XCTAssertEqual(model.lastEntry?.outcome, "not sent: session ended")
        XCTAssertEqual(model.lastEntry?.actionId, UserActionKind.issueTemporaryAccessPass.actionId)
        XCTAssertEqual(CountingGraph.sent, 0)
    }

    // MARK: - the sign-in method wipe (review R1-1)

    /// The wipe whose listing met the end, through the real service: the ended sentence
    /// beside a person's actions and the checklist's step, Sign in beside both, one shift log
    /// line saying it was not sent, and nothing reached Graph. It said the connection failed
    /// and the request may have arrived.
    func testAWipeWhoseListingMetTheEndSaysTheSignInEnded() async {
        let heard = SessionEndHeard.customer("Contoso")
        let parts = gate(heard)
        let service = UserActionsService(graph: parts.graph, runner: parts.runner, log: parts.log, tenantId: { [tenant] in tenant })
        let model = UserActionsModel(target: person, provider: service, tapIssuer: DemoTemporaryAccessPassService(),
                                     authenticate: { _ in .authenticated })

        model.confirmed(.authenticationWipe)
        let deadline = ContinuousClock.now + .seconds(3)
        while model.errorMessage == nil || model.working != nil, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }

        let sentence = SessionStanding.endedSentence(heard: heard)
        XCTAssertEqual(model.errorMessage, sentence)
        XCTAssertEqual(model.writeEndHeard, heard)
        XCTAssertEqual(model.error(for: .removeMethods), sentence)
        XCTAssertEqual(model.writeEndHeard(for: .removeMethods), heard)
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.lastEntry?.outcome, "not sent: session ended")
        let entries = await parts.log.entries(tenantId: tenant)
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(CountingGraph.sent, 0, "nothing reached Graph")
    }

    /// The wipe that met the end after one method went: the ended sentence, then what went,
    /// what did not and what was kept, with Sign in beside it. No removal is asked for
    /// after the end.
    func testAWipeThatMetTheEndPartWaySaysWhatWent() async {
        let auth = EndsFromCall(3)
        let graph = GraphClient(auth: auth, session: WipeGraph.session(), ledger: SharedSessionLedger(),
                                sessionEnds: SessionEndRecord(defaults: nil))
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRolesKnown(), log: log, tenantId: { [tenant] in tenant })
        let service = UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
        let model = UserActionsModel(target: person, provider: service, tapIssuer: DemoTemporaryAccessPassService(),
                                     authenticate: { _ in .authenticated })
        WipeGraph.reset()

        model.confirmed(.authenticationWipe)
        let deadline = ContinuousClock.now + .seconds(3)
        while model.errorMessage == nil || model.working != nil, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }

        XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence
                       + " Removed: Microsoft Authenticator. Not removed: Phone, FIDO2 security key. Kept: Password. Run it again to remove what is left.")
        XCTAssertEqual(model.writeEndHeard, .home)
        XCTAssertEqual(model.writeEndHeard(for: .removeMethods), .home)
        XCTAssertEqual(auth.calls, 3, "the listing, the removal that went, the one that met the end")
        XCTAssertEqual(WipeGraph.deletes, 1)
    }

    // MARK: - PIM approvals

    /// A decision through the real approvals service whose stage lookup met the end: the
    /// ended sentence beside the approval, with Sign in. It said Microsoft no longer had the
    /// object (review R1-2).
    func testAnApprovalThroughTheServiceSaysTheSignInEnded() async throws {
        let listed = try await DemoApprovalsProvider(latency: .zero).pending()
        let approval = try XCTUnwrap(listed.first)
        let parts = gate(.customer("Contoso"))
        let service = ApprovalsService(graph: parts.graph, runner: parts.runner, log: parts.log, tenantId: { [tenant] in tenant })
        let model = ApprovalsModel(provider: service, authenticate: { _ in .authenticated })
        let sent = await model.decide(approval, .approve, justification: "On call")
        XCTAssertFalse(sent)
        XCTAssertEqual(model.failures[approval.id], SessionStanding.endedSentence(heard: .customer("Contoso")))
        XCTAssertEqual(model.writeEndHeard(for: approval.id), .customer("Contoso"))
        XCTAssertEqual(CountingGraph.sent, 0)
        // One shift log line, as the wipe's listing end writes (Connor, 2026-12-06).
        let entries = await parts.log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"])
        XCTAssertEqual(entries.first?.targetId, approval.id)
    }


    /// An approval whose decision met the end: the ended sentence beside that approval, with
    /// Sign in; the next decision's own line takes it away.
    func testAnApprovalSaysTheSignInEnded() async throws {
        let listed = try await DemoApprovalsProvider(latency: .zero).pending()
        let approval = try XCTUnwrap(listed.first)
        let ended = ApprovalsModel(provider: AnsweringApprovals(.failed(.sessionEnded(.home))),
                                   authenticate: { _ in .authenticated })
        let sent = await ended.decide(approval, .approve, justification: "On call")
        XCTAssertFalse(sent)
        XCTAssertEqual(ended.failures[approval.id], SessionStanding.endedSentence)
        XCTAssertEqual(ended.writeEndHeard(for: approval.id), .home)

        let refused = ApprovalsModel(provider: AnsweringApprovals(.failed(.consentRequired)),
                                     authenticate: { _ in .authenticated })
        _ = await refused.decide(approval, .approve, justification: "On call")
        XCTAssertEqual(refused.failures[approval.id], ActionFailure.consentRequired.description)
        XCTAssertNil(refused.writeEndHeard(for: approval.id))
    }
}

/// Token requests from call `endsFrom` on (counted from 1) meet Microsoft's end, heard at home.
private final class EndsFromCall: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    private let lock = NSLock()
    private var count = 0
    let endsFrom: Int
    init(_ endsFrom: Int) { self.endsFrom = endsFrom }
    var calls: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let n: Int = lock.withLock { count += 1; return count }
        if n >= endsFrom { throw AuthError.sessionEnded(.home) }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// A person's four sign-in methods, and a 204 for each removal.
private final class WipeGraph: URLProtocol {
    nonisolated(unsafe) static var deleteCount = 0
    static let lock = NSLock()
    static let methods = ##"{"value":[{"id":"pw","@odata.type":"#microsoft.graph.passwordAuthenticationMethod"},{"id":"m1","@odata.type":"#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"},{"id":"p1","@odata.type":"#microsoft.graph.phoneAuthenticationMethod"},{"id":"f1","@odata.type":"#microsoft.graph.fido2AuthenticationMethod"}]}"##
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let isDelete = request.httpMethod == "DELETE"
        if isDelete { Self.lock.withLock { Self.deleteCount += 1 } }
        let response = HTTPURLResponse(url: request.url!, statusCode: isDelete ? 204 : 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((isDelete ? "" : Self.methods).utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func reset() { lock.withLock { deleteCount = 0 } }
    static var deletes: Int { lock.withLock { deleteCount } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [WipeGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// Device actions answered as told, in turn.
private actor AnsweringDevice: DeviceActionsProviding {
    var outcomes: [ActionOutcome]
    init(_ outcomes: [ActionOutcome]) { self.outcomes = outcomes }
    func record(managedDeviceId: String) async throws -> DeviceRecord { throw DeviceActionsError.cancelled }
    func run(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome { outcomes.removeFirst() }
    func resume(_ kind: DeviceActionKind, on target: DeviceActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome { outcomes.removeFirst() }
    func lastLogEntry(managedDeviceId: String) async -> ShiftLogEntry? { nil }
    func checkRoles(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome? { nil }
}

/// A pass issuer whose token request meets Microsoft's end, as the credential path's does.
private struct EndedPassIssuer: TemporaryAccessPassIssuing {
    let heard: SessionEndHeard
    func issue(userId: String, lifetimeMinutes: Int) async throws -> IssuedTemporaryAccessPass {
        throw AuthError.sessionEnded(heard)
    }
}
