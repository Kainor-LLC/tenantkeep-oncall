import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import ActionGateKit

// M4: `GraphClient` carries Microsoft's end of the session through as its own case, where
// it was consent required. Loop task 42c (Connor, 2026-12-06, "Yes, build 19"): a write that
// meets it fails as the end, with where it was heard (`ActionFailure.sessionEnded`), so the
// screen says the sign-in ended, as a read does, where it said a permission was missing; the
// shift log records it as not sent. Nothing else changes: it is sent nowhere, its token is
// asked for once and never again, it is never resumed, and the role check's read falls back
// to the activation permission as it did. Loop task C6 (item 18c): a role check that meets it
// is tried again on the next write, where it was put aside until the opt-in.

private final class EndingAuth: AuthManaging, @unchecked Sendable {
    /// The scopes whose token request meets the end; every other scope gets a token.
    let ending: Set<String>
    let heard: SessionEndHeard
    private let lock = NSLock()
    private var recorded: [[String]] = []
    init(ending: Set<String>, heard: SessionEndHeard) { self.ending = ending; self.heard = heard }
    var calls: [[String]] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "a.b", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(scopes) }
        if scopes.contains(where: ending.contains) { throw AuthError.sessionEnded(heard) }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers every request with one active Intune Administrator role, and counts them.
private final class Answering: URLProtocol {
    nonisolated(unsafe) static var paths: [String] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.paths.append(request.url?.path ?? "") }
        let body = #"{"value":[{"roleDefinitionId":"3A2C62DB-5318-420D-8D74-23AFFEE5D9D5","assignmentType":"Activated"}]}"#
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

/// Counts the role checks, and fails each with `error`.
private final class CountingGate: RoleGateChecking, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let error: Error
    init(error: Error) { self.error = error }
    var calls: Int { lock.withLock { count } }
    func activeRoleTemplateIds() async throws -> Set<String> {
        lock.withLock { count += 1 }
        throw error
    }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// Says the person holds `active`, and nothing eligible.
private struct ActiveGate: RoleGateChecking {
    let active: Set<String>
    func activeRoleTemplateIds() async throws -> Set<String> { active }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class SessionEndedWriteGateTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let intuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"
    private let writeScope = "DeviceManagementManagedDevices.PrivilegedOperations.All"

    override func setUp() {
        super.setUp()
        Answering.lock.withLock { Answering.paths = [] }
    }

    private func graph(_ auth: EndingAuth) -> GraphClient {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [Answering.self]
        return GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                           tracer: GraphResponseTracer(), sleep: { _ in })
    }

    private func restart(required: [String] = []) -> WriteAction {
        WriteAction(
            id: "device.restart",
            title: "Restart",
            tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow", scopes: [writeScope]),
            requiredRoleTemplateIds: required,
            successCopy: "Restart requested.")
    }

    func testAWriteThatMeetsTheEndFailsAsTheEndAndIsSentNowhere() async {
        for heard in [SessionEndHeard.home, .customer("Contoso"), .customer(nil)] {
            let auth = EndingAuth(ending: [writeScope], heard: heard)
            let log = InMemoryShiftLog()
            let runner = ActionRunner(graph: graph(auth), gate: CountingGate(error: ActionGateError.gateUnavailable),
                                      log: log, tenantId: { [tenant] in tenant })
            let outcome = await runner.run(restart(), checkingRoles: false)
            XCTAssertEqual(outcome, .failed(.sessionEnded(heard)), "\(heard)")
            XCTAssertEqual(auth.calls, [[writeScope]], "asked for once, never again")
            let entries = await log.entries(tenantId: tenant)
            XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"], "one line, saying what it was")
            XCTAssertEqual(entries.map(\.actionId), ["device.restart"])
            XCTAssertEqual(entries.map(\.targetId), ["dev-1"])
            XCTAssertNil(entries.first?.requestId, "nothing reached Microsoft")
        }
        XCTAssertTrue(Answering.lock.withLock { Answering.paths.isEmpty }, "nothing sent")
        XCTAssertEqual(ActionRunner.failure(for: .sessionEnded(.customer(nil))), .sessionEnded(.customer(nil)))
        XCTAssertEqual(ActionRunner.failure(for: .sessionEnded(.home)), .sessionEnded(.home))
        // A real consent refusal at the token is still consent required.
        XCTAssertEqual(ActionRunner.failure(for: .consentRequired), .consentRequired)
        // The role check still reads the end as it read consent required (unchanged).
        XCTAssertTrue(GraphError.sessionEnded(.home).isConsentAsBefore)
    }

    /// The new case by value: nothing was sent, so it may not have happened; the words are the
    /// read's ended sentence for where it was heard; and the shift log's word.
    func testTheEndsFailureSaysWhatItWas() {
        for heard in [SessionEndHeard.home, .customer("Contoso Ltd."), .customer(nil)] {
            let failure = ActionFailure.sessionEnded(heard)
            XCTAssertFalse(failure.mayHaveHappened, "\(heard): nothing was sent")
            XCTAssertEqual(failure.description, SessionStanding.endedSentence(heard: heard))
            XCTAssertEqual(failure.sessionEndHeard, heard)
            XCTAssertEqual(ActionRunner.word(for: .failed(failure)), "not sent: session ended")
        }
        XCTAssertEqual(ActionFailure.sessionEnded(.home).description, SessionStanding.endedSentence)
        XCTAssertNil(ActionFailure.consentRequired.sessionEndHeard)
        XCTAssertEqual(ActionRunner.word(for: .failed(.consentRequired)), "failed: consent required")
    }

    /// The role check passes (an active role), then the write's token meets the end: the
    /// end, sent nowhere, the role check run once as before.
    func testAWriteThatPassesTheRoleCheckThenMeetsTheEndIsSentNowhere() async {
        let auth = EndingAuth(ending: [writeScope], heard: .home)
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph(auth), gate: ActiveGate(active: [intuneAdmin]),
                                  log: log, tenantId: { [tenant] in tenant })
        let outcome = await runner.run(restart(required: [intuneAdmin]))
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, [[writeScope]])
        XCTAssertTrue(Answering.lock.withLock { Answering.paths.isEmpty }, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"])
    }

    /// A resume, the person's tap after a challenge, that meets the end: the end, sent
    /// nowhere, its token asked for once, and not a challenge, so nothing offers to resume it
    /// again.
    func testAResumeThatMeetsTheEndIsSentNowhereAndNotOfferedAgain() async throws {
        let auth = EndingAuth(ending: [writeScope], heard: .customer("Contoso"))
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph(auth), gate: CountingGate(error: ActionGateError.gateUnavailable),
                                  log: log, tenantId: { [tenant] in tenant })
        let challenge = try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))
        let outcome = await runner.resume(restart(), satisfying: challenge, confirmedAt: Date())
        XCTAssertEqual(outcome, .failed(.sessionEnded(.customer("Contoso"))))
        XCTAssertEqual(auth.calls, [[writeScope]], "asked for once, never again")
        XCTAssertTrue(Answering.lock.withLock { Answering.paths.isEmpty }, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"])
    }

    /// Item 18c: the end is not the opt-in missing, so the role check is tried again on the
    /// next write. Each write still meets the end in its own send and is sent nowhere.
    func testARoleCheckThatMeetsTheEndIsTriedAgainOnTheNextWrite() async {
        let auth = EndingAuth(ending: [writeScope], heard: .home)
        let gate = CountingGate(error: GraphError.sessionEnded(.home))
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph(auth), gate: gate, log: log, tenantId: { [tenant] in tenant })
        let first = await runner.run(restart(required: [intuneAdmin]))
        let second = await runner.run(restart(required: [intuneAdmin]))
        XCTAssertEqual(first, .failed(.sessionEnded(.home)))
        XCTAssertEqual(second, .failed(.sessionEnded(.home)))
        XCTAssertEqual(gate.calls, 2, "the end does not put the role check aside")
        XCTAssertTrue(Answering.lock.withLock { Answering.paths.isEmpty }, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended", "not sent: session ended"])
    }

    /// The other side, unchanged: a role check refused for consent is not tried again until
    /// the opt-in, so there is no silent token attempt for every write.
    func testARoleCheckRefusedForConsentIsNotTriedAgainUntilTheOptIn() async {
        let auth = EndingAuth(ending: [], heard: .home)
        let gate = CountingGate(error: GraphError.consentRequired)
        let runner = ActionRunner(graph: graph(auth), gate: gate, log: InMemoryShiftLog(), tenantId: { [tenant] in tenant })
        _ = await runner.run(restart(required: [intuneAdmin]))
        _ = await runner.run(restart(required: [intuneAdmin]))
        XCTAssertEqual(gate.calls, 1)
        await runner.roleCheckMayWork()
        _ = await runner.run(restart(required: [intuneAdmin]))
        XCTAssertEqual(gate.calls, 2, "tried again after the opt-in")
    }

    func testTheRoleChecksReadFallsBackToTheActivationPermissionAsBefore() async throws {
        let auth = EndingAuth(ending: [GraphRoleGate.scope], heard: .customer("Contoso"))
        let gate = GraphRoleGate(graph: graph(auth), privileged: PrivilegedAccessService(auth: auth))
        let roles = try await gate.activeRoleTemplateIds()
        XCTAssertEqual(roles, [intuneAdmin])
        XCTAssertEqual(auth.calls, [[GraphRoleGate.scope], [GraphRoleGate.fallbackScope]])
    }
}
