import XCTest
import AuthKit
@testable import ActionGateKit

// Loop task 43 made GraphClient carry a sign-in that answered for another account through as
// `GraphError.differentAccount`. Loop task 43b (Connor, 2026-12-06, "Yes, add to 43b"): a
// write that meets it fails as its own case, `ActionFailure.differentAccount`, worded by the
// line every module screen says for it (`GraphError.differentAccountLine`), where it failed
// as cancelled and the screen said "Cancelled.". Nothing else changes: it is sent nowhere,
// its token is asked for once and never again, it is never resumed, and the shift log says
// what it was.

/// Every token request answers for another account, or only the interactive ones: the
/// identity guard checks the account an interactive sign-in comes back with, which is where
/// a person meets it (`ActionRunner.resume`, `allowInteractive`).
private final class DifferentAccountAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [Bool] = []
    let onlyInteractive: Bool
    init(onlyInteractive: Bool = false) { self.onlyInteractive = onlyInteractive }
    var asked: Int { lock.withLock { recorded.count } }
    var interactive: [Bool] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(allowInteractive) }
        if allowInteractive || !onlyInteractive { throw AuthError.differentAccount }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class CountsWrites: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

final class DifferentAccountWriteTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"

    override func setUp() {
        super.setUp()
        CountsWrites.count = 0
    }

    private func runner(_ auth: DifferentAccountAuth, log: InMemoryShiftLog) -> ActionRunner {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountsWrites.self]
        let graph = GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                                tracer: GraphResponseTracer(), sleep: { _ in })
        return ActionRunner(graph: graph, gate: NoRoleGate(), log: log, tenantId: { [tenant] in tenant })
    }

    private var restart: WriteAction {
        WriteAction(
            id: "device.restart", title: "Restart", tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                  template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                  scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"]),
            successCopy: "Restart requested.")
    }

    /// The person's tap after a challenge: the resumed sign-in answers for another account.
    /// The new case, nothing sent, one token asked for (the interactive one), one line saying
    /// it was not sent, and not a challenge, so nothing offers to resume it again.
    func testAResumedSignInThatAnswersForAnotherAccountIsItsOwnFailureAndSentNowhere() async throws {
        let auth = DifferentAccountAuth(onlyInteractive: true)
        let log = InMemoryShiftLog()
        let challenge = try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))
        let outcome = await runner(auth, log: log).resume(restart, satisfying: challenge, confirmedAt: Date())
        XCTAssertEqual(outcome, .failed(.differentAccount))
        XCTAssertNotEqual(outcome, .failed(.cancelled), "not a closed prompt")
        XCTAssertEqual(auth.interactive, [true], "one token, the interactive one, never again")
        XCTAssertEqual(CountsWrites.count, 0, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: different account"], "one line, saying what it was")
        XCTAssertEqual(entries.map(\.actionId), ["device.restart"])
        XCTAssertEqual(entries.map(\.targetId), ["dev-1"])
        XCTAssertNil(entries.first?.requestId, "nothing reached Microsoft")
    }

    func testAWriteThatMeetsADifferentAccountIsItsOwnFailureAndSentNowhere() async {
        let auth = DifferentAccountAuth()
        let log = InMemoryShiftLog()
        let outcome = await runner(auth, log: log).run(restart, checkingRoles: false)
        XCTAssertEqual(outcome, .failed(.differentAccount))
        XCTAssertEqual(auth.asked, 1, "asked for once, never again")
        XCTAssertEqual(CountsWrites.count, 0, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: different account"])
        XCTAssertFalse(GraphError.differentAccount.isConsentAsBefore, "the role check reads it as it read cancelled (unchanged)")
    }

    /// The new case by value: nothing was sent, the words are the module screens' line, there
    /// is no session end to sign in after, and the shift log's word.
    func testTheDifferentAccountFailureSaysWhatItWas() {
        let failure = ActionFailure.differentAccount
        XCTAssertEqual(ActionRunner.failure(for: .differentAccount), .differentAccount)
        XCTAssertFalse(failure.mayHaveHappened, "nothing was sent")
        XCTAssertEqual(failure.description, GraphError.differentAccountLine)
        XCTAssertNil(failure.sessionEndHeard, "the person is still signed in: no Sign in beside it")
        XCTAssertEqual(ActionRunner.word(for: .failed(failure)), "not sent: different account")
        // A closed prompt is still cancelled.
        XCTAssertEqual(ActionRunner.failure(for: .cancelled), .cancelled)
        XCTAssertEqual(ActionRunner.word(for: .failed(.cancelled)), "cancelled")
    }
}
