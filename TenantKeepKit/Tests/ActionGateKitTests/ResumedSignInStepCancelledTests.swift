import XCTest
import AuthKit
@testable import ActionGateKit

// Z2, from Z1's review, R1-7: a resumed write whose sign-in step is closed was a cancellation,
// which the screen worded "Cancelled. Nothing was sent." Its first send did reach Microsoft,
// which answered with the sign-in step instead of carrying it out, so it now fails as its own
// case, `signInStepCancelled`, which says the action was not carried out, and the shift log
// records that. A write whose own first sign-in is closed, before anything was sent, is still
// `cancelled`.

/// Interactive token requests are closed by the person; silent ones get a token.
private final class ClosesTheInteractiveSignIn: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [Bool] = []
    var interactive: [Bool] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? { get async { nil } }
    private func next(_ allowInteractive: Bool) throws -> String {
        lock.withLock { recorded.append(allowInteractive) }
        if allowInteractive { throw AuthError.userCancelled }
        return "token"
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { try next(allowInteractive) }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { try next(allowInteractive) }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class CountsResumedSends: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        let response = HTTPURLResponse(url: request.url!, statusCode: 204, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class ResumedSignInStepCancelledTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"

    override func setUp() {
        super.setUp()
        CountsResumedSends.count = 0
    }

    private func restart(interactive: Bool = false) -> WriteAction {
        var request = GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                   template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                   scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"])
        request.allowInteractive = interactive
        return WriteAction(
            id: "device.restart", title: "Restart", tier: .confirm,
            target: ActionTarget(label: "LT-FIELD-207", id: "dev-1"),
            request: request,
            successCopy: "Restart requested.")
    }

    private func runner(_ auth: ClosesTheInteractiveSignIn, log: InMemoryShiftLog) -> ActionRunner {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountsResumedSends.self]
        let graph = GraphClient(auth: auth, session: URLSession(configuration: cfg),
                                retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        return ActionRunner(graph: graph, gate: NoRoleGate(), log: log, tenantId: { [tenant] in tenant })
    }

    func testAResumedWriteWhoseSignInStepIsClosedSaysItWasNotCarriedOut() async throws {
        let auth = ClosesTheInteractiveSignIn()
        let log = InMemoryShiftLog()
        let challenge = try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))

        let outcome = await runner(auth, log: log).resume(restart(), satisfying: challenge, confirmedAt: Date())

        XCTAssertEqual(outcome, .failed(.signInStepCancelled), "not cancelled, whose line says nothing was sent")
        guard case .failed(let failure) = outcome else { return XCTFail("not a failure") }
        XCTAssertEqual(failure.description, "Cancelled. Microsoft asked for another sign-in step first, so the action wasn't carried out.")
        XCTAssertFalse(failure.description.contains("Nothing was sent"))
        XCTAssertFalse(failure.mayHaveHappened, "Microsoft answered the first send with the sign-in step")
        XCTAssertNil(failure.sessionEndHeard, "no sign-in offered beside it")
        XCTAssertEqual(auth.interactive, [true], "the resumed sign-in, closed")
        XCTAssertEqual(CountsResumedSends.count, 0, "not sent again")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["cancelled: sign-in step not finished"])
        XCTAssertFalse(try XCTUnwrap(entries.first).wasRequested, "never counted as done")
    }

    func testAFirstSendWhoseSignInIsClosedIsStillCancelledWithNothingSent() async {
        let auth = ClosesTheInteractiveSignIn()
        let log = InMemoryShiftLog()
        let outcome = await runner(auth, log: log).run(restart(interactive: true), checkingRoles: false)

        XCTAssertEqual(outcome, .failed(.cancelled))
        XCTAssertEqual(CountsResumedSends.count, 0)
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["cancelled"])
    }

    func testOnlyAResumedCancellationIsTheSignInStep() {
        XCTAssertEqual(ActionRunner.failure(for: .cancelled, resumed: true), .signInStepCancelled)
        XCTAssertEqual(ActionRunner.failure(for: .cancelled, resumed: false), .cancelled)
        XCTAssertEqual(ActionRunner.failure(for: .notFound, resumed: true), .notFound)
        XCTAssertEqual(ActionRunner.failure(for: .differentAccount, resumed: true), .differentAccount)
    }
}
