import XCTest
import AuthKit
@testable import ActionGateKit

// A5c item 5 (from A5b R1-7): under an organization's own app registrations, a write's token
// through its write app is refused until the checks found that app set up
// (`RegistrationChecksPassed.writeAppNotChecked`, thrown by the sign-in before a client is
// chosen). Nothing is sent. Until A5c the Graph client turned that refusal into
// `GraphError.transport(status: -1)`, and `ActionRunner` said "The connection failed before
// Microsoft answered. The request may still have arrived", which was false. Now a write
// carries the refusal through and the runner refuses it with the write switches' line; a read
// that meets the same refusal is unchanged.

/// Every token request is refused as the sign-in refuses one through an unchecked write app,
/// or with `refusal` when one is given.
private final class WriteAppRefusingAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [Bool] = []
    let refusal: AuthError
    init(refusal: AuthError = RegistrationChecksPassed.writeAppNotChecked) { self.refusal = refusal }
    var asked: Int { lock.withLock { recorded.count } }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(allowInteractive) }
        throw refusal
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class CountsSends: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

private final class Records: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [GraphCallRecord] = []
    func add(_ record: GraphCallRecord) { lock.withLock { items.append(record) } }
    var all: [GraphCallRecord] { lock.withLock { items } }
}

final class WriteAppRefusalWriteTests: XCTestCase {
    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let records = Records()

    override func setUp() {
        super.setUp()
        CountsSends.count = 0
    }

    private func graph(_ auth: WriteAppRefusingAuth) -> GraphClient {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountsSends.self]
        return GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                           observer: { [records] in records.add($0) },
                           tracer: GraphResponseTracer(), sleep: { _ in })
    }

    private func runner(_ auth: WriteAppRefusingAuth, log: InMemoryShiftLog) -> ActionRunner {
        ActionRunner(graph: graph(auth), gate: NoRoleGate(), log: log, tenantId: { [tenant] in tenant })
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

    private var plainLine: String { RegistrationCheckResult.writeAppNotSetUpLine }

    func testAWriteRefusedAtTheWriteAppSaysThePlainLineAndNothingMayHaveHappened() async {
        let auth = WriteAppRefusingAuth()
        let log = InMemoryShiftLog()
        let outcome = await runner(auth, log: log).run(restart, checkingRoles: false)
        XCTAssertEqual(outcome, .failed(.refused(reason: plainLine)))
        guard case .failed(let failure) = outcome else { return XCTFail("not a failure") }
        XCTAssertFalse(failure.mayHaveHappened, "nothing was sent")
        XCTAssertEqual(failure.description, plainLine)
        XCTAssertFalse(failure.description.contains("may still have arrived"))
        XCTAssertEqual(auth.asked, 1, "asked for once, never again")
        XCTAssertEqual(CountsSends.count, 0, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["refused"])
        XCTAssertEqual(entries.map(\.actionId), ["device.restart"])
        XCTAssertNil(entries.first?.requestId, "nothing reached Microsoft")
        // The Graph client's record: a sign-in that failed, never sent, with no status.
        XCTAssertEqual(records.all.count, 1)
        XCTAssertEqual(records.all.last?.refusal, .signInFailed)
        XCTAssertEqual(records.all.last?.endedBeforeSending, true)
        XCTAssertNil(records.all.last?.httpStatus)
    }

    /// The resumed write after a sign-in step meets the same refusal at its token.
    func testAResumedWriteRefusedAtTheWriteAppSaysThePlainLine() async throws {
        let auth = WriteAppRefusingAuth()
        let log = InMemoryShiftLog()
        let challenge = try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))
        let outcome = await runner(auth, log: log).resume(restart, satisfying: challenge, confirmedAt: Date())
        XCTAssertEqual(outcome, .failed(.refused(reason: plainLine)))
        XCTAssertEqual(CountsSends.count, 0, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["refused"])
    }

    /// Any other failure of the sign-in on a write is as it was: a transport failure.
    func testAWritesOtherSignInFailureIsUnchanged() async {
        let auth = WriteAppRefusingAuth(refusal: .underlying("library"))
        let log = InMemoryShiftLog()
        let outcome = await runner(auth, log: log).run(restart, checkingRoles: false)
        XCTAssertEqual(outcome, .failed(.transport(status: -1)))
        XCTAssertEqual(records.all.last?.refusal, .signInFailed)
    }

    /// A read that meets the same refusal still throws the Graph client's error, so no
    /// reader's catch meets an error it was not written for.
    func testAReadRefusedAtTheWriteAppStillThrowsATransportError() async {
        let auth = WriteAppRefusingAuth()
        let read = GraphRequest(path: "/deviceManagement/managedDevices/dev-1",
                                template: "/deviceManagement/managedDevices/{id}",
                                scopes: ["DeviceManagementManagedDevices.ReadWrite.All"])
        do {
            _ = try await graph(auth).send(read)
            XCTFail("expected a refusal")
        } catch let error as GraphError {
            XCTAssertEqual(error, .transport(status: -1))
        } catch {
            XCTFail("expected a GraphError, got \(error)")
        }
        XCTAssertEqual(records.all.last?.refusal, .signInFailed)
        XCTAssertEqual(CountsSends.count, 0)
    }

    // MARK: - no write app at all (A5e item 1)

    /// With no write client ID in the organization's app registrations the sign-in refuses a
    /// write's token with `AuthError.noWriteApp`. Nothing is sent. Until A5e the Graph client
    /// turned that into a transport failure, and the runner said the request may still have
    /// arrived. Now it is refused with the plain no-write-app line, recorded as a sign-in that
    /// failed and never sent.
    func testAWriteWithNoWriteAppSaysThePlainLineAndNothingMayHaveHappened() async {
        let auth = WriteAppRefusingAuth(refusal: AuthError.noWriteApp)
        let log = InMemoryShiftLog()
        let outcome = await runner(auth, log: log).run(restart, checkingRoles: false)
        XCTAssertEqual(outcome, .failed(.refused(reason: WriteAppRefusal.noWriteAppLine)))
        XCTAssertEqual(WriteAppRefusal.noWriteAppLine,
                       "Your organization's app registrations for TenantKeep have no write app, so changes stay off. Your organization can add one.")
        guard case .failed(let failure) = outcome else { return XCTFail("not a failure") }
        XCTAssertFalse(failure.mayHaveHappened, "nothing was sent")
        XCTAssertEqual(auth.asked, 1)
        XCTAssertEqual(CountsSends.count, 0, "nothing sent")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["refused"])
        XCTAssertEqual(records.all.last?.refusal, .signInFailed)
        XCTAssertEqual(records.all.last?.endedBeforeSending, true)
    }

    /// A read with no write app keeps the transport failure, as for the unchecked app, unless
    /// it asked for the refusal (`carriesWriteAppRefusal`), when it gets it as it is.
    func testAReadWithNoWriteAppThrowsTheRefusalOnlyWhenItAskedForIt() async {
        let auth = WriteAppRefusingAuth(refusal: AuthError.noWriteApp)
        var read = GraphRequest(path: "/deviceManagement/managedDevices/dev-1",
                                template: "/deviceManagement/managedDevices/{id}",
                                scopes: ["DeviceManagementManagedDevices.ReadWrite.All"])
        do {
            _ = try await graph(auth).send(read)
            XCTFail("expected a refusal")
        } catch {
            XCTAssertEqual(error as? GraphError, .transport(status: -1))
        }
        read.carriesWriteAppRefusal = true
        do {
            _ = try await graph(auth).send(read)
            XCTFail("expected a refusal")
        } catch {
            XCTAssertEqual(error as? AuthError, AuthError.noWriteApp)
            XCTAssertEqual(WriteAppRefusal.line(for: error), WriteAppRefusal.noWriteAppLine)
        }
        XCTAssertEqual(CountsSends.count, 0)
    }

    /// The helper knows the two refusals and nothing else.
    func testTheHelperKnowsTheTwoRefusalsOnly() {
        XCTAssertEqual(WriteAppRefusal.line(for: RegistrationChecksPassed.writeAppNotChecked), RegistrationCheckResult.writeAppNotSetUpLine)
        XCTAssertEqual(WriteAppRefusal.line(for: AuthError.noWriteApp), WriteAppRefusal.noWriteAppLine)
        for other: Error in [AuthError.underlying("library"), AuthError.noAccount, GraphError.transport(status: -1)] {
            XCTAssertNil(WriteAppRefusal.line(for: other), String(describing: other))
        }
    }
}
