import XCTest
import AuthKit
import ActionGateKit
import CredentialKit
import PlatformSecurity
import PrivilegedAccessKit
import UserActionsKit
@testable import TenantKeepOnCall

// Loop task L9b (C6's review, R1-3): after Microsoft's end of the session was heard by
// another request in the process, the pass's token request finds nobody signed in
// (`noAccount`) or is read as consent required. The screen said the organization had not
// granted permission; it now says the sign-in ended, with Sign in beside it, and the shift
// log says not sent. With no end heard, the same refusal still says the permission line.
// These run the real pass service over a sign-in that refuses as told, and a real session
// end record and ledger, so nothing can reach Microsoft.

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(4)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

/// Every token request is refused with `error`. Counts them.
private final class RefusingSignIn: AuthManaging, @unchecked Sendable {
    let error: AuthError
    private let lock = NSLock()
    private var asked = 0
    init(_ error: AuthError) { self.error = error }
    var requests: Int { lock.withLock { asked } }
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { asked += 1 }
        throw error
    }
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

/// No role is active and none is eligible: the gate lets Graph decide.
private struct NoRolesKnown: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// A window's process: a session end record and a ledger of the test's own, read as the
/// app reads the process's (`SignInAgain.endHeardInProcess`).
private final class TestProcess {
    let ledger = SharedSessionLedger()
    let record: SessionEndRecord
    private let name = "PassRefusalAfterEndTests." + UUID().uuidString

    init() {
        record = SessionEndRecord(defaults: UserDefaults(suiteName: name)!)
        _ = ledger.began(for: "p", holder: UUID())
    }

    deinit { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }

    /// Microsoft ended the session going on, heard by some other request in the process.
    func microsoftEnded(_ standing: SessionStanding = .ended) {
        record.keep(standing, endingSession: ledger.ended)
        ledger.endSession()
    }

    var windowEnd: @MainActor () -> SessionEndHeard? { { [record, ledger] in record.endHeard(since: ledger) } }
}

@MainActor
final class PassRefusalAfterEndTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let person = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")
    private let consentLine = "This organization hasn't granted permission to issue a Temporary Access Pass. Nothing was issued."

    override func setUp() async throws {
        await resetManagedConfiguration()
        CountingGraph.lock.withLock { CountingGraph.count = 0 }
    }

    override func tearDown() async throws {
        await resetManagedConfiguration()
    }

    /// The person's screen over the real pass service, its window's end read from `process`.
    private func issue(refusedWith error: AuthError, in process: TestProcess)
        async -> (model: UserActionsModel, auth: RefusingSignIn, log: InMemoryShiftLog) {
        CountingGraph.lock.withLock { CountingGraph.count = 0 }
        let auth = RefusingSignIn(error)
        let graph = GraphClient(auth: auth, session: CountingGraph.session(), ledger: SharedSessionLedger(),
                                sessionEnds: SessionEndRecord(defaults: nil))
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRolesKnown(), log: log, tenantId: { [tenant] in tenant })
        let service = UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
        let model = UserActionsModel(target: person, provider: service, tapIssuer: TemporaryAccessPassService(auth: auth),
                                     authenticate: { _ in .authenticated })
        model.signInAgain.windowEnd = process.windowEnd
        model.confirmed(.issueTemporaryAccessPass)
        await settle { model.lastEntry != nil }
        return (model, auth, log)
    }

    /// R1-3: nobody signed in, consent required, or a prompt needed (L13, L9b's R1-2),
    /// after an end heard elsewhere: the ended sentence for where it was heard with the
    /// screen's tail, Sign in beside it, one shift log line saying not sent, the token asked
    /// for once, and nothing sent.
    func testAPassRefusedAfterAnEndElsewhereSaysTheSignInEnded() async {
        let ends: [(SessionStanding, SessionEndHeard)] = [(.ended, .home), (.endedInCustomer, .customer(nil))]
        for (standing, heard) in ends {
            for error in [AuthError.noAccount, .consentRequired, .interactionRequired] {
                let process = TestProcess()
                process.microsoftEnded(standing)
                let (model, auth, log) = await issue(refusedWith: error, in: process)

                XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: heard) + " Nothing was issued.", "\(error) \(heard)")
                XCTAssertNotEqual(model.errorMessage, consentLine, "\(error) \(heard)")
                XCTAssertEqual(model.writeEndHeard, heard, "\(error) \(heard): Sign in beside it")
                XCTAssertNil(model.note, "\(error) \(heard)")
                XCTAssertEqual(model.lastEntry?.outcome, "not sent: session ended", "\(error) \(heard)")
                XCTAssertEqual(model.lastEntry?.actionId, UserActionKind.issueTemporaryAccessPass.actionId, "\(error) \(heard)")
                let entries = await log.entries(tenantId: tenant)
                XCTAssertEqual(entries.count, 1, "\(error) \(heard): one line for one pass")
                XCTAssertEqual(auth.requests, 1, "\(error) \(heard): the pass's token asked for once")
                XCTAssertEqual(CountingGraph.sent, 0, "\(error) \(heard): nothing reached Graph")
            }
        }
    }

    /// The other side: with no end heard, the same refusals still say the permission line,
    /// with no Sign in beside it.
    func testAPassRefusedWithNoEndHeardStillSaysThePermissionLine() async {
        for error in [AuthError.noAccount, .consentRequired, .interactionRequired] {
            let process = TestProcess()
            let (model, auth, _) = await issue(refusedWith: error, in: process)

            XCTAssertEqual(model.errorMessage, consentLine, "\(error)")
            XCTAssertNil(model.writeEndHeard, "\(error)")
            XCTAssertEqual(model.lastEntry?.outcome, "failed: consent required", "\(error)")
            XCTAssertEqual(auth.requests, 1, "\(error)")
            XCTAssertEqual(CountingGraph.sent, 0, "\(error)")
        }
    }

    /// R1-5: the rows the catches above make unreachable still give a line that says
    /// nothing was issued, never the one saying a pass may exist.
    func testTheUnreachableRowsStillSayNothingWasIssued() {
        for error in [AuthError.sessionEnded(.home), .differentAccount] {
            let (failure, line) = UserActionsModel.passRefusedAtSignIn(error)
            XCTAssertFalse(failure.mayHaveHappened, "\(error)")
            XCTAssertEqual(line, "Couldn't issue a pass: the sign-in failed before anything was sent. Nothing was issued.", "\(error)")
        }
    }
}
