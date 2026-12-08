import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import ApprovalsKit

// Loop task C5 (MASTER-TODO "After 2.1" 19a). Microsoft's end of the session, heard by the
// approvals list's own read or by a request elsewhere in the process, is kept by
// ApprovalsService, so the next decision says the session ended, with its one shift log line,
// and asks for no token. Before, the service kept only an end its own lookups or decisions
// heard; the next decision asked for a token, found nobody signed in, and said consent
// required.

/// The first `endsFor` token requests meet Microsoft's end; every one after finds nobody
/// signed in, as the sign-in is left once the end is heard.
private final class EndThenNobody: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let heard: SessionEndHeard
    let endsFor: Int
    init(_ heard: SessionEndHeard, endsFor: Int) { self.heard = heard; self.endsFor = endsFor }
    var calls: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { nil } }
    private func next() throws -> String {
        let n: Int = lock.withLock { count += 1; return count }
        throw n <= endsFor ? AuthError.sessionEnded(heard) : AuthError.noAccount
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { try next() }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { try next() }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class CountSent: URLProtocol {
    nonisolated(unsafe) static var count = 0
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.count += 1 }
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
    static var sent: Int { lock.withLock { count } }
}

private struct OpenGate: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// A process of the test's own: a ledger with one session going on and a record of the end.
private final class TestProcess {
    let ledger = SharedSessionLedger()
    let record: SessionEndRecord
    private let name = "ApprovalsEndHeardElsewhereTests." + UUID().uuidString

    init() {
        record = SessionEndRecord(defaults: UserDefaults(suiteName: name)!)
        _ = ledger.began(for: "p", holder: UUID())
    }

    deinit { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }

    /// Microsoft ended the session going on, heard by some request elsewhere in the process,
    /// as `SilentRequest` keeps it.
    func microsoftEnded(_ standing: SessionStanding) {
        record.keep(standing, endingSession: ledger.ended)
        ledger.endSession()
    }

    /// The session ended by a sign-out or an erase: nothing from Microsoft.
    func signedOut() { ledger.endSession() }
}

final class ApprovalsEndHeardElsewhereTests: XCTestCase {

    override func setUp() {
        super.setUp()
        CountSent.lock.withLock { CountSent.count = 0 }
    }

    private func service(_ auth: AuthManaging, process: TestProcess, log: InMemoryShiftLog) -> ApprovalsService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountSent.self]
        let graph = GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none,
                                tracer: GraphResponseTracer(), sleep: { _ in },
                                ledger: process.ledger, sessionEnds: process.record)
        let runner = ActionRunner(graph: graph, gate: OpenGate(), log: log, tenantId: { "t" })
        return ApprovalsService(graph: graph, runner: runner, log: log, tenantId: { "t" })
    }

    private var request: PendingApproval {
        PendingApproval(id: "req-2", kind: .group, approvalId: "ap-2", requester: "Priya", requesterUPN: nil, target: "Ops On-Call",
                        access: "member", justification: nil, ticket: nil, requested: nil, start: nil, duration: nil)
    }

    /// The list's refresh hears the end (both lists' first token refused with it); the next
    /// decision is the end, with no token asked and one line, not consent required.
    func testAnEndHeardByTheListRefreshIsTheNextDecisionsEnd() async {
        let auth = EndThenNobody(.customer("Contoso"), endsFor: 2)
        let log = InMemoryShiftLog()
        let service = service(auth, process: TestProcess(), log: log)
        do {
            _ = try await service.pending()
            XCTFail("expected the list to fail")
        } catch {
            XCTAssertEqual(error as? ApprovalsError, .sessionEnded(.customer("Contoso")))
        }
        let asked = auth.calls
        let outcome = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.customer("Contoso"))), "the end, not consent required")
        XCTAssertEqual(auth.calls, asked, "the decision asked for no token")
        XCTAssertEqual(CountSent.sent, 0, "nothing reached Microsoft")
        let entries = await log.entries(tenantId: "t")
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"])
        XCTAssertEqual(entries.map(\.targetId), ["req-2"])
    }

    /// Only one list hears the end; the other finds nobody signed in. The end is still kept.
    func testAnEndHeardByOneListIsKept() async {
        let auth = EndThenNobody(.home, endsFor: 1)
        let service = service(auth, process: TestProcess(), log: InMemoryShiftLog())
        _ = try? await service.pending()
        let outcome = await service.decide(request, .deny, justification: "Not on the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 2, "only the two list reads asked")
    }

    /// The background check's id read hears the end: kept the same way.
    func testAnEndHeardByTheIdReadIsKept() async {
        let auth = EndThenNobody(.home, endsFor: 2)
        let service = service(auth, process: TestProcess(), log: InMemoryShiftLog())
        _ = try? await service.pendingIds()
        let outcome = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 2)
    }

    /// Heard elsewhere in the process (another screen's read, the session check): the sheet's
    /// lookup and the decision ask for no token, and the decision is the end with one line.
    func testAnEndHeardElsewhereInTheProcessIsTheDecisionsEnd() async {
        let process = TestProcess()
        let auth = EndThenNobody(.home, endsFor: 0)
        let log = InMemoryShiftLog()
        let service = service(auth, process: process, log: log)
        process.microsoftEnded(.ended)
        let opened = await service.prepare(request)
        XCTAssertNil(opened)
        let outcome = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home)), "the end, not consent required")
        XCTAssertEqual(auth.calls, 0, "no token was asked for")
        XCTAssertEqual(CountSent.sent, 0)
        let entries = await log.entries(tenantId: "t")
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"])
    }

    /// Heard in a customer elsewhere: worded as the sign-in screen words it, naming none.
    func testAnEndHeardInACustomerElsewhereNamesNone() async {
        let process = TestProcess()
        let service = service(EndThenNobody(.home, endsFor: 0), process: process, log: InMemoryShiftLog())
        process.microsoftEnded(.endedInCustomer)
        let outcome = await service.decide(request, .deny, justification: "Not on the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.customer(nil))))
    }

    /// A sign-out elsewhere is not Microsoft's end: the decision is what its lookup met, as
    /// before, consent required, and writes no line.
    func testASignOutElsewhereIsNotAnEnd() async {
        let process = TestProcess()
        let auth = EndThenNobody(.home, endsFor: 0)
        let log = InMemoryShiftLog()
        let service = service(auth, process: process, log: log)
        process.signedOut()
        let outcome = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(outcome, .failed(.consentRequired))
        XCTAssertEqual(auth.calls, 1)
        let entries = await log.entries(tenantId: "t")
        XCTAssertTrue(entries.isEmpty)
    }
}
