import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import ApprovalsKit

// Loop task 42c, review R1-2: a decision whose stage lookup meets Microsoft's end of the
// session comes back as that end, not as "Microsoft no longer has this object", whether the
// end was heard when the sheet opened or at the tap. Nothing is sent, and once the end is
// heard no token is asked for again. Connor, 2026-12-06 ("yes log it too"): a decision stopped
// that way writes one shift log line, "not sent: session ended"; the other early refusals
// write none.

/// The first `endsFor` token requests meet Microsoft's end; every one after finds nobody
/// signed in, as the sign-in is left once the end is heard.
private final class EndThenNobody: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let heard: SessionEndHeard
    let endsFor: Int
    init(_ heard: SessionEndHeard, endsFor: Int = 1) { self.heard = heard; self.endsFor = endsFor }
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
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

private struct OpenGate: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

private final class Clock: @unchecked Sendable {
    var now = Date(timeIntervalSince1970: 1_800_000_000)
}

final class DecisionSessionEndedTests: XCTestCase {
    private let clock = Clock()

    override func setUp() {
        super.setUp()
        CountSent.count = 0
    }

    private func service(_ auth: AuthManaging, log: InMemoryShiftLog = InMemoryShiftLog()) -> ApprovalsService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountSent.self]
        let graph = GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: OpenGate(), log: log, tenantId: { "t" })
        return ApprovalsService(graph: graph, runner: runner, log: log, tenantId: { "t" }, now: { [clock] in clock.now })
    }

    private var request: PendingApproval {
        PendingApproval(id: "req-2", kind: .group, approvalId: "ap-2", requester: "Priya", requesterUPN: nil, target: "Ops On-Call",
                        access: "member", justification: nil, ticket: nil, requested: nil, start: nil, duration: nil)
    }

    func test_aLookupAtTheTapThatMeetsTheEndIsTheEnd() async {
        let auth = EndThenNobody(.customer("Contoso"))
        let log = InMemoryShiftLog()
        let service = service(auth, log: log)
        let outcome = await service.decide(request, .approve, justification: "From the watch")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.customer("Contoso"))))
        XCTAssertEqual(auth.calls, 1)
        XCTAssertEqual(CountSent.count, 0, "nothing reached Microsoft")
        let entries = await log.entries(tenantId: "t")
        XCTAssertEqual(entries.count, 1, "one line, as the wipe's listing end writes")
        XCTAssertEqual(entries.first?.outcome, "not sent: session ended")
        XCTAssertEqual(entries.first?.actionId, "pim.approve")
        XCTAssertEqual(entries.first?.targetId, "req-2")
        XCTAssertNil(entries.first?.requestId)
        let found = await service.lastLogEntry(requestId: "req-2")
        XCTAssertEqual(found?.outcome, "not sent: session ended", "the screen finds the line by the approval")
    }

    func test_anEndHeardWhenTheSheetOpenedIsTheDecisionsEndWithNoTokenAskedAgain() async {
        let auth = EndThenNobody(.home)
        let log = InMemoryShiftLog()
        let service = service(auth, log: log)
        let opened = await service.prepare(request)
        XCTAssertNil(opened, "the sheet opens as when the lookup could not be read")
        clock.now += 60
        let outcome = await service.decide(request, .deny, justification: "Not on the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 1, "the tap asks for no token after the end; it would find nobody and say the object is gone")
        XCTAssertEqual(CountSent.count, 0)
        let entries = await log.entries(tenantId: "t")
        XCTAssertEqual(entries.count, 1, "the end kept from the sheet writes one line")
        XCTAssertEqual(entries.first?.outcome, "not sent: session ended")
        XCTAssertEqual(entries.first?.actionId, "pim.deny")
        XCTAssertEqual(entries.first?.targetId, "req-2")
    }

    func test_anEndHeardMoreThanTwoMinutesBeforeTheTapIsLookedUpAgain() async {
        let auth = EndThenNobody(.home, endsFor: 2)
        let service = service(auth)
        _ = await service.prepare(request)
        clock.now += 121
        let outcome = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 2)
        XCTAssertEqual(CountSent.count, 0)
    }

    func test_aLookupThatFindsNobodySignedInStillSaysTheObjectIsGone() async {
        let auth = EndThenNobody(.home, endsFor: 0)
        let log = InMemoryShiftLog()
        let outcome = await service(auth, log: log).decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(outcome, .failed(.notFound), "unchanged: only Microsoft's end is the end")
        XCTAssertEqual(CountSent.count, 0)
        let entries = await log.entries(tenantId: "t")
        XCTAssertTrue(entries.isEmpty, "notFound stays unlogged, as before")
    }

    func test_theReadOnlyCopyLogsNothingAndStillSaysTheEnd() async {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountSent.self]
        let graph = GraphClient(auth: EndThenNobody(.home), session: URLSession(configuration: cfg), retryPolicy: .none,
                                tracer: GraphResponseTracer(), sleep: { _ in })
        let service = ApprovalsService(readingWith: graph)
        let outcome = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home)))
        XCTAssertEqual(CountSent.count, 0)
        let found = await service.lastLogEntry(requestId: "req-2")
        XCTAssertNil(found)
    }
}
