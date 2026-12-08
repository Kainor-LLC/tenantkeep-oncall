import XCTest
import AuthKit
import ActionGateKit
import ApprovalsKit
import PlatformSecurity
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// Loop task C5 (MASTER-TODO "After 2.1" 18b, 19a, 19d, 19e), on the approvals screen through
// the real approvals service. An end heard by the list's refresh, or elsewhere in the process,
// makes the next decision say the session ended, with Sign in and a shift log line, not that
// a permission is missing. A stage lookup Microsoft failed, refused or the connection cut off
// says the decision wasn't sent: not a write's "may not have been carried out", and not
// "isn't an approver", which Microsoft did not say.

/// The first `endsFor` token requests meet Microsoft's end; every one after finds nobody
/// signed in. With `endsFor` nil, every request gets a token.
private final class Tokens: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    private let lock = NSLock()
    private var count = 0
    let heard: SessionEndHeard
    let endsFor: Int?
    init(_ heard: SessionEndHeard = .home, endsFor: Int?) { self.heard = heard; self.endsFor = endsFor }
    var calls: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let n: Int = lock.withLock { count += 1; return count }
        guard let endsFor else { return "token" }
        if n <= endsFor { throw AuthError.sessionEnded(heard) }
        throw AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers every request with `status`, or drops the connection when it is nil, and counts
/// them by method.
private final class StageGraph: URLProtocol {
    nonisolated(unsafe) static var status: Int? = 503
    nonisolated(unsafe) static var methods: [String] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let status: Int? = Self.lock.withLock { Self.methods.append(request.httpMethod ?? ""); return Self.status }
        guard let status else {
            client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func reset(_ status: Int?) { lock.withLock { Self.status = status; methods = [] } }
    static var sent: [String] { lock.withLock { methods } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StageGraph.self]
        return URLSession(configuration: cfg)
    }
}

private struct NoRolesKnown: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// A process of the test's own: a ledger with one session going on and a record of the end.
private final class TestProcess {
    let ledger = SharedSessionLedger()
    let record: SessionEndRecord
    private let name = "ApprovalsSessionEndTests." + UUID().uuidString

    init() {
        record = SessionEndRecord(defaults: UserDefaults(suiteName: name)!)
        _ = ledger.began(for: "p", holder: UUID())
    }

    deinit { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }

    /// Microsoft ended the session, heard by a request elsewhere in the process.
    func microsoftEnded() {
        record.keep(.ended, endingSession: ledger.ended)
        ledger.endSession()
    }
}

@MainActor
final class ApprovalsSessionEndTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"

    private func screen(_ auth: AuthManaging, status: Int? = 503, process: TestProcess = TestProcess())
        -> (model: ApprovalsModel, log: InMemoryShiftLog) {
        StageGraph.reset(status)
        let graph = GraphClient(auth: auth, session: StageGraph.session(), retryPolicy: .none, sleep: { _ in },
                                ledger: process.ledger, sessionEnds: process.record)
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRolesKnown(), log: log, tenantId: { [tenant] in tenant })
        let service = ApprovalsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
        return (ApprovalsModel(provider: service, authenticate: { _ in .authenticated }), log)
    }

    private func approval() async throws -> PendingApproval {
        let listed = try await DemoApprovalsProvider(latency: .zero).pending()
        return try XCTUnwrap(listed.first)
    }

    /// 19a: the list's refresh hears the end; the decision after it says the session ended,
    /// with Sign in and a line in the shift log, and asks for no token. It said consent required.
    func testAnEndHeardByTheListRefreshIsTheDecisionsEndWithSignIn() async throws {
        let approval = try await approval()
        let auth = Tokens(.customer("Contoso"), endsFor: 2)
        let (model, log) = screen(auth)
        await model.load()
        XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: .customer("Contoso")))
        let asked = auth.calls

        let sent = await model.decide(approval, .approve, justification: "On call")
        XCTAssertFalse(sent)
        let sentence = SessionStanding.endedSentence(heard: .customer("Contoso"))
        XCTAssertEqual(model.failures[approval.id], sentence)
        XCTAssertNotEqual(model.failures[approval.id], ActionFailure.consentRequired.description)
        XCTAssertEqual(model.writeEndHeard(for: approval.id), .customer("Contoso"), "Sign in beside it")
        XCTAssertEqual(auth.calls, asked, "no token after the end")
        XCTAssertEqual(StageGraph.sent, [], "nothing reached Graph")
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended"])
    }

    /// 19a: an end heard elsewhere in the process. The sheet opens with nothing looked up, and
    /// both taps say the session ended with Sign in, one line each (18b).
    func testAnEndHeardElsewhereIsEveryDecisionsEndWithSignIn() async throws {
        let approval = try await approval()
        let process = TestProcess()
        let auth = Tokens(endsFor: 0)
        let (model, log) = screen(auth, process: process)
        process.microsoftEnded()
        let sentence = SessionStanding.endedSentence(heard: .home)

        for _ in 0..<2 {
            let sent = await model.decide(approval, .deny, justification: "Not on the rota")
            XCTAssertFalse(sent)
            XCTAssertEqual(model.failures[approval.id], sentence)
            XCTAssertEqual(model.writeEndHeard(for: approval.id), .home)
        }
        XCTAssertEqual(auth.calls, 0, "no token was asked for")
        XCTAssertEqual(StageGraph.sent, [])
        let entries = await log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended", "not sent: session ended"])
    }

    /// 19d: a lookup Microsoft failed, or that the connection cut off, says the decision
    /// wasn't sent, with no Sign in and no line, and the lookup is not retried.
    func testALookupThatFailedSaysTheDecisionWasntSent() async throws {
        let approval = try await approval()
        for (status, line) in [(Int?.some(503), ApprovalsService.lookupFailedLine), (500, ApprovalsService.lookupFailedLine),
                               (nil, ApprovalsService.lookupCutOffLine)] {
            let (model, log) = screen(Tokens(endsFor: nil), status: status)
            let sent = await model.decide(approval, .approve, justification: "On call")
            XCTAssertFalse(sent)
            let shown = try XCTUnwrap(model.failures[approval.id])
            XCTAssertEqual(shown, line, "\(String(describing: status))")
            XCTAssertFalse(shown.contains("may not have been carried out"))
            XCTAssertFalse(shown.contains("may still have arrived"))
            XCTAssertNil(model.writeEndHeard(for: approval.id))
            XCTAssertEqual(StageGraph.sent, ["GET"], "the lookup only, once")
            let entries = await log.entries(tenantId: tenant)
            XCTAssertTrue(entries.isEmpty)
        }
    }

    /// 19e: a 403 on the lookup does not say the account isn't an approver.
    func testARefusedLookupDoesNotSayTheAccountIsntAnApprover() async throws {
        let approval = try await approval()
        for status in [403, 401] {
            let (model, _) = screen(Tokens(endsFor: nil), status: status)
            _ = await model.decide(approval, .approve, justification: "On call")
            let shown = try XCTUnwrap(model.failures[approval.id])
            XCTAssertEqual(shown, ApprovalsService.lookupRefusedLine, "\(status)")
            XCTAssertFalse(shown.contains("approver"))
            XCTAssertEqual(StageGraph.sent, ["GET"])
        }
    }
}
