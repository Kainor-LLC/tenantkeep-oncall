import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import ApprovalsKit

// Loop task 43b (Connor, 2026-12-06, "yes include 43b"). A decision whose stage lookup fails
// comes back as what the lookup met, worded by the screens' existing lines, where every
// failure but Microsoft's end came back as not found and the screen said "Microsoft no longer
// has this object." A real 404 still says that. Nothing is sent and nothing is retried; only
// the end writes a shift log line. And a decision whose own token meets the end keeps it, so
// the next decision asks for no token.

/// Each token request answers as the script says, in order; past its end, a token.
private final class ScriptedAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var script: [AuthError?]
    private var count = 0
    init(_ script: [AuthError?]) { self.script = script }
    var calls: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { nil } }
    private func next() throws -> String {
        let step: AuthError? = lock.withLock {
            count += 1
            return script.isEmpty ? nil : script.removeFirst()
        }
        if let step { throw step }
        return "token"
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { try next() }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { try next() }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers the stage GET as told, and counts every request by method. A nil reply drops the
/// connection.
private final class StageStub: URLProtocol {
    struct Reply { var status: Int; var body: String = "{}"; var headers: [String: String] = [:] }
    nonisolated(unsafe) static var reply: Reply? = nil
    nonisolated(unsafe) static var methods: [String] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reply: Reply? = Self.lock.withLock {
            Self.methods.append(request.httpMethod ?? "")
            return Self.reply
        }
        guard let reply else {
            client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1", headerFields: reply.headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: [String] { lock.withLock { methods } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StageStub.self]
        return URLSession(configuration: cfg)
    }
}

private struct OpenGate: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

final class ApprovalLookupOutcomeTests: XCTestCase {

    override func setUp() {
        super.setUp()
        StageStub.lock.withLock { StageStub.reply = nil; StageStub.methods = [] }
    }

    private func service(_ auth: AuthManaging, log: InMemoryShiftLog) -> ApprovalsService {
        let graph = GraphClient(auth: auth, session: StageStub.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let runner = ActionRunner(graph: graph, gate: OpenGate(), log: log, tenantId: { "t" })
        return ApprovalsService(graph: graph, runner: runner, log: log, tenantId: { "t" })
    }

    private var request: PendingApproval {
        PendingApproval(id: "req-2", kind: .group, approvalId: "ap-2", requester: "Priya", requesterUPN: nil, target: "Ops On-Call",
                        access: "member", justification: nil, ticket: nil, requested: nil, start: nil, duration: nil)
    }

    /// One decision over a lookup that fails as told: its outcome, with nothing but the one
    /// GET sent (or none, when the token was refused) and no shift log line.
    private func decide(answering reply: StageStub.Reply?, auth: [AuthError?] = [],
                        file: StaticString = #filePath, line: UInt = #line) async -> ActionOutcome {
        StageStub.lock.withLock { StageStub.reply = reply; StageStub.methods = [] }
        let log = InMemoryShiftLog()
        let outcome = await service(ScriptedAuth(auth), log: log).decide(request, .approve, justification: "Covering the rota")
        XCTAssertFalse(StageStub.sent.contains("PATCH"), "no decision sent", file: file, line: line)
        XCTAssertLessThanOrEqual(StageStub.sent.count, 1, "the lookup is not retried", file: file, line: line)
        let entries = await log.entries(tenantId: "t")
        XCTAssertTrue(entries.isEmpty, "a lookup's own refusal writes no line", file: file, line: line)
        return outcome
    }

    func testARealNotFoundStillSaysTheObjectIsGone() async {
        let outcome = await decide(answering: .init(status: 404, body: #"{"error":{"code":"ResourceNotFound"}}"#))
        XCTAssertEqual(outcome, .failed(.notFound))
        XCTAssertEqual(ActionFailure.notFound.description, "Microsoft no longer has this object.")
    }

    func testAConsentRefusalAtTheLookupSaysSo() async {
        let outcome = await decide(answering: .init(status: 200), auth: [.consentRequired])
        XCTAssertEqual(outcome, .failed(.consentRequired))
        XCTAssertEqual(StageStub.sent, [], "refused at the token")
    }

    func testARefusedLookupSaysMicrosoftRefusedThisApprover() async {
        let outcome = await decide(answering: .init(status: 403, body: #"{"error":{"code":"Forbidden"}}"#))
        XCTAssertEqual(outcome, .notAuthorized(eligible: []))
    }

    func testAThrottledLookupSaysSo() async {
        let outcome = await decide(answering: .init(status: 429, headers: ["Retry-After": "30"]))
        guard case .failed(.throttled) = outcome else { return XCTFail("\(outcome)") }
        XCTAssertEqual(StageStub.sent, ["GET"], "not retried")
    }

    func testALookupMicrosoftFailedSaysSo() async {
        let outcome = await decide(answering: .init(status: 503))
        XCTAssertEqual(outcome, .failed(.serviceUnavailable(status: 503)))
        XCTAssertEqual(StageStub.sent, ["GET"], "not retried")
    }

    func testALookupCutOffOnTheNetworkSaysSo() async {
        let outcome = await decide(answering: nil)
        guard case .failed(.transport) = outcome else { return XCTFail("\(outcome)") }
    }

    func testALookupWhoseSignInWasClosedIsCancelled() async {
        let outcome = await decide(answering: .init(status: 200), auth: [.userCancelled])
        XCTAssertEqual(outcome, .failed(.cancelled))
    }

    func testALookupWhoseSignInAnsweredForAnotherAccountSaysSo() async {
        let outcome = await decide(answering: .init(status: 200), auth: [.differentAccount])
        XCTAssertEqual(outcome, .failed(.differentAccount))
        XCTAssertEqual(ActionFailure.differentAccount.description, GraphError.differentAccountLine)
    }

    func testALookupMetWithAClaimsChallengeIsTheChallenge() async throws {
        let json = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
        let header = "Bearer error=\"insufficient_claims\", claims=\"" + Data(json.utf8).base64EncodedString() + "\""
        let outcome = await decide(answering: .init(status: 401, headers: ["WWW-Authenticate": header]))
        guard case .challenged = outcome else { return XCTFail("\(outcome)") }
    }

    /// None of them is the object gone, but the 404.
    func testNoLookupFailureButANotFoundSaysTheObjectIsGone() async {
        let replies: [(StageStub.Reply?, [AuthError?])] = [
            (.init(status: 200), [.consentRequired]), (.init(status: 200), [.noAccount]), (.init(status: 403), []),
            (.init(status: 429), []), (.init(status: 502), []), (nil, []), (.init(status: 200), [.userCancelled]),
            (.init(status: 200), [.differentAccount]),
        ]
        for (reply, auth) in replies {
            let outcome = await decide(answering: reply, auth: auth)
            XCTAssertNotEqual(outcome, .failed(.notFound), "\(String(describing: reply?.status)) \(auth)")
        }
    }

    /// The decision's own token meets the end, after a lookup that found the stage: the runner
    /// logs it, and the next decision is the end with no token asked and one line of its own.
    func testAnEndHeardByADecisionsOwnTokenIsKept() async {
        StageStub.lock.withLock {
            StageStub.reply = .init(status: 200, body: #"{"value":[{"id":"st1","assignedToMe":true,"status":"InProgress"}]}"#)
        }
        let auth = ScriptedAuth([nil, .sessionEnded(.home), .noAccount, .noAccount])
        let log = InMemoryShiftLog()
        let service = service(auth, log: log)
        let first = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(first, .failed(.sessionEnded(.home)))
        XCTAssertEqual(auth.calls, 2, "the lookup's token, then the decision's")
        let second = await service.decide(request, .approve, justification: "Covering the rota")
        XCTAssertEqual(second, .failed(.sessionEnded(.home)), "the end, not consent required")
        XCTAssertEqual(auth.calls, 2, "no token after the end")
        XCTAssertEqual(StageStub.sent, ["GET"], "nothing sent but the first lookup")
        let entries = await log.entries(tenantId: "t")
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended", "not sent: session ended"])
    }
}
