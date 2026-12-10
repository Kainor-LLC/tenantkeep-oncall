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

    /// Loop task C5, 19e: a 403 on the lookup, a read, does not say the account isn't an
    /// approver, which Microsoft did not say; it says the read was refused and nothing was sent.
    func testARefusedLookupSaysTheReadWasRefusedNotThatTheAccountIsntAnApprover() async {
        let outcome = await decide(answering: .init(status: 403, body: #"{"error":{"code":"Forbidden"}}"#))
        XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.lookupRefusedLine)))
        XCTAssertEqual(ApprovalsService.lookupRefusedLine,
                       "Microsoft refused to let your account read this request's approval, so your decision wasn't sent.")
        XCTAssertFalse(ApprovalsService.lookupRefusedLine.contains("approver"))
    }

    /// A 401 with no challenge on the lookup: the same refusal, not a permission.
    func testAnUnauthorizedLookupSaysTheReadWasRefused() async {
        let outcome = await decide(answering: .init(status: 401))
        XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.lookupRefusedLine)))
    }

    func testAThrottledLookupSaysSo() async {
        let outcome = await decide(answering: .init(status: 429, headers: ["Retry-After": "30"]))
        guard case .failed(.throttled) = outcome else { return XCTFail("\(outcome)") }
        XCTAssertEqual(StageStub.sent, ["GET"], "not retried")
    }

    /// Loop task C5, 19d: a lookup Microsoft failed says the decision wasn't sent, never a
    /// write's "may not have been carried out": only the read went out.
    func testALookupMicrosoftFailedSaysTheDecisionWasntSent() async {
        for status in [500, 502, 503, 504] {
            let outcome = await decide(answering: .init(status: status))
            XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.lookupFailedLine)), "\(status)")
            XCTAssertEqual(StageStub.sent, ["GET"], "not retried")
        }
        XCTAssertEqual(ApprovalsService.lookupFailedLine,
                       "Microsoft Entra couldn't show this request's approval just now, so your decision wasn't sent. Try again shortly.")
    }

    /// L1, from C5's review R1-2: a status below 500 that Graph's client has no case for may
    /// be a lasting refusal, so the line names the status and does not call it temporary.
    func testALookupAnsweredWithAnUnexpectedStatusDoesNotSayTryAgainShortly() async {
        for status in [418, 409, 451] {
            let outcome = await decide(answering: .init(status: status))
            let line = "Microsoft Entra answered with an error TenantKeep didn't expect (HTTP " + String(status) + ") when it read this request's approval, so your decision wasn't sent. If it happens again, send a diagnostics report from Settings."
            XCTAssertEqual(outcome, .failed(.refused(reason: line)), "\(status)")
            XCTAssertFalse(line.contains("just now"))
            XCTAssertFalse(line.contains("shortly"))
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash")
            XCTAssertEqual(StageStub.sent, ["GET"], "not retried")
        }
    }

    /// A5d item 1: the lookup's token refused at the organization's write app, unchecked or
    /// not set up in its tenant (`MSALAuthManager` refuses it with `writeAppNotChecked`), says
    /// the plain line the write switches say, not that the connection failed, and since A5e
    /// item 2 that the decision wasn't sent, as every other lookup line ends. Nothing is sent.
    func testALookupRefusedAtTheWriteAppSaysThePlainLine() async {
        let outcome = await decide(answering: .init(status: 200), auth: [RegistrationChecksPassed.writeAppNotChecked])
        XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.writeAppNotSetUpLine)))
        XCTAssertEqual(ApprovalsService.writeAppNotSetUpLine,
                       "Your organization's write app isn't set up in its tenant yet, so your decision wasn't sent. Once an Entra administrator has added it, sign out and sign in again.")
        XCTAssertEqual(StageStub.sent, [], "refused at the token")
    }

    /// A5e item 1: with no write client ID at all the lookup's token is refused with
    /// `AuthError.noWriteApp`, which said the cut-off line ("The connection failed before
    /// TenantKeep could read ..."). It says the plain no-write-app line, with that the
    /// decision wasn't sent. Nothing is sent.
    func testALookupWithNoWriteAppSaysThePlainLine() async {
        let outcome = await decide(answering: .init(status: 200), auth: [AuthError.noWriteApp])
        XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.noWriteAppLine)))
        XCTAssertEqual(ApprovalsService.noWriteAppLine,
                       "Your organization's app registrations for TenantKeep have no write app, so your decision wasn't sent. Your organization can add one.")
        XCTAssertEqual(StageStub.sent, [], "refused at the token")
    }

    /// A5e item 2: a decision whose lookup was made while the write app was still allowed,
    /// and whose own token is then refused there, says the decision's words too, not the
    /// write switches' bare line. Nothing but the lookup is sent, and the shift log keeps the
    /// runner's line.
    func testADecisionRefusedAtTheWriteAppAfterItsLookupSaysTheDecisionWasntSent() async {
        let body = #"{"value":[{"id":"stage-1","assignedToMe":true,"status":"InProgress"}]}"#
        for (refusal, said) in [(RegistrationChecksPassed.writeAppNotChecked, ApprovalsService.writeAppNotSetUpLine),
                                (AuthError.noWriteApp, ApprovalsService.noWriteAppLine)] {
            StageStub.lock.withLock { StageStub.reply = .init(status: 200, body: body); StageStub.methods = [] }
            let log = InMemoryShiftLog()
            let outcome = await service(ScriptedAuth([nil, refusal]), log: log).decide(request, .approve, justification: "Covering the rota")
            XCTAssertEqual(outcome, .failed(.refused(reason: said)))
            XCTAssertEqual(StageStub.sent, ["GET"], "the lookup only")
            let entries = await log.entries(tenantId: "t")
            XCTAssertEqual(entries.map(\.outcome), ["refused"], "the runner logged the write it refused")
        }
    }

    /// Any other sign-in failure at the lookup's token keeps the cut-off line.
    func testALookupWhoseTokenFailedOtherwiseKeepsTheCutOffLine() async {
        let outcome = await decide(answering: .init(status: 200), auth: [.underlying("something else")])
        XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.lookupCutOffLine)))
        XCTAssertEqual(StageStub.sent, [])
    }

    func testALookupCutOffOnTheNetworkSaysTheDecisionWasntSent() async {
        let outcome = await decide(answering: nil)
        XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.lookupCutOffLine)))
        XCTAssertEqual(ApprovalsService.lookupCutOffLine,
                       "The connection failed before TenantKeep could read this request's approval, so your decision wasn't sent. Try again.")
    }

    /// A 200 the lookup cannot read: Microsoft answered, so the failed line, not the cut-off one.
    func testALookupAnswerThatCannotBeReadSaysTheDecisionWasntSent() async {
        let outcome = await decide(answering: .init(status: 200, body: "not json"))
        XCTAssertEqual(outcome, .failed(.refused(reason: ApprovalsService.lookupFailedLine)))
    }

    /// No lookup failure borrows a write's lines: none may have happened, and none says the
    /// request may have arrived (19d).
    func testNoLookupFailureSaysTheDecisionMayHaveBeenCarriedOut() async {
        let replies: [(StageStub.Reply?, [AuthError?])] = [
            (.init(status: 500), []), (.init(status: 503), []), (.init(status: 418), []), (nil, []),
            (.init(status: 200, body: "not json"), []), (.init(status: 403), []),
        ]
        for (reply, auth) in replies {
            let outcome = await decide(answering: reply, auth: auth)
            guard case .failed(let failure) = outcome else { XCTFail("\(outcome)"); continue }
            XCTAssertFalse(failure.mayHaveHappened, "\(String(describing: reply?.status))")
            XCTAssertFalse(failure.description.contains("may not have been carried out"), failure.description)
            XCTAssertFalse(failure.description.contains("may still have arrived"), failure.description)
        }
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

    /// On the Apple Watch, whose Settings are on the iPhone, the unexpected-status line points
    /// there; any other reason is left as it is (L8, from L1's review R2-4).
    func testTheWatchPointsAnUnexpectedStatusAtSettingsOnTheIPhone() {
        for status in [418, 409, 451] {
            XCTAssertEqual(
                ApprovalsService.onTheWatch(ApprovalsService.lookupUnexpectedLine(status: status)),
                "Microsoft Entra answered with an error TenantKeep didn't expect (HTTP " + String(status) + ") when it read this request's approval, so your decision wasn't sent. If it happens again, send a diagnostics report from Settings on your iPhone.")
        }
        XCTAssertEqual(ApprovalsService.lookupUnexpectedLine(status: 418),
                       "Microsoft Entra answered with an error TenantKeep didn't expect (HTTP 418) when it read this request's approval, so your decision wasn't sent. If it happens again, send a diagnostics report from Settings.",
                       "the iPhone's line is unchanged")
        for other in [ApprovalsService.lookupFailedLine, ApprovalsService.lookupRefusedLine, ApprovalsService.lookupCutOffLine, "Nothing to do with Settings"] {
            XCTAssertEqual(ApprovalsService.onTheWatch(other), other)
        }
    }
}
