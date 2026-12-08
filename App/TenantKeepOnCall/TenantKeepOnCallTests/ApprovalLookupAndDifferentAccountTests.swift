import XCTest
import AuthKit
import ActionGateKit
import ApprovalsKit
import CredentialKit
import DeviceActionsKit
import PlatformSecurity
import PrivilegedAccessKit
import UserActionsKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// Loop task 43b. Part A: a PIM decision through the real approvals service says what its
// stage lookup met. Once Microsoft's end is heard, every later decision on that service is
// the end, with Sign in, asking no token; a lookup refused for its own reason says that
// reason, where every one said "Microsoft no longer has this object." The watch's decide,
// through the same service, replies with the same words. Part B: a write whose resumed
// sign-in answers for another account says the module screens' line for it
// (`GraphError.differentAccountLine`) with no Sign in, where it said "Cancelled.".

/// The first `endsFor` token requests meet Microsoft's end; every one after finds nobody
/// signed in, as the sign-in is left once the end is heard.
private final class EndThenNobody: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    private let lock = NSLock()
    private var count = 0
    let heard: SessionEndHeard?
    init(_ heard: SessionEndHeard?) { self.heard = heard }
    var calls: Int { lock.withLock { count } }
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let n: Int = lock.withLock { count += 1; return count }
        if n == 1, let heard { throw AuthError.sessionEnded(heard) }
        throw AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Silent token requests get a token; an interactive one, the resumed sign-in after a
/// challenge, answers for another account, as the identity guard refuses it.
private final class OtherAccountAtThePrompt: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    private let lock = NSLock()
    private var recorded: [Bool] = []
    var interactive: [Bool] { lock.withLock { recorded } }
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(allowInteractive) }
        if allowInteractive { throw AuthError.differentAccount }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers every request with a 401 carrying a fresh sign-in step, or with `status`, and
/// counts them.
private final class ChallengingGraph: URLProtocol {
    nonisolated(unsafe) static var count = 0
    nonisolated(unsafe) static var status = 401
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let status: Int = Self.lock.withLock { Self.count += 1; return Self.status }
        let claims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
        let headers = status == 401
            ? ["WWW-Authenticate": "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""]
            : [:]
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func reset(status: Int = 401) { lock.withLock { count = 0; Self.status = status } }
    static var sent: Int { lock.withLock { count } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ChallengingGraph.self]
        return URLSession(configuration: cfg)
    }
}

private struct NoRolesKnown: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// A pass issuer whose sign-in, which may prompt, answers for another account.
private struct OtherAccountPassIssuer: TemporaryAccessPassIssuing {
    func issue(userId: String, lifetimeMinutes: Int) async throws -> IssuedTemporaryAccessPass {
        throw AuthError.differentAccount
    }
}

@MainActor
final class ApprovalLookupAndDifferentAccountTests: XCTestCase {

    /// The watch's decision reads the organization's settings: Privileged Access off or the
    /// strict level would answer before the lookup these tests are about (T1).
    override func setUp() async throws { await resetManagedConfiguration() }

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let device = DeviceActionTarget(managedDeviceId: "dev-1", deviceName: "LT-FIELD-207", platform: .windows)
    private let person = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")

    private func parts(_ auth: AuthManaging, status: Int = 401) -> (graph: GraphClient, runner: ActionRunner, log: InMemoryShiftLog) {
        ChallengingGraph.reset(status: status)
        let graph = GraphClient(auth: auth, session: ChallengingGraph.session(), ledger: SharedSessionLedger(),
                                sessionEnds: SessionEndRecord(defaults: nil))
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRolesKnown(), log: log, tenantId: { [tenant] in tenant })
        return (graph, runner, log)
    }

    private func approval() async throws -> PendingApproval {
        let listed = try await DemoApprovalsProvider(latency: .zero).pending()
        return try XCTUnwrap(listed.first)
    }

    // MARK: - Part A: the approvals screen and the watch

    /// The second tap after Microsoft ended the session at the first: the ended sentence again,
    /// with Sign in, no token asked, and one shift log line for each tap. It said "Microsoft no
    /// longer has this object." with no Sign in and no line.
    func testASecondTapAfterTheEndShowsTheEndedSentenceWithSignIn() async throws {
        let approval = try await approval()
        let auth = EndThenNobody(.customer("Contoso"))
        let p = parts(auth)
        let service = ApprovalsService(graph: p.graph, runner: p.runner, log: p.log, tenantId: { [tenant] in tenant })
        let model = ApprovalsModel(provider: service, authenticate: { _ in .authenticated })
        let sentence = SessionStanding.endedSentence(heard: .customer("Contoso"))

        _ = await model.decide(approval, .approve, justification: "On call")
        XCTAssertEqual(model.failures[approval.id], sentence)
        XCTAssertEqual(model.writeEndHeard(for: approval.id), .customer("Contoso"))

        let sent = await model.decide(approval, .approve, justification: "On call")
        XCTAssertFalse(sent)
        XCTAssertEqual(model.failures[approval.id], sentence, "the end, not the object gone")
        XCTAssertNotEqual(model.failures[approval.id], ActionFailure.notFound.description)
        XCTAssertEqual(model.writeEndHeard(for: approval.id), .customer("Contoso"), "Sign in beside it")
        XCTAssertEqual(auth.calls, 1, "the second tap asked for no token")
        XCTAssertEqual(ChallengingGraph.sent, 0, "nothing reached Graph")
        let entries = await p.log.entries(tenantId: tenant)
        XCTAssertEqual(entries.map(\.outcome), ["not sent: session ended", "not sent: session ended"])
    }

    /// A lookup that finds nobody signed in, with no end heard: the consent line, not the
    /// object gone, and no Sign in.
    func testALookupThatFindsNobodySignedInSaysTheConsentLine() async throws {
        let approval = try await approval()
        let p = parts(EndThenNobody(nil))
        let service = ApprovalsService(graph: p.graph, runner: p.runner, log: p.log, tenantId: { [tenant] in tenant })
        let model = ApprovalsModel(provider: service, authenticate: { _ in .authenticated })
        _ = await model.decide(approval, .approve, justification: "On call")
        XCTAssertEqual(model.failures[approval.id], ActionFailure.consentRequired.description)
        XCTAssertNil(model.writeEndHeard(for: approval.id))
    }

    /// The watch's decide through the same service: after the end, the ended sentence on both
    /// taps, no token after the first; a lookup Microsoft failed says so; a real 404 is still
    /// the object gone.
    func testTheWatchRepliesWithWhatTheLookupMet() async throws {
        let approval = try await approval()
        let auth = EndThenNobody(.home)
        let p = parts(auth)
        let service = ApprovalsService(graph: p.graph, runner: p.runner, log: p.log, tenantId: { [tenant] in tenant })
        for _ in 0..<2 {
            let reply = await WatchHandlers.decide(service, id: approval.id, approve: true, reason: "On call", known: [approval])
            XCTAssertEqual(reply.outcome, WatchReply.Outcome.failed)
            XCTAssertEqual(reply.message, SessionStanding.endedSentence(heard: .home))
        }
        XCTAssertEqual(auth.calls, 1)

        // A lookup Microsoft failed or refused says the decision wasn't sent, never a write's
        // "may not have been carried out" or "not an approver" (loop task C5, 19d and 19e).
        for (status, failure) in [(503, ActionFailure.refused(reason: ApprovalsService.lookupFailedLine)),
                                  (403, .refused(reason: ApprovalsService.lookupRefusedLine)), (404, .notFound)] {
            let q = parts(OtherAccountAtThePrompt(), status: status)
            let fresh = ApprovalsService(graph: q.graph, runner: q.runner, log: q.log, tenantId: { [tenant] in tenant })
            let reply = await WatchHandlers.decide(fresh, id: approval.id, approve: false, reason: "Not on the rota", known: [approval])
            XCTAssertEqual(reply.outcome, WatchReply.Outcome.failed, "\(status)")
            XCTAssertEqual(reply.message, failure.description, "\(status)")
        }
    }

    // MARK: - Part B: a different account at a resumed write

    /// The device screen: a restart meets a sign-in step, the person continues, and the
    /// resumed sign-in answers for another account. The module screens' line, no Sign in,
    /// nothing to resume, the shift log's not sent, and nothing sent after the first try.
    func testTheDeviceScreenSaysADifferentAccountAnsweredAtTheResume() async {
        let auth = OtherAccountAtThePrompt()
        let p = parts(auth)
        let service = DeviceActionsService(graph: p.graph, runner: p.runner, log: p.log, tenantId: { [tenant] in tenant })
        let model = DeviceActionsModel(target: device, provider: service, authenticate: { _ in .authenticated })

        await model.run(.restart, confirmedAt: Date())
        XCTAssertNotNil(model.pendingChallenge, "the first send met a sign-in step")
        await model.continueSignIn()

        XCTAssertEqual(model.errorMessage, GraphError.differentAccountLine)
        XCTAssertNotEqual(model.errorMessage, ActionFailure.cancelled.description)
        XCTAssertNil(model.writeEndHeard, "no Sign in: the person is still signed in")
        XCTAssertNil(model.pendingChallenge, "nothing to resume")
        XCTAssertEqual(model.lastEntry?.outcome, "not sent: different account")
        XCTAssertEqual(auth.interactive, [false, true], "one token for the resume, never again")
        XCTAssertEqual(ChallengingGraph.sent, 1, "only the first send reached Graph")
    }

    /// A person's actions: revoke sessions meets a sign-in step, the resumed sign-in answers
    /// for another account. The same line beside the action and the leaver checklist's step.
    func testAPersonsActionsSayADifferentAccountAnsweredAtTheResume() async {
        let auth = OtherAccountAtThePrompt()
        let p = parts(auth)
        let service = UserActionsService(graph: p.graph, runner: p.runner, log: p.log, tenantId: { [tenant] in tenant })
        let model = UserActionsModel(target: person, provider: service, tapIssuer: DemoTemporaryAccessPassService(),
                                     authenticate: { _ in .authenticated })

        model.confirmed(.revokeSessions)
        let deadline = ContinuousClock.now + .seconds(3)
        while model.pendingChallenge == nil, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }
        XCTAssertNotNil(model.pendingChallenge)
        await model.continueSignIn()

        XCTAssertEqual(model.errorMessage, GraphError.differentAccountLine)
        XCTAssertEqual(model.error(for: .revokeSessions), GraphError.differentAccountLine, "beside the checklist's step")
        XCTAssertNil(model.writeEndHeard)
        XCTAssertNil(model.writeEndHeard(for: .revokeSessions))
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.lastEntry?.outcome, "not sent: different account")
        XCTAssertEqual(ChallengingGraph.sent, 1)
    }

    /// The pass, issued on the credential path, whose sign-in answers for another account:
    /// the line with the screen's "Nothing was issued." tail, where it said a pass may exist.
    func testAPassWhoseSignInAnsweredForAnotherAccountSaysNothingWasIssued() async {
        let p = parts(OtherAccountAtThePrompt())
        let service = UserActionsService(graph: p.graph, runner: p.runner, log: p.log, tenantId: { [tenant] in tenant })
        let model = UserActionsModel(target: person, provider: service, tapIssuer: OtherAccountPassIssuer(),
                                     authenticate: { _ in .authenticated })

        model.confirmed(.issueTemporaryAccessPass)
        let deadline = ContinuousClock.now + .seconds(3)
        while model.lastEntry == nil, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }

        XCTAssertEqual(model.errorMessage, GraphError.differentAccountLine + " Nothing was issued.")
        XCTAssertNotEqual(model.errorMessage, UserActionsModel.passNotKnown)
        XCTAssertNil(model.writeEndHeard)
        XCTAssertEqual(model.lastEntry?.outcome, "not sent: different account")
        XCTAssertEqual(ChallengingGraph.sent, 0)
    }
}
