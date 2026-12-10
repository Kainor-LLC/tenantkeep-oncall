import XCTest
import AuthKit
import ActionGateKit
import ApprovalsKit
import PrivilegedAccessKit
import SecurityKit
import TenantPulseKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// L8-b, from L1's review (R2-2 to R2-4): the watch's Privileged Access lines say what
// happened. An activation from the wrist that fails on consent or a missing permission says
// what to do on the iPhone, not "Try again"; a server error on the glance is Microsoft not
// answering, not a refusal; a decision whose lookup met a status nothing
// expects points at Settings on the iPhone. Each runs the live watch handlers over the real
// services and a stand-in for Microsoft Graph, and asserts by value.

/// Microsoft Graph, stood in for: each request whose path contains a key gets that key's
/// next answer; anything else an empty 500. Counts what was sent, by method.
private final class WristGraph: URLProtocol {
    enum Answer {
        case body(String)
        case status(Int)
        /// A 401 carrying a claims challenge, as Conditional Access sends one.
        case challenged
    }
    nonisolated(unsafe) static var answers: [String: [Answer]] = [:]
    nonisolated(unsafe) static var methods: [String] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let path = (request.url?.path ?? "").lowercased()
        let answer: Answer? = Self.lock.withLock {
            Self.methods.append(request.httpMethod ?? "")
            guard let key = Self.answers.keys.first(where: { path.contains($0.lowercased()) }),
                  var queue = Self.answers[key], !queue.isEmpty else { return nil }
            let next = queue.removeFirst()
            Self.answers[key] = queue
            return next
        }
        switch answer {
        case .body(let body)?:
            reply(200, body)
        case .status(let status)?:
            reply(status, "{}")
        case .challenged?:
            let claims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
            reply(401, "{}", headers: [
                "WWW-Authenticate": "Bearer realm=\"\", error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""])
        case nil:
            reply(500, "{}")
        }
    }

    private func reply(_ status: Int, _ body: String, headers: [String: String] = [:]) {
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset(_ answers: [String: [Answer]] = [:]) {
        lock.withLock { self.answers = answers; methods = [] }
    }
    static var writes: Int { lock.withLock { methods.filter { $0 != "GET" }.count } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [WristGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// Gives a token for anything until it refuses, then says consent is required, as a silent
/// request for a scope nobody has consented to does.
private final class WristAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var refusing = false
    private var failure: AuthError?
    var refuses: Bool {
        get { lock.withLock { refusing } }
        set { lock.withLock { refusing = newValue } }
    }
    /// A silent token request that fails with this, as an offline refresh does.
    var fails: AuthError? {
        get { lock.withLock { failure } }
        set { lock.withLock { failure = newValue } }
    }
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        if refuses { throw AuthError.consentRequired }
        if let fails { throw fails }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// No approvals to read.
private struct NoPending: ApprovalsProviding {
    func pending() async throws -> [PendingApproval] { [] }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        .failed(.consentRequired)
    }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

@MainActor
final class WatchPrivilegedAccessLinesTests: XCTestCase {

    private let auth = WristAuth()

    override func setUp() {
        super.setUp()
        WristGraph.reset()
    }

    override func tearDown() {
        WristGraph.reset()
        super.tearDown()
    }

    /// The live watch handlers, nobody's end heard by the window.
    private func liveWatch() -> WatchConnector.Handlers {
        let graph = GraphClient(auth: auth, session: WristGraph.session(), retryPolicy: .none)
        return WatchHandlers.live(
            graph: graph, privileged: PrivilegedAccessService(auth: auth, session: WristGraph.session()), tenant: "contoso.com",
            approvals: NoPending(), tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: { nil })
    }

    private let roleList = #"{"value":[{"id":"s1","roleDefinitionId":"7698a772-787b-4ac8-901f-60d6b08affd2","directoryScopeId":"/","roleDefinition":{"displayName":"Cloud Device Administrator"}}]}"#

    /// Both surfaces of what can be activated answered the same way.
    private func both(_ answer: WristGraph.Answer) -> [String: [WristGraph.Answer]] {
        ["roleEligibilitySchedules": [answer], "group/eligibilitySchedules": [answer]]
    }

    // MARK: - R2-2: an activation that trying again cannot help

    func testAnActivationWhoseReadNeedsConsentSaysWhatToDoOnTheIPhone() async {
        let handlers = liveWatch()
        auth.refuses = true
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "TenantKeep hasn't been granted permission to check what you can activate in this organization, so nothing was activated. Open Privileged Access on your iPhone.")
        XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
    }

    func testAnActivationWhoseReadIsRefusedSaysWhatToDoOnTheIPhone() async {
        let handlers = liveWatch()
        WristGraph.reset(both(.status(403)))
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Microsoft refused to list what you can activate, so nothing was activated. The permissions may not be approved for your organization; open Privileged Access on your iPhone to see who can approve them.")
        XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
    }

    func testAnActivationWhoseReadNeedsAFreshSignInSaysWhatToDoOnTheIPhone() async {
        let handlers = liveWatch()
        WristGraph.reset(both(.challenged))
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Checking what you can activate needs a fresh sign-in, so nothing was activated. Open Privileged Access on your iPhone.")
        XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
    }

    /// A token request that failed on the phone (an offline refresh, the sign-in library's
    /// own error, nobody signed in) is not Microsoft refusing: it keeps the line it had, and
    /// names no permission (L8-b's review, R1-1).
    func testAnActivationWhoseTokenRequestFailedIsNotWordedAsARefusal() async {
        for failure in [AuthError.underlying("offline"), .noAccount] {
            let handlers = liveWatch()
            WristGraph.reset()
            auth.fails = failure
            let reply = await handlers.activate("s1", "On-call work", 1)
            XCTAssertEqual(reply.outcome, .failed)
            XCTAssertEqual(reply.message, "Couldn't check what you can activate, so nothing was activated. Try again.", String(describing: failure))
            XCTAssertFalse(reply.message.contains("refused"))
            XCTAssertFalse(reply.message.contains("permission"))
            XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
        }
        auth.fails = nil
    }

    /// A failure that trying again can help keeps the line it had.
    func testAnActivationWhoseReadMetAServerErrorStillSaysTryAgain() async {
        let handlers = liveWatch()
        WristGraph.reset(both(.status(503)))
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.message, "Couldn't check what you can activate, so nothing was activated. Try again.")
        XCTAssertEqual(WristGraph.writes, 0)
    }

    /// The activation itself refused (403): a missing permission, not a ticket number. It was
    /// sent once and not again.
    func testAnActivationMicrosoftRefusesSaysWhatToDoOnTheIPhone() async {
        let handlers = liveWatch()
        WristGraph.reset([
            "roleEligibilitySchedules": [.body(roleList)],
            "group/eligibilitySchedules": [.body(#"{"value":[]}"#)],
            "roleAssignmentScheduleRequests": [.status(403)],
        ])
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Microsoft refused to activate Cloud Device Administrator. The permissions may not be approved for your organization; open Privileged Access on your iPhone to see who can approve them.")
        XCTAssertEqual(WristGraph.writes, 1, "sent once, not again")
    }

    // MARK: - R2-3: a server error is Microsoft not answering

    /// A 503 on the glance's read of what can be activated is worded as Microsoft not
    /// answering just now, not as a refusal.
    func testAServerErrorOnTheGlanceIsMicrosoftNotAnswering() async {
        let handlers = liveWatch()
        WristGraph.reset(both(.status(503)))
        let glance = await handlers.glance()
        XCTAssertEqual(glance.problem, "Microsoft couldn't list what you can activate just now (HTTP 503). Try again shortly; if it persists, send a diagnostics report from Settings on your iPhone.")
        XCTAssertFalse(glance.problem?.contains("refused") ?? true)
    }

    /// A status below 500 that nothing expects (409) is still a refusal.
    func testAnUnexpectedStatusBelow500OnTheGlanceIsStillARefusal() async {
        let handlers = liveWatch()
        WristGraph.reset(both(.status(409)))
        let glance = await handlers.glance()
        XCTAssertEqual(glance.problem, "Microsoft refused to list what you can activate (HTTP 409). Try again shortly; if it persists, send a diagnostics report from Settings on your iPhone.")
    }

    // MARK: - R2-4: the approvals lookup's unexpected status reaches the wrist

    private let approval = PendingApproval(
        id: "r-1", kind: .role, approvalId: "a-1", requester: "Sam Rivera", requesterUPN: nil, target: "Global Reader",
        justification: "Patch night", ticket: nil, requested: nil, start: nil, duration: "PT1H")

    /// A decision from the wrist runs the stage lookup itself (the watch never opens a sheet,
    /// so nothing is prepared). A status nothing expects comes back as a refusal whose reason
    /// the wrist shows: it points at Settings on the iPhone, not at a Settings the watch has.
    func testAnUnexpectedLookupStatusOnTheWristPointsAtSettingsOnTheIPhone() async {
        WristGraph.reset(["roleAssignmentApprovals": [.status(418)]])
        let graph = GraphClient(auth: auth, session: WristGraph.session(), retryPolicy: .none)
        let approvals = ApprovalsService(readingWith: graph)
        let reply = await WatchHandlers.decide(approvals, id: approval.id, approve: true, reason: "Checked", known: [approval])
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Microsoft Entra answered with an error TenantKeep didn't expect (HTTP 418) when it read this request's approval, so your decision wasn't sent. If it happens again, send a diagnostics report from Settings on your iPhone.")
        XCTAssertEqual(WristGraph.writes, 0, "only the lookup went out")
    }

    /// A reason that does not point at Settings is shown as it is.
    func testAnotherLookupReasonOnTheWristIsShownAsItIs() async {
        WristGraph.reset(["roleAssignmentApprovals": [.status(503)]])
        let graph = GraphClient(auth: auth, session: WristGraph.session(), retryPolicy: .none)
        let approvals = ApprovalsService(readingWith: graph)
        let reply = await WatchHandlers.decide(approvals, id: approval.id, approve: true, reason: "Checked", known: [approval])
        XCTAssertEqual(reply.message, ApprovalsService.lookupFailedLine)
    }

    func testTheNewWordsFollowTheRules() {
        let lines = [PrivilegedAccessError.consentRequired, .notAuthorized, .transport].map { WatchHandlers.eligibleReadFailedMessage(for: $0) }
            + [WatchHandlers.activationFailed(PrivilegedAccessError.notAuthorized, name: "Reports Reader").message,
               WatchHandlers.glanceEligibleFailedLine(PrivilegedAccessError.serviceError(status: 503, code: nil)),
               ApprovalsService.onTheWatch(ApprovalsService.lookupUnexpectedLine(status: 418))]
        for line in lines {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
            XCTAssertFalse(line.contains("ticket number"), line)
        }
    }
}
