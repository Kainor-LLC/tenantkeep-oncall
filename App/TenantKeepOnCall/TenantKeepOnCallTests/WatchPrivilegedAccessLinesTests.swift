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
    private var withoutObjectId = false
    /// The sign-in carries no object ID to activate for.
    var noObjectId: Bool {
        get { lock.withLock { withoutObjectId } }
        set { lock.withLock { withoutObjectId = newValue } }
    }
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    private var nobody = false
    /// Nobody signed in, as the real sign-in manager answers then: no account, no object ID
    /// and every token request refused with `noAccount`, all at once, while the session's
    /// tenant stays pinned, as `SessionPinnedAuth` keeps it (L8-c's review, R1-1).
    var signedOut: Bool {
        get { lock.withLock { nobody } }
        set { lock.withLock { nobody = newValue } }
    }
    var currentAccount: AdminAccount? { get async { signedOut ? nil : account } }
    var operatingTenantId: String? { get async { account.tenantId } }
    func objectId(inTenant tenantId: String) async -> String? { noObjectId || signedOut ? nil : account.objectId }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        if signedOut { throw AuthError.noAccount }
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

    /// The live watch handlers, by default nobody's end heard by the window.
    private func liveWatch(windowEnd: @escaping @MainActor () -> SessionEndHeard? = { nil }) -> WatchConnector.Handlers {
        let graph = GraphClient(auth: auth, session: WristGraph.session(), retryPolicy: .none)
        return WatchHandlers.live(
            graph: graph, privileged: PrivilegedAccessService(auth: auth, session: WristGraph.session()), tenant: "contoso.com",
            approvals: NoPending(), tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: windowEnd)
    }

    /// The live handlers with Cloud Device Administrator read by a glance, so an activation
    /// goes straight to the request.
    private func liveWatchWithTheRoleListed() async -> WatchConnector.Handlers {
        let handlers = liveWatch()
        WristGraph.reset(["roleEligibilitySchedules": [.body(roleList)], "group/eligibilitySchedules": [.body(#"{"value":[]}"#)]])
        let glance = await handlers.glance()
        XCTAssertEqual(glance.eligible.map(\.id), ["s1"])
        return handlers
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
    /// own error) is not Microsoft refusing: it keeps the line it had, and names no
    /// permission (L8-b's review, R1-1). Nobody signed in has its own line, below.
    func testAnActivationWhoseTokenRequestFailedIsNotWordedAsARefusal() async {
        for failure in [AuthError.underlying("offline")] {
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

    // MARK: - L8-c (L8-b's review R2-3): nobody signed in says to sign in on the iPhone

    func testAnActivationWithNobodySignedInSaysToSignInOnTheIPhone() async {
        let handlers = liveWatch()
        auth.fails = .noAccount
        let reply = await handlers.activate("s1", "On-call work", 1)
        auth.fails = nil
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Nobody is signed in to TenantKeep on your iPhone, so nothing was activated. Sign in on your iPhone first.")
        XCTAssertFalse(reply.message.contains("Try again"))
        XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
    }

    /// Signed out between the glance and the activation: the activation's own sign-in finds
    /// nobody, and says so rather than "Activate it on your iPhone".
    func testAnActivationWhoseOwnSignInFindsNobodySaysToSignInOnTheIPhone() async {
        let handlers = await liveWatchWithTheRoleListed()
        auth.fails = .noAccount
        let reply = await handlers.activate("s1", "On-call work", 1)
        auth.fails = nil
        XCTAssertEqual(reply.message, "Nobody is signed in to TenantKeep on your iPhone, so Cloud Device Administrator was not activated. Sign in on your iPhone first.")
        XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
    }

    /// Signed out after a glance listed the role, with no end heard: the activation goes
    /// straight to the request, whose object ID guard finds nobody before any token is asked
    /// for, and still says to sign in, not that it was not sent (L8-c's review, R1-1).
    func testAnActivationOfAListedRoleWithNobodySignedInSaysToSignInOnTheIPhone() async {
        let handlers = await liveWatchWithTheRoleListed()
        auth.signedOut = true
        let reply = await handlers.activate("s1", "On-call work", 1)
        auth.signedOut = false
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Nobody is signed in to TenantKeep on your iPhone, so Cloud Device Administrator was not activated. Sign in on your iPhone first.")
        XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
    }

    func testTheGlanceWithNobodySignedInSaysToSignInOnTheIPhone() async {
        let handlers = liveWatch()
        auth.fails = .noAccount
        let glance = await handlers.glance()
        auth.fails = nil
        XCTAssertEqual(glance.problem, "Nobody is signed in to TenantKeep on your iPhone. Sign in there to see what you can activate.")
    }

    // MARK: - L8-c (L8-b's review R1-2): the glance offline is not a refusal

    /// An offline refresh on the glance, with no end heard: the phone could not refresh its
    /// sign-in, not Microsoft refusing, and no permission named.
    func testTheGlanceOfflineWithNoEndIsNotARefusal() async {
        let handlers = liveWatch()
        auth.fails = .underlying("offline")
        let glance = await handlers.glance()
        auth.fails = nil
        // The stand-in notes no URL system code, so this is not known to be the connection,
        // and the line does not say to check it (L8-c's review, R1-5; Q1).
        XCTAssertEqual(glance.problem, "Your iPhone couldn't refresh your sign-in to check what you can activate. Open TenantKeep on your iPhone, then update now to try again.")
        XCTAssertFalse(glance.problem?.contains("connection") ?? true)
        XCTAssertFalse(glance.problem?.contains("refused") ?? true)
        XCTAssertFalse(glance.problem?.contains("permission") ?? true)
    }

    /// The same failures after the window heard Microsoft's end still read as the end, as
    /// `notAuthorized` did before the glance told them apart: `followsAnEnd` keeps its meaning.
    func testTheGlanceAfterAHeardEndStillSaysTheEnd() async {
        for failure in [AuthError.noAccount, .underlying("offline")] {
            let handlers = liveWatch(windowEnd: { .home })
            auth.fails = failure
            let glance = await handlers.glance()
            auth.fails = nil
            XCTAssertEqual(glance.problem, WatchHandlers.endedLine(.home, so: nil), "\(failure)")
            XCTAssertTrue(glance.eligible.isEmpty, "\(failure)")
        }
        // Each told-apart failure on its own, with the other reads' failures out of it, and
        // with no end heard none is an end.
        let toldApart: [PrivilegedAccessError] = [.signInDidNotFinish(.noAccount), .signInDidNotFinish(.underlying("offline")),
                                                  .serviceError(status: 401, code: nil), .notAuthorized]
        for error in toldApart {
            XCTAssertEqual(WatchHandlers.glanceEnd(failures: [error], windowEnd: { .customer("Contoso") }), .customer("Contoso"), "\(error)")
            XCTAssertNil(WatchHandlers.glanceEnd(failures: [error], windowEnd: { nil }), "\(error)")
        }
        // A server error is not how a read finds nobody signed in.
        XCTAssertNil(WatchHandlers.glanceEnd(failures: [PrivilegedAccessError.serviceError(status: 503, code: nil)], windowEnd: { .home }))
    }

    // MARK: - L8-c (L8-b's review R2-2): a plain 401 is not a missing permission

    func testAPlain401OnTheActivationsReadNamesNoPermission() async {
        let handlers = liveWatch()
        WristGraph.reset(both(.status(401)))
        let reply = await handlers.activate("s1", "On-call work", 1)
        // The sign-in not accepted, as the activation's own 401 says it (L8-c's review, R2-3).
        XCTAssertEqual(reply.message, "Microsoft didn't accept the sign-in to check what you can activate, so nothing was activated. Sign out and sign in again on your iPhone, then try again.")
        XCTAssertFalse(reply.message.contains("permission"))
        XCTAssertEqual(WristGraph.writes, 0)
    }

    func testAPlain401OnTheGlanceNamesNoPermission() async {
        let handlers = liveWatch()
        WristGraph.reset(both(.status(401)))
        let glance = await handlers.glance()
        // The sign-in not accepted, as the activation's line says, not a refusal (L8-c's
        // review, R2-3).
        XCTAssertEqual(glance.problem, "Microsoft didn't accept the sign-in to check what you can activate. Sign out and sign in again on your iPhone, then try again.")
        XCTAssertFalse(glance.problem?.contains("permission") ?? true)
        XCTAssertFalse(glance.problem?.contains("refused") ?? true)
    }

    func testAPlain401OnTheActivationNamesNoPermission() async {
        let handlers = await liveWatchWithTheRoleListed()
        WristGraph.reset(["roleAssignmentScheduleRequests": [.status(401)]])
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Microsoft didn't accept the sign-in for activating Cloud Device Administrator, so it was not activated. Sign out and sign in again on your iPhone, then try again.")
        XCTAssertFalse(reply.message.contains("permission"))
        XCTAssertFalse(reply.message.contains("ticket number"))
        XCTAssertEqual(WristGraph.writes, 1, "sent once, not again")
    }

    // MARK: - L8-c (L8-b's review R1-4): a server error on the activation

    func testAServerErrorOnTheActivationIsNotATicketNumber() async {
        for status in [500, 502, 503, 504] {
            let handlers = await liveWatchWithTheRoleListed()
            WristGraph.reset(["roleAssignmentScheduleRequests": [.status(status)]])
            let reply = await handlers.activate("s1", "On-call work", 1)
            XCTAssertEqual(reply.outcome, .failed)
            XCTAssertEqual(reply.message, "Microsoft couldn't complete activating Cloud Device Administrator just now (HTTP " + String(status) + "). Check your active roles before you try again; if it persists, send a diagnostics report from Settings on your iPhone.")
            XCTAssertFalse(reply.message.contains("ticket number"))
            XCTAssertFalse(reply.message.contains("refused"))
            XCTAssertEqual(WristGraph.writes, 1, "sent once, not again")
        }
    }

    // MARK: - L8-c (L8-b's review R1-3): no object ID is not Microsoft refusing

    func testAnActivationWithNoObjectIdSaysItWasNotSent() async {
        let handlers = await liveWatchWithTheRoleListed()
        auth.noObjectId = true
        let reply = await handlers.activate("s1", "On-call work", 1)
        auth.noObjectId = false
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "TenantKeep stopped before sending the activation, so Cloud Device Administrator was not activated.")
        XCTAssertFalse(reply.message.contains("refused"))
        XCTAssertEqual(WristGraph.writes, 0, "nothing sent")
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
        let lines = [PrivilegedAccessError.consentRequired, .notAuthorized, .transport, .signInDidNotFinish(.noAccount)]
            .map { WatchHandlers.eligibleReadFailedMessage(for: $0) }
            + [PrivilegedAccessError.notAuthorized, .signInDidNotFinish(.noAccount), .serviceError(status: 503, code: nil),
               .serviceError(status: 401, code: nil)].map { WatchHandlers.activationFailed($0, name: "Reports Reader").message }
            + [PrivilegedAccessError.signInDidNotFinish(.noAccount), .signInDidNotFinish(.underlying("offline"))]
                .map { WatchHandlers.glanceEligibleFailedLine($0) }
            + [WatchHandlers.glanceEligibleFailedLine(PrivilegedAccessError.serviceError(status: 503, code: nil)),
               ApprovalsService.onTheWatch(ApprovalsService.lookupUnexpectedLine(status: 418))]
        for line in lines {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
            XCTAssertFalse(line.contains("ticket number"), line)
        }
    }
}
