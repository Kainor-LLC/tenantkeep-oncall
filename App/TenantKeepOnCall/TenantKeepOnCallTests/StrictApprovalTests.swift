import XCTest
import AuthKit
import ActionGateKit
import ApprovalsKit
import ManagedConfigKit
import PlatformSecurity
import PrivilegedAccessKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// Under strict, approving a PIM request asks for what a write of that weight asks for
// (V2.1-PLAN.md, item 5, D4): the requester's name typed back, Face ID and the ten-second
// undo window, then the one send through the gate's runner and its shift log line. Deny
// stays Face ID only, and without strict nothing changes. The screen's model runs against
// the live approvals service, the gate's runner and a stand-in Graph that counts each
// decision sent; Face ID is a stand-in that counts each time it is asked.

/// The approver's one group request, its stage assigned to me, and every decision accepted.
private final class ApprovalGraph: URLProtocol {
    nonisolated(unsafe) static var decisions = 0
    static let lock = NSLock()
    static let groupList = #"{"value":[{"id":"req-2","approvalId":"ap-2","status":"PendingApproval","accessId":"member","principal":{"displayName":"Priya Natarajan"},"group":{"displayName":"Ops On-Call"}}]}"#
    static let myStage = #"{"value":[{"id":"st1","assignedToMe":true,"status":"InProgress"}]}"#
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let method = request.httpMethod ?? "GET"
        let path = request.url?.path ?? ""
        let status: Int
        let body: String
        if method == "PATCH" {
            Self.lock.withLock { Self.decisions += 1 }
            status = 204; body = ""
        } else if path.hasSuffix("/stages") {
            status = 200; body = Self.myStage
        } else if path.contains("group/assignmentScheduleRequests") {
            status = 200; body = Self.groupList
        } else {
            status = 200; body = #"{"value":[]}"#
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static var sent: Int { lock.withLock { decisions } }
    static func reset() { lock.withLock { decisions = 0 } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ApprovalGraph.self]
        return URLSession(configuration: cfg)
    }
}

private final class Approver: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "approver@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private struct GraphDecides: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// Face ID: counts each prompt and answers as told.
private final class FaceID: @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [BiometricPurpose] = []
    private var answer: BiometricGateOutcome = .authenticated
    var prompts: [BiometricPurpose] { lock.withLock { asked } }
    func answers(_ outcome: BiometricGateOutcome) { lock.withLock { answer = outcome } }
    func authenticate(_ purpose: BiometricPurpose) async -> BiometricGateOutcome {
        lock.withLock { asked.append(purpose); return answer }
    }
}

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

@MainActor
final class StrictApprovalTests: XCTestCase {

    private var log: InMemoryShiftLog!
    private var faceID: FaceID!
    private var model: ApprovalsModel!
    private var request: PendingApproval!
    private let reason = "Covering the overnight rota"

    override func setUp() async throws {
        try await super.setUp()
        await resetManagedConfiguration()
        ApprovalGraph.reset()
        log = InMemoryShiftLog()
        faceID = FaceID()
        let graph = GraphClient(auth: Approver(), session: ApprovalGraph.session(), retryPolicy: .none)
        let runner = ActionRunner(graph: graph, gate: GraphDecides(), log: log, tenantId: { "tenant-1" })
        let service = ApprovalsService(graph: graph, runner: runner, log: log, tenantId: { "tenant-1" })
        model = ApprovalsModel(provider: service, authenticate: { [faceID] in await faceID!.authenticate($0) })
        await model.load()
        request = try XCTUnwrap(model.pending.first, "the stand-in's request was read")
    }

    override func tearDown() async throws {
        await resetManagedConfiguration()
        await PendingActions.shared.cancelAll()
        try await super.tearDown()
    }

    private func strict() {
        UserDefaults.standard.set(["confirmation.level": "strict"], forKey: ManagedConfiguration.userDefaultsKey)
    }

    private func logLines() async -> [String] {
        await log.entries(tenantId: "tenant-1").map { $0.actionId + " " + $0.outcome }
    }

    // MARK: - strict, Approve

    func testUnderStrictApproveAsksForTheTypedNameThenFaceIDThenTheUndoWindowAndIsLogged() async {
        strict()
        XCTAssertFalse(model.tapped(request, .approve), "no plain confirmation sheet")
        XCTAssertEqual(model.typingName, request.id, "the sheet asking for the name opens")

        // The confirmation sheet's button cannot send an approval under strict.
        let fromSheet = await model.decide(request, .approve, justification: reason)
        XCTAssertFalse(fromSheet)
        XCTAssertEqual(ApprovalGraph.sent, 0)
        XCTAssertTrue(faceID.prompts.isEmpty)

        // A name that does not match: nothing asked, nothing sent.
        model.typingName = request.id
        model.typedName = "Priya"
        XCTAssertFalse(model.typedNameMatches(request))
        let wrongName = await model.typedNameConfirmed(request, justification: reason)
        XCTAssertFalse(wrongName)
        XCTAssertTrue(faceID.prompts.isEmpty, "no Face ID before the name matches")
        XCTAssertEqual(ApprovalGraph.sent, 0)

        // The name typed back: Face ID, then the undo window, then the one send.
        XCTAssertFalse(model.tapped(request, .approve))
        model.typedName = "  priya natarajan "
        XCTAssertTrue(model.typedNameMatches(request))
        let sending = Task { await model.typedNameConfirmed(request, justification: reason) }
        await settle { model.undoing == request.id }
        XCTAssertEqual(model.undoing, request.id, "the undo window runs")
        XCTAssertEqual(faceID.prompts, [.approval(approve: true, requester: "Priya Natarajan")], "Face ID once, before the window")
        XCTAssertGreaterThan(model.undoRemaining, 0)
        XCTAssertEqual(ApprovalGraph.sent, 0, "nothing sent during the window")
        model.sendNow()
        let sent = await sending.value
        XCTAssertTrue(sent)
        XCTAssertEqual(ApprovalGraph.sent, 1)
        XCTAssertTrue(model.pending.isEmpty)
        let lines = await logLines()
        XCTAssertEqual(lines, ["pim.approve requested"], "through the runner, into the shift log")
    }

    func testUnderStrictAnApprovalUndoneInItsWindowIsNotSent() async {
        strict()
        _ = model.tapped(request, .approve)
        model.typedName = request.requester
        let sending = Task { await model.typedNameConfirmed(request, justification: reason) }
        await settle { model.undoing == request.id }
        model.undo()
        let sent = await sending.value
        XCTAssertFalse(sent)
        XCTAssertEqual(ApprovalGraph.sent, 0)
        // Q23 item (3): an undone approval is not a success. `notes` is what the screen shows
        // with the green success mark; the cancellation is kept apart from it.
        XCTAssertNil(model.notes[request.id], "not shown with the success mark")
        XCTAssertEqual(model.cancelled[request.id], "Approval cancelled. Nothing was sent.")
        XCTAssertEqual(model.pending.map(\.id), [request.id], "still waiting for a decision")

        // Approved afterwards: the success shows, and the cancellation no longer does.
        _ = model.tapped(request, .approve)
        model.typedName = request.requester
        let again = Task { await model.typedNameConfirmed(request, justification: reason) }
        await settle { model.undoing == request.id }
        XCTAssertNil(model.cancelled[request.id], "cleared once confirmed again")
        model.sendNow()
        let sentAgain = await again.value
        XCTAssertTrue(sentAgain)
        XCTAssertNotNil(model.notes[request.id])
        XCTAssertNil(model.cancelled[request.id])
    }

    /// Q23 item (4): Graph sent the request without the requester's name or address, so the
    /// screen shows "Someone". Under strict the sheet never asks for "Someone" typed back:
    /// it asks for the role's name, and only that matches.
    func testUnderStrictARequesterGraphDidNotNameIsNeverTypedBackAsSomeone() async {
        strict()
        let nameless = PendingApproval(id: "r-x", kind: .role, approvalId: "a-x", requester: "Someone", requesterUPN: nil,
                                       target: "Global Reader", justification: nil, ticket: nil, requested: Date(),
                                       start: nil, duration: "PT1H", requesterNamed: false)
        let approvals = CountingDecisions(waiting: [nameless])
        let model = ApprovalsModel(provider: approvals, authenticate: { [faceID] in await faceID!.authenticate($0) })
        await model.load()
        XCTAssertEqual(model.pending.map(\.id), ["r-x"])

        XCTAssertFalse(model.tapped(nameless, .approve))
        XCTAssertEqual(model.typingName, nameless.id)
        model.typedName = "Someone"
        XCTAssertFalse(model.typedNameMatches(nameless), "Someone names nobody")
        let refused = await model.typedNameConfirmed(nameless, justification: reason)
        XCTAssertFalse(refused)
        XCTAssertTrue(faceID.prompts.isEmpty, "no Face ID before what is asked for matches")

        XCTAssertFalse(model.tapped(nameless, .approve))
        model.typedName = " global reader "
        XCTAssertTrue(model.typedNameMatches(nameless))
        let sending = Task { await model.typedNameConfirmed(nameless, justification: reason) }
        await settle { model.undoing == nameless.id }
        model.sendNow()
        let sent = await sending.value
        XCTAssertTrue(sent)
        let decisions = await approvals.decisions
        XCTAssertEqual(decisions, 1)
    }

    /// Q23 item (25): the confirmation sheet's refusal under strict says what is to be typed
    /// back, as the typed-name sheet's header does: not the requester's name when Graph sent
    /// none.
    func testUnderStrictTheSheetsRefusalNamesWhatIsToBeTypedBack() async {
        strict()
        let cases: [(PendingApproval, String)] = [
            (PendingApproval(id: "r-n", kind: .role, approvalId: "a-n", requester: "Sam Rivera", requesterUPN: nil, target: "Global Reader",
                             justification: nil, ticket: nil, requested: nil, start: nil, duration: nil), "the requester's name"),
            (PendingApproval(id: "r-r", kind: .role, approvalId: "a-r", requester: "Someone", requesterUPN: nil, target: "Global Reader",
                             justification: nil, ticket: nil, requested: nil, start: nil, duration: nil, requesterNamed: false), "the role's name"),
            (PendingApproval(id: "r-g", kind: .group, approvalId: "a-g", requester: "Someone", requesterUPN: nil, target: "Ops",
                             justification: nil, ticket: nil, requested: nil, start: nil, duration: nil, requesterNamed: false), "the group's name"),
            (PendingApproval(id: "r-w", kind: .role, approvalId: "a-w", requester: "Someone", requesterUPN: nil, target: "A directory role",
                             justification: nil, ticket: nil, requested: nil, start: nil, duration: nil, requesterNamed: false, targetNamed: false),
             "the word approve"),
        ]
        let approvals = CountingDecisions(waiting: cases.map(\.0))
        let model = ApprovalsModel(provider: approvals, authenticate: { [faceID] in await faceID!.authenticate($0) })
        await model.load()
        for (approval, what) in cases {
            let sent = await model.decide(approval, .approve, justification: reason)
            XCTAssertFalse(sent)
            XCTAssertEqual(model.failures[approval.id], "Your organization asks for " + what + " typed back first. Nothing was sent.")
        }
        let decisions = await approvals.decisions
        XCTAssertEqual(decisions, 0, "nothing sent")
        XCTAssertTrue(faceID.prompts.isEmpty)
    }

    /// Q23 item (27): a requester's name Graph sent with spaces around it is matched by the
    /// name typed without them, and the approval goes on to Face ID and the undo window.
    func testUnderStrictANameSentWithSpacesCanBeTypedBack() async {
        strict()
        let spaced = PendingApproval(id: "r-s", kind: .role, approvalId: "a-s", requester: " Sam Rivera  ", requesterUPN: nil,
                                     target: "Global Reader", justification: nil, ticket: nil, requested: Date(), start: nil, duration: "PT1H")
        let approvals = CountingDecisions(waiting: [spaced])
        let model = ApprovalsModel(provider: approvals, authenticate: { [faceID] in await faceID!.authenticate($0) })
        await model.load()
        XCTAssertFalse(model.tapped(spaced, .approve))
        model.typedName = "Sam Rivera"
        XCTAssertTrue(model.typedNameMatches(spaced))
        let sending = Task { await model.typedNameConfirmed(spaced, justification: reason) }
        await settle { model.undoing == spaced.id }
        model.sendNow()
        let sent = await sending.value
        XCTAssertTrue(sent)
    }

    func testUnderStrictAnApprovalWithoutFaceIDIsNotSentAndNoWindowRuns() async {
        strict()
        faceID.answers(.cancelledByUser)
        _ = model.tapped(request, .approve)
        model.typedName = request.requester
        let sent = await model.typedNameConfirmed(request, justification: reason)
        XCTAssertFalse(sent)
        XCTAssertNil(model.undoing)
        XCTAssertEqual(faceID.prompts.count, 1)
        XCTAssertEqual(ApprovalGraph.sent, 0)
        XCTAssertEqual(model.failures[request.id], "Not confirmed. Nothing was sent.")
    }

    // MARK: - strict, Deny

    func testUnderStrictDenyAsksForFaceIDOnly() async {
        strict()
        XCTAssertTrue(model.tapped(request, .deny), "the confirmation sheet, as before")
        XCTAssertNil(model.typingName, "no name asked for")
        let started = ContinuousClock.now
        let sent = await model.decide(request, .deny, justification: reason)
        XCTAssertTrue(sent)
        XCTAssertLessThan(ContinuousClock.now - started, .seconds(UndoWindow.standardSeconds / 2), "no undo window")
        XCTAssertNil(model.undoing)
        XCTAssertEqual(faceID.prompts, [.approval(approve: false, requester: "Priya Natarajan")])
        XCTAssertEqual(ApprovalGraph.sent, 1)
        let lines = await logLines()
        XCTAssertEqual(lines, ["pim.deny requested"])
    }

    // MARK: - without strict

    func testWithoutStrictApproveIsTheConfirmationSheetAlone() async {
        XCTAssertTrue(model.tapped(request, .approve))
        XCTAssertNil(model.typingName)
        let sent = await model.decide(request, .approve, justification: reason)
        XCTAssertTrue(sent)
        XCTAssertTrue(faceID.prompts.isEmpty)
        XCTAssertNil(model.undoing)
        XCTAssertEqual(ApprovalGraph.sent, 1)
        let lines = await logLines()
        XCTAssertEqual(lines, ["pim.approve requested"])
    }

    func testWithoutStrictDenyIsTheConfirmationSheetAlone() async {
        XCTAssertTrue(model.tapped(request, .deny))
        XCTAssertNil(model.typingName)
        let sent = await model.decide(request, .deny, justification: reason)
        XCTAssertTrue(sent)
        XCTAssertTrue(faceID.prompts.isEmpty)
        XCTAssertEqual(ApprovalGraph.sent, 1)
    }
}

/// Approvals that only count what is sent, for the wrist's handler.
private actor CountingDecisions: ApprovalsProviding {
    private(set) var decisions = 0
    let waiting: [PendingApproval]
    init(waiting: [PendingApproval]) { self.waiting = waiting }
    func pending() async throws -> [PendingApproval] { waiting }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        decisions += 1
        return .requested(requestId: nil)
    }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

final class StrictWatchApprovalTests: XCTestCase {
    private let request = PendingApproval(id: "r-1", kind: .role, approvalId: "a-1", requester: "Sam Rivera",
                                          requesterUPN: "sam@example.com", target: "Global Reader", justification: "Ticket",
                                          ticket: nil, requested: Date(), start: nil, duration: "PT1H")

    override func setUp() async throws { await resetManagedConfiguration() }

    override func tearDown() async throws { await resetManagedConfiguration() }

    private func strict() {
        UserDefaults.standard.set(["confirmation.level": "strict"], forKey: ManagedConfiguration.userDefaultsKey)
    }

    func testUnderStrictTheWatchSendsNoApprovalAndSaysToApproveOnThePhone() async {
        strict()
        let approvals = CountingDecisions(waiting: [request])
        let reply = await WatchHandlers.decide(approvals, id: request.id, approve: true, reason: "On call", known: [request])
        XCTAssertEqual(reply.outcome, .finishOnPhone)
        XCTAssertEqual(reply.message, WatchHandlers.strictApproveOnPhoneMessage)
        XCTAssertTrue(reply.message.contains("approve on your iPhone"))
        let sent = await approvals.decisions
        XCTAssertEqual(sent, 0)
    }

    func testUnderStrictADenialFromTheWatchIsAsBefore() async {
        strict()
        let approvals = CountingDecisions(waiting: [request])
        let reply = await WatchHandlers.decide(approvals, id: request.id, approve: false, reason: "On call", known: [request])
        XCTAssertEqual(reply.outcome, .finishOnPhone)
        XCTAssertEqual(reply.message, "Your organization asks for Face ID first. Finish on your iPhone.")
        let sent = await approvals.decisions
        XCTAssertEqual(sent, 0)
    }

    func testWithoutStrictTheWatchSendsBothDecisions() async {
        let approvals = CountingDecisions(waiting: [request])
        let approved = await WatchHandlers.decide(approvals, id: request.id, approve: true, reason: "On call", known: [request])
        let denied = await WatchHandlers.decide(approvals, id: request.id, approve: false, reason: "On call", known: [request])
        XCTAssertEqual(approved.outcome, .done)
        XCTAssertEqual(denied.outcome, .done)
        let sent = await approvals.decisions
        XCTAssertEqual(sent, 2)
    }
}
