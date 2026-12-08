import XCTest
import AuthKit
import ActionGateKit
import ApprovalsKit
import PrivilegedAccessKit
import SecurityKit
import TenantPulseKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// Loop task 37: a role activation cut off before Microsoft answered (as at the Intune App
// SDK's restart) is a cancellation, not a network failure. The Activate form says it was
// interrupted and that it may or may not have been activated, and sends nothing again; the
// watch says the same in its words. A dropped connection keeps the line it had. A read cut
// off (what can be activated, a request's status) says nothing. Runs the real service over a
// real URLSession, answered or failed by `CutOffGraph`.

/// Microsoft Graph, stood in for: each request whose path contains a key gets that key's next
/// answer; anything else an empty 500. Counts the activations sent.
private final class CutOffGraph: URLProtocol {
    enum Answer {
        case body(String)
        case fail(URLError.Code)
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
        case .fail(let code)?:
            client?.urlProtocol(self, didFailWithError: URLError(code))
        case .body(let body)?:
            reply(200, body)
        case nil:
            reply(500, "{}")
        }
    }

    private func reply(_ status: Int, _ body: String) {
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset(_ answers: [String: [Answer]] = [:]) { lock.withLock { self.answers = answers; methods = [] } }
    static var posts: Int { lock.withLock { methods.filter { $0 == "POST" }.count } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CutOffGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// Gives a token for anything, with an object id to activate for.
private struct TokenAuth: AuthManaging {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

@MainActor
final class PrivilegedAccessCutOffScreenTests: XCTestCase {

    private var service: PrivilegedAccessService!

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)
    private let roleList = #"{"value":[{"id":"s1","roleDefinitionId":"7698a772-787b-4ac8-901f-60d6b08affd2","directoryScopeId":"/","roleDefinition":{"displayName":"Cloud Device Administrator"}}]}"#
    private let activation = PrivilegedAccessGraph.roleActivationPath

    override func setUp() {
        super.setUp()
        CutOffGraph.reset()
        service = PrivilegedAccessService(auth: TokenAuth(), session: CutOffGraph.session())
    }

    override func tearDown() {
        CutOffGraph.reset()
        super.tearDown()
    }

    /// Activate as the app's root hands it to the form, with the service.
    private var send: (EligibleAccess, String, String?, String, ActivationPolicy) async -> Result<ActivationOutcome, PrivilegedAccessError> {
        let service = service!
        return { access, justification, ticket, duration, policy in
            do {
                return .success(try await service.activate(
                    access, justification: justification, ticketNumber: ticket, duration: duration, policy: policy))
            } catch let error as PrivilegedAccessError {
                return .failure(error)
            } catch { return .failure(.transport) }
        }
    }

    private var reads: ActivateFormReads {
        let service = service!
        return ActivateFormReads(
            eligible: {
                do { return .success(try await service.eligibleAccess()) } catch let error as PrivilegedAccessError {
                    return .failure(error)
                } catch { return .failure(.transport) }
            },
            policy: { _ in .unknown },
            recheck: { requestId, access in
                do { return .success(try await service.status(ofRequest: requestId, for: access)) } catch let error as PrivilegedAccessError {
                    return .failure(error)
                } catch { return .failure(.transport) }
            })
    }

    /// The form, ready to activate the one role, with a policy already read.
    private func readyForm() -> ActivateFormState {
        let state = ActivateFormState()
        state.eligible = [role]
        state.selected = role
        state.justification = "On-call work"
        state.activePolicy = ActivationPolicy(maximumDuration: "PT8H", justificationRequired: true)
        state.phase = .ready
        return state
    }

    // MARK: - Activate

    func testACutOffActivationSaysItWasInterruptedAndIsSentOnce() async throws {
        CutOffGraph.reset([activation: [.fail(.cancelled)]])
        let state = readyForm()
        await state.activate(using: send)

        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "The activation was interrupted")
        XCTAssertEqual(failure.explanation, "The request was cut off before Microsoft answered, so TenantKeep can't tell whether it was activated. Microsoft may have received it. Check My roles in Privileged Identity Management, in the Microsoft Entra admin center, before you try again.")
        XCTAssertFalse(failure.explanation.contains("Nothing was changed"), "it may have arrived")
        XCTAssertNotEqual(failure.title, PrivilegedFailure(.transport).title)
        XCTAssertEqual(failure.header, "Activation Not Confirmed", "C3: not Couldn't Activate over a write that may have arrived")
        XCTAssertNil(state.outcome)
        XCTAssertEqual(state.phase, .ready, "Activate is the person's to tap again, after they check")
        XCTAssertEqual(CutOffGraph.posts, 1, "a write cut off is never sent again")
    }

    func testADroppedConnectionKeepsTheLineItHad() async throws {
        CutOffGraph.reset([activation: [.fail(.networkConnectionLost)]])
        let state = readyForm()
        await state.activate(using: send)

        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "Couldn't reach Microsoft")
        XCTAssertEqual(failure.explanation, "Check the connection and try again. Nothing was changed.")
        XCTAssertEqual(failure, PrivilegedFailure(.transport))
        XCTAssertEqual(failure.header, "Couldn't Activate")
        XCTAssertEqual(CutOffGraph.posts, 1)
    }

    /// C3: the session ended before Activate was sent. The form says it was not sent and
    /// nothing was activated, under "Couldn't Activate", never that Microsoft may have it.
    func testAnActivationAfterTheSessionEndedSaysItWasNotSent() async throws {
        let connection = SessionConnection(CutOffGraph.session())
        service = PrivilegedAccessService(auth: TokenAuth(), connection: connection)
        connection.end()
        let state = readyForm()
        await state.activate(using: send)

        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "The activation wasn't sent")
        XCTAssertEqual(failure.explanation, "TenantKeep stopped before sending the activation, so Microsoft did not receive it. Nothing was activated.")
        XCTAssertEqual(failure.header, "Couldn't Activate")
        XCTAssertFalse(failure.explanation.contains("may have received"))
        XCTAssertNotEqual(failure, PrivilegedFailure(.cancelled))
        XCTAssertNil(state.outcome)
        XCTAssertEqual(state.phase, .ready)
        XCTAssertEqual(CutOffGraph.posts, 0, "nothing sent")
    }

    /// C3: every refusal keeps "Couldn't Activate"; only an activation cut off before
    /// Microsoft answered reads "Activation Not Confirmed".
    func testOnlyACutOffActivationIsHeadedNotConfirmed() {
        let refusals: [PrivilegedAccessError] = [
            .notSent, .transport, .notAuthorized, .consentRequired, .noEligibleAccess, .alreadyActive, .decodeFailure,
            .serviceError(status: 400, code: nil), .serviceError(status: 503, code: nil),
            .signInDidNotFinish(.userCancelled), .sessionEnded(scopes: ["x"], heard: .home),
        ]
        for refusal in refusals {
            XCTAssertEqual(PrivilegedFailure(refusal).header, "Couldn't Activate", "\(refusal)")
        }
        XCTAssertEqual(PrivilegedFailure(.cancelled).header, "Activation Not Confirmed")
        // C3b: an interrupted check, with nothing being activated, has its own header.
        XCTAssertEqual(PrivilegedFailure.readInterrupted.header, "Check Interrupted")
        for line in ["Activation Not Confirmed", "Check Interrupted", PrivilegedFailure.activationNotSentLine, PrivilegedFailure.readInterruptedLine,
                     "The activation wasn't sent", "The check was interrupted", WatchHandlers.glanceEligibleInterruptedLine] {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
        }
    }

    // MARK: - the reads

    /// C3: a first read cut off says it was interrupted, with Try again, never an empty form,
    /// which reads as nothing eligible. Not the connection line, and not "Nothing to activate".
    func testAFirstReadOfWhatCanBeActivatedCutOffSaysItWasInterrupted() async throws {
        CutOffGraph.reset(["filterByCurrentUser": [.fail(.cancelled), .fail(.cancelled)]])
        let state = ActivateFormState()
        await state.load(reads, defaultJustification: "On-call work")
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure, PrivilegedFailure.readInterrupted)
        XCTAssertEqual(failure.title, "The check was interrupted")
        XCTAssertEqual(failure.explanation, "Checking what you can activate was cut off before Microsoft answered, so TenantKeep doesn't know yet. Try again.")
        XCTAssertTrue(failure.isReadInterrupted, "the form offers Try again")
        XCTAssertNotEqual(failure, PrivilegedFailure(.transport), "no connection line")
        XCTAssertNotEqual(failure, PrivilegedFailure(.noEligibleAccess))
        XCTAssertEqual(state.phase, .ready, "not left saying it is checking")
        XCTAssertFalse(state.hasLoaded, "the next visit reads again")

        // Cut off again: still interrupted.
        CutOffGraph.reset(["filterByCurrentUser": [.fail(.cancelled), .fail(.cancelled)]])
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(state.failure, PrivilegedFailure.readInterrupted)

        // Try again, answered: the list, and the line gone.
        CutOffGraph.reset(["filterByCurrentUser": [.body(roleList), .body(roleList)]])
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.eligible.map(\.id), ["s1"])
        XCTAssertTrue(state.hasLoaded)
    }

    /// C3: one surface cut off and the other empty is not "Nothing to activate".
    func testAFirstReadWithOneSurfaceCutOffAndTheOtherEmptySaysItWasInterrupted() async {
        CutOffGraph.reset(["roleEligibilitySchedules": [.fail(.cancelled)],
                           "group/eligibilitySchedules": [.body(#"{"value":[]}"#)]])
        let state = ActivateFormState()
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(state.failure, PrivilegedFailure.readInterrupted)
    }

    func testADroppedFirstReadStillSaysTheConnectionLine() async {
        CutOffGraph.reset(["filterByCurrentUser": [.fail(.networkConnectionLost), .fail(.networkConnectionLost)]])
        let state = ActivateFormState()
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(state.failure, PrivilegedFailure(.transport))
    }

    /// C3: the cancelled branch goes back to what the form said only while it still says it
    /// is checking. If something spoke while the read was out (here the phase moved on), a
    /// cut-off read changes nothing.
    func testACutOffReadLeavesAFormThatMovedOnWhileItWasOut() async {
        let state = ActivateFormState()
        let reads = ActivateFormReads(
            eligible: { [state] in
                state.phase = .finished
                state.outcome = .activated(until: nil)
                return .failure(.cancelled)
            },
            policy: { _ in .unknown })
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(state.phase, .finished, "not put back to ready")
        XCTAssertNil(state.failure, "and no interrupted line over the outcome")
        XCTAssertEqual(state.outcome, .activated(until: nil))
    }

    func testAReadCutOffKeepsWhatTheFormAlreadySaid() async {
        CutOffGraph.reset(["filterByCurrentUser": [.body(roleList), .body(roleList)]])
        let state = ActivateFormState()
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(state.eligible.map(\.id), ["s1"])

        CutOffGraph.reset(["filterByCurrentUser": [.fail(.cancelled), .fail(.cancelled)]])
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.phase, .ready)
        XCTAssertEqual(state.eligible.map(\.id), ["s1"], "what was read stays")
    }

    func testCheckAgainCutOffSaysNothingAndTheOutcomeStands() async {
        CutOffGraph.reset([activation: [.fail(.cancelled)]])
        let state = readyForm()
        state.outcome = .pendingApproval(requestId: "r1")
        state.phase = .finished
        await state.recheck("r1", for: role, reads)
        XCTAssertFalse(state.lastCheckFailed, "no Couldn't reach Microsoft to check")
        XCTAssertFalse(state.isChecking)
        XCTAssertEqual(state.outcome, .pendingApproval(requestId: "r1"))

        CutOffGraph.reset([activation: [.fail(.networkConnectionLost)]])
        await state.recheck("r1", for: role, reads)
        XCTAssertTrue(state.lastCheckFailed, "a dropped connection still says so")
    }

    /// Review R2-2: a status read cut off after an earlier one heard the session end leaves
    /// the ended line and its control as they were, as a cut-off load does.
    func testCheckAgainCutOffAfterTheEndKeepsTheEndedLine() async {
        let answers = RecheckAnswers([
            .failure(.sessionEnded(scopes: [role.activateScope], heard: .home)),
            .failure(.cancelled),
        ])
        let reads = ActivateFormReads(
            eligible: { .success([]) }, policy: { _ in .unknown },
            recheck: { _, _ in answers.next() })
        let state = readyForm()
        state.outcome = .pendingApproval(requestId: "r1")
        state.phase = .finished
        await state.recheck("r1", for: role, reads)
        XCTAssertTrue(state.lastCheckFailed)
        XCTAssertEqual(state.recheckEndedScopes, [role.activateScope])
        let line = state.recheckSignInLine

        await state.recheck("r1", for: role, reads)
        XCTAssertTrue(state.lastCheckFailed, "the ended line is still shown")
        XCTAssertEqual(state.recheckSignInLine, line)
        XCTAssertEqual(state.recheckEndedScopes, [role.activateScope], "and its control")
        XCTAssertTrue(state.offersSignInAfterEnd)
        XCTAssertEqual(state.outcome, .pendingApproval(requestId: "r1"))
    }

    // MARK: - the watch

    /// C3: the wrist's activation, when its read of what can be activated is cut off, says
    /// the read was interrupted, not "That access is no longer eligible", and sends nothing.
    func testTheWatchSaysACutOffReadWasInterruptedNotNoLongerEligible() async {
        CutOffGraph.reset(["filterByCurrentUser": [.fail(.cancelled), .fail(.cancelled)]])
        let auth = TokenAuth()
        let graph = GraphClient(auth: auth, session: CutOffGraph.session(), retryPolicy: .none)
        let handlers = WatchHandlers.live(
            graph: graph, privileged: service, tenant: "contoso.com",
            approvals: NoApprovals(), tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: { nil })
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Reading what you can activate was interrupted before Microsoft answered, so nothing was activated. Try again.")
        XCTAssertEqual(CutOffGraph.posts, 0)

        // Answered without it: still no longer eligible.
        CutOffGraph.reset(["filterByCurrentUser": [.body(roleList), .body(roleList)]])
        let gone = await handlers.activate("s9", "On-call work", 1)
        XCTAssertEqual(gone.message, "That access is no longer eligible.")
    }

    /// The live watch handlers over `CutOffGraph`, so one Memory carries from glance to glance.
    private func liveWatch() -> WatchConnector.Handlers {
        let graph = GraphClient(auth: TokenAuth(), session: CutOffGraph.session(), retryPolicy: .none)
        return WatchHandlers.live(
            graph: graph, privileged: service, tenant: "contoso.com",
            approvals: NoApprovals(), tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: { nil })
    }

    /// Both surfaces of what can be activated cut off. Keyed by the eligibility paths, so
    /// the glance's read of active roles, also `filterByCurrentUser`, takes none of these.
    private let bothCutOff: [String: [CutOffGraph.Answer]] = [
        "roleEligibilitySchedules": [.fail(.cancelled)], "group/eligibilitySchedules": [.fail(.cancelled)]]

    /// C3b: the glance matches the iPhone's form. A first read cut off says the check was
    /// interrupted; a read cut off over a list already read keeps the list, and Activate on
    /// the wrist, where it used to drop both.
    func testTheWatchGlanceKeepsWhatItListedWhenAReadIsCutOff() async {
        let handlers = liveWatch()

        CutOffGraph.reset(bothCutOff)
        let first = await handlers.glance()
        XCTAssertEqual(first.eligible.map(\.id), [])
        XCTAssertEqual(first.problem, "Checking what you can activate was cut off before Microsoft answered. Update now to try again.")

        CutOffGraph.reset(["roleEligibilitySchedules": [.body(roleList)], "group/eligibilitySchedules": [.body(#"{"value":[]}"#)]])
        let listed = await handlers.glance()
        XCTAssertEqual(listed.eligible.map(\.id), ["s1"])
        XCTAssertNil(listed.problem)

        CutOffGraph.reset(bothCutOff)
        let cutOff = await handlers.glance()
        XCTAssertEqual(cutOff.eligible.map(\.id), ["s1"], "kept, as the iPhone keeps its list")
        XCTAssertNil(cutOff.problem, "not interrupted over a list already read")
        XCTAssertEqual(CutOffGraph.posts, 0)
    }

    /// C3b: after a check that found nothing, a cut-off read says nothing more, as the
    /// iPhone keeps "Nothing to activate".
    func testTheWatchGlanceAfterACheckThatFoundNothingDoesNotSayInterrupted() async {
        let handlers = liveWatch()

        CutOffGraph.reset(["roleEligibilitySchedules": [.body(#"{"value":[]}"#)], "group/eligibilitySchedules": [.body(#"{"value":[]}"#)]])
        let empty = await handlers.glance()
        XCTAssertEqual(empty.eligible.map(\.id), [])
        XCTAssertNil(empty.problem)

        CutOffGraph.reset(bothCutOff)
        let cutOff = await handlers.glance()
        XCTAssertEqual(cutOff.eligible.map(\.id), [])
        XCTAssertNil(cutOff.problem, "not interrupted after a check that found nothing")
    }

    /// C3b: the glance's line keeps its order. Microsoft's end first, then approvals that
    /// could not be read, then an interrupted check.
    func testTheGlanceLineOrder() {
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [], approvalsRead: true, eligibleInterrupted: true, windowEnd: { nil }),
                       WatchHandlers.glanceEligibleInterruptedLine)
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [], approvalsRead: false, eligibleInterrupted: true, windowEnd: { nil }),
                       "Couldn't read PIM approvals.")
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [PrivilegedAccessError.sessionEnded(scopes: ["x"], heard: .home)],
                                                   approvalsRead: true, eligibleInterrupted: true, windowEnd: { nil }),
                       WatchHandlers.endedLine(.home, so: nil))
        XCTAssertNil(WatchHandlers.glanceProblem(failures: [], approvalsRead: true, windowEnd: { nil }))
    }

    /// C3: an activation stopped before it was sent says so on the wrist.
    func testTheWatchSaysAnActivationThatWasNotSentWasNotActivated() {
        let reply = WatchHandlers.activationFailed(PrivilegedAccessError.notSent, name: "Reports Reader")
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "TenantKeep stopped before sending the activation, so Reports Reader was not activated.")
    }

    func testTheWatchSaysACutOffActivationMayHaveArrivedAndSendsItOnce() async {
        CutOffGraph.reset(["filterByCurrentUser": [.body(roleList), .body(roleList)],
                           PrivilegedAccessGraph.policyPath: [.body(#"{"value":[]}"#)],
                           activation: [.fail(.cancelled)]])
        let auth = TokenAuth()
        let graph = GraphClient(auth: auth, session: CutOffGraph.session(), retryPolicy: .none)
        let handlers = WatchHandlers.live(
            graph: graph, privileged: service, tenant: "contoso.com",
            approvals: NoApprovals(), tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: { nil })
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, "Activating Cloud Device Administrator was interrupted before Microsoft answered, so it may or may not be active. Check your active roles before you try again.")
        XCTAssertEqual(CutOffGraph.posts, 1, "not sent again")

        let dropped = WatchHandlers.activationFailed(PrivilegedAccessError.transport, name: "Reports Reader")
        XCTAssertEqual(dropped.message, "Couldn't activate Reports Reader. Your policy may need a ticket number; use your iPhone.", "as before")
    }
}

/// No approvals to read.
private struct NoApprovals: ApprovalsProviding {
    func pending() async throws -> [PendingApproval] { [] }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        .failed(.consentRequired)
    }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

/// Status reads answered in order, for Check again.
private final class RecheckAnswers: @unchecked Sendable {
    private let lock = NSLock()
    private var queue: [Result<ActivationOutcome, PrivilegedAccessError>]
    init(_ queue: [Result<ActivationOutcome, PrivilegedAccessError>]) { self.queue = queue }
    func next() -> Result<ActivationOutcome, PrivilegedAccessError> {
        lock.withLock { queue.isEmpty ? .failure(.transport) : queue.removeFirst() }
    }
}
