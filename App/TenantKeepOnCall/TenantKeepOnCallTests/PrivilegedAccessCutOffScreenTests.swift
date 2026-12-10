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
// watch says the same in its words. A dropped connection on Activate does not say nothing was
// changed since Z1; on a read it keeps the line it had. A read cut
// off (what can be activated, a request's status) says nothing. Runs the real service over a
// real URLSession, answered or failed by `CutOffGraph`.

/// Microsoft Graph, stood in for: each request whose path contains a key gets that key's next
/// answer; anything else an empty 500. Counts the activations sent.
private final class CutOffGraph: URLProtocol {
    enum Answer {
        case body(String)
        case fail(URLError.Code)
        /// An answer with this status and an empty JSON body.
        case status(Int)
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
        case .status(let status)?:
            reply(status, "{}")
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

/// Gives a token for anything, but the sign-in carries no object ID to activate for.
private struct NoObjectIdAuth: AuthManaging {
    let account = AdminAccount(id: "x." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: nil)
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Nobody signed in, as the real sign-in manager answers then: no account, no object ID and
/// every token request refused with `noAccount`, the session's tenant still pinned.
private struct SignedOutAuth: AuthManaging {
    var currentAccount: AdminAccount? { get async { nil } }
    var operatingTenantId: String? { get async { "4470dc21-a4b7-4729-a232-56d4c0eedf73" } }
    func objectId(inTenant tenantId: String) async -> String? { nil }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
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

    /// Z1: a connection dropped after the activation was sent may still have reached
    /// Microsoft, so Activate does not say "Nothing was changed" (it did until then). A read's
    /// dropped connection keeps the line it had.
    func testADroppedConnectionOnActivateDoesNotSayNothingWasChanged() async throws {
        CutOffGraph.reset([activation: [.fail(.networkConnectionLost)]])
        let state = readyForm()
        await state.activate(using: send)

        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "Couldn't reach Microsoft")
        XCTAssertEqual(failure.explanation, ActivationLines.activationConnectionFailed)
        XCTAssertFalse(failure.explanation.contains("Nothing was changed"))
        XCTAssertEqual(failure, PrivilegedFailure(.transport, activation: true))
        XCTAssertEqual(PrivilegedFailure(.transport).explanation, "Check the connection and try again. Nothing was changed.")
        // Under a header that says it is not known (Z2, from Z1's review, R1-6).
        XCTAssertEqual(failure.header, "Activation Not Confirmed")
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

    /// L8-c (L8-b's review, R1-4): a server error on Activate is titled as Microsoft not
    /// completing it, not as a refusal. A 400 is still a refusal.
    func testAServerErrorOnActivateIsNotTitledARefusal() async throws {
        for status in [500, 503] {
            CutOffGraph.reset([activation: [.status(status)]])
            let state = readyForm()
            await state.activate(using: send)
            let failure = try XCTUnwrap(state.failure)
            XCTAssertEqual(failure.title, "Microsoft couldn't complete the request just now (HTTP " + String(status) + ")")
            XCTAssertFalse(failure.title.contains("refused"))
            // A 502 or 504 can come back after it arrived: not "Nothing was changed", and
            // check My roles first, as the watch says (L8-c's review, R1-3).
            XCTAssertEqual(failure.explanation, ActivationLines.activationServerErrorExplanation
                           + " If it keeps happening, send a diagnostics report from Settings.")
            XCTAssertFalse(failure.explanation.contains("Nothing was changed"))
            XCTAssertEqual(CutOffGraph.posts, 1, "sent once, not again")
        }
        CutOffGraph.reset([activation: [.status(400)]])
        let state = readyForm()
        await state.activate(using: send)
        XCTAssertEqual(state.failure?.title, "Microsoft refused the request (HTTP 400)")
    }

    /// A server error on a read keeps its words: only the read went out, so nothing changed.
    func testAServerErrorOnAReadKeepsNothingWasChanged() {
        XCTAssertTrue(PrivilegedFailure(.serviceError(status: 503, code: nil)).explanation.hasPrefix("Nothing was changed."))
    }

    /// A plain 401 on Activate, and on the read of what can be activated, says the sign-in
    /// was not accepted, as the watch and the Mac say it, not that a permission is missing
    /// (L8-c's review, R2-3, R1-4). Sent once.
    func testAPlain401SaysTheSignInWasNotAcceptedNotAMissingPermission() async throws {
        CutOffGraph.reset([activation: [.status(401)]])
        let state = readyForm()
        await state.activate(using: send)
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "Microsoft didn't accept the sign-in")
        // Z1 (Q1's review, R2-3): the explanation does not open with the title's clause again.
        XCTAssertEqual(failure.explanation, ActivationLines.activationSignInNotAcceptedUnderTitle)
        XCTAssertFalse(failure.explanation.hasPrefix("Microsoft didn't accept the sign-in"))
        XCTAssertFalse(failure.explanation.contains("permission"))
        XCTAssertEqual(CutOffGraph.posts, 1, "sent once, not again")

        CutOffGraph.reset(["roleEligibilitySchedules": [.status(401)], "group/eligibilitySchedules": [.status(401)]])
        let reading = ActivateFormState()
        reading.signInAgain.windowEnd = { nil }
        await reading.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(reading.failure?.title, "Microsoft didn't accept the sign-in")
        XCTAssertEqual(reading.failure?.explanation, ActivationLines.readSignInNotAcceptedUnderTitle)
        XCTAssertFalse(reading.failure?.explanation.hasPrefix("Microsoft didn't accept the sign-in") ?? true)
    }

    /// L8-c (L8-b's review, R1-3): a sign-in with no object ID sends nothing, and the form
    /// says it was not sent, not that Microsoft refused.
    func testAnActivationWithNoObjectIdSaysItWasNotSent() async throws {
        service = PrivilegedAccessService(auth: NoObjectIdAuth(), session: CutOffGraph.session())
        let state = readyForm()
        await state.activate(using: send)
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "The activation wasn't sent")
        XCTAssertEqual(failure.explanation, "TenantKeep stopped before sending the activation, so Microsoft did not receive it. Nothing was activated.")
        XCTAssertEqual(CutOffGraph.posts, 0, "nothing sent")
    }

    /// L8-c's review, R1-1: nobody signed in says signed out, not that the activation was
    /// not sent, and sends nothing.
    func testAnActivationWithNobodySignedInSaysSignedOut() async throws {
        service = PrivilegedAccessService(auth: SignedOutAuth(), session: CutOffGraph.session())
        let state = readyForm()
        await state.activate(using: send)
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "The sign-in didn't finish")
        XCTAssertEqual(failure.explanation, "You're signed out, so nothing was activated.")
        XCTAssertEqual(CutOffGraph.posts, 0, "nothing sent")
    }

    /// C3: every refusal keeps "Couldn't Activate"; only an activation cut off before
    /// Microsoft answered reads "Activation Not Confirmed".
    func testOnlyACutOffActivationIsHeadedNotConfirmed() {
        let refusals: [PrivilegedAccessError] = [
            .notSent, .noObjectId, .transport, .notAuthorized, .consentRequired, .noEligibleAccess, .alreadyActive, .decodeFailure,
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
        state.signInAgain.windowEnd = { nil }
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

    /// L1, item 4: a read cut off after the window heard Microsoft's end, with nobody signed
    /// in since, says the end with Sign in, not that the check was cut off with a Try again
    /// that could not succeed. With an earlier list, the list stays and Activate is off.
    func testAReadCutOffAfterMicrosoftsEndSaysTheEnd() async throws {
        let state = ActivateFormState()
        var heard: SessionEndHeard?
        state.signInAgain.windowEnd = { heard }
        CutOffGraph.reset(["filterByCurrentUser": [.body(roleList), .body(roleList)]])
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(state.eligible.map(\.id), ["s1"])
        XCTAssertTrue(state.canActivate)

        heard = .home
        CutOffGraph.reset(["filterByCurrentUser": [.fail(.cancelled), .fail(.cancelled)]])
        await state.load(reads, defaultJustification: "On-call work")
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure, PrivilegedFailure(.sessionEnded(scopes: PrivilegedAccessGraph.readScopes, heard: .home)))
        XCTAssertEqual(failure.explanation, SessionStanding.endedSentence(heard: .home))
        XCTAssertNotEqual(failure, PrivilegedFailure.readInterrupted)
        XCTAssertTrue(state.offersSignInAfterEnd)
        XCTAssertEqual(state.eligible.map(\.id), ["s1"], "what was read stays")
        XCTAssertFalse(state.canActivate, "Activate off beside the end")
        XCTAssertEqual(state.phase, .ready)
        XCTAssertEqual(CutOffGraph.posts, 0)
    }

    /// C3: one surface cut off and the other empty is not "Nothing to activate".
    func testAFirstReadWithOneSurfaceCutOffAndTheOtherEmptySaysItWasInterrupted() async {
        CutOffGraph.reset(["roleEligibilitySchedules": [.fail(.cancelled)],
                           "group/eligibilitySchedules": [.body(#"{"value":[]}"#)]])
        let state = ActivateFormState()
        state.signInAgain.windowEnd = { nil }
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
    /// could not be read, then what the check of what can be activated says. L1: both of the
    /// last two when both apply, where the approvals line used to hide the other.
    func testTheGlanceLineOrder() {
        let interrupted = WatchHandlers.glanceEligibleInterruptedLine
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [], approvalsRead: true, eligibleLine: interrupted, windowEnd: { nil }),
                       interrupted)
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [], approvalsRead: false, eligibleLine: interrupted, windowEnd: { nil }),
                       "Couldn't read PIM approvals. " + interrupted)
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [], approvalsRead: false, windowEnd: { nil }),
                       "Couldn't read PIM approvals.")
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [PrivilegedAccessError.sessionEnded(scopes: ["x"], heard: .home)],
                                                   approvalsRead: true, eligibleLine: interrupted, windowEnd: { nil }),
                       WatchHandlers.endedLine(.home, so: nil))
        XCTAssertNil(WatchHandlers.glanceProblem(failures: [], approvalsRead: true, windowEnd: { nil }))
    }

    // MARK: - the watch matches the iPhone (L1)

    /// The live watch handlers over a service whose connection the test can end, and a
    /// window end the test sets, as the app's window hears Microsoft's end.
    private func liveWatch(connection: SessionConnection, windowEnd: WindowEndBox) -> WatchConnector.Handlers {
        let auth = TokenAuth()
        let graph = GraphClient(auth: auth, session: CutOffGraph.session(), retryPolicy: .none)
        return WatchHandlers.live(
            graph: graph, privileged: PrivilegedAccessService(auth: auth, connection: connection), tenant: "contoso.com",
            approvals: NoApprovals(), tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: { windowEnd.heard })
    }

    private var bothListed: [String: [CutOffGraph.Answer]] {
        ["roleEligibilitySchedules": [.body(roleList)], "group/eligibilitySchedules": [.body(#"{"value":[]}"#)]]
    }

    private let bothEmpty: [String: [CutOffGraph.Answer]] = [
        "roleEligibilitySchedules": [.body(#"{"value":[]}"#)], "group/eligibilitySchedules": [.body(#"{"value":[]}"#)]]

    /// L1, item 1: once Microsoft has ended the session (the connection ended, the window has
    /// heard the end), the glance offers nothing to activate and says the end, never "Update
    /// now to try again", and an activation from a screen already open sends nothing.
    func testAfterMicrosoftsEndTheWatchOffersNothingToActivateAndSaysTheEnd() async {
        let windowEnd = WindowEndBox()
        let connection = SessionConnection(CutOffGraph.session())
        let handlers = liveWatch(connection: connection, windowEnd: windowEnd)

        CutOffGraph.reset(bothListed)
        let listed = await handlers.glance()
        XCTAssertEqual(listed.eligible.map(\.id), ["s1"])

        connection.end()
        windowEnd.heard = .home
        let ended = await handlers.glance()
        XCTAssertEqual(ended.eligible.map(\.id), [], "Activate off, as the iPhone's form disables it")
        XCTAssertEqual(ended.problem, "Microsoft ended your sign-in. Open TenantKeep on your iPhone to sign in again.")

        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, WatchHandlers.endedLine(.home))
        XCTAssertEqual(CutOffGraph.posts, 0, "nothing sent")
    }

    /// L1, item 1: a first glance over an ended connection, with the window's end heard and no
    /// other read reporting it, says the end, not that the check was cut off.
    func testAFirstGlanceAfterMicrosoftsEndDoesNotSayUpdateNowToTryAgain() async {
        let windowEnd = WindowEndBox()
        windowEnd.heard = .customer("Contoso")
        let connection = SessionConnection(CutOffGraph.session())
        connection.end()
        let handlers = liveWatch(connection: connection, windowEnd: windowEnd)
        CutOffGraph.reset(bothListed)
        let first = await handlers.glance()
        XCTAssertEqual(first.eligible.map(\.id), [])
        XCTAssertEqual(first.problem, WatchHandlers.endedLine(.customer("Contoso"), so: nil))
        XCTAssertFalse(first.problem?.contains("Update now") ?? true)
    }

    /// L1, item 1: a real cut-off with no end heard still says it was interrupted.
    func testACutOffWithNoEndHeardStillSaysInterrupted() async {
        let handlers = liveWatch(connection: SessionConnection(CutOffGraph.session()), windowEnd: WindowEndBox())
        CutOffGraph.reset(bothCutOff)
        let first = await handlers.glance()
        XCTAssertEqual(first.problem, WatchHandlers.glanceEligibleInterruptedLine)
    }

    /// L1, item 2: a dropped connection over a list already read keeps the list, and
    /// Activate, and says what failed, as the iPhone and the Mac do; a cut-off read after it
    /// keeps both; an answer clears the line.
    func testADroppedReadOverAListKeepsTheListAndSaysSo() async {
        let handlers = liveWatch()
        CutOffGraph.reset(bothListed)
        let listed = await handlers.glance()
        XCTAssertEqual(listed.eligible.map(\.id), ["s1"])

        CutOffGraph.reset(["roleEligibilitySchedules": [.fail(.networkConnectionLost)], "group/eligibilitySchedules": [.fail(.networkConnectionLost)]])
        let dropped = await handlers.glance()
        XCTAssertEqual(dropped.eligible.map(\.id), ["s1"], "kept, where it used to be emptied")
        XCTAssertEqual(dropped.problem, "Couldn't reach Microsoft to check what you can activate. Check your iPhone's connection, then update now to try again.")

        CutOffGraph.reset(bothCutOff)
        let cutOff = await handlers.glance()
        XCTAssertEqual(cutOff.eligible.map(\.id), ["s1"])
        XCTAssertEqual(cutOff.problem, dropped.problem, "a cut-off read changes nothing said")

        CutOffGraph.reset(bothListed)
        let again = await handlers.glance()
        XCTAssertEqual(again.eligible.map(\.id), ["s1"])
        XCTAssertNil(again.problem)
    }

    /// L1, item 2: a server error on a first read says so, with nothing listed, and not as
    /// nothing eligible.
    func testAServerErrorOnAFirstReadSaysSo() async {
        let handlers = liveWatch()
        // Nothing answers the eligibility paths: each gets an empty 500.
        CutOffGraph.reset()
        let first = await handlers.glance()
        XCTAssertEqual(first.eligible.map(\.id), [])
        XCTAssertEqual(first.problem, "Microsoft couldn't list what you can activate just now (HTTP 500). Try again shortly; if it persists, send a diagnostics report from Settings on your iPhone.")
    }

    /// L1, item 2: an activation from the wrist whose read of what can be activated failed
    /// other than by being cut off says the check failed, never "That access is no longer
    /// eligible", and sends nothing. Nothing eligible is an answer, and still says that.
    func testTheWatchNeverSaysNoLongerEligibleForAFailedRead() async {
        let handlers = liveWatch()
        CutOffGraph.reset(["roleEligibilitySchedules": [.fail(.networkConnectionLost)], "group/eligibilitySchedules": [.fail(.networkConnectionLost)]])
        let dropped = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(dropped.outcome, .failed)
        XCTAssertEqual(dropped.message, "Couldn't check what you can activate, so nothing was activated. Try again.")

        CutOffGraph.reset()
        let served = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(served.message, WatchHandlers.eligibleReadFailedMessage, "a server error too")
        XCTAssertEqual(CutOffGraph.posts, 0)

        CutOffGraph.reset(bothEmpty)
        let none = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(none.message, "That access is no longer eligible.")
    }

    /// L1: nothing eligible after a list empties the list the wrist would activate from, so
    /// an activation reads again rather than sending a role the last answer no longer held.
    func testNothingEligibleAfterAListIsAnAnswer() async {
        let handlers = liveWatch()
        CutOffGraph.reset(bothListed)
        _ = await handlers.glance()
        CutOffGraph.reset(bothEmpty)
        let empty = await handlers.glance()
        XCTAssertEqual(empty.eligible.map(\.id), [])
        XCTAssertNil(empty.problem)

        CutOffGraph.reset(bothEmpty)
        let reply = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(reply.message, "That access is no longer eligible.")
        XCTAssertEqual(CutOffGraph.posts, 0)
    }

    /// L1, item 3: a failure belongs to the read that names it, even when two reads answer
    /// with the same type, which the old way, by answer type, could not tell apart.
    func testAGlanceFailureBelongsToTheReadThatNamesIt() async {
        struct Refused: Error {}
        let role = self.role
        let failed = WatchHandlers.GlanceFailures()
        let approvals: [EligibleAccess]? = await failed.read(.approvals) { throw Refused() }
        let eligible: [EligibleAccess]? = await failed.read(.eligible) { [role] }
        XCTAssertNil(approvals)
        XCTAssertEqual(eligible?.map(\.id), ["s1"])
        XCTAssertNil(failed.failure(of: .eligible), "the eligibility read answered")
        XCTAssertTrue(failed.failure(of: .approvals) is Refused)
        XCTAssertEqual(failed.all.count, 1)
    }

    func testTheWatchsNewWordsFollowTheRules() {
        let lines = [WatchHandlers.eligibleReadFailedMessage]
            + [PrivilegedAccessError.transport, .serviceError(status: 503, code: nil), .decodeFailure, .consentRequired, .notAuthorized]
                .map { WatchHandlers.glanceEligibleFailedLine($0) }
        XCTAssertEqual(lines.count, 6)
        for line in lines {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
            XCTAssertFalse(line.contains("no longer eligible"), line)
        }
    }

    /// L1's review, R1-2: a refusal (403, not authorized) over a list already read keeps the
    /// list and says so, as a dropped connection does, when the window has heard no end.
    func testARefusedReadOverAListKeepsTheListAndSaysSo() async {
        let windowEnd = WindowEndBox()
        let handlers = liveWatch(connection: SessionConnection(CutOffGraph.session()), windowEnd: windowEnd)
        CutOffGraph.reset(bothListed)
        let listed = await handlers.glance()
        XCTAssertEqual(listed.eligible.map(\.id), ["s1"])

        CutOffGraph.reset(bothRefused)
        let refused = await handlers.glance()
        XCTAssertEqual(refused.eligible.map(\.id), ["s1"], "kept, as the iPhone and the Mac keep theirs")
        XCTAssertEqual(refused.problem, "Microsoft refused to list what you can activate. The permissions may not be approved for your organization; they need an Entra administrator.")
    }

    /// L1's review, R1-2: the same refusal after the window heard Microsoft's end says the
    /// end and lists nothing, since a read finds nobody signed in that way.
    func testARefusedReadAfterMicrosoftsEndSaysTheEndAndListsNothing() async {
        let windowEnd = WindowEndBox()
        let handlers = liveWatch(connection: SessionConnection(CutOffGraph.session()), windowEnd: windowEnd)
        CutOffGraph.reset(bothListed)
        _ = await handlers.glance()

        windowEnd.heard = .home
        CutOffGraph.reset(bothRefused)
        let ended = await handlers.glance()
        XCTAssertEqual(ended.eligible.map(\.id), [])
        XCTAssertEqual(ended.problem, WatchHandlers.endedLine(.home, so: nil))
    }

    /// L1's review, R1-2: a read whose token needs consent says so, over a list or on a
    /// first glance, rather than keeping the list in silence or reading as nothing eligible.
    func testAReadThatNeedsConsentSaysSo() async {
        let auth = ConsentAuth()
        let graph = GraphClient(auth: auth, session: CutOffGraph.session(), retryPolicy: .none)
        let handlers = WatchHandlers.live(
            graph: graph, privileged: PrivilegedAccessService(auth: auth, session: CutOffGraph.session()), tenant: "contoso.com",
            approvals: NoApprovals(), tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: { nil })
        let line = "TenantKeep hasn't been granted permission to check what you can activate in this organization. Open Privileged Access on your iPhone."

        auth.refuses = true
        let first = await handlers.glance()
        XCTAssertEqual(first.eligible.map(\.id), [])
        XCTAssertEqual(first.problem, line)

        auth.refuses = false
        CutOffGraph.reset(bothListed)
        _ = await handlers.glance()
        auth.refuses = true
        let refused = await handlers.glance()
        XCTAssertEqual(refused.eligible.map(\.id), ["s1"])
        XCTAssertEqual(refused.problem, line)
    }

    private let bothRefused: [String: [CutOffGraph.Answer]] = [
        "roleEligibilitySchedules": [.status(403)], "group/eligibilitySchedules": [.status(403)]]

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

        // Z1: a connection dropped after the activation went says it cannot tell, not the
        // ticket-number line it said until then, and sends nothing again.
        CutOffGraph.reset(["filterByCurrentUser": [.body(roleList), .body(roleList)],
                           PrivilegedAccessGraph.policyPath: [.body(#"{"value":[]}"#)],
                           activation: [.fail(.networkConnectionLost)]])
        let dropped = await handlers.activate("s1", "On-call work", 1)
        XCTAssertEqual(dropped.outcome, .failed)
        XCTAssertEqual(dropped.message, WatchHandlers.activationConnectionFailedMessage("Cloud Device Administrator"))
        XCTAssertFalse(dropped.message.contains("ticket number"))
        XCTAssertFalse(dropped.message.contains("was not activated"))
        XCTAssertEqual(CutOffGraph.posts, 1, "sent once, not again")
        XCTAssertEqual(WatchHandlers.activationFailed(PrivilegedAccessError.noObjectId, name: "Reports Reader").message,
                       "TenantKeep stopped before sending the activation, so Reports Reader was not activated.")
    }
}

/// Where the window heard Microsoft's end, set by a test.
@MainActor
private final class WindowEndBox {
    var heard: SessionEndHeard?
}

/// Gives a token for anything until it refuses, then says consent is required, as a silent
/// request for a scope nobody has consented to does.
private final class ConsentAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var refusing = false
    var refuses: Bool {
        get { lock.withLock { refusing } }
        set { lock.withLock { refusing = newValue } }
    }
    let account = TokenAuth().account
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        if refuses { throw AuthError.consentRequired }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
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
