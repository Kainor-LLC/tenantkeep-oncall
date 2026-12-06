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
        XCTAssertEqual(CutOffGraph.posts, 1)
    }

    // MARK: - the reads say nothing

    func testAReadOfWhatCanBeActivatedCutOffSaysNothing() async {
        CutOffGraph.reset(["filterByCurrentUser": [.fail(.cancelled), .fail(.cancelled)]])
        let state = ActivateFormState()
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertNil(state.failure, "no connection line")
        XCTAssertEqual(state.phase, .ready, "not left saying it is checking")
        XCTAssertFalse(state.hasLoaded, "the next visit reads again")

        // A dropped connection still says so.
        CutOffGraph.reset(["filterByCurrentUser": [.fail(.networkConnectionLost), .fail(.networkConnectionLost)]])
        await state.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(state.failure, PrivilegedFailure(.transport))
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
