import XCTest
import AuthKit
import ConditionalAccessKit
import DeviceActionsKit
import DiagnosticsKit
import SavedSearchKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
@testable import TenantKeepOnCall

// Loop task 43: a sign-in that answered for another account (`AuthError.differentAccount`)
// was recorded as a tenant mismatch by the sign-in, the device list, the device page and an
// activation (loop task 39), but `GraphClient` turned it into `cancelled`, so Security, People,
// Conditional Access and Tenant Pulse recorded the same refusal as a closed prompt, and their
// screens said "Cancelled.". GraphClient now carries it as `GraphError.differentAccount`. Each
// screen's model is run here over its real service and a real `GraphClient` whose sign-in
// refuses with `differentAccount`, and what reached the diagnostics recorder and the screen is
// read back.

/// The sign-in, stood in for: every token request answers for another account.
private final class DifferentAccountSignIn: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.differentAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Graph, stood in for: counts what is sent and answers nothing.
private final class SendsNothing: URLProtocol {
    nonisolated(unsafe) static var count = 0
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.count += 1 }
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [SendsNothing.self]
        return URLSession(configuration: cfg)
    }
}

private final class Records: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [GraphCallRecord] = []
    func add(_ record: GraphCallRecord) { lock.withLock { stored.append(record) } }
    var all: [GraphCallRecord] { lock.withLock { stored } }
}

private func graph(_ records: Records? = nil) -> GraphClient {
    GraphClient(auth: DifferentAccountSignIn(), session: SendsNothing.session(), retryPolicy: .none,
                observer: records.map { r in { r.add($0) } })
}

private func recordedSoFar() async -> Set<UUID> {
    Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
}

private func recorded(after before: Set<UUID>, endpoint: String) async -> [DiagnosticEvent] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.endpointTemplate == endpoint }
}

private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

/// The words the device page already says for a different account, which every module screen
/// now says for it too.
private let line = "Microsoft answered for a different account than yours, so TenantKeep didn't use the answer."

@MainActor
final class DifferentAccountOneMeaningTests: XCTestCase {

    override func setUp() {
        super.setUp()
        SendsNothing.lock.withLock { SendsNothing.count = 0 }
    }

    override func tearDown() {
        XCTAssertEqual(SendsNothing.lock.withLock { SendsNothing.count }, 0, "nothing is sent for a refused sign-in")
        super.tearDown()
    }

    // MARK: - the module screens, through GraphClient

    func testSecurityRecordsATenantMismatchAndSaysTheDifferentAccountLine() async {
        let model = SecurityListModel(provider: SecurityService(graph: graph()))
        let before = await recordedSoFar()
        await model.load()
        let events = await recorded(after: before, endpoint: "/v1.0" + SecurityService.incidentsPath)
        XCTAssertEqual(events.map(\.outcome), [.tenantMismatch])
        XCTAssertEqual(model.errorMessage, line, "not \"Cancelled.\"")
    }

    func testConditionalAccessRecordsATenantMismatchAndSaysTheDifferentAccountLine() async {
        let model = ConditionalAccessListModel(provider: ConditionalAccessService(graph: graph()))
        let before = await recordedSoFar()
        await model.load()
        let events = await recorded(after: before, endpoint: "/v1.0" + ConditionalAccessService.policiesPath)
        XCTAssertEqual(events.map(\.outcome), [.tenantMismatch])
        XCTAssertEqual(model.errorMessage, line, "not \"Cancelled.\"")
    }

    func testTenantPulseRecordsATenantMismatchAndEveryCardSaysTheDifferentAccountLine() async {
        let model = TenantPulseModel(provider: TenantPulseService(graph: graph()))
        let before = await recordedSoFar()
        await model.load()
        let events = await recorded(after: before, endpoint: "/v1.0/admin/serviceAnnouncement")
        XCTAssertEqual(events.map(\.outcome), [.tenantMismatch])
        func said<T: Equatable>(_ card: TenantPulseModel.Card<T>) -> String? {
            if case .failed(let message, _) = card { return message }
            return nil
        }
        XCTAssertEqual(said(model.health), line, "not \"Cancelled.\"")
        XCTAssertEqual(said(model.messages), line)
        XCTAssertEqual(said(model.expiring), line)
        XCTAssertEqual(said(model.score), line)
    }

    func testPeopleSignInLogRecordsATenantMismatchAndSaysTheDifferentAccountLine() async {
        let model = SignInTriageModel(provider: SignInTriageService(graph: graph()))
        model.select(DemoSignInTriageProvider.users[0])
        let before = await recordedSoFar()
        await model.refreshSignIns()
        let events = await recorded(after: before, endpoint: "/v1.0" + SignInTriageService.signInsPath)
        XCTAssertEqual(events.map(\.outcome).last, .tenantMismatch)
        XCTAssertFalse(events.isEmpty)
        XCTAssertEqual(model.signInsError, line, "not \"Cancelled.\"")
    }

    /// The directory's fill stopped silently on `cancelled` and recorded nothing; it now
    /// stops with the line and records the tenant mismatch, and asks for the page once.
    func testPeopleDirectoryRecordsATenantMismatchAndSaysTheDifferentAccountLine() async {
        let model = PeopleDirectoryModel(provider: SignInTriageService(graph: graph()))
        let before = await recordedSoFar()
        model.loadIfNeeded()
        await settle { model.errorMessage != nil }
        XCTAssertEqual(model.errorMessage, line)
        let events = await recorded(after: before, endpoint: "/v1.0" + SignInTriageService.usersPath + "?directory")
        XCTAssertEqual(events.map(\.outcome), [.tenantMismatch])
    }

    // MARK: - the shared client's own line

    /// The client's record of the refused call is a tenant mismatch in the report, as the
    /// screen's own event is: one meaning in both lines.
    func testTheClientsOwnLineForTheCallIsATenantMismatch() async {
        let records = Records()
        let model = ConditionalAccessListModel(provider: ConditionalAccessService(graph: graph(records)))
        await model.load()
        let last = records.all.last
        XCTAssertEqual(last?.refusal, .differentAccount)
        XCTAssertEqual(last?.cancelled, false)
        XCTAssertEqual(last.map(GraphDiagnostics.event(for:))?.outcome, .tenantMismatch)
        // The other refusals the client records are unchanged.
        let others: [(GraphCallRefusal, DiagnosticOutcome)] = [
            (.cancelled, .userCancelled), (.consentRequired, .consentRequired),
            (.signInSessionEnded, .notAuthorized), (.tokensSessionEnded, .notAuthorized),
        ]
        for (refusal, outcome) in others {
            let record = GraphCallRecord(template: "/x", version: .v1_0, method: .get, httpStatus: nil,
                                         durationMs: 1, retries: 0, refusal: refusal)
            XCTAssertEqual(GraphDiagnostics.outcome(of: record), outcome, "\(refusal)")
        }
    }

    // MARK: - the words where nothing is recorded

    /// The screens that said "Cancelled." for it, or showed nothing, now say the device page's
    /// words; their other lines are unchanged.
    func testTheOtherScreensSayTheDifferentAccountLine() {
        XCTAssertEqual(GraphError.differentAccountLine, line)
        XCTAssertEqual(DeviceActionsModel.describe(DeviceActionsError.differentAccount), line)
        XCTAssertEqual(DeviceActionsModel.describe(DeviceActionsError.cancelled), "Cancelled.", "as before")
        XCTAssertEqual(GroupDirectoryModel.describe(.differentAccount), line)
        XCTAssertEqual(GroupDirectoryModel.describe(.cancelled), "Cancelled.", "as before")
        XCTAssertEqual(HuntError.differentAccount.message, line)
        XCTAssertEqual(PeopleDirectoryModel.describe(.differentAccount), line)
        XCTAssertEqual(CrossTenantSources.classify(SignInTriageError.differentAccount) as? CrossTenantFailure,
                       .unavailable(line))
        XCTAssertEqual(CrossTenantSources.classify(SecurityError.differentAccount) as? CrossTenantFailure,
                       .unavailable(line))
        XCTAssertEqual(CrossTenantSources.classify(HuntError.differentAccount) as? CrossTenantFailure,
                       .unavailable(line))
        XCTAssertTrue(CrossTenantSources.classify(SecurityError.cancelled) is CancellationError, "as before")
        // The device page's own line for its sign-in, which these reuse, is unchanged.
        XCTAssertEqual(DeviceDetailModel.describeBitLockerList(AuthError.differentAccount), line)
    }
}
