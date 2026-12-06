import XCTest
import AuthKit
import ConditionalAccessKit
import DiagnosticsKit
import InventoryKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
@testable import TenantKeepOnCall

// Loop task 39: no failure recorded as unknown when its type or status says what it was.
// Security, People, Conditional Access and Tenant Pulse knew only their module's error, so the
// sign-in's refusals, the URL system's errors and a cancelled task were recorded as unknown; so
// were a sign-in that failed for a reason the sign-in screen does not name, Tenant Pulse's load
// that showed nothing, the sign-in's `differentAccount`, and a Graph status with no case of its
// own. These run each screen's load, and the sign-in, with stand-ins that fail as told, and read
// what reached the diagnostics recorder.

/// What the screens record a failure as, with the URL system's code expected beside it.
private let shared: [(error: Error, outcome: DiagnosticOutcome, code: Int?)] = [
    (URLError(.networkConnectionLost), .transportError, -1005),
    (URLError(.notConnectedToInternet), .transportError, -1009),
    (URLError(.timedOut), .transportError, -1001),
    (URLError(.cancelled), .userCancelled, -999),
    (CancellationError(), .userCancelled, nil),
    (SessionConnectionEnded(), .userCancelled, nil),
    (InventoryClosed(), .userCancelled, nil),
    (AuthError.consentRequired, .consentRequired, nil),
    (AuthError.interactionRequired, .notAuthorized, nil),
    (AuthError.noAccount, .missingIdentifier, nil),
    (AuthError.differentAccount, .tenantMismatch, nil),
]

/// The ids recorded so far, so a test reads only what it made.
private func recordedSoFar() async -> Set<UUID> {
    Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
}

private func recorded(after before: Set<UUID>, endpoint: String) async -> [DiagnosticEvent] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.endpointTemplate == endpoint }
}

private final class Failing: @unchecked Sendable {
    private let lock = NSLock()
    private var error: Error
    init(_ error: Error) { self.error = error }
    func set(_ error: Error) { lock.withLock { self.error = error } }
    func fail<T>() throws -> T { throw lock.withLock { error } }
}

private struct FailingIncidents: SecurityProviding {
    let failing: Failing
    func incidents() async throws -> [SecurityIncident] { try failing.fail() }
    func incidents(matching filter: SecurityFilter) async throws -> IncidentList { try failing.fail() }
    func incidentSummaries(matching filter: SecurityFilter) async throws -> IncidentList? { nil }
    func incident(id: String) async throws -> SecurityIncident { try failing.fail() }
    func reset() async {}
}

private struct FailingPolicies: ConditionalAccessProviding {
    let failing: Failing
    func policies() async throws -> [ConditionalAccessPolicy] { try failing.fail() }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] { [:] }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] { [] }
    func reset() async {}
}

private struct FailingSignIns: SignInTriageProviding {
    let failing: Failing
    func searchUsers(prefix: String) async throws -> [DirectoryUser] { [] }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] { try failing.fail() }
    func directoryPage(after next: URL?) async throws -> DirectoryPage { DirectoryPage(users: [], next: nil) }
}

/// Each card's read fails with its own error, or answers from the demo when it has none.
private struct FailingPulse: TenantPulseProviding {
    var health: Error?
    var expiring: Error?
    var messages: Error?
    var score: Error?
    let demo = DemoTenantPulseProvider(latency: .zero)
    func health() async throws -> ServiceHealthReport {
        if let health { throw health }
        return try await demo.health()
    }
    func messages() async throws -> [ServiceMessage] {
        if let messages { throw messages }
        return try await demo.messages()
    }
    func expiringItems() async throws -> [ExpiringItem] {
        if let expiring { throw expiring }
        return try await demo.expiringItems()
    }
    func secureScore() async throws -> SecureScoreSummary? {
        if let score { throw score }
        return try await demo.secureScore()
    }
    static func all(_ error: Error) -> FailingPulse {
        FailingPulse(health: error, expiring: error, messages: error, score: error)
    }
}

/// The sign-in manager, stood in for: its sign-in fails as told.
private actor FailingSignIn: AppSignIn {
    private var error: Error
    init(_ error: Error) { self.error = error }
    func set(_ error: Error) { self.error = error }

    var currentAccount: AdminAccount? { nil }
    var operatingTenantId: String? { nil }
    var currentSession: (account: AdminAccount, session: Int)? { nil }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var lastSessionStanding: SessionStanding? { nil }
    var grantedReadScopes: [String]? { nil }
    var pendingReadUpdate: ReadUpdate? { nil }
    func restoreSession() async -> AdminAccount? { nil }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        throw error
    }
    func refuseSignIn(account: AdminAccount) async throws {}
    func refuseRestore(account: AdminAccount) async throws {}
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async {}
    func forgetEveryone() async -> Bool { true }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw error }
    func signOut(account: AdminAccount) async throws {}
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { nil }
}

@MainActor
final class NoUnknownOutcomeTests: XCTestCase {

    // MARK: - A: the module screens

    func testSecurityRecordsWhatTheFailureWas() async {
        let failing = Failing(SecurityError.cancelled)
        let model = SecurityListModel(provider: FailingIncidents(failing: failing))
        let endpoint = "/v1.0" + SecurityService.incidentsPath
        for (error, outcome, code) in shared {
            failing.set(error)
            let before = await recordedSoFar()
            await model.load()
            let events = await recorded(after: before, endpoint: endpoint)
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(error)")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(error)")
        }
        // The module's own error is recorded as before, with no URL code.
        failing.set(SecurityError.throttled(retryAfter: nil))
        let before = await recordedSoFar()
        await model.load()
        let events = await recorded(after: before, endpoint: endpoint)
        XCTAssertEqual(events.map(\.outcome), [.throttled])
        XCTAssertEqual(events.map(\.urlErrorCode), [nil])
    }

    func testSecurityWordsForADroppedConnectionAreUnchanged() async {
        let model = SecurityListModel(provider: FailingIncidents(failing: Failing(URLError(.networkConnectionLost))))
        await model.load()
        XCTAssertEqual(model.errorMessage, "Couldn't load incidents. Check your connection and try again.")
    }

    func testConditionalAccessRecordsWhatTheFailureWas() async {
        let failing = Failing(ConditionalAccessError.cancelled)
        let model = ConditionalAccessListModel(provider: FailingPolicies(failing: failing))
        let endpoint = "/v1.0" + ConditionalAccessService.policiesPath
        for (error, outcome, code) in shared {
            failing.set(error)
            let before = await recordedSoFar()
            await model.load()
            let events = await recorded(after: before, endpoint: endpoint)
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(error)")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(error)")
        }
        failing.set(ConditionalAccessError.decodeFailure)
        let before = await recordedSoFar()
        await model.load()
        let own = await recorded(after: before, endpoint: endpoint)
        XCTAssertEqual(own.map(\.outcome), [.decodeFailure])
    }

    func testConditionalAccessWordsForADroppedConnectionAreUnchanged() async {
        let model = ConditionalAccessListModel(provider: FailingPolicies(failing: Failing(URLError(.networkConnectionLost))))
        await model.load()
        XCTAssertEqual(model.errorMessage, "Couldn't load Conditional Access policies. Check your connection and try again.")
    }

    func testPeopleSignInLogRecordsWhatTheFailureWas() async {
        let failing = Failing(SignInTriageError.cancelled)
        let model = SignInTriageModel(provider: FailingSignIns(failing: failing))
        model.select(DemoSignInTriageProvider.users[0])
        await model.refreshSignIns()
        let endpoint = "/v1.0" + SignInTriageService.signInsPath
        for (error, outcome, code) in shared {
            failing.set(error)
            let before = await recordedSoFar()
            await model.refreshSignIns()
            let events = await recorded(after: before, endpoint: endpoint)
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(error)")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(error)")
        }
        failing.set(SignInTriageError.notAuthorized)
        let before = await recordedSoFar()
        await model.refreshSignIns()
        let own = await recorded(after: before, endpoint: endpoint)
        XCTAssertEqual(own.map(\.outcome), [.notAuthorized])
    }

    func testPeopleWordsForADroppedConnectionAreUnchanged() async {
        let model = SignInTriageModel(provider: FailingSignIns(failing: Failing(URLError(.networkConnectionLost))))
        model.select(DemoSignInTriageProvider.users[0])
        await model.refreshSignIns()
        XCTAssertEqual(model.signInsError, "Couldn't load sign-ins. Check your connection and try again.")
    }

    // MARK: - B: the sign-in's refusals

    func testDifferentAccountIsATenantMismatchAndUnderlyingStaysUnknown() {
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.differentAccount), .tenantMismatch)
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.underlying("MSAL error -50000")), .unknown)
        // The ones that were named already are unchanged.
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.noAccount), .missingIdentifier)
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.interactionRequired), .notAuthorized)
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.sessionEnded(.home)), .notAuthorized)
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.consentRequired), .consentRequired)
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.userCancelled), .userCancelled)
        XCTAssertEqual(AppRootModel.outcome(for: AuthError.tenantMismatch), .tenantMismatch)
        // The device page, which goes through the same mapping, says the same.
        XCTAssertEqual(DeviceDetailModel.outcome(for: AuthError.differentAccount), .tenantMismatch)
        XCTAssertEqual(DeviceListModel.outcome(for: AuthError.differentAccount), .tenantMismatch)
    }

    // MARK: - C: the sign-in

    func testASignInThatFailsRecordsWhatItWasAndSaysWhatItSaid() async {
        let cases: [(Error, DiagnosticOutcome, Int?)] = [
            (URLError(.networkConnectionLost), .transportError, -1005),
            (URLError(.notConnectedToInternet), .transportError, -1009),
            (URLError(.cancelled), .userCancelled, -999),
            (CancellationError(), .userCancelled, nil),
            (AuthError.interactionRequired, .notAuthorized, nil),
            (AuthError.sessionEnded(.home), .notAuthorized, nil),
            (AuthError.differentAccount, .tenantMismatch, nil),
            // The sign-in library's own failure, which the app holds only as text.
            (AuthError.underlying("MSAL error -50000"), .unknown, nil),
        ]
        let signIn = FailingSignIn(URLError(.networkConnectionLost))
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(),
                                relay: .shared, signIn: signIn)
        for (error, outcome, code) in cases {
            await signIn.set(error)
            let before = await recordedSoFar()
            await root.signIn()
            let events = await DiagnosticsRecorder.shared.recentEvents()
                .filter { !before.contains($0.id) && $0.operation == .signIn }
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(error)")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(error)")
            XCTAssertEqual(root.signInError, "Sign-in didn't complete. Check your connection and try again.", "\(error)")
        }
    }

    // MARK: - D: Tenant Pulse

    private static let pulseEndpoint = "/v1.0/admin/serviceAnnouncement"

    private func pulseLoad(_ provider: FailingPulse) async -> [DiagnosticEvent] {
        let model = TenantPulseModel(provider: provider)
        let before = await recordedSoFar()
        await model.load()
        return await recorded(after: before, endpoint: Self.pulseEndpoint)
    }

    func testTenantPulseThatLoadedNothingRecordsWhy() async {
        for (error, outcome, code) in shared {
            let events = await pulseLoad(.all(error))
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(error)")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(error)")
        }
        let own: [(TenantPulseError, DiagnosticOutcome)] = [
            (.consentRequired, .consentRequired), (.notAuthorized, .notAuthorized),
            (.throttled(retryAfter: nil), .throttled), (.serviceUnavailable(status: 503), .serviceUnavailable),
            (.transport(status: -1), .transportError), (.decodeFailure, .decodeFailure),
            (.cancelled, .userCancelled), (.sessionEnded(.home), .notAuthorized),
        ]
        for (error, outcome) in own {
            let events = await pulseLoad(.all(error))
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(error)")
            XCTAssertEqual(events.map(\.urlErrorCode), [nil], "\(error)")
        }
    }

    /// One event, the first card's reason in the screen's order, passing over a cancelled read
    /// while another card failed for a reason.
    func testTenantPulseRecordsOneReasonInTheScreensOrder() async {
        var mixed = FailingPulse.all(TenantPulseError.notAuthorized)
        mixed.health = URLError(.networkConnectionLost)
        var events = await pulseLoad(mixed)
        XCTAssertEqual(events.map(\.outcome), [.transportError])
        XCTAssertEqual(events.map(\.urlErrorCode), [-1005])

        var cancelledFirst = FailingPulse.all(TenantPulseError.consentRequired)
        cancelledFirst.health = TenantPulseError.cancelled
        cancelledFirst.expiring = CancellationError()
        events = await pulseLoad(cancelledFirst)
        XCTAssertEqual(events.map(\.outcome), [.consentRequired])

        var scoreOnly = FailingPulse.all(TenantPulseError.cancelled)
        scoreOnly.score = URLError(.timedOut)
        events = await pulseLoad(scoreOnly)
        XCTAssertEqual(events.map(\.outcome), [.transportError])
        XCTAssertEqual(events.map(\.urlErrorCode), [-1001])
    }

    func testTenantPulseThatLoadedSomethingStaysSuccess() async {
        var partial = FailingPulse.all(URLError(.networkConnectionLost))
        partial.health = nil
        let events = await pulseLoad(partial)
        XCTAssertEqual(events.map(\.outcome), [.success])
        XCTAssertEqual(events.map(\.urlErrorCode), [nil])
    }

    // MARK: - E: Graph statuses

    func testEveryGraphStatusIsRecordedByWhatItIs() {
        let named: [(Int?, DiagnosticOutcome)] = [
            (nil, .transportError), (200, .success), (204, .success),
            (400, .badRequest), (401, .notAuthorized), (403, .notAuthorized), (404, .notFound),
            (408, .transportError), (429, .throttled),
            (405, .badRequest), (409, .badRequest), (410, .badRequest), (412, .badRequest),
            (413, .badRequest), (415, .badRequest), (422, .badRequest), (423, .badRequest), (499, .badRequest),
            (500, .serviceUnavailable), (503, .serviceUnavailable), (504, .serviceUnavailable),
        ]
        for (status, outcome) in named {
            XCTAssertEqual(GraphDiagnostics.outcome(for: status), outcome, "\(String(describing: status))")
        }
        // Nothing here can say what these meant: Graph sends none, and redirects are followed.
        for status in [100, 302, 304, 600] {
            XCTAssertEqual(GraphDiagnostics.outcome(for: status), .unknown, "\(status)")
        }
        // Through the event the recorder is handed.
        let event = GraphDiagnostics.event(for: GraphCallRecord(
            template: "/deviceManagement/managedDevices", version: .v1_0, method: .get,
            httpStatus: 408, durationMs: 5, retries: 0))
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.httpStatus, 408)
    }
}
