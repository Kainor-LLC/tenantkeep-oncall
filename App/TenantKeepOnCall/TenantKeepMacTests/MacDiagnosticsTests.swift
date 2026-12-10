import XCTest
import AppKit
import AuthKit
import DiagnosticsKit
import InventoryKit
import PrivilegedAccessKit
import TenantPulseKit
@testable import TenantKeep_Menu_Bar

// C10b, the Mac menu bar app's diagnostics. These run `MacModel` itself, as M1's tests do: a
// sign-in that fails, the organization's registrations refused, the device list, the Roles
// read, service health and an activation, each recorded through DiagnosticsKit's mappers
// (C10a) into the model's own recorder, then the report Copy Diagnostic Report copies and
// Email to Support sends, checked for what it says and for what it must never carry, as the
// iPhone's report is checked (DiagnosticsKitTests' `test_reportContainsNoFreeText`).
//
// What no test here reaches: `MSALAuthManager` (`checkSession()` and the status read are run
// below with a sign-in stand-in in its place, which notes its failure where the manager does;
// the request is run through `MacDiagnostics.sessionTokenFailure` and the line it records is
// built by `MacDiagnostics.sessionTokenEvent`; that the manager notes it is not run, and nor
// is the fifteen-minute timer that starts the status read; the session check's own recording is run
// through `MacDiagnostics.recordingSessionCheck`, and `prepare()`'s use of it is not),
// a live activation (it needs the session check `prepare()` makes; the demo path runs the
// same recording wrapper), opening the mail app, and the menu's SwiftUI.

private let secretToken = "eyJhbGciOiJSUzI1NiJ9.c2VjcmV0.c2ln"
private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
private let readApp = "11111111-2222-4333-8444-555555555555"

/// A sign-in that fails with `error`, having kept `kept`.
private actor FailingSignIn: MacSignInSource {
    let error: Error
    let kept: AuthFailureDetail?
    init(_ error: Error, kept: AuthFailureDetail?) { self.error = error; self.kept = kept }
    func signIn() async throws -> AdminAccount { throw error }
    var lastAuthFailure: AuthFailureDetail? { kept }
    var currentAccount: AdminAccount? { nil }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
    func refuseSignIn(account: AdminAccount) async throws {}
    func forgetEveryone() async -> Bool { true }
    var keptPeople: Set<String>? { [] }
}

/// A sign-in to `tenant` whose read token holds `granted`, in Microsoft's shape.
private actor GrantingSignIn: MacSignInSource {
    let granted: [String]
    init(granted: [String]) { self.granted = granted }
    func signIn() async throws -> AdminAccount {
        AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@contoso.com")
    }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var currentAccount: AdminAccount? { nil }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let claims = try JSONSerialization.data(withJSONObject: ["tid": tenant, "scp": granted.joined(separator: " ")])
        let payload = claims.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "eyJhbGciOiJub25lIn0." + payload + ".c2ln"
    }
    func signOut(account: AdminAccount) async throws {}
    func refuseSignIn(account: AdminAccount) async throws {}
    func forgetEveryone() async -> Bool { true }
    var keptPeople: Set<String>? { [] }
}

/// Eligible access that answers `read`, and whose activation throws `activation`.
private actor ScriptedAccess: PrivilegedAccessProviding {
    let read: Result<[EligibleAccess], PrivilegedAccessError>
    let activation: Error
    init(read: Result<[EligibleAccess], PrivilegedAccessError>, activation: Error = PrivilegedAccessError.cancelled) {
        self.read = read
        self.activation = activation
    }
    func eligibleAccess() async throws -> [EligibleAccess] { try read.get() }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?,
                  duration: String, policy: ActivationPolicy?) async throws -> ActivationOutcome {
        throw activation
    }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
}

/// Signed in, answering every token with `secretToken`.
private actor TokenAuth: AuthManaging {
    var currentAccount: AdminAccount? { AdminAccount(id: "a.t", tenantId: tenant, username: "admin@contoso.com") }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { secretToken }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

/// Signed in on a Mac with no network: every token request fails as the sign-in manager's
/// does offline, noting the URL system's code for the request (`TokenRequestNote`).
private actor OfflineSignIn: MacSignInSource {
    var currentAccount: AdminAccount? { AdminAccount(id: "a.t", tenantId: tenant, username: "admin@contoso.com") }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        TokenRequestNote.current?.noteFailure(AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009))
        throw AuthError.underlying("offline")
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
    var lastAuthFailure: AuthFailureDetail? { nil }
    func refuseSignIn(account: AdminAccount) async throws {}
    func forgetEveryone() async -> Bool { true }
    var keptPeople: Set<String>? { [] }
}

/// Signed in, answering the session line's token request.
private actor AnsweringSignIn: MacSignInSource {
    var currentAccount: AdminAccount? { AdminAccount(id: "a.t", tenantId: tenant, username: "admin@contoso.com") }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { secretToken }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
    var lastAuthFailure: AuthFailureDetail? { nil }
    func refuseSignIn(account: AdminAccount) async throws {}
    func forgetEveryone() async -> Bool { true }
    var keptPeople: Set<String>? { [] }
}

/// Signed in, refusing every token.
private actor RefusingAuth: AuthManaging {
    var currentAccount: AdminAccount? { AdminAccount(id: "a.t", tenantId: tenant, username: "admin@contoso.com") }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.interactionRequired }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

/// A store in memory, as `OrganizationRegistrationStore` keeps one.
nonisolated private final class MemoryStore: OrganizationRegistrationStoring, @unchecked Sendable {
    var kept: OrganizationRegistration?
    func load() -> OrganizationRegistration? { kept }
    func save(_ registration: OrganizationRegistration) -> Bool { kept = registration; return true }
    func clear() { kept = nil }
}

/// Answers every request on this Mac with 500, so nothing reaches Microsoft.
private final class Answers500: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    nonisolated static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [Answers500.self]
        return URLSession(configuration: cfg)
    }
}

private let helpdesk = EligibleAccess(
    id: "schedule-1",
    kind: .directoryRole(roleDefinitionId: "729827e3-9c14-49f7-bb1b-9608f156bbb8", directoryScopeId: "/"),
    displayName: "Helpdesk Administrator", eligibilityEndsAt: nil)

@MainActor
final class MacDiagnosticsTests: XCTestCase {

    private func demoModel(_ access: ScriptedAccess = ScriptedAccess(read: .success([]))) -> MacModel {
        MacModel(demoInventory: DemoInventoryProvider(latency: .zero, pageSize: 5), privileged: access)
    }

    private func liveModel(auth: any AuthManaging) -> (MacModel, MenuBarLiveConnection) {
        let connection = MenuBarLiveConnection(auth: auth, pageSize: 5, connection: SessionConnection(Answers500.session()))
        let account = AdminAccount(id: "a.t", tenantId: tenant, username: "admin@contoso.com")
        return (MacModel(liveConnection: connection, auth: auth, account: account), connection)
    }

    private func events(_ model: MacModel) async -> [DiagnosticEvent] {
        await model.diagnostics.recentEvents()
    }

    // MARK: - each outcome recorded

    func testEachTestModelHasARecorderOfItsOwn() {
        XCTAssertFalse(demoModel().diagnostics === DiagnosticsRecorder.shared)
        XCTAssertFalse(demoModel().diagnostics === demoModel().diagnostics)
    }

    func testAFailedSignInIsRecordedAsTheIPhoneRecordsIt() async {
        let model = demoModel()
        await model.signOut()
        model.signInStandIn = FailingSignIn(URLError(.notConnectedToInternet), kept: nil)

        await model.signIn()

        let recorded = await events(model)
        XCTAssertEqual(recorded.count, 1)
        XCTAssertEqual(recorded.first?.operation, .signIn)
        XCTAssertEqual(recorded.first?.outcome, .transportError)
        XCTAssertEqual(recorded.first?.urlErrorCode, -1009)
    }

    func testADeclineKeptBySignInIsRecordedAsConsentRequiredWithItsCode() async {
        let model = demoModel()
        await model.signOut()
        let declined = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied",
                                         correlationId: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")
        model.signInStandIn = FailingSignIn(AuthError.userCancelled, kept: declined)

        await model.signIn()

        let recorded = await events(model)
        XCTAssertEqual(recorded.map(\.outcome), [.consentRequired])
        XCTAssertEqual(recorded.first?.aadErrorCode, "AADSTS65004")
        XCTAssertEqual(recorded.first?.correlationId, "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")
    }

    func testACancelIsRecordedAsACancel() async {
        let model = demoModel()
        await model.signOut()
        model.signInStandIn = FailingSignIn(AuthError.userCancelled, kept: nil)

        await model.signIn()

        let recorded = await events(model)
        XCTAssertEqual(recorded.map(\.outcome), [.userCancelled])
    }

    func testARefusedRegistrationIsRecordedByKindOnly() async throws {
        let write = try XCTUnwrap(AppRegistration.roleActivation.scopes.first)
        let model = demoModel()
        await model.signOut()
        model.registrationStore = MemoryStore()
        model.policyNow = { MacModel.Policy { _ in nil } }
        model.tokenRequests = TokenRequestsInFlight()
        model.signInStandIn = GrantingSignIn(granted: ["Application.Read.All", write])
        model.checksSession = Answers500.session()
        let changed = await model.changeOrganizationRegistration(
            try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil, origin: .enteredInApp))
        XCTAssertEqual(changed, .changed)

        await model.signIn()

        XCTAssertEqual(model.message, RegistrationRefusal.notAllowedOnReadApp([write]).line)
        let recorded = await events(model)
        XCTAssertEqual(recorded.count, 1)
        XCTAssertEqual(recorded.first?.operation, .signIn)
        XCTAssertEqual(recorded.first?.outcome, .registrationRefused)
        XCTAssertEqual(recorded.first?.registrationRefusal, "notAllowedOnReadApp")

        let report = await model.diagnosticReport()
        XCTAssertTrue(report.contains("refused=notAllowedOnReadApp"), report)
        XCTAssertTrue(report.contains("App registrations: the organization's (saved)"), report)
        for needle in [tenant, readApp, write, "admin@contoso.com", "eyJ"] {
            XCTAssertFalse(report.contains(needle), "the report carries \(needle)")
        }
    }

    func testTheDeviceListsReadIsRecorded() async {
        let model = demoModel()
        await model.devicesTabOpened()
        await model.carryOnLoadingDevices()

        let recorded = await events(model)
        XCTAssertEqual(recorded.map(\.operation), [.deviceListFirstPage, .deviceListNextPage])
        XCTAssertEqual(recorded.map(\.outcome), [.success, .success])
        XCTAssertTrue(recorded.allSatisfy { $0.endpointTemplate == DiagnosticEndpoint.managedDevicesList })
    }

    func testAFailedDeviceReadIsRecordedByWhatItWas() async {
        let (model, _) = liveModel(auth: RefusingAuth())

        await model.devicesTabOpened()

        let recorded = await events(model)
        XCTAssertEqual(recorded.map(\.operation), [.deviceListFirstPage])
        XCTAssertEqual(recorded.first?.outcome, DeviceListDiagnostics.outcome(for: AuthError.interactionRequired))
        XCTAssertEqual(recorded.first?.outcome, .notAuthorized)
        XCTAssertEqual(recorded.first?.endpointTemplate, DiagnosticEndpoint.managedDevicesList)
        await model.signOut()
    }

    func testTheRolesReadIsRecorded() async {
        for (read, outcome) in [(Result<[EligibleAccess], PrivilegedAccessError>.success([helpdesk]), DiagnosticOutcome.success),
                                (.failure(.noEligibleAccess), .success),
                                (.failure(.notAuthorized), .notAuthorized),
                                (.failure(.consentRequired), .consentRequired),
                                (.failure(.cancelled), .userCancelled)] {
            let model = demoModel(ScriptedAccess(read: read))

            await model.loadRoles()

            let recorded = await events(model)
            XCTAssertEqual(recorded.count, 1, "\(read)")
            XCTAssertEqual(recorded.first?.operation, .graphRead, "\(read)")
            XCTAssertEqual(recorded.first?.outcome, outcome, "\(read)")
            XCTAssertEqual(recorded.first?.endpointTemplate, PrivilegedAccessGraph.roleEligibilityPath, "\(read)")
        }
    }

    func testServiceHealthsReadIsRecorded() async {
        let (model, _) = liveModel(auth: TokenAuth())

        await model.loadPulse()

        let recorded = await events(model)
        XCTAssertEqual(recorded.count, 1, "\(recorded.map(\.reportLine))")
        XCTAssertEqual(recorded.first?.operation, .graphRead)
        XCTAssertEqual(recorded.first?.outcome, .serviceUnavailable)
        XCTAssertEqual(recorded.first?.endpointTemplate, "/v1.0/admin/serviceAnnouncement")
        await model.signOut()
    }

    func testAFailedActivationIsRecordedWithoutTheRoleOrWhy() async {
        let refused = PrivilegedAccessError.serviceError(status: 400, code: "RoleAssignmentExists")
        let model = demoModel(ScriptedAccess(read: .success([helpdesk]), activation: refused))

        _ = await model.activate(helpdesk, justification: "Ticket 4471 for the payroll outage", duration: "PT1H")

        let recorded = await events(model)
        XCTAssertEqual(recorded.count, 1)
        XCTAssertEqual(recorded.first?.operation, .roleActivation)
        XCTAssertEqual(recorded.first?.outcome, .badRequest)
        XCTAssertEqual(recorded.first?.httpStatus, 400)
        XCTAssertEqual(recorded.first?.graphErrorCode, "RoleAssignmentExists")
        XCTAssertEqual(recorded.first?.endpointTemplate, PrivilegedAccessGraph.roleActivationPath)

        let report = await model.diagnosticReport()
        for needle in ["payroll", "4471", "Helpdesk", "729827e3", "schedule-1", "PT1H"] {
            XCTAssertFalse(report.contains(needle), "the report carries \(needle)")
        }
    }

    /// Z1: a plain 401 on the Mac's activation is recorded as not authorized with Graph's
    /// status, and a signed-in account with no object ID as a missing identifier, as the phone
    /// records both (`ActivationDiagnostics`).
    func testAPlain401AndNoObjectIdAreRecordedAsWhatTheyAre() async {
        let recorder = DiagnosticsRecorder()
        for (error, outcome) in [(PrivilegedAccessError.serviceError(status: 401, code: nil), DiagnosticOutcome.notAuthorized),
                                 (PrivilegedAccessError.noObjectId, DiagnosticOutcome.missingIdentifier)] {
            let wrapped = MacActivationRecording(inner: ScriptedAccess(read: .success([]), activation: error),
                                                 recorder: recorder, detail: { nil })
            _ = try? await wrapped.activate(helpdesk, justification: "x", ticketNumber: nil, duration: "PT1H", policy: nil)
            let recorded = await recorder.recentEvents()
            XCTAssertEqual(recorded.last?.outcome, outcome, "\(error)")
        }
        let recorded = await recorder.recentEvents()
        XCTAssertEqual(recorded.map(\.httpStatus), [401, nil])
    }

    func testTheActivationRecorderThrowsTheErrorOnUnchanged() async {
        let recorder = DiagnosticsRecorder()
        let wrapped = MacActivationRecording(inner: ScriptedAccess(read: .success([]), activation: URLError(.timedOut)),
                                             recorder: recorder, detail: { nil })
        do {
            _ = try await wrapped.activate(helpdesk, justification: "x", ticketNumber: nil, duration: "PT1H", policy: nil)
            XCTFail("the activation did not throw")
        } catch {
            XCTAssertEqual(error as? URLError, URLError(.timedOut))
        }
        let recorded = await recorder.recentEvents()
        XCTAssertEqual(recorded.map(\.outcome), [.transportError])
        XCTAssertEqual(recorded.first?.urlErrorCode, -1001)
    }

    func testTheSessionCheckRecordsAnEndAndNotASessionThatStands() async {
        let recorder = DiagnosticsRecorder()
        for standing in [SessionStanding.current, .ended, .disabled, .current, .unknown] {
            let check = MacDiagnostics.recordingSessionCheck({ standing }, into: recorder)
            let answered = await check()
            XCTAssertEqual(answered, standing, "the check's answer was changed")
        }
        let recorded = await recorder.recentEvents()
        XCTAssertEqual(recorded.map(\.operation), [.tokenSilent, .tokenSilent, .tokenSilent])
        XCTAssertEqual(recorded.map(\.outcome), [.notAuthorized, .notAuthorized, .unknown])
    }

    /// The session line's failed silent token request (R1-1). The sign-in manager throws a
    /// network failure as `.underlying` and keeps the URL system's code with the request.
    func testTheSessionLinesNetworkFailureCarriesTheKeptCode() {
        let kept = AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009)
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.underlying("offline"), noted: kept)
        XCTAssertEqual(event.operation, .tokenSilent)
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.urlErrorCode, -1009)
    }

    func testTheSessionLineNeverTakesAnotherStepsDetail() {
        let kept = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS50076", urlErrorCode: -1009)
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.underlying("offline"), noted: kept)
        XCTAssertEqual(event.outcome, .unknown)
        XCTAssertNil(event.urlErrorCode)
        XCTAssertNil(event.aadErrorCode)
    }

    func testTheSessionLinesInteractionRequiredCarriesTheKeptCodes() {
        let kept = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS50076",
                                     correlationId: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.interactionRequired, noted: kept)
        XCTAssertEqual(event.outcome, .notAuthorized)
        XCTAssertEqual(event.aadErrorCode, "AADSTS50076")
        XCTAssertEqual(event.msalErrorCode, -50002)
        XCTAssertEqual(event.correlationId, "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")
        XCTAssertNil(event.urlErrorCode)
    }

    func testTheSessionLinesNoAccountTakesNoEarlierRequestsDetail() {
        let kept = AuthFailureDetail(step: .tokenSilent, aadErrorCode: "AADSTS50076", urlErrorCode: -1009)
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.noAccount, noted: kept)
        XCTAssertEqual(event.outcome, .missingIdentifier)
        XCTAssertNil(event.aadErrorCode)
        XCTAssertNil(event.urlErrorCode)
    }

    /// The session line's request, as `checkSession()` makes it (C10c, R2-1). `Manager` stands
    /// in for the sign-in manager: it keeps the detail of the last request that failed, as
    /// `lastAuthFailure` does, and notes a failing request's detail in the bound note, where
    /// `MSALAuthManager.recording` notes it.
    private actor Manager {
        var lastAuthFailure: AuthFailureDetail?
        /// A request to Microsoft that fails with `detail`.
        func failingRequest(_ detail: AuthFailureDetail) throws {
            lastAuthFailure = detail
            TokenRequestNote.current?.noteFailure(detail)
            throw AuthError.underlying("offline")
        }
        /// Thrown before any request: nobody held by the registration.
        func nothingAsked() throws { throw AuthError.interactionRequired }
        /// A request that succeeded, then refused: another organization answered.
        func answeredByAnother() throws { throw AuthError.tenantMismatch }
    }

    private let earlier = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS50076",
                                            correlationId: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", urlErrorCode: -1005)

    func testTheSessionLineNeverCarriesAnEarlierRequestsCodes() async throws {
        let manager = Manager()
        // An earlier silent request failed, and the manager kept it.
        _ = await MacDiagnostics.sessionTokenFailure { try await manager.failingRequest(self.earlier) }
        let kept = await manager.lastAuthFailure
        XCTAssertEqual(kept, earlier)

        for request in [{ try await manager.nothingAsked() }, { try await manager.answeredByAnother() }] as [@Sendable () async throws -> Void] {
            let answer = await MacDiagnostics.sessionTokenFailure(request)
            let failed = try XCTUnwrap(answer)
            XCTAssertNil(failed.noted, "nothing was noted for this request")
            let event = MacDiagnostics.sessionTokenEvent(for: failed.error, noted: failed.noted)
            XCTAssertNil(event.aadErrorCode, event.reportLine)
            XCTAssertNil(event.msalErrorCode, event.reportLine)
            XCTAssertNil(event.correlationId, event.reportLine)
            XCTAssertNil(event.urlErrorCode, event.reportLine)
            // What the old line read, the manager's kept detail, would have carried them.
            XCTAssertEqual(MacDiagnostics.sessionTokenEvent(for: failed.error, noted: kept).aadErrorCode, "AADSTS50076")
        }
    }

    func testTheSessionLineCarriesItsOwnRequestsCodes() async throws {
        let manager = Manager()
        let own = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50000, correlationId: "11111111-2222-4333-8444-555555555555",
                                    urlErrorCode: -1009)
        let answer = await MacDiagnostics.sessionTokenFailure { try await manager.failingRequest(own) }
        let failed = try XCTUnwrap(answer)
        XCTAssertEqual(failed.noted, own)
        let event = MacDiagnostics.sessionTokenEvent(for: failed.error, noted: failed.noted)
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.urlErrorCode, -1009)
        XCTAssertEqual(event.msalErrorCode, -50000)
        XCTAssertEqual(event.correlationId, "11111111-2222-4333-8444-555555555555")

        let succeeded = await MacDiagnostics.sessionTokenFailure {}
        XCTAssertNil(succeeded, "a request that succeeded")
    }

    /// A request that fails beside the session line's, with a note of its own, never lends
    /// the session line its detail, though the manager keeps it as its last failure.
    func testARequestBesideTheSessionLinesLendsItNothing() async throws {
        let manager = Manager()
        let earlier = self.earlier
        async let beside = MacDiagnostics.sessionTokenFailure { try await manager.failingRequest(earlier) }
        async let own = MacDiagnostics.sessionTokenFailure {
            try await Task.sleep(for: .milliseconds(50))
            try await manager.nothingAsked()
        }
        let (besideAnswer, ownAnswer) = await (beside, own)
        XCTAssertEqual(besideAnswer?.noted, earlier)
        let failed = try XCTUnwrap(ownAnswer)
        XCTAssertNil(failed.noted)
        let kept = await manager.lastAuthFailure
        XCTAssertEqual(kept, earlier)
    }

    func testTheSessionLinesOwnURLErrorIsATransportError() {
        let event = MacDiagnostics.sessionTokenEvent(for: URLError(.notConnectedToInternet), noted: nil)
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.urlErrorCode, -1009)
    }

    func testTheSessionLineIsWhatItWas() {
        XCTAssertEqual(MacModel.sessionLine(for: AuthError.sessionEnded(.home)), SessionStanding.endedSentence(heard: .home))
        XCTAssertEqual(MacModel.sessionLine(for: AuthError.noAccount), SessionStanding.endedSentence)
        XCTAssertEqual(MacModel.sessionLine(for: AuthError.interactionRequired),
                       "Microsoft needs you to sign in again before this Mac can read anything.")
        XCTAssertEqual(MacModel.sessionLine(for: URLError(.notConnectedToInternet)),
                       "TenantKeep couldn't check your sign-in with Microsoft. Check your connection.")
    }

    // MARK: - the report

    /// A sign-in whose error text holds a password, a token and an address, then a device
    /// read: the report says the outcomes and none of that.
    private func modelWithFailures() async -> MacModel {
        let model = demoModel()
        await model.signOut()
        let leaky = AuthError.underlying("password=P@ssw0rd Bearer " + secretToken + " admin@contoso.com " + tenant)
        model.signInStandIn = FailingSignIn(leaky, kept: AuthFailureDetail(step: .signIn, msalErrorCode: -50000,
                                                                            aadErrorCode: "AADSTS50076"))
        await model.signIn()
        return model
    }

    func testTheReportIsDiagnosticsKitsUnderTheMacsName() async {
        let model = await modelWithFailures()

        let report = await model.diagnosticReport()

        XCTAssertTrue(report.hasPrefix(MacDiagnostics.reportTitle + "\n"), report)
        XCTAssertFalse(report.contains("TenantKeep On-Call"))
        XCTAssertTrue(report.contains("OS: macOS "))
        XCTAssertTrue(report.contains("Device: " + MacDiagnostics.hardwareModel()))
        XCTAssertNotEqual(MacDiagnostics.hardwareModel(), "unknown")
        XCTAssertTrue(report.contains("Tenant: not included"))
        XCTAssertTrue(report.contains("App registrations: Kainor's"))
        XCTAssertTrue(report.contains(DiagnosticReportText.safetySentence))
        XCTAssertTrue(report.contains("signIn  unknown"), report)
        XCTAssertTrue(report.contains("aad=AADSTS50076"))
        XCTAssertTrue(report.contains("Last sign-in or token failure"))
    }

    func testTheReportNeverCarriesASecretOrAnIdentifier() async {
        let model = await modelWithFailures()
        let report = await model.diagnosticReport()

        let mustNotAppear = ["P@ssw0rd", "password=", "Bearer", "eyJ", secretToken, "@contoso.com", "admin@", tenant, readApp]
        for needle in mustNotAppear {
            XCTAssertFalse(report.contains(needle), "the Mac's report carries \"\(needle)\"")
        }
        XCTAssertTrue(report.lowercased().contains("no passwords"))
    }

    func testCopyPutsTheReportOnThePasteboard() async {
        let model = await modelWithFailures()
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("TenantKeepMacTests." + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }

        let line = await model.copyDiagnosticReport(to: pasteboard)

        XCTAssertEqual(line, MacDiagnostics.copiedLine)
        let copied = pasteboard.string(forType: .string) ?? ""
        XCTAssertTrue(copied.hasPrefix(MacDiagnostics.reportTitle))
        XCTAssertTrue(copied.contains("signIn  unknown"))
        XCTAssertFalse(copied.contains("P@ssw0rd"))
    }

    func testEmailOpensAMailtoLinkToSupportWithTheTrimmedReport() async throws {
        let model = await modelWithFailures()
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("TenantKeepMacTests." + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }
        var opened: [URL] = []

        let line = await model.emailDiagnosticReport(open: { opened.append($0); return true }, pasteboard: pasteboard)

        XCTAssertNil(line)
        XCTAssertNil(pasteboard.string(forType: .string), "nothing is copied when the mail app opened")
        let url = try XCTUnwrap(opened.first)
        XCTAssertEqual(url.scheme, "mailto")
        let text = try XCTUnwrap(url.absoluteString.removingPercentEncoding)
        XCTAssertTrue(text.hasPrefix("mailto:" + DiagnosticReportText.supportAddress + "?subject=TenantKeep Menu Bar diagnostic report ("), text)
        XCTAssertTrue(text.contains("body=" + DiagnosticReportText.emailQuestion), text)
        XCTAssertTrue(text.contains("signIn  unknown"))
        XCTAssertFalse(text.contains("P@ssw0rd"))
        XCTAssertFalse(text.contains(tenant))
    }

    /// More events than the emailed body holds (R1-2): the trimmed line names the Mac's own
    /// menu item, not the iPhone's Share full report, and DiagnosticsKit is given the name
    /// rather than its words being swapped afterwards (C10c, R2-2). The events differ, so none
    /// fold.
    func testATrimmedEmailNamesTheMacsOwnMenuItem() async throws {
        let model = demoModel()
        for code in 0..<(MacDiagnostics.emailedEventLimit + 5) {
            await model.diagnostics.record(DiagnosticEvent(operation: .tokenSilent, outcome: .transportError,
                                                           urlErrorCode: -1000 - code))
        }
        var opened: [URL] = []
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("TenantKeepMacTests." + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }

        _ = await model.emailDiagnosticReport(open: { opened.append($0); return true }, pasteboard: pasteboard)

        let text = try XCTUnwrap(opened.first?.absoluteString.removingPercentEncoding)
        XCTAssertTrue(text.contains("Trimmed for email"), text)
        XCTAssertTrue(text.contains("Use Copy Diagnostic Report for the complete list."), text)
        XCTAssertFalse(text.contains("Share full report"), text)
        XCTAssertEqual(MacDiagnostics.fullReportAction, "Copy Diagnostic Report")
        // The iPhone's body is DiagnosticsKit's and still names its own button.
        let full = await model.diagnosticReport()
        XCTAssertTrue(DiagnosticReportText.emailBody(fromFullReport: full, eventLimit: MacDiagnostics.emailedEventLimit)
            .contains("Use Share full report for the complete list."))
        // The Mac's body is DiagnosticsKit's, given the Mac's name, with nothing done after.
        XCTAssertEqual(MacDiagnostics.emailBody(report: full),
                       DiagnosticReportText.emailBody(fromFullReport: full, eventLimit: MacDiagnostics.emailedEventLimit,
                                                      fullReportAction: "Copy Diagnostic Report"))
    }

    // MARK: - repeats folded (C10c)

    /// A Mac left offline records the same failure at every status read. Its report and its
    /// email list a run of them as one entry with the count and the first and last time.
    func testTheMacsReportFoldsRepeatsInARow() async throws {
        let model = demoModel()
        for _ in 0..<60 {
            await model.diagnostics.record(DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, urlErrorCode: -1009))
        }
        await model.diagnostics.record(DiagnosticEvent(operation: .signIn, outcome: .userCancelled))

        let report = await model.diagnosticReport()
        let failures = report.split(separator: "\n").filter { $0.hasPrefix("[F") }
        XCTAssertEqual(failures.count, 2, report)
        XCTAssertTrue(failures[0].hasSuffix("  signIn  userCancelled"), String(failures[0]))
        XCTAssertTrue(failures[1].contains(", 60 times  tokenSilent  transportError  urlError=-1009"), String(failures[1]))
        XCTAssertTrue(report.contains("[G1] 60x  tokenSilent  transportError  urlError=-1009"), report)

        var opened: [URL] = []
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("TenantKeepMacTests." + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }
        _ = await model.emailDiagnosticReport(open: { opened.append($0); return true }, pasteboard: pasteboard)
        let text = try XCTUnwrap(opened.first?.absoluteString.removingPercentEncoding)
        XCTAssertFalse(text.contains("Trimmed for email"), "61 events are two entries, under the limit")
        XCTAssertTrue(text.contains(", 60 times  tokenSilent"), text)
    }

    /// A Mac left awake and offline (C10d, C10c-b's review R3-1): each status read records one
    /// line, the session line's failed token request, and not service health's failure
    /// beside it, so 100 reads are one folded line and the earlier sign-in failure stays.
    /// Runs `refreshStatus()` itself, the timer's and the menu's read, with a stand-in for the
    /// sign-in manager that fails as it does offline, noting the URL system's code.
    func testAnAwakeOfflineMacsStatusReadsFoldIntoOneLine() async throws {
        let offline = OfflineSignIn()
        let (model, _) = liveModel(auth: offline)
        model.signInStandIn = offline
        await model.diagnostics.record(DiagnosticEvent(operation: .signIn, outcome: .notAuthorized, aadErrorCode: "AADSTS50076"))

        for _ in 0..<100 { await model.refreshStatus() }

        XCTAssertEqual(model.mode, .live, "an offline read does not end the session")
        XCTAssertNotNil(model.sessionProblem)
        XCTAssertNotNil(model.pulseError, "service health's failure is still shown")
        let report = await model.diagnosticReport()
        let failures = report.split(separator: "\n").filter { $0.hasPrefix("[F") }
        XCTAssertEqual(failures.count, 2, report)
        XCTAssertTrue(failures[0].contains(", 100 times  tokenSilent  transportError  urlError=-1009"), String(failures[0]))
        XCTAssertTrue(failures[1].hasSuffix("  signIn  notAuthorized  aad=AADSTS50076"), String(failures[1]))
        XCTAssertTrue(report.contains("== Recent events: 101 failures in 2 lines of max 150"), report)
        let recorded = await events(model)
        XCTAssertEqual(recorded.count, 101)
        XCTAssertFalse(recorded.contains { $0.endpointTemplate == "/v1.0/admin/serviceAnnouncement" },
                       "service health's failure was recorded beside the session line's")
        await model.signOut()
    }

    /// Service health's failure is recorded when the session line's request succeeded: the
    /// status read's one line is then service health's.
    func testAStatusReadWhoseTokenAnswersRecordsServiceHealthsFailure() async {
        let (model, _) = liveModel(auth: TokenAuth())
        model.signInStandIn = AnsweringSignIn()

        await model.refreshStatus()

        let recorded = await events(model)
        XCTAssertEqual(recorded.map(\.endpointTemplate), ["/v1.0/admin/serviceAnnouncement"])
        XCTAssertEqual(recorded.map(\.outcome), [.serviceUnavailable])
        await model.signOut()
    }

    /// A6d item 5 (C10d R1-1): service health's failure is left out beside the session
    /// line's only when it is itself a token or transport failure. Here the session line's
    /// token request fails offline while service health's read reaches Graph and gets a 500:
    /// both are recorded.
    func testServiceHealthsOwnFailureIsRecordedBesideTheSessionLines() async {
        let (model, _) = liveModel(auth: TokenAuth())
        model.signInStandIn = OfflineSignIn()

        await model.refreshStatus()

        let recorded = await events(model)
        XCTAssertEqual(recorded.count, 2, "\(recorded)")
        XCTAssertTrue(recorded.contains { $0.operation == .tokenSilent && $0.outcome == .transportError })
        XCTAssertEqual(recorded.filter { $0.endpointTemplate == "/v1.0/admin/serviceAnnouncement" }.map(\.outcome), [.serviceUnavailable])
        XCTAssertTrue(MacDiagnostics.sharesTheSessionLinesCause(.transportError))
        XCTAssertTrue(MacDiagnostics.sharesTheSessionLinesCause(.consentRequired))
        XCTAssertFalse(MacDiagnostics.sharesTheSessionLinesCause(.serviceUnavailable))
        XCTAssertFalse(MacDiagnostics.sharesTheSessionLinesCause(.notAuthorized))
        await model.signOut()
    }

    /// A6d item 6 (C10d R1-2): Refresh, offline, records the session line's failure and not
    /// service health's beside it, as the status read does.
    func testAnOfflineRefreshRecordsOneLineForTheSessionAndServiceHealth() async {
        let offline = OfflineSignIn()
        let (model, _) = liveModel(auth: offline)
        model.signInStandIn = offline

        for _ in 0..<20 { await model.refreshAll() }

        XCTAssertNotNil(model.pulseError, "service health's failure is still shown")
        let recorded = await events(model)
        XCTAssertEqual(recorded.filter { $0.operation == .tokenSilent }.count, 20)
        XCTAssertFalse(recorded.contains { $0.endpointTemplate == "/v1.0/admin/serviceAnnouncement" },
                       "service health's failure was recorded beside the session line's")
        await model.signOut()
    }

    // MARK: - demo marked (C10c, R1-5)

    func testDemoReadsAndActivationsAreMarkedAsDemo() async {
        let refused = PrivilegedAccessError.serviceError(status: 400, code: "RoleAssignmentExists")
        let model = demoModel(ScriptedAccess(read: .success([helpdesk]), activation: refused))

        await model.devicesTabOpened()
        await model.loadRoles()
        _ = await model.activate(helpdesk, justification: "x", duration: "PT1H")

        let recorded = await events(model)
        XCTAssertEqual(recorded.map(\.operation), [.deviceListFirstPage, .graphRead, .roleActivation])
        XCTAssertEqual(recorded.map(\.demo), [true, true, true])
        let report = await model.diagnosticReport()
        XCTAssertEqual(report.split(separator: "\n").filter { $0.hasPrefix("[F") || $0.hasPrefix("[S") }
            .filter { !$0.hasSuffix("  demo=yes") && !$0.contains("  demo=yes  ") }, [], report)
        XCTAssertTrue(report.contains("[G1] 1x  roleActivation  badRequest  http=400  endpoint="), report)
        XCTAssertTrue(report.contains("graph-error=RoleAssignmentExists  demo=yes  newest="), report)
    }

    /// Service health read from demo data, through `loadPulse()` (C10c review R1-4).
    func testADemoServiceHealthReadIsMarkedAsDemo() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero, pageSize: 5),
                             privileged: ScriptedAccess(read: .success([])),
                             pulse: DemoTenantPulseProvider(latency: .zero))

        await model.loadPulse()

        let recorded = await events(model)
        XCTAssertEqual(recorded.map(\.endpointTemplate), ["/v1.0/admin/serviceAnnouncement"])
        XCTAssertEqual(recorded.map(\.outcome), [.success])
        XCTAssertEqual(recorded.map(\.demo), [true])
        let report = await model.diagnosticReport()
        XCTAssertTrue(report.contains("graphRead  success  endpoint=/v1.0/admin/serviceAnnouncement"), report)
        XCTAssertTrue(report.split(separator: "\n").contains { $0.hasPrefix("[S1] ") && $0.hasSuffix("  demo=yes") }, report)
    }

    func testALiveSessionsReadsAreNotMarked() async {
        let (model, _) = liveModel(auth: TokenAuth())

        await model.loadPulse()
        await model.devicesTabOpened()

        let recorded = await events(model)
        XCTAssertFalse(recorded.isEmpty)
        XCTAssertTrue(recorded.allSatisfy { $0.demo == nil }, "\(recorded.map(\.reportLine))")
        await model.signOut()
    }

    func testTheDemoActivationRecorderMarksItsLineAndALiveOneDoesNot() async {
        for demo in [true, false] {
            let recorder = DiagnosticsRecorder()
            let wrapped = MacActivationRecording(inner: ScriptedAccess(read: .success([]), activation: URLError(.timedOut)),
                                                 recorder: recorder, detail: { nil }, demo: demo)
            _ = try? await wrapped.activate(helpdesk, justification: "x", ticketNumber: nil, duration: "PT1H", policy: nil)
            let recorded = await recorder.recentEvents()
            XCTAssertEqual(recorded.map(\.demo), [demo ? true : nil])
        }
    }

    func testEmailWithNoMailAppCopiesTheReportAndSaysSo() async {
        let model = await modelWithFailures()
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("TenantKeepMacTests." + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }

        let line = await model.emailDiagnosticReport(open: { _ in false }, pasteboard: pasteboard)

        XCTAssertEqual(line, MacDiagnostics.noMailLine)
        XCTAssertTrue(line?.contains(DiagnosticReportText.supportAddress) ?? false)
        XCTAssertTrue((pasteboard.string(forType: .string) ?? "").hasPrefix(MacDiagnostics.reportTitle))
    }

    func testTheOSVersionLine() {
        XCTAssertEqual(MacDiagnostics.osVersion(OperatingSystemVersion(majorVersion: 27, minorVersion: 1, patchVersion: 2)),
                       "macOS 27.1.2")
    }
}
