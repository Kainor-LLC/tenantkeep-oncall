import XCTest
import AppKit
import AuthKit
import DiagnosticsKit
import InventoryKit
import PrivilegedAccessKit
@testable import TenantKeep_Menu_Bar

// C10b, the Mac menu bar app's diagnostics. These run `MacModel` itself, as M1's tests do: a
// sign-in that fails, the organization's registrations refused, the device list, the Roles
// read, service health and an activation, each recorded through DiagnosticsKit's mappers
// (C10a) into the model's own recorder, then the report Copy Diagnostic Report copies and
// Email to Support sends, checked for what it says and for what it must never carry, as the
// iPhone's report is checked (DiagnosticsKitTests' `test_reportContainsNoFreeText`).
//
// What no test here reaches: `MSALAuthManager` (`checkSession()` asks it alone, so its call
// is not run here; the line it records is built by `MacDiagnostics.sessionTokenEvent`, run
// by value below; the session check's own recording is run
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
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.underlying("offline"), kept: kept)
        XCTAssertEqual(event.operation, .tokenSilent)
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.urlErrorCode, -1009)
    }

    func testTheSessionLineNeverTakesAnotherStepsDetail() {
        let kept = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS50076", urlErrorCode: -1009)
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.underlying("offline"), kept: kept)
        XCTAssertEqual(event.outcome, .unknown)
        XCTAssertNil(event.urlErrorCode)
        XCTAssertNil(event.aadErrorCode)
    }

    func testTheSessionLinesInteractionRequiredCarriesTheKeptCodes() {
        let kept = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS50076",
                                     correlationId: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.interactionRequired, kept: kept)
        XCTAssertEqual(event.outcome, .notAuthorized)
        XCTAssertEqual(event.aadErrorCode, "AADSTS50076")
        XCTAssertEqual(event.msalErrorCode, -50002)
        XCTAssertEqual(event.correlationId, "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")
        XCTAssertNil(event.urlErrorCode)
    }

    func testTheSessionLinesNoAccountTakesNoEarlierRequestsDetail() {
        let kept = AuthFailureDetail(step: .tokenSilent, aadErrorCode: "AADSTS50076", urlErrorCode: -1009)
        let event = MacDiagnostics.sessionTokenEvent(for: AuthError.noAccount, kept: kept)
        XCTAssertEqual(event.outcome, .missingIdentifier)
        XCTAssertNil(event.aadErrorCode)
        XCTAssertNil(event.urlErrorCode)
    }

    func testTheSessionLinesOwnURLErrorIsATransportError() {
        let event = MacDiagnostics.sessionTokenEvent(for: URLError(.notConnectedToInternet), kept: nil)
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
    /// menu item, not the iPhone's Share full report.
    func testATrimmedEmailNamesTheMacsOwnMenuItem() async throws {
        let model = demoModel()
        for _ in 0..<(MacDiagnostics.emailedEventLimit + 5) {
            await model.diagnostics.record(DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, urlErrorCode: -1009))
        }
        var opened: [URL] = []
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("TenantKeepMacTests." + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }

        _ = await model.emailDiagnosticReport(open: { opened.append($0); return true }, pasteboard: pasteboard)

        let text = try XCTUnwrap(opened.first?.absoluteString.removingPercentEncoding)
        XCTAssertTrue(text.contains("Trimmed for email"), text)
        XCTAssertTrue(text.contains("Use Copy Diagnostic Report for the complete list."), text)
        XCTAssertFalse(text.contains("Share full report"), text)
        // The iPhone's body is DiagnosticsKit's and still names its own button.
        let full = await model.diagnosticReport()
        XCTAssertTrue(DiagnosticReportText.emailBody(fromFullReport: full, eventLimit: MacDiagnostics.emailedEventLimit)
            .contains(MacDiagnostics.phoneFullReportSentence))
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
