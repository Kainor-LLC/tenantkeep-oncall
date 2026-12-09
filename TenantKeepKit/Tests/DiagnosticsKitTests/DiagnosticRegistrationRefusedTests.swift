import XCTest
import AuthKit
@testable import DiagnosticsKit

/// A5b: a sign-in through the organization's own app registrations that the checks refused is
/// recorded as its own outcome, with which check refused by kind on the line and in the
/// failure summary, and nothing else: no client ID, tenant ID, domain or permission. The app
/// records it from `AppRootModel.signIn` (the app's RegistrationChecksWiredTests).
final class DiagnosticRegistrationRefusedTests: XCTestCase {

    private func report(_ recorder: DiagnosticsRecorder) async -> String {
        await recorder.buildReport(
            environment: DiagnosticEnvironment(appVersion: "2.2", buildNumber: "1", osVersion: "27.1", deviceModel: "iPhone",
                                               tenantId: nil),
            includeTenantId: false)
    }

    func test_aRefusalIsReportedByKindOnTheLineAndInTheSummary() async {
        let recorder = DiagnosticsRecorder()
        await recorder.record(DiagnosticEvent(operation: .signIn, outcome: .registrationRefused,
                                              registrationRefusal: .ownerUnreadable(.write, .unreachable)))
        let events = await recorder.recentEvents()
        XCTAssertEqual(events.first?.registrationRefusal, "ownerUnreadable.write.unreachable")
        XCTAssertTrue(events.first?.reportLine.contains("signIn  registrationRefused  refused=ownerUnreadable.write.unreachable") ?? false,
                      events.first?.reportLine ?? "")
        let text = await report(recorder)
        XCTAssertTrue(text.contains("Failure summary: 1 failure of 1 kind"), text)
        XCTAssertTrue(text.contains("registrationRefused  refused=ownerUnreadable.write.unreachable"), text)
    }

    /// Two refusals of different kinds are two kinds of failure, not one.
    func test_twoKindsAreTwoKinds() async {
        let recorder = DiagnosticsRecorder()
        await recorder.record(DiagnosticEvent(operation: .signIn, outcome: .registrationRefused, registrationRefusal: .notOwned(.read)))
        await recorder.record(DiagnosticEvent(operation: .signIn, outcome: .registrationRefused, registrationRefusal: .tenantMismatch))
        let text = await report(recorder)
        XCTAssertTrue(text.contains("2 failures of 2 kinds"), text)
    }

    /// The permissions named on screen never reach the report: only the kind does.
    func test_thePermissionsTheScreenNamesAreNotRecorded() async {
        let recorder = DiagnosticsRecorder()
        await recorder.record(DiagnosticEvent(operation: .signIn, outcome: .registrationRefused,
                                              registrationRefusal: .notAllowedOnReadApp(["Directory.ReadWrite.All", "Mail.Read"])))
        let text = await report(recorder)
        XCTAssertTrue(text.contains("refused=notAllowedOnReadApp"), text)
        XCTAssertFalse(text.contains("ReadWrite") || text.contains("Mail.Read"), text)
    }

    /// Every kind fits the field's shape, so none is dropped on the way in.
    func test_everyKindFitsTheShape() {
        var all: [RegistrationRefusal] = [.kainorsOwnRegistration, .clashesWithTenantPin, .notAllowedOnReadApp(["x"]), .tenantMismatch]
        for failure in RegistrationCheckReadFailure.allCases {
            all += [.tenantUnconfirmed(failure), .readTokenUnavailable(failure)]
            for app in OrganizationApp.allCases { all.append(.ownerUnreadable(app, failure)) }
        }
        for app in OrganizationApp.allCases { all.append(.notOwned(app)) }
        for refusal in all {
            let event = DiagnosticEvent(operation: .signIn, outcome: .registrationRefused, registrationRefusal: refusal)
            XCTAssertEqual(event.registrationRefusal, refusal.diagnosticsKind)
        }
        XCTAssertNil(DiagnosticEvent.sanitizedShape("notOwned.11111111-2222", DiagnosticEvent.registrationRefusalShape))
        XCTAssertNil(DiagnosticEvent.sanitizedShape("a.b.c.d", DiagnosticEvent.registrationRefusalShape))
    }

    func test_anEventEncodedWithoutTheFieldStillDecodes() throws {
        let event = DiagnosticEvent(operation: .signIn, outcome: .registrationRefused, registrationRefusal: .notOwned(.write))
        let data = try JSONEncoder().encode(event)
        let decoded = try JSONDecoder().decode(DiagnosticEvent.self, from: data)
        XCTAssertEqual(decoded.registrationRefusal, "notOwned.write")
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["registrationRefusal"] = nil
        let older = try JSONDecoder().decode(DiagnosticEvent.self, from: JSONSerialization.data(withJSONObject: object))
        XCTAssertNil(older.registrationRefusal)
        XCTAssertEqual(DiagnosticOutcome.registrationRefused.rawValue, "registrationRefused")
    }
}
