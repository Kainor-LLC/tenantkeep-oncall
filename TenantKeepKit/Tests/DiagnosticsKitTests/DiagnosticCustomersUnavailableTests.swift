import XCTest
@testable import DiagnosticsKit

/// A4, from A3b R1-4: a switch to a customer refused because the organization's own app
/// registrations are in use is recorded as its own outcome, a failure kept in the failure
/// ring and named in the summary, with no tenant on the line. The app records it from
/// `AppRootModel.switchTenant` (the app's TenantSwitcherCustomerSectionTests).
final class DiagnosticCustomersUnavailableTests: XCTestCase {

    func test_aRefusedCustomerSwitchIsReportedAsItselfWithNoTenant() async {
        let recorder = DiagnosticsRecorder()
        await recorder.record(.tenantSwitch, .customersUnavailable)
        let events = await recorder.recentEvents()
        XCTAssertEqual(events.count, 1)
        XCTAssertEqual(events.first?.outcome, .customersUnavailable)
        XCTAssertTrue(events.first?.reportLine.contains("tenantSwitch  customersUnavailable") ?? false,
                      events.first?.reportLine ?? "")

        let report = await recorder.buildReport(
            environment: DiagnosticEnvironment(appVersion: "2.2", buildNumber: "1", osVersion: "27.1", deviceModel: "iPhone",
                                               tenantId: nil),
            includeTenantId: false)
        XCTAssertTrue(report.contains("Failure summary: 1 failure of 1 kind"), report)
        XCTAssertTrue(report.contains("customersUnavailable"), report)
    }

    func test_theOutcomeKeepsItsNameWhenEncoded() throws {
        XCTAssertEqual(DiagnosticOutcome.customersUnavailable.rawValue, "customersUnavailable")
        let data = try JSONEncoder().encode(DiagnosticOutcome.customersUnavailable)
        XCTAssertEqual(try JSONDecoder().decode(DiagnosticOutcome.self, from: data), .customersUnavailable)
    }
}
