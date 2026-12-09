import XCTest
import AuthKit
@testable import DiagnosticsKit

// A3, item 7: the report says whose app registrations are in use, "Kainor's", "the
// organization's (managed)" or "the organization's (saved)", why managed keys are refused,
// by kind, and never a tenant or client ID.

final class DiagnosticRegistrationLineTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

    private func source(_ origin: OrganizationRegistration.Origin) throws -> RegistrationSource {
        RegistrationSource(organization: try OrganizationRegistration(tenant: tenant, readClientId: readApp,
                                                                     writeClientId: writeApp, origin: origin))
    }

    private func report(_ registrations: DiagnosticRegistrations?) async -> String {
        let recorder = DiagnosticsRecorder()
        let environment = DiagnosticEnvironment(appVersion: "2.2", buildNumber: "1", osVersion: "iOS 27.1",
                                                deviceModel: "iPhone18,1", tenantId: tenant, registrations: registrations)
        return await recorder.buildReport(environment: environment, includeTenantId: false)
    }

    func testKainorsWithNothingElse() async {
        let registrations = DiagnosticRegistrations(inUse: .kainor, managed: .absent, wanted: .kainor)
        XCTAssertEqual(registrations.reportLines, ["App registrations: Kainor's"])
        let text = await report(registrations)
        XCTAssertTrue(text.contains("\nApp registrations: Kainor's\n"))
    }

    func testTheOrganizationsManagedAndSaved() async throws {
        let managed = try source(.managedConfiguration)
        let saved = try source(.enteredInApp)
        let fromManaged = DiagnosticRegistrations(inUse: managed, managed: .configured(managed.organization!), wanted: managed)
        let fromSaved = DiagnosticRegistrations(inUse: saved, managed: .absent, wanted: saved)
        XCTAssertEqual(fromManaged.reportLines, ["App registrations: the organization's (managed)"])
        XCTAssertEqual(fromSaved.reportLines, ["App registrations: the organization's (saved)"])

        for registrations in [fromManaged, fromSaved] {
            let text = await report(registrations)
            XCTAssertFalse(text.contains(readApp), "no client ID in the report")
            XCTAssertFalse(text.contains(writeApp), "no client ID in the report")
            XCTAssertFalse(text.contains(tenant), "no tenant ID in the report when it is not included")
        }
    }

    func testAClashIsReportedByKindWithKainorsInUse() async {
        let clash = ManagedSignIn.reading(tenantId: otherTenant, readClientId: readApp, writeClientId: nil, tenantPin: tenant)
        let registrations = DiagnosticRegistrations(inUse: .kainor, managed: clash, wanted: .kainor)
        XCTAssertEqual(registrations.reportLines, ["App registrations: Kainor's",
                                                   "App registrations from managed configuration refused: clash with tenant pin"])
        let text = await report(registrations)
        XCTAssertFalse(text.contains(otherTenant))
        XCTAssertFalse(text.contains(readApp))
    }

    func testEveryRefusalHasItsOwnWords() {
        let refusals: [ManagedSignIn.Refusal] = [
            .invalid(.tenantMissing), .invalid(.tenantNotRecognized), .invalid(.readClientIdMissing),
            .invalid(.readClientIdNotGUID), .invalid(.writeClientIdNotGUID), .invalid(.writeClientIdSameAsRead),
            .clashesWithTenantPin, .settingsDisagree,
        ]
        let lines = refusals.map { DiagnosticRegistrations(inUse: .kainor, managed: .refused($0), wanted: .kainor).reportLines.last! }
        XCTAssertEqual(Set(lines).count, refusals.count)
        for line in lines {
            XCTAssertTrue(line.hasPrefix("App registrations from managed configuration refused: "))
            XCTAssertFalse(line.contains("\u{2014}"))
        }
    }

    func testAChangeWaitingForSignOutIsSaid() throws {
        let managed = try source(.managedConfiguration)
        let registrations = DiagnosticRegistrations(inUse: .kainor, managed: .configured(managed.organization!), wanted: managed)
        XCTAssertEqual(registrations.reportLines, ["App registrations: Kainor's", "App registrations: a change waits for sign-out"])
    }

    func testNoRegistrationsLeavesTheLineOut() async {
        let text = await report(nil)
        XCTAssertFalse(text.contains("App registrations"))
    }
}
