import XCTest
@testable import AuthKit

/// A6: what Microsoft's Intune App SDK is told before an enrolment. It follows the
/// registration the app's token for the SDK comes from (`RegistrationSource.resolve(.appProtection)`),
/// so the SDK and the token never name different apps: Info.plist's TenantKeep App
/// Protection with no override for Kainor's, the client and its tenant's authority for any
/// other. The SDK's own setters live in the app (`AppProtection.swift`), which no test runs.
final class AppProtectionEnrolmentTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let readApp = "11111111-2222-4333-8444-555555555555"

    private func organization() throws -> RegistrationSource {
        RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readApp, writeClientId: nil, origin: .managedConfiguration))
    }

    func testKainorsRegistrationsTellTheSDKNothing() {
        XCTAssertEqual(AppProtectionEnrolment.for(.kainor), .infoPlist)
        XCTAssertNil(AppProtectionEnrolment.for(.kainor).clientIdOverride)
        XCTAssertNil(AppProtectionEnrolment.for(.kainor).authorityOverride)
    }

    /// Today `RegistrationSource` keeps TenantKeep App Protection under an organization's own
    /// registrations, so the SDK is told nothing there either, and the token and the SDK agree.
    func testAnOrganizationsOwnRegistrationsFollowWhereTheTokenComesFrom() throws {
        let source = try organization()
        let resolved = try XCTUnwrap(source.resolve(.appProtection))
        XCTAssertEqual(AppProtectionEnrolment.for(source), AppProtectionEnrolment.deciding(resolved))
        XCTAssertEqual(AppProtectionEnrolment.for(source), .infoPlist)
    }

    /// Once the token comes from an organization's app, the SDK is told that app and the
    /// organization's own authority, never `common`.
    func testAnOrganizationsAppIsToldWithItsTenantsAuthority() {
        let enrolment = AppProtectionEnrolment.deciding(ResolvedRegistration(clientId: readApp, tenant: tenant))
        XCTAssertEqual(enrolment.clientIdOverride, readApp)
        XCTAssertEqual(enrolment.authorityOverride, "https://login.microsoftonline.com/" + tenant)
    }

    /// TenantKeep App Protection at a tenant's authority is not Info.plist's, which signs in
    /// at Kainor's; another of Kainor's apps at `common` is not either.
    func testOnlyTheAppProtectionClientAtKainorsAuthorityIsInfoPlists() {
        let atTenant = AppProtectionEnrolment.deciding(
            ResolvedRegistration(clientId: AppRegistration.appProtection.clientId, tenant: tenant))
        XCTAssertEqual(atTenant.clientIdOverride, AppRegistration.appProtection.clientId)
        XCTAssertEqual(atTenant.authorityOverride, "https://login.microsoftonline.com/" + tenant)

        let readAtCommon = AppProtectionEnrolment.deciding(
            ResolvedRegistration(clientId: AppRegistration.read.clientId, tenant: nil))
        XCTAssertEqual(readAtCommon.clientIdOverride, AppRegistration.read.clientId)
        XCTAssertEqual(readAtCommon.authorityOverride, RegistrationSource.kainorAuthority.absoluteString)

        let upper = AppProtectionEnrolment.deciding(
            ResolvedRegistration(clientId: AppRegistration.appProtection.clientId.uppercased(), tenant: nil))
        XCTAssertEqual(upper, .infoPlist)
    }

    /// The SDK treats an empty override as none.
    func testAnEmptyOverrideIsNone() {
        XCTAssertEqual(AppProtectionEnrolment(clientIdOverride: "", authorityOverride: "  "), .infoPlist)
        XCTAssertTrue(AppProtectionEnrolment.infoPlist.isHeld(AppProtectionEnrolment(clientIdOverride: "", authorityOverride: nil)))
    }

    func testWhatTheSDKHoldsIsComparedWithoutCase() {
        let wanted = AppProtectionEnrolment(clientIdOverride: readApp, authorityOverride: "https://login.microsoftonline.com/" + tenant)
        let held = AppProtectionEnrolment(clientIdOverride: readApp.uppercased(),
                                          authorityOverride: "HTTPS://login.microsoftonline.com/" + tenant.uppercased())
        XCTAssertTrue(wanted.isHeld(held))
        XCTAssertFalse(wanted.isHeld(.infoPlist))
        XCTAssertFalse(AppProtectionEnrolment.infoPlist.isHeld(wanted))
        XCTAssertFalse(wanted.isHeld(AppProtectionEnrolment(clientIdOverride: readApp, authorityOverride: nil)))
    }

    /// An account enrolled through one app is unenrolled before it is enrolled through
    /// another; one not held, or held through the same app, is not.
    func testAnEnrolmentThroughAnotherAppStartsOver() {
        let organizations = AppProtectionEnrolment(clientIdOverride: readApp, authorityOverride: "https://login.microsoftonline.com/" + tenant)
        XCTAssertTrue(organizations.startsOver(accountHeld: true, held: .infoPlist))
        XCTAssertTrue(AppProtectionEnrolment.infoPlist.startsOver(accountHeld: true, held: organizations))
        XCTAssertFalse(organizations.startsOver(accountHeld: false, held: .infoPlist))
        XCTAssertFalse(organizations.startsOver(accountHeld: true, held: organizations))
        XCTAssertFalse(AppProtectionEnrolment.infoPlist.startsOver(accountHeld: true, held: .infoPlist))
    }
}
