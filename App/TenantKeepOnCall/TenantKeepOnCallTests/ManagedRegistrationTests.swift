import XCTest
import AuthKit
import DiagnosticsKit
import ManagedConfigKit
@testable import TenantKeepOnCall

// A3 (CUSTOM-APP-PLAN.md, The Design 2 and 3): the app's reading of the `signIn.` keys. The
// configuration read from Intune (ManagedConfigKit) says whether the keys are set and whether
// two policies disagree; AuthKit checks the values again as it checks a configuration entered
// in the app (`ManagedConfigStore.managedSignIn(from:)`). These tests hold the two to the same
// answer, by value, and check what the diagnostics report says about it.

@MainActor
final class ManagedRegistrationTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

    private func signIn(_ dictionary: [String: Any]) -> ManagedSignIn {
        ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(dictionary))
    }

    func testNoKeysIsAbsent() {
        XCTAssertEqual(signIn([:]), .absent)
        XCTAssertEqual(signIn(["tenant.pin": tenant, "appLock.required": true]), .absent)
    }

    func testGoodKeysAreTheOrganizationsManagedRegistrations() throws {
        let managed = signIn(["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.writeClientId": writeApp])
        XCTAssertEqual(managed, .configured(try OrganizationRegistration(tenant: tenant, readClientId: readApp,
                                                                         writeClientId: writeApp, origin: .managedConfiguration)))
        XCTAssertTrue(managed.locks)
    }

    /// Every refusal the configuration reports is the refusal the sign-in side acts on: the
    /// words in Settings and the report never say one thing while the app does another.
    func testTheConfigurationAndTheSignInSideAgreeOnEveryRefusal() {
        let cases: [([String: Any], SignInSettings.Refusal, ManagedSignIn.Refusal)] = [
            (["signIn.readClientId": readApp], .tenantIdMissing, .invalid(.tenantMissing)),
            (["signIn.tenantId": "common", "signIn.readClientId": readApp], .tenantIdNotRecognized, .invalid(.tenantNotRecognized)),
            (["signIn.tenantId": 5, "signIn.readClientId": readApp], .tenantIdNotRecognized, .invalid(.tenantNotRecognized)),
            (["signIn.tenantId": tenant], .readClientIdMissing, .invalid(.readClientIdMissing)),
            (["signIn.tenantId": tenant, "signIn.readClientId": ""], .readClientIdMissing, .invalid(.readClientIdMissing)),
            (["signIn.tenantId": tenant, "signIn.readClientId": "abc"], .readClientIdNotGUID, .invalid(.readClientIdNotGUID)),
            (["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.writeClientId": "abc"],
             .writeClientIdNotGUID, .invalid(.writeClientIdNotGUID)),
            (["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.writeClientId": readApp],
             .writeClientIdSameAsRead, .invalid(.writeClientIdSameAsRead)),
            (["signIn.tenantId": otherTenant, "signIn.readClientId": readApp, "tenant.pin": tenant],
             .clashesWithTenantPin, .clashesWithTenantPin),
            (["signIn.tenantId": "contoso.com", "signIn.readClientId": readApp, "tenant.pin": tenant],
             .clashesWithTenantPin, .clashesWithTenantPin),
        ]
        for (dictionary, configured, acted) in cases {
            let config = ManagedConfiguration.parse(dictionary)
            XCTAssertEqual(config.signIn.refusal, configured, "\(dictionary)")
            XCTAssertEqual(ManagedConfigStore.managedSignIn(from: config), .refused(acted), "\(dictionary)")
        }
    }

    /// Keys from Intune's app channel reach the sign-in side (A6b, decided by Connor
    /// 2026-12-09). A3 R1-1 kept them out because the sign-out that applies a change unenrols
    /// the account and empties that channel; the app now keeps them through that unenrolment
    /// (`AppChannelKeep`, AppProtectionRegistrationTests), so the change they ask for holds.
    func testTheAppChannelsKeysReachTheSignInSide() throws {
        let appKeys: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp]
        let expected = ManagedSignIn.configured(try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil,
                                                                              origin: .managedConfiguration))
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: nil, appChannel: appKeys)), expected)
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(
            device: nil, appPolicies: ManagedConfiguration.appChannelPolicies([appKeys]))), expected)
        XCTAssertTrue(expected.locks)

        // Beside the device channel's keys: the same values agree, different ones are refused
        // and neither applies, as for two policies.
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: appKeys, appChannel: appKeys)), expected)
        let device: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": writeApp]
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: device, appChannel: appKeys)),
                       .refused(.settingsDisagree))
    }

    /// A `tenant.pin` and `signIn.` keys both from the app channel are checked against each
    /// other on the sign-in side.
    func testTheAppChannelsPinIsCheckedAgainstItsOwnKeysOnTheSignInSide() {
        let config = ManagedConfiguration.parse(device: nil, appChannel: ["signIn.tenantId": otherTenant, "signIn.readClientId": readApp,
                                                                         "tenant.pin": tenant])
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: config), .refused(.clashesWithTenantPin))
    }

    func testThePinFromAnotherChannelIsCheckedOnTheSignInSide() {
        let config = ManagedConfiguration.parse(device: ["signIn.tenantId": otherTenant, "signIn.readClientId": readApp],
                                                appChannel: ["tenant.pin": tenant])
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: config), .refused(.clashesWithTenantPin))
    }

    // MARK: - the erase (R1-2)

    /// The erase after a wipe or a disabled account removes the record of the registrations
    /// in use with every other setting, and the process then reads what the next launch will:
    /// before, it kept the organization's in memory, a sign-in in the same process was cached
    /// under the organization's read app, and the next launch signed that person out.
    func testTheEraseLeavesThisProcessAndTheNextLaunchAgreeing() throws {
        let name = "ManagedRegistrationTests.erase." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let inUse = RegistrationsInUse(defaults: defaults)
        let managed = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil, origin: .managedConfiguration)
        inUse.adopt(RegistrationSource(organization: managed))
        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source.organization, managed)

        AppProtection.eraseSettings(in: defaults, domain: name, inUse: inUse)

        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source, .kainor, "the record goes with every other setting")
        XCTAssertEqual(inUse.source, .kainor, "and this process reads it again")
    }

    // MARK: - diagnostics (item 7)

    func testTheReportSaysWhoseRegistrationsAreInUseByKindOnly() throws {
        let entered = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: writeApp, origin: .enteredInApp)
        let managed = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil, origin: .managedConfiguration)
        let store = OrganizationRegistrationStore(defaults: nil)
        let inUse = RegistrationsInUse(defaults: nil)

        XCTAssertEqual(DiagnosticsExport.registrations(inUse: inUse, managed: .absent, entered: store).reportLines,
                       ["App registrations: Kainor's"])

        inUse.adopt(RegistrationSource(organization: managed))
        XCTAssertEqual(DiagnosticsExport.registrations(inUse: inUse, managed: .configured(managed), entered: store).reportLines,
                       ["App registrations: the organization's (managed)"])

        inUse.adopt(RegistrationSource(organization: entered))
        let saved = DiagnosticsExport.registrations(inUse: inUse, managed: .absent, entered: SavedStore(entered))
        XCTAssertEqual(saved.reportLines, ["App registrations: the organization's (saved)"])

        inUse.adopt(.kainor)
        let clash = DiagnosticsExport.registrations(inUse: inUse, managed: .refused(.clashesWithTenantPin), entered: SavedStore(entered))
        XCTAssertEqual(clash.reportLines, ["App registrations: Kainor's",
                                           "App registrations from managed configuration refused: clash with tenant pin"])

        for lines in [saved.reportLines, clash.reportLines] {
            XCTAssertFalse(lines.joined().contains(tenant))
            XCTAssertFalse(lines.joined().contains(readApp))
            XCTAssertFalse(lines.joined().contains(writeApp))
        }
    }

    func testTheEnvironmentCarriesTheLine() {
        let environment = DiagnosticsExport.environment(tenantId: nil)
        XCTAssertNotNil(environment.registrations)
    }
}

/// A configuration entered in the app, in memory.
private struct SavedStore: OrganizationRegistrationStoring {
    let kept: OrganizationRegistration
    init(_ kept: OrganizationRegistration) { self.kept = kept }
    func load() -> OrganizationRegistration? { kept }
    func save(_ registration: OrganizationRegistration) -> Bool { false }
    func clear() {}
}
