import XCTest
import AuthKit
import ManagedConfigKit
@testable import TenantKeepOnCall

// A6d, the registration leftovers of A6c on the iPhone:
//
// 1. Delivered keys win (taken on the standing word 2026-12-10): a managed devices policy that
//    sets the kept `signIn.` keys to other values is read on its own, and the keeping ends
//    (`ManagedConfigStore.endKeepingWhereDeliveredDisagrees`), so the kept keys do not come
//    back when that policy drops its own. The same for a delivered `signIn.tenantId` a kept
//    `tenant.pin` refuses (R1-3). Keys kept while the device policy already disagreed with them
//    go on counting as that disagreement (R1-1): AppProtectionLeftoversTests walks that.
// 2. Settings' line (`appRegistrationsSetting()`) reads whether the keys are only kept from the
//    window's own reading (`keptSignIn`), not the app's defaults.
// 3. The kept-keys line is not said while a change is still waiting.
//
// Each runs the real `AppRootModel` over A4's stand-in for the sign-in manager, with the kept
// keys in a defaults suite of their own written as `AppProtection` writes them around
// Microsoft's SDK. The second rule (an ordinary sign-out while a managed change waits) is in
// AppProtectionLeftoversTests, beside the window whose person reaches the SDK at sign-out.
// What no test reaches: iOS writing a managed devices policy into the app's own defaults and
// the store's observer running the end there (`ManagedConfigStore.init` and its sink), the
// end run from `AppProtection.refresh` beside Microsoft's SDK, and `AppRegistrationsSection`
// drawing the lines.

@MainActor
final class RegistrationLeftoversA6dTests: A4RootTestCase {

    private var suite = ""
    private var defaults: UserDefaults!

    override func setUp() async throws {
        try await super.setUp()
        suite = "RegistrationLeftoversA6dTests." + UUID().uuidString
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    override func tearDown() async throws {
        UserDefaults().removePersistentDomain(forName: suite)
        try await super.tearDown()
    }

    private let keptKeys: [String: Any] = ["signIn.tenantId": a4Home, "signIn.readClientId": a4ReadApp]
    private let deviceKeys: [String: Any] = ["signIn.tenantId": a4Home, "signIn.readClientId": a4WriteApp]

    /// The keys arrive through the app channel, then a change's unenrolment keeps them, as
    /// `refresh`, `signingOut` and the SDK's empty answer leave them.
    private func keepKeysThroughAnUnenrolment() {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([keptKeys]), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue)
    }

    private var heldOfTheAppChannel: Any? { defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey) }
    private var keepState: String? { defaults.string(forKey: AppChannelKeep.defaultsKey) }

    private func managed(read: String) throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: a4Home, readClientId: read, writeClientId: nil, origin: .managedConfiguration)
    }

    /// A window whose managed configuration and kept keys are read from the suite.
    private func windowOverTheSuite(inUse: RegistrationSource? = nil, restore: Bool = true) async throws -> Window {
        let window = try await makeWindow(managed: ManagedConfigStore.managedSignIn(in: defaults), inUse: inUse,
                                          live: false, restore: restore)
        window.root.managedSignIn = { [defaults] in ManagedConfigStore.managedSignIn(in: defaults!) }
        window.root.keptSignIn = KeptSignInKeys(defaults: defaults)
        return window
    }

    // MARK: - 1. delivered keys win

    func testDeviceKeysThatDisagreeWinOverKeptOnesAndEndTheirKeeping() async throws {
        keepKeysThroughAnUnenrolment()
        defaults.set(deviceKeys, forKey: ManagedConfiguration.userDefaultsKey)

        // Read beside the kept keys, the two disagreed and neither was used. Now the delivered
        // ones are read on their own, from the moment they arrive.
        XCTAssertEqual(ManagedConfigStore.managedSignIn(in: defaults), .configured(try managed(read: a4WriteApp)))
        XCTAssertFalse(ManagedConfigStore.signInOnlyKept(in: defaults))
        let window = try await windowOverTheSuite()
        XCTAssertTrue(window.root.registrationLocked, "keys a policy delivers lock the setting")
        XCTAssertEqual(window.root.wantedRegistrations, RegistrationSource(organization: try managed(read: a4WriteApp)))
        XCTAssertEqual(window.root.registrations, window.root.wantedRegistrations, "the restore put the delivered keys in use")

        // The keeping ends, as at an ordinary sign-out.
        XCTAssertTrue(ManagedConfigStore.endKeepingWhereDeliveredDisagrees(in: defaults))
        XCTAssertNil(heldOfTheAppChannel)
        XCTAssertNil(keepState)
        XCTAssertFalse(ManagedConfigStore.endKeepingWhereDeliveredDisagrees(in: defaults), "nothing is left to end")

        // When the device policy drops its keys, the kept ones do not come back.
        defaults.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        XCTAssertEqual(ManagedConfigStore.managedSignIn(in: defaults), .absent)
    }

    /// The whole configuration is read the same way: the delivered `tenant.pin` and the
    /// delivered keys, none of the kept ones.
    func testTheConfigurationIsReadWithoutKeptKeysADeviceKeyDisagreesWith() throws {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([keptKeys.merging(["tenant.pin": a4Home]) { $1 }]),
                                      in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        defaults.set(["tenant.pin": a4Customer], forKey: ManagedConfiguration.userDefaultsKey)

        let config = ManagedConfigStore.read(from: defaults)
        XCTAssertEqual(config.tenantPin, a4Customer)
        XCTAssertTrue(config.clashes.isEmpty, "the kept pin is not read beside the delivered one")
        XCTAssertFalse(config.signIn.isPresent, "nor are the kept keys")
        XCTAssertTrue(ManagedConfigStore.endKeepingWhereDeliveredDisagrees(in: defaults))
        XCTAssertNil(heldOfTheAppChannel)
    }

    /// R1-3: a device policy's `signIn.` keys for another tenant than a kept `tenant.pin` win:
    /// they are used, not refused by the kept pin, and the keeping ends. Until A6d R1-3 the
    /// kept pin refused them until an ordinary sign-out or a new enrolment's answer.
    func testADeviceSignInTenantAKeptPinRefusesWinsAndEndsTheKeeping() throws {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([["tenant.pin": a4Customer]]), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue)
        XCTAssertNil(defaults.dictionary(forKey: AppChannelKeep.besideDisagreementKey), "no device policy disagreed when it was kept")
        defaults.set(deviceKeys, forKey: ManagedConfiguration.userDefaultsKey)

        XCTAssertEqual(ManagedConfigStore.managedSignIn(in: defaults), .configured(try managed(read: a4WriteApp)))
        XCTAssertNil(ManagedConfigStore.read(from: defaults).tenantPin)
        XCTAssertTrue(ManagedConfigStore.endKeepingWhereDeliveredDisagrees(in: defaults))
        XCTAssertNil(heldOfTheAppChannel)
        XCTAssertNil(keepState)
    }

    // MARK: - 2. Settings reads the window's own reading

    func testSettingsReadsWhetherTheKeysAreOnlyKeptFromTheWindow() async throws {
        keepKeysThroughAnUnenrolment()
        let window = try await windowOverTheSuite()
        XCTAssertEqual(window.root.registrations, RegistrationSource(organization: try managed(read: a4ReadApp)))

        let setting = try XCTUnwrap(window.root.appRegistrationsSetting())

        XCTAssertTrue(setting.signInOnlyKept, "read from the window's suite, not the app's own defaults")
        XCTAssertFalse(setting.isLocked)
        XCTAssertNil(setting.lockReason)
        XCTAssertTrue(setting.offersWayBack)
        XCTAssertEqual(setting.keptLine, AppRegistrationsSetting.keptOnlyLine)

        let answer = try await XCTUnwrap(setting.goBack)()
        XCTAssertEqual(answer, .changed)
        XCTAssertEqual(window.root.registrations, .kainor)
        XCTAssertNil(heldOfTheAppChannel, "the way back ended the keeping")
        XCTAssertNil(keepState)
    }

    // MARK: - 3. the kept-keys line while a change waits

    func testTheKeptLineIsNotSaidWhileAChangeWaits() async throws {
        keepKeysThroughAnUnenrolment()
        // TenantKeep's in use, the kept keys wanted: a change waits for the next sign-out.
        let window = try await windowOverTheSuite(inUse: .kainor, restore: false)
        XCTAssertNotEqual(window.root.registrations, window.root.wantedRegistrations)

        let setting = try XCTUnwrap(window.root.appRegistrationsSetting())

        XCTAssertTrue(setting.signInOnlyKept)
        XCTAssertTrue(setting.changeWaiting)
        XCTAssertNil(setting.keptLine)

        // The same keys in use, nothing waiting: the line is said.
        let settled = AppRegistrationsSetting(inUse: window.root.wantedRegistrations, managed: window.root.managedSignIn(),
                                              wanted: window.root.wantedRegistrations, signInOnlyKept: true, goBack: nil)
        XCTAssertFalse(settled.changeWaiting)
        XCTAssertEqual(settled.keptLine, AppRegistrationsSetting.keptOnlyLine)
    }
}
