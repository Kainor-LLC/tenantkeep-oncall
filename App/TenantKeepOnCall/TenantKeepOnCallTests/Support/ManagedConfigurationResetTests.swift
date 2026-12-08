import XCTest
import ManagedConfigKit
@testable import TenantKeepOnCall

// The bundle-wide reset (T1) ran before any test, and the shared helper leaves the store
// with no organization settings after a test set some.

@MainActor
final class ManagedConfigurationResetTests: XCTestCase {
    override func tearDown() async throws { await resetManagedConfiguration() }

    func testTheBundleObserverClearedTheOrganizationSettingsBeforeTheFirstTest() {
        XCTAssertTrue(ManagedConfigurationReset.ranAtBundleStart, "the observer was not registered for the bundle")
        XCTAssertTrue(ManagedConfigurationReset.storeCaughtUpAtBundleStart, "the store still held organization settings")
    }

    func testTheHelperLeavesTheStoreWithNoOrganizationSettings() async {
        UserDefaults.standard.set(["modules.disabled": ["privilegedAccess"]], forKey: ManagedConfiguration.userDefaultsKey)
        UserDefaults.standard.set(["confirmation.level": "strict"], forKey: ManagedConfiguration.appChannelDefaultsKey)
        XCTAssertTrue(ManagedConfigStore.read().isDisabled(AppModule.privilegedAccess.rawValue))
        await resetManagedConfiguration()
        XCTAssertNil(UserDefaults.standard.object(forKey: ManagedConfiguration.userDefaultsKey))
        XCTAssertNil(UserDefaults.standard.object(forKey: ManagedConfiguration.appChannelDefaultsKey))
        XCTAssertFalse(ManagedConfigStore.shared.config.isManaged)
        XCTAssertTrue(AppModule.privilegedAccess.isEnabled)
    }
}
