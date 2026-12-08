import XCTest
import ManagedConfigKit
@testable import TenantKeepOnCall

// No organization settings when an app test starts, whatever ran before it (T1, 2026-12-08).
// The simulator keeps the app's defaults between runs, so a run cut off during a test that
// set `modules.disabled` left it for the next run, whose early tests then read Privileged
// Access as turned off. And `ManagedConfigStore.shared` re-reads only when it hears a
// defaults change on the main queue, so for a moment after a key is removed it can still
// hold what was there.
//
// Two parts. `ManagedConfigurationReset` is registered as an XCTestObservation as the bundle
// loads (ManagedConfigurationResetLoader.m, the closest thing to a principal class that needs
// no project change) and clears both keys before the first test. `resetManagedConfiguration()`
// is what a test that sets or depends on those settings calls in setUp and tearDown.

/// Removes the managed dictionary iOS keeps for an enrolled device and the copy of the app
/// channel's, then waits until `ManagedConfigStore.shared` holds what the defaults now say.
@MainActor
func resetManagedConfiguration(file: StaticString = #filePath, line: UInt = #line) async {
    ManagedConfigurationReset.removeKeys()
    let deadline = ContinuousClock.now + .seconds(4)
    while !ManagedConfigurationReset.storeCaughtUp, ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
    XCTAssertFalse(ManagedConfigStore.shared.config.isManaged, "the organization settings were not cleared", file: file, line: line)
}

@objc(TKManagedConfigurationReset)
final class ManagedConfigurationReset: NSObject, XCTestObservation {
    /// What the observer found and did at the bundle's start, for ManagedConfigurationResetTests.
    nonisolated(unsafe) static var ranAtBundleStart = false
    nonisolated(unsafe) static var storeCaughtUpAtBundleStart = false

    nonisolated static func removeKeys() {
        UserDefaults.standard.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        UserDefaults.standard.removeObject(forKey: ManagedConfiguration.appChannelDefaultsKey)
    }

    @MainActor static var storeCaughtUp: Bool {
        ManagedConfigStore.shared.config == ManagedConfigStore.read()
    }

    /// XCTest calls this on the main thread before the first test. The store's re-read is a
    /// block on the main queue, so the run loop is turned until it has run.
    func testBundleWillStart(_ testBundle: Bundle) {
        MainActor.assumeIsolated {
            Self.removeKeys()
            let deadline = Date().addingTimeInterval(4)
            while !Self.storeCaughtUp, Date() < deadline {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            Self.ranAtBundleStart = true
            Self.storeCaughtUpAtBundleStart = Self.storeCaughtUp && !ManagedConfigStore.shared.config.isManaged
        }
    }
}
