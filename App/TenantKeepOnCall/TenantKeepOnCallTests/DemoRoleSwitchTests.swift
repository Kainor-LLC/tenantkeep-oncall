import XCTest
import SwiftUI
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// The demo's "Allow role activation" switch keeps its own value for the demo session, so
// turning it on or off in demo data leaves the setting a signed-in session reads as the
// person left it (C11-c, C11-b's review R3-4). Before this the demo switch wrote
// `privilegedActivationEnabled`, which is saved and which the live device, person and
// watch read. The switch is hosted and flipped as VoiceOver would flip it.

@MainActor
final class DemoRoleSwitchTests: XCTestCase {
    private var windows: [UIWindow] = []
    private let key = "settings.privilegedActivationEnabled"
    private var was: (live: Bool, demo: Bool, saved: Any?) = (false, false, nil)

    override func setUp() async throws {
        await resetManagedConfiguration()
        was = (AppSettings.shared.privilegedActivationEnabled, AppSettings.shared.demoPrivilegedActivationEnabled,
               UserDefaults.standard.object(forKey: key))
    }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        AppSettings.shared.privilegedActivationEnabled = was.live
        AppSettings.shared.demoPrivilegedActivationEnabled = was.demo
        UserDefaults.standard.set(was.saved, forKey: key)
        await resetManagedConfiguration()
    }

    private func withAccessibility(_ body: () async throws -> Void) async throws {
        let library = try XCTUnwrap(dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW), "libAccessibility")
        typealias Enabled = @convention(c) () -> Bool
        typealias SetEnabled = @convention(c) (Bool) -> Void
        let enabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilityEnabled")), to: Enabled.self)
        let setEnabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilitySetEnabled")), to: SetEnabled.self)
        let wasEnabled = enabled()
        setEnabled(true)
        defer { setEnabled(wasEnabled) }
        try await body()
    }

    private func host(_ content: some View) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 400, height: 4000)
        window.traitOverrides.horizontalSizeClass = .compact
        window.rootViewController = UIHostingController(rootView: NavigationStack { content })
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return window
    }

    private func elements(_ object: NSObject, labelled label: String) -> [NSObject] {
        var all: [NSObject] = object.accessibilityLabel == label ? [object] : []
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += elements(element, labelled: label) }
        if let view = object as? UIView { for subview in view.subviews { all += elements(subview, labelled: label) } }
        return all
    }

    private func roleSwitch(in window: UIWindow) throws -> NSObject? {
        elements(try XCTUnwrap(window.rootViewController?.view), labelled: "Allow role activation").first
    }

    private func savedLiveValue() -> Bool { UserDefaults.standard.bool(forKey: key) }

    /// The live setting on: flipping the demo switch off and on again changes only the
    /// demo's value, and "Activate a role now" follows the demo's value.
    func testFlippingTheDemoSwitchLeavesTheLiveSettingOn() async throws {
        AppSettings.shared.privilegedActivationEnabled = true
        AppSettings.shared.demoPrivilegedActivationEnabled = false
        try await withAccessibility {
            let window = try host(SettingsActionsPage(
                settings: AppSettings.shared, isDemo: true,
                requestDeviceActionsConsent: { XCTFail("no consent"); return nil },
                privilegedSheet: { PrivilegedAccessView.demo(.init(latency: .zero)) }))
            await waitFor(within: .seconds(5)) { (try? self.roleSwitch(in: window)) != nil }
            XCTAssertEqual(try elements(XCTUnwrap(window.rootViewController?.view), labelled: "Activate a role now").count, 0,
                           "the demo's own switch starts off, whatever the live one says")

            XCTAssertTrue(try XCTUnwrap(roleSwitch(in: window)).accessibilityActivate(), "the switch takes the tap")
            await waitFor(within: .seconds(5)) { AppSettings.shared.demoPrivilegedActivationEnabled }
            XCTAssertTrue(AppSettings.shared.demoPrivilegedActivationEnabled)
            XCTAssertTrue(AppSettings.shared.privilegedActivationEnabled)
            XCTAssertTrue(savedLiveValue())
            await waitFor(within: .seconds(5)) {
                ((try? self.elements(XCTUnwrap(window.rootViewController?.view), labelled: "Activate a role now").count) ?? 0) > 0
            }

            XCTAssertTrue(try XCTUnwrap(roleSwitch(in: window)).accessibilityActivate(), "the switch takes the tap")
            await waitFor(within: .seconds(5)) { !AppSettings.shared.demoPrivilegedActivationEnabled }
            XCTAssertFalse(AppSettings.shared.demoPrivilegedActivationEnabled)
            XCTAssertTrue(AppSettings.shared.privilegedActivationEnabled, "turning the demo switch off leaves the live one on")
            XCTAssertTrue(savedLiveValue())
        }
    }

    /// The live setting off: turning the demo switch on leaves it off, saved and in memory.
    func testTurningTheDemoSwitchOnLeavesTheLiveSettingOff() async throws {
        AppSettings.shared.privilegedActivationEnabled = false
        AppSettings.shared.demoPrivilegedActivationEnabled = false
        try await withAccessibility {
            let window = try host(SettingsActionsPage(
                settings: AppSettings.shared, isDemo: true,
                requestDeviceActionsConsent: { XCTFail("no consent"); return nil }))
            await waitFor(within: .seconds(5)) { (try? self.roleSwitch(in: window)) != nil }
            XCTAssertTrue(try XCTUnwrap(roleSwitch(in: window)).accessibilityActivate(), "the switch takes the tap")
            await waitFor(within: .seconds(5)) { AppSettings.shared.demoPrivilegedActivationEnabled }
            XCTAssertTrue(AppSettings.shared.demoPrivilegedActivationEnabled)
            XCTAssertFalse(AppSettings.shared.privilegedActivationEnabled, "signing in afterwards finds it off")
            XCTAssertFalse(savedLiveValue())
        }
    }

    /// With an account the same calls change the live setting, as before.
    func testOutsideDemoTheSwitchIsTheLiveSetting() async {
        AppSettings.shared.privilegedActivationEnabled = false
        AppSettings.shared.demoPrivilegedActivationEnabled = false
        let line = await SettingsActionsPage.enablePrivilegedActivation(settings: AppSettings.shared, isDemo: false,
                                                                       request: { nil })
        XCTAssertNil(line)
        XCTAssertTrue(AppSettings.shared.privilegedActivationEnabled)
        XCTAssertTrue(savedLiveValue())
        XCTAssertFalse(AppSettings.shared.demoPrivilegedActivationEnabled)

        AppSettings.shared.demoPrivilegedActivationEnabled = true
        SettingsActionsPage.turnOffPrivilegedActivation(settings: AppSettings.shared, isDemo: false)
        XCTAssertFalse(AppSettings.shared.privilegedActivationEnabled)
        XCTAssertFalse(savedLiveValue())
        XCTAssertTrue(AppSettings.shared.demoPrivilegedActivationEnabled)
    }
}
