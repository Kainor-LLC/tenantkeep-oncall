import XCTest
import SwiftUI
import CryptoKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// Instant alerts follow "Notify me" (2.0 (16), decided by Connor 2026-12-02). They take the
// break-glass accounts from Notifications, whose list shows only with "Notify me" on, so:
// 1. their switch is offered only while "Notify me" is on for the organization they act on,
//    the person's own (D1), and a line says so in its place until then;
// 2. turning "Notify me" off there while they are on quiets them; when that leaves them
//    nothing to show on this phone it asks first, "Turn off" or "Cancel" (decided by Connor
//    2026-12-04, replacing the 2026-12-02 "Keep Instant alerts"), and turning them off goes
//    through their own turn-off (InstantAlertsQuietKindsTests runs the cases that ask nothing);
// 3. a phone an earlier build left with them on and "Notify me" off is left on, and says
//    nothing shows.
// The page is laid out as Settings builds it, on a stand-in coordinator that never calls
// Kainor's alert service or touches the simulator's Keychain, and "Notify me" is tapped as
// VoiceOver would. What these do not reach: the system alert's buttons being tapped, which
// the model's answers stand for here, and a real phone's push registration.

/// Kainor's alert service: accepts everything, and counts the removals it is asked for.
private final class CountingAlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var deletes = 0
    private var bearers: [String] = []
    private var unreachable = false
    var removals: Int { lock.withLock { deletes } }
    var tokens: [String] { lock.withLock { bearers } }
    /// When set, every request fails as one that never reached the service does.
    var fails: Bool {
        get { lock.withLock { unreachable } }
        set { lock.withLock { unreachable = newValue } }
    }

    func send(_ request: URLRequest) throws -> (Data, URLResponse) {
        if fails { throw URLError(.notConnectedToInternet) }
        lock.withLock {
            if request.httpMethod == "DELETE" {
                deletes += 1
                bearers.append(request.value(forHTTPHeaderField: "Authorization") ?? "")
            }
        }
        return (Data("{}".utf8), HTTPURLResponse(url: request.url!, statusCode: 204, httpVersion: nil, headerFields: nil)!)
    }
}

@MainActor
final class InstantAlertsAfterNotifyTests: XCTestCase {
    private let service = CountingAlertService()
    private var windows: [UIWindow] = []
    private static let home = NotificationTenant(id: "t-home", label: "Contoso")
    private static let customer = NotificationTenant(id: "t-customer", label: "Fabrikam")
    private static let on = RelayCoordinator.Status.on(label: "Contoso", accounts: 1, canConfigure: true)

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    // MARK: - stand-ins

    /// Instant alerts for `t-home`, with a session there: registered and On when `on`, never
    /// turned on otherwise.
    private func relay(on: Bool, organizationOff: @escaping @MainActor () -> Bool = { false }) -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.afterNotify." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let defaults = UserDefaults(suiteName: suite)!
        let store = MemoryRelayStateStore()
        if on {
            try? store.save(RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                                       deviceToken: String(repeating: "ab", count: 32), environment: RelayCoordinator.environment,
                                       pins: ["t-home": "pinned"]))
            let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: "t-home")
            defaults.set(try? JSONEncoder().encode(answer), forKey: RelayCoordinator.stateKey)
            defaults.set(RelayCoordinator.digest("person-1"), forKey: RelayCoordinator.personKey)
            defaults.set(Date(), forKey: RelayCoordinator.checkInKey)
        }
        let service = service
        let alerts = RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: store), defaults: defaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { try service.send($0) }, push: { _ in }, reminder: { _ in },
            turnedOffByOrganization: organizationOff,
            withholdAlertContent: { _ in },
            notificationSettings: { .authorized },
            askToNotify: { true }))
        alerts.setup = InstantAlertsSetup(token: { _ in "stand-in" }, tenantId: "t-home", watching: { _, own in own },
                                          person: { "person-1" })
        if on { XCTAssertEqual(alerts.status, Self.on) }
        return alerts
    }

    /// The notification preferences, with "Notify me" on for each of `enabled`.
    private func preferences(enabled: [NotificationTenant]) -> InMemoryNotificationPreferencesStore {
        InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: enabled.map {
            TenantAlertPreferences(tenantId: $0.id, label: $0.label, enabled: true, kinds: [.breakGlassSignIn])
        }))
    }

    private func notifyMe(_ store: InMemoryNotificationPreferencesStore, _ tenant: NotificationTenant = home) -> Bool {
        (try? store.load())?.tenant(tenant.id)?.enabled == true
    }

    // MARK: - the page, laid out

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

    /// The Notifications page as Settings builds it, in a window as wide as this simulator's
    /// screen and tall enough that every row of the page is laid out.
    private func host(store: InMemoryNotificationPreferencesStore?, relay: RelayCoordinator, isPro: Bool = true,
                      tenants: [NotificationTenant] = [home, customer]) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: scene.screen.bounds.width, height: 4_000)
        let page = NavigationStack {
            SettingsNotificationsPage(notificationTenants: tenants, notificationsStore: store, isPro: isPro, isDemo: false,
                                      relay: relay, askToNotify: { true })
        }
        .dynamicTypeSize(.large)
        window.rootViewController = UIHostingController(rootView: page)
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        return window
    }

    /// Skips a hidden view and all inside it: a list keeps the cell of a row that has gone,
    /// hidden for reuse, with its old elements and frames.
    private func elements(_ object: NSObject, where matches: (NSObject) -> Bool) -> [NSObject] {
        if let view = object as? UIView, view.isHidden || view.alpha < 0.01 { return [] }
        var all: [NSObject] = []
        if matches(object) { all.append(object) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += elements(element, where: matches) }
        if let view = object as? UIView { for subview in view.subviews { all += elements(subview, where: matches) } }
        return all
    }

    /// What is laid out in the window now: an element SwiftUI keeps after its row has gone
    /// has no frame in the window.
    private func laidOut(_ object: NSObject, in window: UIWindow) -> Bool {
        let frame = object.accessibilityFrame
        return !frame.isEmpty && window.bounds.intersects(frame)
    }

    private func labels(_ window: UIWindow) -> [String] {
        guard let root = window.rootViewController?.view else { return [] }
        return elements(root) { !($0.accessibilityLabel ?? "").isEmpty && laidOut($0, in: window) }.compactMap(\.accessibilityLabel)
    }

    /// Every element labelled with `text`, laid out or not, with its frame: for a failure's message.
    private func frames(_ text: String, in window: UIWindow) -> String {
        guard let root = window.rootViewController?.view else { return "" }
        return elements(root) { ($0.accessibilityLabel ?? "").contains(text) }
            .map { "\($0.accessibilityFrame)" }.joined(separator: ", ")
    }

    /// The Instant alerts switch, by its label, which carries its title and its line.
    private func instantAlertsSwitch(_ window: UIWindow) -> NSObject? {
        guard let root = window.rootViewController?.view else { return nil }
        return elements(root) { ($0.accessibilityLabel ?? "").hasPrefix("Instant alerts, Break-glass sign-ins") && laidOut($0, in: window) }.first
    }

    private func shows(_ text: String, in window: UIWindow) -> Bool {
        labels(window).contains { $0.contains(text) }
    }

    /// The "Notify me" switch of the first organization, the person's own.
    private func notifyMeSwitch(_ window: UIWindow) throws -> NSObject {
        let root = try XCTUnwrap(window.rootViewController?.view)
        return try XCTUnwrap(elements(root) { $0.accessibilityLabel == "Notify me" && laidOut($0, in: window) }.first,
                             "Notify me: \(labels(window))")
    }

    /// Waits until `done` holds, laying the windows out meanwhile, and fails at the line that
    /// waited when five seconds pass first. Then lets the run loop turn for 0.3 seconds.
    private func settle(_ done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line,
                      meanwhile: { windows.forEach { $0.layoutIfNeeded() } }, done)
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
    }

    /// Five seconds of the windows laid out, then 0.3 seconds of the run loop, for a test that
    /// waits to see that nothing changes. Never fails: the assertions after it say what is kept.
    private func pause() async {
        await pauseUntil(within: .seconds(5), every: .milliseconds(100),
                         meanwhile: { windows.forEach { $0.layoutIfNeeded() } }) { false }
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
    }

    private static let firstLine = RelaySettingsSection.notificationsFirst("Contoso")

    /// Captures of the page as a phone shows it, its top and its end, written to
    /// `TK_CAPTURE_DIR` when a run sets it (as TEST_RUNNER_TK_CAPTURE_DIR). A gate run sets
    /// nothing, and this lays out and writes nothing.
    private func capture(_ name: String, store: InMemoryNotificationPreferencesStore, relay: RelayCoordinator) throws {
        guard let directory = ProcessInfo.processInfo.environment["TK_CAPTURE_DIR"], !directory.isEmpty else { return }
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = scene.screen.bounds
        window.windowLevel = .alert + 1
        window.rootViewController = UIHostingController(rootView: NavigationStack {
            SettingsNotificationsPage(notificationTenants: [Self.home, Self.customer], notificationsStore: store, isPro: true,
                                      isDemo: false, relay: relay, askToNotify: { true })
        })
        window.makeKeyAndVisible()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(1))
        func write(_ part: String) {
            let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
                window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
            }
            try? image.pngData()?.write(to: URL(fileURLWithPath: directory).appendingPathComponent(name + "-" + part + ".png"))
        }
        write("top")
        func scrollViews(_ view: UIView) -> [UIScrollView] {
            ((view as? UIScrollView).map { [$0] } ?? []) + view.subviews.flatMap(scrollViews)
        }
        if let list = scrollViews(window).max(by: { $0.contentSize.height < $1.contentSize.height }) {
            let bottom = max(0, list.contentSize.height - list.bounds.height + list.adjustedContentInset.bottom)
            list.setContentOffset(CGPoint(x: 0, y: bottom), animated: false)
            RunLoop.main.run(until: Date().addingTimeInterval(1))
        }
        write("end")
        window.isHidden = true
    }

    // MARK: - 1. the switch follows "Notify me"

    /// "Notify me" off for the person's own organization: no switch to turn Instant alerts
    /// on, and the line in its place. Tapping "Notify me" on shows the switch and takes the
    /// line away; tapping it off again, with Instant alerts off, asks nothing and hides it.
    func testTheSwitchIsOfferedOnlyWhileNotifyMeIsOn() async throws {
        try await withAccessibility {
            let alerts = relay(on: false)
            let store = preferences(enabled: [])
            let window = try host(store: store, relay: alerts)
            XCTAssertNil(instantAlertsSwitch(window), "no switch while Notify me is off: \(labels(window))")
            XCTAssertTrue(shows(Self.firstLine, in: window), "the line names the organization: \(labels(window))")

            XCTAssertTrue(try notifyMeSwitch(window).accessibilityActivate(), "Notify me takes the tap")
            await settle { notifyMe(store) && instantAlertsSwitch(window) != nil }
            XCTAssertTrue(notifyMe(store), "Notify me is on")
            XCTAssertNotNil(instantAlertsSwitch(window), "the switch is offered once Notify me is on: \(labels(window))")
            XCTAssertFalse(shows(Self.firstLine, in: window), "and the line goes: " + frames("Turn on notifications", in: window))

            XCTAssertTrue(try notifyMeSwitch(window).accessibilityActivate())
            await settle { !notifyMe(store) && instantAlertsSwitch(window) == nil }
            XCTAssertFalse(notifyMe(store), "with Instant alerts off, nothing is asked")
            XCTAssertNil(instantAlertsSwitch(window), "the switch goes again: " + frames("Instant alerts, Break", in: window))
            XCTAssertTrue(shows(Self.firstLine, in: window))
            XCTAssertEqual(alerts.status, .off)
            XCTAssertEqual(service.removals, 0)
            try capture("notifications-notify-me-off", store: preferences(enabled: []), relay: alerts)
            try capture("notifications-notify-me-on", store: preferences(enabled: [Self.home]), relay: alerts)
        }
    }

    /// Only the organization Instant alerts act on counts: "Notify me" on for a customer
    /// alone offers no switch.
    func testNotifyMeForACustomerAloneOffersNoSwitch() async throws {
        try await withAccessibility {
            let window = try host(store: preferences(enabled: [Self.customer]), relay: relay(on: false))
            XCTAssertNil(instantAlertsSwitch(window), labels(window).joined(separator: " | "))
            XCTAssertTrue(shows(Self.firstLine, in: window))
        }
    }

    /// The free tier keeps what it showed: the Pro line, and no line about Notify me.
    func testTheFreeTierKeepsWhatItShowed() async throws {
        try await withAccessibility {
            let window = try host(store: preferences(enabled: []), relay: relay(on: false), isPro: false)
            XCTAssertTrue(shows("Instant alerts are part of Pro.", in: window), labels(window).joined(separator: " | "))
            XCTAssertNil(instantAlertsSwitch(window))
            XCTAssertFalse(shows(Self.firstLine, in: window))
        }
    }

    // MARK: - the plan lapsed (decided by Connor 2026-12-04)

    /// Lapsed with Instant alerts on and Notify me left on: both sections say paused, as part
    /// of Pro, and nothing says Notify me is off or that every kind is turned off. Renewed,
    /// the page reads as before: the switch, and what shows here.
    func testThePageSaysPausedWhileLapsedAndAsBeforeOnceRenewed() async throws {
        try await withAccessibility {
            let alerts = relay(on: true)
            let store = preferences(enabled: [Self.home])
            alerts.planChanged(allows: false)
            let lapsed = try host(store: store, relay: alerts, isPro: false)
            await settle { shows(RelaySettingsSection.pausedWithThePlan, in: lapsed) }
            let words = labels(lapsed).joined(separator: " | ")
            XCTAssertTrue(shows(RelaySettingsSection.pausedWithThePlan, in: lapsed), words)
            XCTAssertTrue(shows(NotificationsSettingsSection.pausedWithThePlan, in: lapsed), words)
            XCTAssertTrue(shows(NotificationsSettingsSection.partOfPro, in: lapsed), words)
            XCTAssertFalse(shows(RelaySettingsSection.notifyMeOff, in: lapsed), words)
            XCTAssertFalse(shows(RelaySettingsSection.everyKindOff, in: lapsed), words)
            XCTAssertFalse(shows("Instant alerts are part of Pro.", in: lapsed), "the paused line, not the free tier's: " + words)
            XCTAssertNil(instantAlertsSwitch(lapsed))
            XCTAssertTrue(notifyMe(store), "Notify me is kept on")

            alerts.planChanged(allows: true)
            let renewed = try host(store: store, relay: alerts)
            await settle { instantAlertsSwitch(renewed) != nil }
            let after = labels(renewed).joined(separator: " | ")
            XCTAssertNotNil(instantAlertsSwitch(renewed), after)
            XCTAssertTrue(shows("Shown here: Break-glass sign-ins", in: renewed), after)
            XCTAssertFalse(shows(RelaySettingsSection.pausedWithThePlan, in: renewed), after)
            XCTAssertFalse(shows(NotificationsSettingsSection.pausedWithThePlan, in: renewed), after)
        }
    }

    // MARK: - 3. an earlier build's state

    /// Instant alerts on and "Notify me" off, as an earlier build allowed: shown On, with
    /// their switch to turn them off and Update, the line beside them, and nothing turned off.
    /// The line under the switch says nothing shows, and why, not which kinds show.
    func testInstantAlertsOnWithNotifyMeOffAreLeftOnAndShown() async throws {
        try await withAccessibility {
            let alerts = relay(on: true)
            let store = preferences(enabled: [])
            let window = try host(store: store, relay: alerts)
            await pause()
            let toggle = try XCTUnwrap(instantAlertsSwitch(window), "the switch stays: \(labels(window))")
            XCTAssertEqual(toggle.accessibilityValue, "1", "and reads On")
            XCTAssertTrue(shows(Self.firstLine, in: window), "the line is beside it")
            XCTAssertTrue(shows("On for Contoso", in: window))
            XCTAssertTrue(shows("Update", in: window))
            XCTAssertEqual(alerts.status, Self.on, "nothing turned them off")
            XCTAssertTrue(alerts.phone.isOn, "the alert key is kept")
            XCTAssertEqual(service.removals, 0, "the service is told nothing")
            XCTAssertFalse(notifyMe(store), "and Notify me is not turned on for them")
            XCTAssertTrue(shows(RelaySettingsSection.notifyMeOff, in: window), "the warning says Notify me: \(labels(window))")
            XCTAssertFalse(shows("Shown here", in: window), "no kind is said to show")
            XCTAssertFalse(shows(RelaySettingsSection.everyKindOff, in: window))
            try capture("notifications-earlier-build", store: store, relay: alerts)
        }
    }

    // MARK: - 2. turning "Notify me" off while Instant alerts are on

    /// Tapping "Notify me" off on the page, with Instant alerts on, changes nothing until
    /// the question is answered.
    func testTappingNotifyMeOffAsksAndChangesNothingYet() async throws {
        try await withAccessibility {
            let alerts = relay(on: true)
            let store = preferences(enabled: [Self.home])
            let window = try host(store: store, relay: alerts)
            XCTAssertNotNil(instantAlertsSwitch(window))
            XCTAssertTrue(try notifyMeSwitch(window).accessibilityActivate())
            await pause()
            XCTAssertTrue(notifyMe(store), "Notify me stays on until the answer")
            XCTAssertEqual(alerts.status, Self.on)
            XCTAssertEqual(service.removals, 0)
            XCTAssertFalse(shows(Self.firstLine, in: window), frames("Turn on notifications", in: window))
        }
    }

    private func model(_ store: InMemoryNotificationPreferencesStore, relay: RelayCoordinator?) -> NotificationsSettingsModel {
        let model = NotificationsSettingsModel(tenants: [Self.home, Self.customer], store: store, instantAlerts: relay,
                                               askToNotify: { true })
        model.loadIfNeeded()
        return model
    }

    /// Asked, then cancelled: "Notify me" stays on and Instant alerts stay on.
    func testCancellingTheQuestionLeavesNotifyMeOn() async {
        let alerts = relay(on: true)
        let store = preferences(enabled: [Self.home])
        let model = model(store, relay: alerts)
        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "the question is asked")
        XCTAssertTrue(notifyMe(store), "nothing changes before the answer")
        model.cancelInstantAlertsQuestion()
        XCTAssertNil(model.confirmingInstantAlertsOff)
        XCTAssertTrue(notifyMe(store), "cancelled: Notify me stays on")
        XCTAssertTrue(model.prefs(for: Self.home).enabled)
        XCTAssertEqual(alerts.status, Self.on)
        XCTAssertEqual(service.removals, 0)
    }

    /// Asked, then Turn off: "Notify me" goes off, and Instant alerts go through their own
    /// turn-off: the service is told with the session's token, the key is deleted and the
    /// switch reads Off.
    func testTurningBothOffGoesThroughInstantAlertsOwnTurnOff() async {
        let alerts = relay(on: true)
        let store = preferences(enabled: [Self.home])
        let model = model(store, relay: alerts)
        await model.setEnabled(false, for: Self.home)
        let asked = try? XCTUnwrap(model.confirmingInstantAlertsOff)
        await model.turnOffNotifications(for: asked ?? Self.home)
        XCTAssertFalse(notifyMe(store), "Notify me is off")
        XCTAssertEqual(alerts.status, .off, "Instant alerts are off")
        XCTAssertFalse(alerts.phone.isOn, "the alert key is deleted")
        XCTAssertEqual(service.removals, 1, "the service is told once")
        XCTAssertEqual(service.tokens, ["Bearer stand-in"], "with the session's token, as their switch's turn-off does")
    }

    /// Nothing is asked for a customer's "Notify me", for Instant alerts that are off, or in
    /// demo, where Notifications has no Instant alerts: "Notify me" goes off at once.
    func testNoQuestionWhereInstantAlertsDoNotAct() async {
        let on = relay(on: true)
        let both = preferences(enabled: [Self.home, Self.customer])
        let customer = model(both, relay: on)
        await customer.setEnabled(false, for: Self.customer)
        XCTAssertNil(customer.confirmingInstantAlertsOff, "a customer's Notify me asks nothing")
        XCTAssertFalse(notifyMe(both, Self.customer))
        XCTAssertEqual(on.status, Self.on)

        let offStore = preferences(enabled: [Self.home])
        let off = model(offStore, relay: relay(on: false))
        await off.setEnabled(false, for: Self.home)
        XCTAssertNil(off.confirmingInstantAlertsOff, "Instant alerts off: nothing to ask")
        XCTAssertFalse(notifyMe(offStore))

        let demoStore = preferences(enabled: [Self.home])
        let demo = model(demoStore, relay: nil)
        await demo.setEnabled(false, for: Self.home)
        XCTAssertNil(demo.confirmingInstantAlertsOff)
        XCTAssertFalse(notifyMe(demoStore))
        XCTAssertEqual(service.removals, 0)
    }

    // MARK: - the organization's turn-off (R1-1)

    /// The organization has turned Notifications off and its own turn-off waits, because
    /// the service cannot be told: "Notify me" going off asks nothing, and nothing the
    /// person answers deletes the alert key before the service is told.
    func testNoQuestionWhileTheOrganizationsTurnOffWaits() async {
        service.fails = true
        let alerts = relay(on: true, organizationOff: { true })
        await settleTasks { alerts.offWaitsForSignIn }
        XCTAssertTrue(alerts.offWaitsForSignIn, "the organization's turn-off waits for the service")
        XCTAssertEqual(alerts.status, Self.on, "and the switch still reads On")
        let store = preferences(enabled: [Self.home])
        let model = model(store, relay: alerts)
        await model.setEnabled(false, for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff, "nothing is asked while the organization's turn-off is under way")
        XCTAssertFalse(notifyMe(store), "Notify me goes off as it does with Instant alerts off")
        await model.turnOffNotifications(for: Self.home)
        XCTAssertTrue(alerts.phone.isOn, "the alert key is kept until the service is told")
        XCTAssertEqual(service.removals, 0)
    }

    /// The question is up when the organization turns Notifications off: "Turn off"
    /// turns "Notify me" off and leaves Instant alerts to the organization's turn-off,
    /// which keeps the key until the service is told.
    func testTurningBothOffAfterTheOrganizationTurnedThemOffKeepsTheKey() async {
        let organizationOff = Flag()
        let alerts = relay(on: true, organizationOff: { organizationOff.value })
        let store = preferences(enabled: [Self.home])
        let model = model(store, relay: alerts)
        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "the question is asked")
        service.fails = true
        organizationOff.value = true
        await model.turnOffNotifications(for: Self.home)
        XCTAssertFalse(notifyMe(store), "Notify me is off")
        XCTAssertTrue(alerts.phone.isOn, "the alert key is not deleted with the service untold")
        XCTAssertEqual(alerts.status, Self.on, "the person's turn-off did not run")
    }

    /// The organizations change while the page is open: to none, as when the organization
    /// turns Notifications off, the "Notify me" rows go, as they did before the page kept
    /// one model; and back, they come again.
    func testTheNotificationsSectionFollowsTheOrganizationsWhileOpen() async throws {
        try await withAccessibility {
            let tenants = ShownTenants([Self.home, Self.customer])
            let store = preferences(enabled: [Self.home])
            let alerts = relay(on: false)
            let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
            let window = UIWindow(windowScene: scene)
            window.frame = CGRect(x: 0, y: 0, width: scene.screen.bounds.width, height: 4_000)
            window.rootViewController = UIHostingController(rootView: NavigationStack {
                ChangingTenantsPage(tenants: tenants, store: store, relay: alerts)
            }.dynamicTypeSize(.large))
            window.isHidden = false
            window.layoutIfNeeded()
            windows.append(window)
            RunLoop.main.run(until: Date().addingTimeInterval(0.5))
            await settle { shows("Notify me", in: window) }
            XCTAssertTrue(shows("Notify me", in: window), labels(window).joined(separator: " | "))

            tenants.value = []
            await settle { !shows("Notify me", in: window) }
            XCTAssertFalse(shows("Notify me", in: window), "the rows go with the organizations: " + frames("Notify me", in: window))

            tenants.value = [Self.home]
            await settle { shows("Notify me", in: window) }
            XCTAssertTrue(shows("Notify me", in: window), "and come back with them: \(labels(window))")
            XCTAssertNotNil(instantAlertsSwitch(window), "with Notify me on, Instant alerts are offered again")
        }
    }

    /// Lets the coordinator's own tasks run, as the organization's turn-off does: until `done`
    /// holds, failing at the line that waited when five seconds pass first, then 0.3 seconds more.
    private func settleTasks(_ done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line, done)
        try? await Task.sleep(for: .milliseconds(300))
    }

    /// The question says what Instant alerts' own Turn Off question says.
    func testTheQuestionCarriesTheTurnOffWords() {
        let words = NotificationsSettingsSection.instantAlertsQuestion(Self.home)
        XCTAssertTrue(words.contains("Contoso"))
        XCTAssertTrue(words.contains(RelaySettingsSection.turnOffQuestion), words)
        XCTAssertTrue(words.contains("nothing to show on this phone"), words)
        XCTAssertFalse(words.contains("keep them without"), "no choice to keep Instant alerts without Notify me: " + words)
        XCTAssertFalse(words.contains("\u{2014}"), "no em dash")
        XCTAssertFalse(RelaySettingsSection.notificationsFirst("Contoso").contains("\u{2014}"))
    }

    // MARK: - while Instant alerts are working (R2-1)

    private func working(_ alerts: RelayCoordinator) -> Bool {
        if case .working = alerts.status { return true }
        return false
    }

    /// Instant alerts on, with no push address confirmed in this launch: Update goes to
    /// their turn-on, which waits for Apple's address and reads "Registering this phone".
    private func startTurningOn(_ alerts: RelayCoordinator) async -> Task<Void, Never> {
        let turningOn = Task { await alerts.update() }
        await settleTasks { working(alerts) }
        XCTAssertTrue(working(alerts), "the turn-on is under way")
        return turningOn
    }

    /// While a turn-on or Update is working, their own switch cannot be changed, and
    /// "Notify me" for that organization waits too: nothing is asked, "Turn off"
    /// changes nothing, and when the turn-on ends the alert key is still there.
    func testNotifyMeWaitsWhileInstantAlertsAreWorking() async {
        let alerts = relay(on: true)
        let store = preferences(enabled: [Self.home])
        let model = model(store, relay: alerts)
        let turningOn = await startTurningOn(alerts)
        XCTAssertTrue(model.waitsForInstantAlerts(Self.home))
        XCTAssertFalse(model.waitsForInstantAlerts(Self.customer), "a customer's Notify me does not wait")
        await model.setEnabled(false, for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff, "nothing is asked while they work")
        XCTAssertTrue(notifyMe(store), "Notify me stays on")
        await model.turnOffNotifications(for: Self.home)
        XCTAssertTrue(notifyMe(store), "Turn off changes nothing while they work")
        XCTAssertEqual(service.removals, 0, "their turn-off did not run")
        XCTAssertTrue(alerts.phone.isOn)
        alerts.registrationFailed("stand-in")
        await turningOn.value
        XCTAssertTrue(alerts.phone.isOn, "the turn-on ended with the key still on the phone")
        XCTAssertFalse(model.waitsForInstantAlerts(Self.home))
        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "once they finish, the question is asked again")
    }

    /// The question is up when a turn-on or Update begins: "Turn off" changes nothing
    /// until it ends, so their turn-off never runs while their own switch could not.
    func testTurningBothOffOnceInstantAlertsAreWorkingChangesNothing() async {
        let alerts = relay(on: true)
        let store = preferences(enabled: [Self.home])
        let model = model(store, relay: alerts)
        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "the question is asked")
        let turningOn = await startTurningOn(alerts)
        await model.turnOffNotifications(for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff)
        XCTAssertTrue(notifyMe(store), "Notify me stays on")
        XCTAssertEqual(service.removals, 0, "their turn-off did not run")
        alerts.registrationFailed("stand-in")
        await turningOn.value
        XCTAssertTrue(alerts.phone.isOn, "the alert key is still there once the turn-on ends")
    }

    /// On the page: while they work, the person's own "Notify me" cannot be changed and a
    /// line says why; when they finish, it can again and the line goes.
    func testTheNotifyMeSwitchIsDisabledWhileInstantAlertsWork() async throws {
        try await withAccessibility {
            let alerts = relay(on: true)
            let store = preferences(enabled: [Self.home])
            let window = try host(store: store, relay: alerts)
            XCTAssertFalse(try notifyMeSwitch(window).accessibilityTraits.contains(.notEnabled))
            XCTAssertFalse(shows(NotificationsSettingsModel.waitingLine, in: window))
            let turningOn = await startTurningOn(alerts)
            await settle { shows(NotificationsSettingsModel.waitingLine, in: window) }
            XCTAssertTrue(try notifyMeSwitch(window).accessibilityTraits.contains(.notEnabled), "Notify me waits")
            XCTAssertTrue(shows(NotificationsSettingsModel.waitingLine, in: window), frames("Instant alerts are being", in: window))
            alerts.registrationFailed("stand-in")
            await turningOn.value
            await settle { !shows(NotificationsSettingsModel.waitingLine, in: window) }
            XCTAssertFalse(try notifyMeSwitch(window).accessibilityTraits.contains(.notEnabled))
            XCTAssertFalse(shows(NotificationsSettingsModel.waitingLine, in: window))
        }
    }
}

/// The organizations Settings offers, changed by a test while the page is shown.
@MainActor
@Observable
private final class ShownTenants {
    var value: [NotificationTenant]
    init(_ value: [NotificationTenant]) { self.value = value }
}

/// Settings' Notifications page, given the organizations as they are now on every redraw.
private struct ChangingTenantsPage: View {
    let tenants: ShownTenants
    let store: InMemoryNotificationPreferencesStore
    let relay: RelayCoordinator

    var body: some View {
        SettingsNotificationsPage(notificationTenants: tenants.value, notificationsStore: store, isPro: true,
                                  isDemo: false, relay: relay, askToNotify: { true })
    }
}

@MainActor
private final class Flag {
    var value = false
}
