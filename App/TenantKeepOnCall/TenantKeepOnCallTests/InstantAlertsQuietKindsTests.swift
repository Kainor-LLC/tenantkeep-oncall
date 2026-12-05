import XCTest
import SwiftUI
import CryptoKit
import AuthKit
import ManagedConfigKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// Instant alerts follow the kinds turned off (V2.1-ITEM11-PLAN.md, loop 3). The app writes
// each organization's quieted kinds into the relay's item, computed by QuietKinds.toQuiet
// from Notify me (off quiets every kind, decided by Connor 2026-12-04), the kinds on and
// whether the organization names break-glass accounts through Intune: after a kind switch or Notify me changes, after turning on and after a pin,
// at launch once the managed configuration is read and again when it changes, and for an
// organization removed from the phone, every kind while it is still pinned and nothing once
// it is not. Settings says what this phone shows. A
// quiet stub that arrives while the app is in front is not shown as a banner.
//
// These run the coordinator and the Notifications model on stand-ins: a relay item in
// memory, preferences in memory, managed configuration given by the test, and an alert
// service that never leaves the process. What they do not reach: the real relay Keychain
// item and the real customer list's Keychain item (the root's `refreshTenants` and
// `forgetTenant` run here on a stand-in list; `rememberTenant` does not, it calls
// `customersLoaded` as they do), its `apply(subscription:)` signed in with the App Store's
// answer (it calls `planChanged(allows:answered:)`, run here on the coordinator; a root
// signed out runs it here), and `willPresent` itself, whose UNNotification a test cannot
// make (it returns `MutedAlerts.presentation`, run here).

/// Kainor's alert service: answers every registration for `t-home`, or is unreachable.
private final class StandInAlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var down = false
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    var unreachable: Bool {
        get { lock.withLock { down } }
        set { lock.withLock { down = newValue } }
    }

    func send(_ request: URLRequest) throws -> (Data, URLResponse) {
        if unreachable { throw URLError(.notConnectedToInternet) }
        let body: [String: Any] = ["tenantId": "t-home", "label": "Contoso", "senderKey": senderKey, "breakGlassAccounts": 1, "canConfigure": true]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        let status = request.httpMethod == "POST" ? 200 : 204
        return (data, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
    }
}

/// Notification preferences that cannot be read while `unreadable` is set, as when their
/// Keychain item is not there to read.
private final class UnreadablePreferencesStore: NotificationPreferencesStoring, @unchecked Sendable {
    let inner: InMemoryNotificationPreferencesStore
    var unreadable = false
    init(_ inner: InMemoryNotificationPreferencesStore) { self.inner = inner }
    func load() throws -> NotificationPreferences {
        if unreadable { throw CocoaError(.fileReadNoPermission) }
        return try inner.load()
    }
    func save(_ preferences: NotificationPreferences) throws { try inner.save(preferences) }
    func clear() throws { try inner.clear() }
}

/// The saved customers' list, which fails to read while `locked` is set, as the Keychain
/// item, `WhenUnlockedThisDeviceOnly`, does while the phone is locked.
private final class LockableTenantStore: TenantStoring, @unchecked Sendable {
    var tenants: [TenantReference]
    var locked = false
    init(_ tenants: [TenantReference]) { self.tenants = tenants }
    func load() throws -> [TenantReference] {
        if locked { throw TenantStoreError.readFailed(errSecInteractionNotAllowed) }
        return tenants
    }
    func save(_ tenants: [TenantReference]) throws {
        if locked { throw TenantStoreError.writeFailed(errSecInteractionNotAllowed) }
        self.tenants = tenants
    }
    func clear() throws { tenants = [] }
}

/// What the test changes after the coordinator is made. Read and written on the main actor only.
private final class Knobs: @unchecked Sendable {
    var managed = ManagedConfiguration()
    var customers: Set<String> = []
    weak var alerts: RelayCoordinator?
}

@MainActor
final class InstantAlertsQuietKindsTests: XCTestCase {
    private static let home = NotificationTenant(id: "t-home", label: "Contoso")
    private static let customer = NotificationTenant(id: "t-customer", label: "Fabrikam")
    private static let allRelayed: Set<AlertKind> = [.breakGlassSignIn, .conditionalAccessChange, .securityIncident]

    private let service = StandInAlertService()
    private let knobs = Knobs()
    private var relayStore = MemoryRelayStateStore()
    private var windows: [UIWindow] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    // MARK: - stand-ins

    private static func prefs(_ tenant: NotificationTenant? = nil, enabled: Bool, kinds: Set<AlertKind>) -> TenantAlertPreferences {
        let tenant = tenant ?? home
        return TenantAlertPreferences(tenantId: tenant.id, label: tenant.label, enabled: enabled, kinds: kinds)
    }

    private static func namedThroughIntune(pin: String? = nil) -> ManagedConfiguration {
        var managed = ManagedConfiguration()
        managed.breakGlassUPNs = ["bg@contoso.com"]
        managed.tenantPin = pin
        return managed
    }

    /// Instant alerts on for `t-home` (pinned, with `pins` beside it) unless `on` is false,
    /// with the preferences in `preferences`, and a session there unless `session` is false.
    /// With a session, the saved customers are then read, as the root's `refreshTenants`
    /// does after the session is set, unless `customersKnown` is false.
    private func relay(on: Bool = true, pins: [String: String] = ["t-home": "pinned"], quiet: [String: [String]]? = nil,
                       preferences: any NotificationPreferencesStoring, session: Bool = true,
                       customersKnown: Bool = true, waitsForThePlan: Bool = false) -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.quietKinds." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let defaults = UserDefaults(suiteName: suite)!
        relayStore = MemoryRelayStateStore(on ? RelayState(
            keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
            deviceToken: String(repeating: "ab", count: 32), environment: RelayCoordinator.environment,
            pins: pins, quiet: quiet) : nil)
        if on {
            let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: "t-home")
            defaults.set(try? JSONEncoder().encode(answer), forKey: RelayCoordinator.stateKey)
            defaults.set(RelayCoordinator.digest("person-1"), forKey: RelayCoordinator.personKey)
            defaults.set(Date(), forKey: RelayCoordinator.checkInKey)
        }
        let service = service
        let knobs = knobs
        var dependencies = RelayDependencies(
            phone: RelayPhone(store: relayStore), defaults: defaults, preferences: preferences,
            send: { try service.send($0) },
            push: { on in
                // Apple's answer, at once.
                if on { knobs.alerts?.registered(token: Data(repeating: 0xab, count: 32)) }
            },
            reminder: { _ in })
        dependencies.turnedOffByOrganization = { false }
        dependencies.withholdAlertContent = { _ in }
        dependencies.notificationSettings = { .authorized }
        dependencies.askToNotify = { true }
        dependencies.managedConfiguration = { knobs.managed }
        dependencies.waitsForThePlan = waitsForThePlan
        let alerts = RelayCoordinator(dependencies)
        knobs.alerts = alerts
        if session {
            alerts.setup = setup()
            if customersKnown { alerts.customersLoaded(Array(knobs.customers)) }
        }
        return alerts
    }

    /// The saved customers are now `tenants`, as the root tells Instant alerts when it reads
    /// or changes them: the setup names them, and the coordinator writes.
    private func saved(_ tenants: Set<String>, _ alerts: RelayCoordinator) {
        knobs.customers = tenants
        alerts.customersLoaded(Array(tenants))
    }

    private func setup() -> InstantAlertsSetup {
        let knobs = knobs
        return InstantAlertsSetup(token: { _ in "stand-in" }, tenantId: "t-home", watching: { _, own in own },
                                  person: { "person-1" },
                                  customerName: { knobs.customers.contains($0) ? "Fabrikam" : nil })
    }

    private func store(_ tenants: TenantAlertPreferences...) -> InMemoryNotificationPreferencesStore {
        InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: tenants))
    }

    private func model(_ store: InMemoryNotificationPreferencesStore, relay: RelayCoordinator) -> NotificationsSettingsModel {
        let model = NotificationsSettingsModel(tenants: [Self.home, Self.customer], store: store, instantAlerts: relay,
                                               askToNotify: { true })
        model.loadIfNeeded()
        return model
    }

    private var quiet: [String: [String]] { RelayPhone(store: relayStore).quietKinds() }

    // MARK: - the kind switches and Notify me

    /// Notify me on, a kind switched off: that kind is quieted for the organization, and
    /// switched on again, it is not.
    func testAKindSwitchedOffIsQuietedAndOnAgainIsNot() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)
        XCTAssertEqual(quiet, [:], "every kind on: nothing quieted")

        model.setKind(.conditionalAccessChange, on: false, for: Self.home)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]])

        model.setKind(.securityIncident, on: false, for: Self.home)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]])

        model.setKind(.conditionalAccessChange, on: true, for: Self.home)
        XCTAssertEqual(quiet, ["t-home": ["securityIncident"]])
    }

    /// A kind Instant alerts do not carry changes nothing quieted.
    func testAKindInstantAlertsDoNotCarryQuietsNothing() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed.union([.serviceIncident])))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)

        model.setKind(.serviceIncident, on: false, for: Self.home)
        XCTAssertEqual(quiet, [:])
    }

    /// Notify me on quiets only the kinds turned off; off, every kind for that organization,
    /// whatever its kind switches say (decided by Connor 2026-12-04). A pinned customer with
    /// Notify me on keeps Instant alerts able to show something, so nothing is asked, and the
    /// customer's entry is untouched.
    func testNotifyMeOffQuietsEveryKindForThatOrganization() async {
        knobs.customers = ["t-customer"]
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn, .securityIncident]),
                          Self.prefs(Self.customer, enabled: true, kinds: Self.allRelayed))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs)
        let model = model(prefs, relay: alerts)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]])

        await model.setEnabled(false, for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff, "Instant alerts can still show the customer's: nothing asked")
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, false, "Notify me is off")
        XCTAssertTrue(alerts.isOn, "Instant alerts stay on")
        XCTAssertEqual(quiet, ["t-home": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]],
                       "Notify me off: every kind quieted, the kinds left on included")
        for kind in QuietKinds.relayed {
            XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: "t-home", severity: .high, quiet: quiet), .quiet, kind)
            XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: "t-customer", severity: .high, quiet: quiet), .show, kind)
        }

        await model.setEnabled(true, for: Self.home)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]], "on again: the kind switches decide")
    }

    /// The organization names break-glass accounts through Intune: Notify me off quiets every
    /// other kind and asks nothing, since a break-glass sign-in still shows.
    func testNotifyMeOffKeepsBreakGlassNamedThroughIntune() async {
        knobs.managed = Self.namedThroughIntune()
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)

        await model.setEnabled(false, for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff, "break-glass sign-ins still show: nothing asked")
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, false)
        XCTAssertTrue(alerts.isOn)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]])
        XCTAssertEqual(RelayDisplay.decide(kind: "breakGlassSignIn", tenant: "t-home", quiet: quiet), .show)
    }

    /// Notify me off for the only organization Instant alerts can show: asked first, and
    /// nothing changes before the answer. Cancel keeps Notify me on and the kinds as they
    /// were; Turn off leaves the service and deletes the item, quieted kinds and all.
    func testTheLastOrganizationOffAsksAndTurnOffLeavesTheService() async {
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn]))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)
        let before = quiet
        XCTAssertEqual(before, ["t-home": ["conditionalAccessChange", "securityIncident"]])

        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "asked")
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, true, "nothing changes before the answer")
        XCTAssertEqual(quiet, before)

        model.cancelInstantAlertsQuestion()
        XCTAssertNil(model.confirmingInstantAlertsOff)
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, true, "Cancel: Notify me stays on")
        XCTAssertTrue(alerts.isOn)
        XCTAssertEqual(quiet, before, "and the kinds as they were")

        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "asked again")
        await model.turnOffNotifications(for: Self.home)
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, false, "Turn off: Notify me is off")
        XCTAssertFalse(alerts.isOn, "and Instant alerts are off")
        XCTAssertFalse(alerts.phone.isOn, "with the item deleted")
        XCTAssertEqual(quiet, [:])
    }

    /// A customer pinned by an earlier build with Notify me off counts for nothing: the
    /// person's own organization off still leaves nothing to show, so it asks.
    func testAPinnedCustomerWithNotifyMeOffDoesNotStopTheQuestion() async {
        knobs.customers = ["t-customer"]
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: false, kinds: Self.allRelayed))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs)
        let model = model(prefs, relay: alerts)
        XCTAssertEqual(quiet, ["t-customer": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]])

        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home)
    }

    /// The order of two taps does not decide the question (R1-1): the person's own
    /// organization off first, with a pinned customer still on, asks nothing; the customer
    /// off next leaves nothing to show, so it asks, and nothing changes before the answer.
    /// Cancel keeps the customer's Notify me on; Turn off leaves the service.
    func testTheLastOrganizationOffAsksWhicheverIsTappedLast() async {
        knobs.customers = ["t-customer"]
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: Self.allRelayed))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs)
        let model = model(prefs, relay: alerts)

        await model.setEnabled(false, for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff, "the customer can still show: nothing asked")
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, false)
        let before = quiet

        await model.setEnabled(false, for: Self.customer)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.customer, "nothing left to show: asked")
        XCTAssertEqual(try? prefs.load().tenant("t-customer")?.enabled, true, "nothing changes before the answer")
        XCTAssertEqual(quiet, before)

        model.cancelInstantAlertsQuestion()
        XCTAssertEqual(try? prefs.load().tenant("t-customer")?.enabled, true, "Cancel: Notify me stays on")
        XCTAssertTrue(alerts.isOn)

        await model.setEnabled(false, for: Self.customer)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.customer, "asked again")
        await model.turnOffNotifications(for: Self.customer)
        XCTAssertEqual(try? prefs.load().tenant("t-customer")?.enabled, false, "Turn off: Notify me is off")
        XCTAssertFalse(alerts.isOn, "and Instant alerts are off")
        XCTAssertFalse(alerts.phone.isOn, "with the item deleted")
    }

    /// The ordinary 2.1 provider: a saved customer with Notify me on that is not pinned gets
    /// no Instant alerts on this phone, so the person's own organization off still asks.
    func testAnUnpinnedCustomerWithNotifyMeOnDoesNotStopTheQuestion() async {
        knobs.customers = ["t-customer"]
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: Self.allRelayed))
        let alerts = relay(pins: ["t-home": "pinned"], preferences: prefs)
        let model = model(prefs, relay: alerts)

        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home)
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, true, "nothing changes before the answer")
    }

    /// In demo the model has no Instant alerts, so a switch writes nothing to the relay.
    func testAModelWithoutInstantAlertsWritesNothing() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        _ = relay(preferences: prefs)
        let model = NotificationsSettingsModel(tenants: [Self.home], store: prefs, askToNotify: { true })
        model.loadIfNeeded()

        model.setKind(.conditionalAccessChange, on: false, for: Self.home)
        XCTAssertEqual(quiet, [:])
    }

    // MARK: - break-glass named through Intune

    /// The organization names break-glass accounts through Intune for this tenant: a
    /// break-glass sign-in is never quieted, its switch off or not.
    func testBreakGlassNamedThroughIntuneIsNeverQuieted() {
        knobs.managed = Self.namedThroughIntune()
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)

        model.setKind(.breakGlassSignIn, on: false, for: Self.home)
        model.setKind(.conditionalAccessChange, on: false, for: Self.home)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]])
    }

    /// The same when the organization pins this tenant, and not when it names accounts for
    /// another tenant, as `watchedUPNs` decides.
    func testBreakGlassFollowsTheManagedTenant() {
        let prefs = store(Self.prefs(enabled: true, kinds: []))
        knobs.managed = Self.namedThroughIntune(pin: "t-home")
        let alerts = relay(preferences: prefs)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]], "pinned to this tenant")

        knobs.managed = Self.namedThroughIntune(pin: "t-elsewhere")
        alerts.writeQuietKinds()
        XCTAssertEqual(quiet, ["t-home": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]],
                       "named for another tenant: the switch decides")

        knobs.managed = ManagedConfiguration()
        alerts.writeQuietKinds()
        XCTAssertEqual(quiet, ["t-home": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]], "none named")
    }

    // MARK: - at launch, after the managed configuration

    /// The launch's write reads the managed configuration first: a break-glass sign-in an
    /// earlier write quieted is shown once the organization names the accounts. Both launch
    /// writes: the session's (`setup`) and didFinishLaunching's (`watchOrganizationSettings`).
    func testTheLaunchWriteReadsTheManagedConfigurationFirst() {
        let stale = ["t-home": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]]
        let prefs = store(Self.prefs(enabled: true, kinds: []))
        let alerts = relay(quiet: stale, preferences: prefs, session: false)
        knobs.managed = Self.namedThroughIntune()
        alerts.setup = setup()
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]], "the session's write")

        try? RelayPhone(store: relayStore).setQuietKinds(stale["t-home"]!, for: "t-home")
        alerts.watchOrganizationSettings()
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]], "didFinishLaunching's write")
    }

    /// Without a session the launch writes nothing: the person's own organization is not
    /// known, and what is stored stays until the session's write.
    func testNoSessionWritesNothing() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(quiet: ["t-home": ["securityIncident"]], preferences: prefs, session: false)
        alerts.watchOrganizationSettings()
        XCTAssertEqual(quiet, ["t-home": ["securityIncident"]])
        alerts.setup = setup()
        XCTAssertEqual(quiet, [:])
    }

    /// Accounts named through Intune's app channel after launch: written again then.
    func testManagedAccountsArrivingAfterLaunchAreWritten() {
        let prefs = store(Self.prefs(enabled: true, kinds: []))
        let alerts = relay(preferences: prefs)
        alerts.watchOrganizationSettings()
        XCTAssertEqual(quiet, ["t-home": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]])

        knobs.managed = Self.namedThroughIntune()
        alerts.organizationSettingsChanged()
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]])
    }

    // MARK: - removal

    /// An organization removed from the phone while it is still pinned, so its alerts still
    /// arrive, has every kind quieted: by `forgetQuietKinds`, which the root's `forgetTenant`
    /// calls once the saved customers have changed, and by every later write, since it is no
    /// longer saved. No break-glass exception, even when the organization's Intune settings
    /// name accounts for it. The person's own organization is unchanged.
    func testARemovedOrganizationStillPinnedIsQuieted() {
        knobs.customers = ["t-customer"]
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn, .securityIncident]),
                          Self.prefs(Self.customer, enabled: true, kinds: Self.allRelayed))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]], "a saved customer with every kind on: nothing quieted")

        saved([], alerts)
        alerts.forgetQuietKinds(for: "t-customer")
        let every = ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"], "t-customer": every])
        for kind in QuietKinds.relayed {
            XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: "t-customer", severity: .high, quiet: quiet), .quiet, kind)
        }

        knobs.managed = Self.namedThroughIntune(pin: "t-customer")
        alerts.writeQuietKinds()
        XCTAssertEqual(quiet["t-customer"], every, "no break-glass exception for an organization removed from the phone")
        XCTAssertEqual(quiet["t-home"], ["conditionalAccessChange"], "the person's own is unchanged")

        saved(["t-customer"], alerts)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]], "saved again: its own preferences decide")
    }

    /// One removed from the phone and not pinned can open nothing on it: its entry is cleared.
    /// `forgetQuietKinds` for a customer still saved, or for the person's own organization,
    /// changes nothing.
    func testARemovedOrganizationNotPinnedIsCleared() {
        knobs.customers = ["t-customer"]
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn, .securityIncident]),
                          Self.prefs(Self.customer, enabled: true, kinds: []))
        // An entry an earlier write left for the customer, as when it was pinned.
        let alerts = relay(quiet: ["t-customer": ["securityIncident"]], preferences: prefs)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"],
                               "t-customer": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]])

        alerts.forgetQuietKinds(for: "t-customer")
        alerts.forgetQuietKinds(for: "t-home")
        XCTAssertEqual(quiet["t-customer"]?.count, 3, "still saved: unchanged")
        XCTAssertEqual(quiet["t-home"], ["conditionalAccessChange"], "the person's own: unchanged")

        saved([], alerts)
        alerts.forgetQuietKinds(for: "t-customer")
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]])
        alerts.writeQuietKinds()
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange"]], "no longer saved: not written back")
    }

    /// `forgetQuietKinds` writes a customer removed from the phone even when the preferences
    /// cannot be read, when the write the saved customers' change makes writes nothing.
    func testForgettingQuietsWhenThePreferencesCannotBeRead() {
        knobs.customers = ["t-customer"]
        let prefs = UnreadablePreferencesStore(store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                                                     Self.prefs(Self.customer, enabled: true, kinds: Self.allRelayed)))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs)
        XCTAssertEqual(quiet, [:])

        prefs.unreadable = true
        saved([], alerts)
        XCTAssertEqual(quiet, [:], "the preferences cannot be read: that write writes nothing")
        alerts.forgetQuietKinds(for: "t-customer")
        XCTAssertEqual(quiet, ["t-customer": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]])
    }

    /// A window's root over the customer list `tenants`, sharing `alerts`.
    private func root(_ tenants: LockableTenantStore, _ alerts: RelayCoordinator) -> AppRootModel {
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: alerts)
        root.tenantStoreStandIn = tenants
        return root
    }

    /// Removing a customer through the root writes at once: `forgetTenant` changes the saved
    /// customers, whose didSet writes, then calls `forgetQuietKinds`, which must not undo it.
    /// Which customers are saved comes from the root's list, read through `refreshTenants`:
    /// the setup here names none, as the root's own setup does once that root has gone.
    func testRemovingACustomerThroughTheRootWritesAtOnce() async {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: [.securityIncident]))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs, customersKnown: false)
        let tenants = LockableTenantStore([TenantReference(tenantId: "t-customer", label: "Fabrikam")])
        let root = root(tenants, alerts)

        await root.refreshTenants()
        XCTAssertEqual(quiet, ["t-customer": ["breakGlassSignIn", "conditionalAccessChange"]],
                       "saved on the root's list: its own preferences decide")

        root.forgetTenant("t-customer")
        XCTAssertEqual(tenants.tenants, [])
        XCTAssertEqual(quiet, ["t-customer": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]])
    }

    /// A customer list that cannot be read, as while the phone is locked, is not a list with
    /// nothing on it (loop 25 review, R1-1): at launch the customers stay unknown and every
    /// entry stays as stored; after a read, a pinned saved customer keeps the entry its
    /// preferences give it through a failed read, and a removal that cannot read the list
    /// changes neither the list nor its entry.
    func testACustomerListThatCannotBeReadChangesNothing() async {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: [.securityIncident]))
        let stored = ["t-customer": ["securityIncident"]]
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], quiet: stored, preferences: prefs,
                           customersKnown: false)
        let tenants = LockableTenantStore([TenantReference(tenantId: "t-customer", label: "Fabrikam")])
        let root = root(tenants, alerts)

        tenants.locked = true
        await root.refreshTenants()
        XCTAssertFalse(alerts.customersKnown, "a read that failed: still not known")
        XCTAssertEqual(quiet, stored, "nothing taken as removed")

        tenants.locked = false
        await root.refreshTenants()
        let fromPreferences = ["t-customer": ["breakGlassSignIn", "conditionalAccessChange"]]
        XCTAssertEqual(quiet, fromPreferences)

        tenants.locked = true
        await root.refreshTenants()
        XCTAssertEqual(quiet, fromPreferences, "a failed read after a good one: the customer is still saved")
        XCTAssertEqual(root.savedTenants.map(\.tenantId), ["t-customer"])
        root.forgetTenant("t-customer")
        XCTAssertEqual(quiet, fromPreferences, "a removal that cannot read the list changes nothing")
        XCTAssertEqual(tenants.tenants.map(\.tenantId), ["t-customer"])
    }

    /// Two windows, each with its own root over the one customer list (loop 25 review, R1-1).
    /// A customer removed in one window is quieted while the other still holds the list from
    /// before, and a customer still saved keeps its preferences after both roots have gone:
    /// the coordinator decides from the list it was last given, not from either root.
    func testTwoWindowsAndRootsThatHaveGone() async {
        let other = NotificationTenant(id: "t-other", label: "Northwind")
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: Self.allRelayed),
                          Self.prefs(other, enabled: true, kinds: [.securityIncident]))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned", "t-other": "pinned"], preferences: prefs,
                           customersKnown: false)
        let tenants = LockableTenantStore([TenantReference(tenantId: "t-customer", label: "Fabrikam"),
                                           TenantReference(tenantId: "t-other", label: "Northwind")])
        var first: AppRootModel? = root(tenants, alerts)
        var second: AppRootModel? = root(tenants, alerts)
        await first?.refreshTenants()
        await second?.refreshTenants()
        let otherFromPreferences = ["breakGlassSignIn", "conditionalAccessChange"]
        XCTAssertEqual(quiet, ["t-other": otherFromPreferences])

        first?.forgetTenant("t-customer")
        XCTAssertEqual(second?.savedTenants.count, 2, "the other window still holds the list from before")
        let every = ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]
        alerts.writeQuietKinds()
        XCTAssertEqual(quiet, ["t-customer": every, "t-other": otherFromPreferences])

        first = nil
        second = nil
        alerts.writeQuietKinds()
        XCTAssertEqual(quiet, ["t-customer": every, "t-other": otherFromPreferences],
                       "both roots gone: the saved customer is still saved, the removed one still quieted")
    }

    /// The question before Notify me goes off counts only what can still show: a pinned
    /// organization removed from the phone counts for nothing, with its stale Notify me on
    /// preference stored, and with the organization's Intune settings naming break-glass
    /// accounts for it. Saved again, its Notify me on counts.
    func testARemovedOrganizationDoesNotStopTheQuestion() async {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(NotificationTenant(id: "t-gone", label: "Gone"), enabled: true, kinds: Self.allRelayed))
        let alerts = relay(pins: ["t-home": "pinned", "t-gone": "pinned"], preferences: prefs)
        let model = model(prefs, relay: alerts)
        XCTAssertEqual(quiet, ["t-gone": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]])
        let current = try? prefs.load()

        XCTAssertFalse(alerts.showsAnythingWithNotifyMeOff(for: "t-home", in: current!))
        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "a stale Notify me on for a removed organization: asked")
        model.cancelInstantAlertsQuestion()

        knobs.managed = Self.namedThroughIntune(pin: "t-gone")
        XCTAssertFalse(alerts.showsAnythingWithNotifyMeOff(for: "t-home", in: current!))
        await model.setEnabled(false, for: Self.home)
        XCTAssertEqual(model.confirmingInstantAlertsOff, Self.home, "break-glass named for a removed organization: asked")
        model.cancelInstantAlertsQuestion()
        XCTAssertEqual(try? prefs.load().tenant("t-home")?.enabled, true, "nothing changed")

        knobs.managed = ManagedConfiguration()
        saved(["t-gone"], alerts)
        XCTAssertTrue(alerts.showsAnythingWithNotifyMeOff(for: "t-home", in: current!))
        await model.setEnabled(false, for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff, "saved again with Notify me on: it can still show, nothing asked")
    }

    /// The app's order at launch: the session is set while the saved customers are not yet
    /// read, then they are (loop 3 review, R1-1). In between, a pinned customer's entry and
    /// an entry for an organization gone both stay as stored; once the customers are known,
    /// the customer's is written from its preferences and the gone one is cleared.
    func testACustomerKeepsItsEntryUntilTheSavedCustomersAreRead() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: [.securityIncident]))
        let stored = ["t-customer": ["securityIncident"], "t-gone": ["conditionalAccessChange"]]
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], quiet: stored, preferences: prefs,
                           customersKnown: false)
        XCTAssertEqual(quiet, stored, "session set, customers not yet read: nothing dropped")

        saved(["t-customer"], alerts)
        XCTAssertEqual(quiet, ["t-customer": ["breakGlassSignIn", "conditionalAccessChange"]],
                       "customers read: the customer written from its preferences, the gone one cleared")
    }

    // MARK: - the plan (decided by Connor 2026-12-04)

    /// A lapse quiets every kind for every organization, a break-glass sign-in named through
    /// Intune included, and changes none of the stored preferences; the plan's return writes
    /// each organization again from them, exactly as before the lapse.
    func testALapseQuietsEveryKindAndARenewalGivesTheSwitchesBack() throws {
        knobs.customers = ["t-customer"]
        knobs.managed = Self.namedThroughIntune()
        let prefs = store(Self.prefs(enabled: true, kinds: [.securityIncident]),
                          Self.prefs(Self.customer, enabled: true, kinds: [.breakGlassSignIn, .conditionalAccessChange]))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs)
        let before = quiet
        XCTAssertEqual(before, ["t-home": ["conditionalAccessChange"], "t-customer": ["securityIncident"]],
                       "the switches' choice, with Intune's break-glass exception for the person's own")
        let stored = try prefs.load()

        alerts.planChanged(allows: false)
        XCTAssertTrue(alerts.notificationsPaused)
        let every = ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]
        XCTAssertEqual(quiet, ["t-home": every, "t-customer": every], "every kind, break-glass named through Intune included")
        XCTAssertEqual(try prefs.load(), stored, "no switch changed")

        alerts.planChanged(allows: true)
        XCTAssertFalse(alerts.notificationsPaused)
        XCTAssertEqual(quiet, before, "the plan back: written from the switches as they were")
        XCTAssertEqual(try prefs.load(), stored)
    }

    /// While the plan is lapsed, a change the person makes is kept and quiets nothing more,
    /// and the plan's return writes the switches as they are then.
    func testAChangeWhileLapsedIsWhatTheRenewalWrites() throws {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)
        alerts.planChanged(allows: false)
        model.setKind(.securityIncident, on: false, for: Self.home)
        XCTAssertEqual(quiet, ["t-home": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]], "still every kind")
        XCTAssertEqual(try prefs.load().tenant("t-home")?.kinds, [.breakGlassSignIn, .conditionalAccessChange])

        alerts.planChanged(allows: true)
        XCTAssertEqual(quiet, ["t-home": ["securityIncident"]])
    }

    /// A plan that is not confirmed, as before the App Store has answered or in a window
    /// signed out, neither pauses nor resumes; in the app, nothing is written until it is.
    func testAPlanNotConfirmedChangesNothing() throws {
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn]))
        let alerts = relay(preferences: prefs)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]])

        alerts.planChanged(allows: false, answered: false)
        XCTAssertFalse(alerts.notificationsPaused)
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]], "not yet answered: nothing quieted")

        alerts.planChanged(allows: false)
        alerts.planChanged(allows: true, answered: false)
        XCTAssertTrue(alerts.notificationsPaused, "a window signed out does not undo the lapse")
        XCTAssertEqual(quiet["t-home"]?.count, 3)

        // Through a root signed out: the plan is not confirmed there, so nothing changes.
        let saved = AlertsRunner.preferencesStore
        defer { AlertsRunner.preferencesStore = saved }
        AlertsRunner.preferencesStore = prefs
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: alerts)
        root.recomputeEntitlement()
        XCTAssertTrue(alerts.notificationsPaused)
        XCTAssertEqual(quiet["t-home"]?.count, 3)
        XCTAssertEqual(try prefs.load().tenant("t-home")?.enabled, true, "and no switch turned off")
    }

    /// The app's coordinator waits for the plan: what was stored stays, through the launch's
    /// writes, until the plan is confirmed, so a lapsed phone is not given its switches'
    /// choice for a moment at launch. Then it writes, by the plan.
    func testTheAppsCoordinatorWritesNothingUntilThePlanIsConfirmed() throws {
        let every = ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn]))
        for allows in [false, true] {
            let alerts = relay(quiet: ["t-home": every], preferences: prefs, session: false, waitsForThePlan: true)
            alerts.setup = setup()
            alerts.customersLoaded([])
            XCTAssertEqual(quiet, ["t-home": every], "launch writes wait for the plan")
            alerts.planChanged(allows: allows, answered: false)
            XCTAssertEqual(quiet, ["t-home": every], "not confirmed: still waiting")

            alerts.planChanged(allows: allows)
            XCTAssertEqual(quiet, allows ? ["t-home": ["conditionalAccessChange", "securityIncident"]] : ["t-home": every],
                           "allows \(allows)")
        }
    }

    /// What Instant alerts say they show, by the plan: paused while lapsed, not "Notify me is
    /// off" or "every kind is turned off"; the switches' own line once the plan is back.
    func testShownHereSaysPausedWhileLapsed() throws {
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn]))
        let alerts = relay(preferences: prefs)
        let preferences = try prefs.load()
        XCTAssertEqual(alerts.shownHere(for: "t-home", in: preferences).text, "Shown here: Break-glass sign-ins")

        alerts.planChanged(allows: false)
        let paused = alerts.shownHere(for: "t-home", in: preferences)
        XCTAssertEqual(paused.text, RelaySettingsSection.pausedWithThePlan)
        XCTAssertTrue(paused.warning)
        XCTAssertEqual(RelaySettingsSection.pausedWithThePlan, "Instant alerts are part of Pro, so they are paused. Alerts that arrive show only as a silent notification, with none of their words, and this phone does not check in with Kainor's alert service, which removes a phone 30 days after its last check-in. When Pro is active again, they show as you set them, with nothing to turn back on.")

        alerts.planChanged(allows: true)
        XCTAssertEqual(alerts.shownHere(for: "t-home", in: preferences).text, "Shown here: Break-glass sign-ins")
    }

    /// An entry left for an organization no longer pinned or saved goes at the next write.
    func testAnEntryForAnOrganizationGoneIsCleared() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: []))
        _ = relay(quiet: ["t-customer": ["securityIncident"]], preferences: prefs)
        XCTAssertEqual(quiet, [:])
    }

    /// Erasing turns Instant alerts off, and the item goes with every quieted kind in it.
    func testTurningOffRemovesEveryQuietedKind() async {
        let prefs = store(Self.prefs(enabled: true, kinds: []))
        let alerts = relay(preferences: prefs)
        XCTAssertFalse(quiet.isEmpty)

        await alerts.turnOff()
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertEqual(quiet, [:])
    }

    // MARK: - turning on and the pin

    /// Turning on makes a fresh state with nothing quieted, and the kinds are written after
    /// it, even when the registration then fails.
    func testTurningOnWritesAfterTheFreshState() async {
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn]))
        let alerts = relay(on: false, preferences: prefs)
        service.unreachable = true

        await alerts.turnOn()
        XCTAssertTrue(alerts.phone.isOn, "the key was made")
        XCTAssertEqual(quiet, ["t-home": ["conditionalAccessChange", "securityIncident"]])
    }

    /// The registration's pin writes the kinds again from what is chosen now.
    func testThePinWritesTheKindsAgain() async throws {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        XCTAssertEqual(quiet, [:])
        // Chosen elsewhere, without a write: the background check's store, say.
        try prefs.save(NotificationPreferences(tenants: [Self.prefs(enabled: true, kinds: [.securityIncident])]))

        let code = try alerts.phone.pairingCode()
        await alerts.register(code, setup: setup(), interactive: false)
        XCTAssertTrue(alerts.isRegistered)
        XCTAssertEqual(quiet, ["t-home": ["breakGlassSignIn", "conditionalAccessChange"]])
    }

    /// The whole turn-on, registration and pin included, with every kind on: nothing quieted.
    func testTurningOnAndRegisteringWithEveryKindOnQuietsNothing() async {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(on: false, preferences: prefs)

        await alerts.turnOn()
        XCTAssertTrue(alerts.isRegistered)
        XCTAssertEqual(quiet, [:], "every kind on")
    }

    // MARK: - Settings

    /// What the line under the Instant alerts switch says in each case.
    func testShownHereSaysWhatThisPhoneShows() {
        let alerts = relay(preferences: store())
        func line(_ prefs: TenantAlertPreferences) -> (String, Bool) {
            let said = alerts.shownHere(for: "t-home", in: NotificationPreferences(tenants: [prefs]))
            return (said.text, said.warning)
        }

        XCTAssertTrue(line(Self.prefs(enabled: true, kinds: [.breakGlassSignIn, .securityIncident]))
                      == ("Shown here: Break-glass sign-ins, High-severity security incidents", false))
        XCTAssertTrue(line(Self.prefs(enabled: true, kinds: Self.allRelayed))
                      == ("Shown here: Break-glass sign-ins, Conditional Access changes, High-severity security incidents", false))
        XCTAssertTrue(line(Self.prefs(enabled: false, kinds: []))
                      == ("Notify me is off for this organization, so Instant alerts arrive silently.", true),
                      "Notify me off: nothing shows, and the warning says why")
        XCTAssertTrue(line(Self.prefs(enabled: false, kinds: Self.allRelayed))
                      == ("Notify me is off for this organization, so Instant alerts arrive silently.", true),
                      "Notify me off with every kind on: still nothing shows")
        XCTAssertTrue(alerts.shownHere(for: "t-home", in: NotificationPreferences()) == ("Notify me is off for this organization, so Instant alerts arrive silently.", true),
                      "no preferences for the organization is Notify me off")
        XCTAssertTrue(line(Self.prefs(enabled: true, kinds: [.serviceIncident]))
                      == ("Every kind is turned off, so Instant alerts arrive silently.", true))

        knobs.managed = Self.namedThroughIntune()
        XCTAssertTrue(line(Self.prefs(enabled: true, kinds: [])) == ("Shown here: Break-glass sign-ins", false),
                      "break-glass named through Intune always shows")
        XCTAssertTrue(line(Self.prefs(enabled: false, kinds: Self.allRelayed)) == ("Shown here: Break-glass sign-ins", false),
                      "with Notify me off too")
    }

    /// The line under each kind's switch, while Instant alerts are on for the organization.
    func testTheLineUnderEachKindSwitch() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)

        XCTAssertEqual(model.instantAlertsLine(for: .conditionalAccessChange, tenant: Self.home),
                       "Turning this off also quiets Instant alerts of this kind.")
        XCTAssertEqual(model.instantAlertsLine(for: .securityIncident, tenant: Self.home),
                       "Turning this off also quiets Instant alerts of this kind.")
        XCTAssertEqual(model.instantAlertsLine(for: .breakGlassSignIn, tenant: Self.home),
                       "Turning this off also quiets Instant alerts of this kind.")
        XCTAssertNil(model.instantAlertsLine(for: .serviceIncident, tenant: Self.home), "not a kind Instant alerts carry")
        XCTAssertNil(model.instantAlertsLine(for: .conditionalAccessChange, tenant: Self.customer), "not the organization they act on")

        knobs.managed = Self.namedThroughIntune()
        XCTAssertEqual(model.instantAlertsLine(for: .breakGlassSignIn, tenant: Self.home),
                       "Instant alerts still show break-glass sign-ins, because your organization names break-glass accounts through Intune.")
    }

    /// With Instant alerts off, no kind's switch speaks of them.
    func testNoKindLineWithInstantAlertsOff() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(on: false, preferences: prefs)
        let model = model(prefs, relay: alerts)
        XCTAssertNil(model.instantAlertsLine(for: .conditionalAccessChange, tenant: Self.home))
    }

    /// The page as Settings lays it out says both, as VoiceOver reads them: the line under
    /// the switch, and the line inside a kind switch's label.
    func testThePageShowsTheLines() async throws {
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn, .securityIncident]))
        let alerts = relay(preferences: prefs)
        try await withAccessibility {
            let window = try host(store: prefs, relay: alerts)
            let said = labels(window)
            XCTAssertTrue(said.contains { $0.contains("Shown here: Break-glass sign-ins, High-severity security incidents") }, "\(said)")
            XCTAssertTrue(said.contains { $0.hasPrefix("Conditional Access changes") && $0.contains("also quiets Instant alerts of this kind") }, "\(said)")
            XCTAssertFalse(said.contains { $0.hasPrefix("Service health incidents") && $0.contains("Instant alerts") }, "\(said)")
        }
    }

    /// Every kind off with Notify me on: the warning, on the page.
    func testThePageWarnsWhenEveryKindIsOff() async throws {
        let prefs = store(Self.prefs(enabled: true, kinds: []))
        let alerts = relay(preferences: prefs)
        try await withAccessibility {
            let window = try host(store: prefs, relay: alerts)
            let said = labels(window)
            XCTAssertTrue(said.contains { $0.contains("Every kind is turned off, so Instant alerts arrive silently.") }, "\(said)")
            XCTAssertFalse(said.contains { $0.contains("Shown here") }, "\(said)")
        }
    }

    /// Instant alerts that have a problem, so nothing arrives yet: the page does not say what
    /// this phone shows (loop 3 review, R1-4).
    func testThePageSaysNothingShownWhileInstantAlertsAreNotRegistered() async throws {
        let prefs = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn, .securityIncident]))
        let alerts = relay(on: false, preferences: prefs)
        service.unreachable = true
        await alerts.turnOn()
        XCTAssertTrue(alerts.isOn)
        XCTAssertFalse(alerts.isRegistered)
        XCTAssertNotNil(alerts.problem, "the service could not be reached")
        try await withAccessibility {
            let window = try host(store: prefs, relay: alerts)
            let said = labels(window)
            XCTAssertFalse(said.contains { $0.contains("Shown here") }, "\(said)")
            XCTAssertTrue(said.contains { $0.hasPrefix("Conditional Access changes") }, "the page is there: \(said)")
        }
    }

    // MARK: - in front, and the kinds' names

    /// A quiet stub in front is not presented; everything else is, as before.
    func testAQuietStubInFrontIsNotPresented() {
        XCTAssertEqual(MutedAlerts.presentation(forThread: RelayStub.quiet.threadIdentifier), [])
        XCTAssertEqual(MutedAlerts.presentation(forThread: "relay-t-home"), [.banner, .list])
        XCTAssertEqual(MutedAlerts.presentation(forThread: "relay-muted-not"), [.banner, .list])
        XCTAssertEqual(MutedAlerts.presentation(forThread: ""), [.banner, .list])
    }

    /// The kinds the relay quiets are kinds the app has a switch for (loop 1 note).
    func testTheRelayedKindsAreAlertKinds() {
        XCTAssertTrue(QuietKinds.relayed.isSubset(of: Set(AlertKind.allCases.map(\.rawValue))))
        XCTAssertTrue(QuietKinds.relayed.contains(QuietKinds.breakGlass))
    }

    // MARK: - the incident severity choice (V2.1-PLAN.md, item 16)

    private var floors: [String: RelayIncidentSeverity] { RelayPhone(store: relayStore).incidentFloors() }

    private static func prefs(_ tenant: NotificationTenant? = nil, enabled: Bool, kinds: Set<AlertKind>,
                              incidents: IncidentSeverityChoice) -> TenantAlertPreferences {
        var value = prefs(tenant, enabled: enabled, kinds: kinds)
        value.incidentSeverity = incidents
        return value
    }

    /// The choice on the Notifications page writes the floor: high for high only, none for
    /// high and medium, and it is kept in the notification preferences.
    func testTheChoiceWritesTheFloor() throws {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)
        XCTAssertEqual(floors, ["t-home": .high], "high only, the default, is written at the session's write")

        model.setIncidentSeverity(.highAndMedium, for: Self.home)
        XCTAssertEqual(floors, [:])
        XCTAssertEqual(try prefs.load().tenant("t-home")?.incidentSeverity, .highAndMedium)
        XCTAssertEqual(quiet, [:], "the kinds are not touched")

        model.setIncidentSeverity(.highOnly, for: Self.home)
        XCTAssertEqual(floors, ["t-home": .high])
        XCTAssertEqual(try prefs.load().tenant("t-home")?.incidentSeverity, .highOnly)
    }

    /// Notify me off: no floor, as every incident is quieted then; on again, the choice's floor.
    func testNotifyMeOffWritesNoFloor() async {
        knobs.managed = Self.namedThroughIntune()
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs)
        let model = model(prefs, relay: alerts)
        XCTAssertEqual(floors, ["t-home": .high])

        await model.setEnabled(false, for: Self.home)
        XCTAssertNil(model.confirmingInstantAlertsOff)
        XCTAssertEqual(floors, [:])
        XCTAssertEqual(quiet["t-home"], ["conditionalAccessChange", "securityIncident"], "every incident quieted instead")

        await model.setEnabled(true, for: Self.home)
        XCTAssertEqual(floors, ["t-home": .high])
    }

    /// A phone whose item an earlier rule wrote, with nothing quieted for an organization
    /// whose Notify me is off: until the next write its alerts show in full; the launch's
    /// write (the session, then the saved customers) quiets every kind.
    func testAnEarlierRulesStateQuietsAtTheNextWrite() {
        let prefs = store(Self.prefs(enabled: false, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs, session: false)
        XCTAssertEqual(quiet, [:], "as the earlier rule left it")
        XCTAssertEqual(RelayDisplay.decide(kind: "conditionalAccessChange", tenant: "t-home", quiet: quiet), .show,
                       "before the write, the extension shows it")

        alerts.setup = setup()
        alerts.customersLoaded([])
        XCTAssertEqual(quiet, ["t-home": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]])
        XCTAssertEqual(RelayDisplay.decide(kind: "conditionalAccessChange", tenant: "t-home", quiet: quiet), .quiet)
    }

    /// State written before the choice has no floor, so a medium incident shows there until
    /// the app writes; the first write is the person's choice.
    func testStateWithoutAFloorShowsMediumUntilTheAppWrites() {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed))
        let alerts = relay(preferences: prefs, session: false)
        XCTAssertEqual(floors, [:])
        XCTAssertEqual(RelayDisplay.decide(kind: "securityIncident", tenant: "t-home", severity: .medium,
                                           quiet: quiet, incidentFloor: floors), .show)

        alerts.setup = setup()
        alerts.customersLoaded([])
        XCTAssertEqual(floors, ["t-home": .high])
        XCTAssertEqual(RelayDisplay.decide(kind: "securityIncident", tenant: "t-home", severity: .medium,
                                           quiet: quiet, incidentFloor: floors), .quiet)
    }

    /// Turning on and the registration's pin write the floor, as they write the kinds.
    func testTurningOnAndThePinWriteTheFloor() async throws {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed, incidents: .highOnly))
        let alerts = relay(on: false, preferences: prefs)

        await alerts.turnOn()
        XCTAssertTrue(alerts.isRegistered)
        XCTAssertEqual(floors, ["t-home": .high], "the fresh state has none; the write after turning on gives it")

        // Chosen elsewhere, without a write.
        try prefs.save(NotificationPreferences(tenants: [Self.prefs(enabled: true, kinds: Self.allRelayed, incidents: .highAndMedium)]))
        let code = try alerts.phone.pairingCode()
        await alerts.register(code, setup: setup(), interactive: false)
        XCTAssertEqual(floors, [:], "the pin writes the choice now: high and medium, no floor")
    }

    /// An organization removed from the phone loses its floor, by `forgetQuietKinds` and by
    /// a later write once it is no longer saved: while pinned it has every kind quieted
    /// instead, and gone, with only a floor stored, it is cleared.
    func testARemovedOrganizationLosesItsFloor() {
        knobs.customers = ["t-customer"]
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed),
                          Self.prefs(Self.customer, enabled: true, kinds: Self.allRelayed))
        let alerts = relay(pins: ["t-home": "pinned", "t-customer": "pinned"], preferences: prefs)
        XCTAssertEqual(floors, ["t-home": .high, "t-customer": .high])
        XCTAssertEqual(quiet, [:])

        saved([], alerts)
        alerts.forgetQuietKinds(for: "t-customer")
        XCTAssertEqual(floors, ["t-home": .high])
        XCTAssertEqual(quiet, ["t-customer": ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]],
                       "still pinned: every kind quieted in place of the floor")

        try? RelayPhone(store: relayStore).setQuietKinds([], incidentFloor: .high, for: "t-gone")
        alerts.writeQuietKinds()
        XCTAssertEqual(floors, ["t-home": .high],
                       "the customer no longer saved is not written back, and an organization gone, with only a floor stored, is cleared")
    }

    /// In demo the model has no Instant alerts, so the choice writes nothing to the relay.
    func testTheChoiceInDemoWritesNothing() throws {
        let prefs = store(Self.prefs(enabled: true, kinds: Self.allRelayed, incidents: .highAndMedium))
        _ = relay(preferences: prefs, session: false)
        let model = NotificationsSettingsModel(tenants: [Self.home], store: prefs, askToNotify: { true })
        model.loadIfNeeded()

        model.setIncidentSeverity(.highOnly, for: Self.home)
        XCTAssertEqual(floors, [:])
        XCTAssertEqual(try prefs.load().tenant("t-home")?.incidentSeverity, .highOnly, "the choice is still kept")
    }

    /// The line under the Instant alerts switch names the severities shown.
    func testShownHereNamesTheSeverities() {
        let alerts = relay(preferences: store())
        func line(_ prefs: TenantAlertPreferences) -> String {
            alerts.shownHere(for: "t-home", in: NotificationPreferences(tenants: [prefs])).text
        }
        XCTAssertEqual(line(Self.prefs(enabled: true, kinds: [.securityIncident], incidents: .highOnly)),
                       "Shown here: High-severity security incidents")
        XCTAssertEqual(line(Self.prefs(enabled: true, kinds: [.securityIncident], incidents: .highAndMedium)),
                       "Shown here: High and medium-severity security incidents")
        XCTAssertEqual(line(Self.prefs(enabled: true, kinds: [.breakGlassSignIn], incidents: .highAndMedium)),
                       "Shown here: Break-glass sign-ins", "incidents turned off are not shown, whatever the severity")
    }

    /// The page shows the choice under the incidents switch only while that switch is on,
    /// and the switch's title follows it.
    func testThePageShowsTheChoiceAndTheTitleFollowsIt() async throws {
        let prefs = store(Self.prefs(enabled: true, kinds: [.securityIncident], incidents: .highAndMedium))
        let alerts = relay(preferences: prefs)
        try await withAccessibility {
            let window = try host(store: prefs, relay: alerts)
            let said = labels(window)
            XCTAssertTrue(said.contains { $0.hasPrefix("High and medium-severity security incidents") }, "\(said)")
            XCTAssertTrue(said.contains { $0.contains("An open incident of high or medium severity appears.") }, "\(said)")
            XCTAssertFalse(said.contains { $0.hasPrefix("High-severity security incidents") }, "\(said)")
            XCTAssertTrue(said.contains { $0.contains("Severity") && !$0.contains("severity security") }, "the choice: \(said)")
            XCTAssertTrue(said.contains { $0.contains("Shown here: High and medium-severity security incidents") }, "\(said)")
        }

        let off = store(Self.prefs(enabled: true, kinds: [.breakGlassSignIn]))
        let offAlerts = relay(preferences: off)
        try await withAccessibility {
            let window = try host(store: off, relay: offAlerts)
            let said = labels(window)
            XCTAssertTrue(said.contains { $0.hasPrefix("High-severity security incidents") }, "\(said)")
            XCTAssertFalse(said.contains { $0 == "Severity" || $0.hasPrefix("Severity") }, "no choice with the switch off: \(said)")
        }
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

    private func host(store: InMemoryNotificationPreferencesStore, relay: RelayCoordinator) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: scene.screen.bounds.width, height: 4_000)
        let page = NavigationStack {
            SettingsNotificationsPage(notificationTenants: [Self.home], notificationsStore: store, isPro: true, isDemo: false,
                                      relay: relay, askToNotify: { true })
        }
        .dynamicTypeSize(.large)
        window.rootViewController = UIHostingController(rootView: page)
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        window.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        return window
    }

    private func elements(_ object: NSObject, where matches: (NSObject) -> Bool) -> [NSObject] {
        if let view = object as? UIView, view.isHidden || view.alpha < 0.01 { return [] }
        var all: [NSObject] = []
        if matches(object) { all.append(object) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += elements(element, where: matches) }
        if let view = object as? UIView { for subview in view.subviews { all += elements(subview, where: matches) } }
        return all
    }

    private func labels(_ window: UIWindow) -> [String] {
        guard let root = window.rootViewController?.view else { return [] }
        return elements(root) {
            let frame = $0.accessibilityFrame
            return !($0.accessibilityLabel ?? "").isEmpty && !frame.isEmpty && window.bounds.intersects(frame)
        }.compactMap(\.accessibilityLabel)
    }
}
