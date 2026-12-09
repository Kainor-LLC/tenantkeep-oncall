import XCTest
import AuthKit
import NotificationsKit
import RelayKit
import SavedSearchKit
import LicensingKit
import SubscriptionKit
@testable import TenantKeepOnCall

// A3b: customer organizations under the organization's own app registrations.
//
// An organization's own apps sign in at its own tenant and reach no customer, and sending a
// customer through Kainor's registrations instead would need a second sign-in kept apart
// from the organization's, which nothing keeps apart today. So while they are in use there
// are no customers: the picker says so, a switch to one (from the picker, a tapped alert or
// a saved search) is refused before the sign-in manager is asked, and a saved search runs in
// the person's own organization alone. Going home still works.
//
// The stand-in sign-in manager below commits every switch it is asked for and notes, for
// each, the read client ID the source in use would send it through, as `MSALAuthManager`
// reads the source for every request. It does NOT refuse a customer itself, so a customer
// request the root let through would show here under the organization's client ID.
//
// What no test here reaches: the sign-in library's manager's own refusal
// (`MSALAuthManager.client(for:tenant:)`, `probe` and `setActiveTenant`), which needs MSAL
// and a device. The rule it asks, `RegistrationSource.reaches`, is run in AuthKitTests'
// MSPUnderConfigurationTests.

private let home = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
private let customer = "9b1e3c55-0d7a-4f43-8e57-2a6c0f4d9e11"
private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                  username: "admin@contoso.com")
private let readApp = "11111111-2222-4333-8444-555555555555"
private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"
private let kainorRead = AppRegistration.read.clientId

/// The sign-in manager, stood in for. It acts as `person` on the ledger, commits every switch
/// it is asked for, and notes each switch and each named-tenant token request with the read
/// client ID the source in use resolves at that moment.
private actor SwitchingSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private let inUse: RegistrationsInUse
    private var signedIn = SignedInPerson()
    private var active: String?
    /// Each switch, as (tenant asked for, or "home" for a return home; read client ID).
    private(set) var asked: [(tenant: String, clientId: String?)] = []
    /// Each token request for one named tenant (a saved search, the background check, the
    /// root's own requests at home), the same way.
    private(set) var silent: [(tenant: String, clientId: String?)] = []

    init(ledger: SharedSessionLedger, inUse: RegistrationsInUse) {
        self.ledger = ledger
        self.inUse = inUse
    }

    var currentAccount: AdminAccount? { signedIn.current(in: ledger) }
    var operatingTenantId: String? {
        guard let account = currentAccount else { return nil }
        return active ?? account.tenantId.lowercased()
    }
    var currentSession: (account: AdminAccount, session: Int)? { signedIn.currentSession(in: ledger) }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var lastSessionStanding: SessionStanding? { nil }
    var grantedReadScopes: [String]? { nil }
    var pendingReadUpdate: ReadUpdate? { nil }

    func restoreSession() async -> AdminAccount? {
        signedIn.set(person, in: ledger)
        return person
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        signedIn.set(person, in: ledger)
        return (person, nil)
    }
    func refuseSignIn(account: AdminAccount) async throws { end() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {
        guard currentAccount != nil else { throw AuthError.noAccount }
        asked.append((tenantId?.lowercased() ?? "home", inUse.source.clientId(for: .read)))
        active = tenantId?.lowercased()
    }
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool {
        end()
        return true
    }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        silent.append((tenantId.lowercased(), inUse.source.clientId(for: .read)))
        throw AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws { end() }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { nil }

    private func end() {
        ledger.endSession()
        signedIn.set(nil, in: ledger)
        active = nil
    }
}

@MainActor
final class MSPUnderConfigurationTests: XCTestCase {

    private var preferencesBefore: (any NotificationPreferencesStoring)?
    private var roots: [AppRootModel] = []

    override func setUp() async throws {
        try await super.setUp()
        preferencesBefore = AlertsRunner.preferencesStore
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore()
    }

    override func tearDown() async throws {
        for root in roots { root.wentToBackground() }
        roots = []
        if let preferencesBefore { AlertsRunner.preferencesStore = preferencesBefore }
        try await super.tearDown()
    }

    private func organization() throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: home, readClientId: readApp, writeClientId: writeApp, origin: .enteredInApp)
    }

    private func relay() -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.mspUnderConfiguration." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore()), defaults: UserDefaults(suiteName: suite)!,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { _ in throw URLError(.notConnectedToInternet) }, push: { _ in }, reminder: { _ in }))
    }

    /// A root restored as `person`, with `customer` saved, under `source`.
    private func root(under source: RegistrationSource) async throws -> (AppRootModel, SwitchingSignIn, OrganizationRegistrationStore) {
        let ledger = SharedSessionLedger()
        let inUse = RegistrationsInUse(defaults: nil)
        inUse.adopt(source)
        let signIn = SwitchingSignIn(ledger: ledger, inUse: inUse)
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger, relay: relay(), signIn: signIn)
        let suite = "TenantKeepOnCallTests.mspUnderConfiguration.store." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        let store = OrganizationRegistrationStore(defaults: defaults)
        if let organization = source.organization { _ = store.save(organization) }
        root.registrationStore = store
        root.registrationsInUse = inUse
        root.managedSignIn = { .absent }
        root.tokenRequests = TokenRequestsInFlight()
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        roots.append(root)
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person))
        root.rememberTenant(TenantReference(tenantId: customer, label: "fabrikam.com"))
        return (root, signIn, store)
    }

    /// The control: with Kainor's registrations, out to the customer and back home, each
    /// through Kainor's read client ID, and a saved search runs in both organizations.
    func testWithKainorsRegistrationsACustomerIsSwitchedToAndBack() async throws {
        let (root, signIn, _) = try await root(under: .kainor)

        let away = await root.switchTenant(to: customer)
        XCTAssertEqual(away, .switched)
        XCTAssertTrue(root.isOperatingAwayFromHome)
        let back = await root.switchTenant(to: nil)
        XCTAssertEqual(back, .switched)
        XCTAssertFalse(root.isOperatingAwayFromHome)

        let asked = await signIn.asked
        XCTAssertEqual(asked.map(\.tenant), [customer, "home"])
        XCTAssertEqual(asked.map(\.clientId), [kainorRead, kainorRead])
        XCTAssertEqual(root.crossTenantTargets.map(\.tenantId), [home, customer])
        XCTAssertEqual(root.notificationTenants.map(\.id), [home, customer])
    }

    /// Under the organization's own: the switch out is refused before the manager is asked,
    /// with the words for it, and the app stays at home; the return home goes through the
    /// organization's read app. No request for the customer is made under any client ID.
    func testUnderTheOrganizationsOwnACustomerIsRefusedAndHomeStillWorks() async throws {
        let (root, signIn, _) = try await root(under: RegistrationSource(organization: try organization()))

        let away = await root.switchTenant(to: customer)
        XCTAssertEqual(away, .failed(RegistrationSource.customersUnavailable))
        XCTAssertEqual(away.failure(typed: "fabrikam.com"), SwitchFailure.customersUnavailable)
        XCTAssertEqual(away.failure(typed: "fabrikam.com")?.title, "Customer organizations are not available")
        XCTAssertFalse(root.isOperatingAwayFromHome)
        XCTAssertEqual(root.operatingTenantId?.lowercased(), home)

        let back = await root.switchTenant(to: nil)
        XCTAssertEqual(back, .switched)

        let asked = await signIn.asked
        let silent = await signIn.silent
        XCTAssertFalse(asked.contains { $0.tenant == customer }, "no switch asked for the customer")
        XCTAssertFalse(silent.contains { $0.tenant == customer }, "no token asked for the customer")
        XCTAssertEqual(asked.map(\.tenant), ["home"])
        XCTAssertEqual(asked.map(\.clientId), [readApp], "home through the organization's read app")
    }

    /// A saved search under the organization's own runs in the person's own organization
    /// alone, so its silent requests never name the customer; the customer stays saved.
    func testUnderTheOrganizationsOwnASavedSearchRunsAtHomeAlone() async throws {
        let (root, _, _) = try await root(under: RegistrationSource(organization: try organization()))
        XCTAssertEqual(root.crossTenantTargets.map(\.tenantId), [home])
        XCTAssertEqual(root.savedTenants.map(\.tenantId), [customer], "kept on the device")
    }

    /// Notifications offers a switch for the person's own organization alone under the
    /// organization's own, so no switch is offered for a check that cannot run (R1-1).
    func testUnderTheOrganizationsOwnNotificationsOfferHomeAlone() async throws {
        let (root, _, _) = try await root(under: RegistrationSource(organization: try organization()))
        XCTAssertEqual(root.notificationTenants.map(\.id), [home])
        XCTAssertEqual(root.savedTenants.map(\.tenantId), [customer], "kept on the device")
    }

    /// Working in the customer through Kainor's, then the organization's own put in use (A2's
    /// change: sign out, every cache emptied) and a sign-in: the customer is refused and no
    /// request for it goes through the organization's read app. Cleared again, it is reached
    /// through Kainor's once more.
    func testOutThroughKainorsThenTheOrganizationsOwnThenBack() async throws {
        let (root, signIn, _) = try await root(under: .kainor)
        let first = await root.switchTenant(to: customer)
        XCTAssertEqual(first, .switched)

        let entered = await root.useOrganizationRegistration(try organization())
        XCTAssertTrue(entered)
        XCTAssertEqual(root.mode, .signedOut)
        await root.signIn()
        XCTAssertEqual(root.mode, .live(person))
        XCTAssertFalse(root.isOperatingAwayFromHome, "a sign-in starts at home")

        let refused = await root.switchTenant(to: customer)
        XCTAssertEqual(refused, .failed(RegistrationSource.customersUnavailable))

        let cleared = await root.useOrganizationRegistration(nil)
        XCTAssertTrue(cleared)
        await root.signIn()
        let again = await root.switchTenant(to: customer)
        XCTAssertEqual(again, .switched)

        let asked = await signIn.asked
        let silent = await signIn.silent
        XCTAssertFalse((asked + silent).contains { $0.tenant == customer && $0.clientId == readApp },
                       "a customer never through the organization's read app")
        XCTAssertEqual(asked.filter { $0.tenant == customer }.map(\.clientId), [kainorRead, kainorRead])
    }
}

// The background check under the organization's own app registrations (R1-1). It never goes
// through the root's switch: it asks the sign-in manager for each organization with
// notifications on, and the manager refuses a customer with
// `RegistrationSource.customersUnavailable`, which the run would read as Microsoft not being
// reached and, after three runs, say so. So the run leaves customers out: no request for one,
// no count of runs that could not reach it, no notice. The stand-in below refuses a customer
// as the manager does and the person's own organization as a lost connection, so the run's
// count of unreached runs shows which organizations it checked.

/// A signed-in `person` whose silent requests fail: a customer as the sign-in manager refuses
/// it under the organization's own, the home organization as a lost connection. Notes the
/// tenant of every request.
private final class RefusingCustomersAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var tenants: [String] = []
    var asked: [String] { lock.withLock { tenants } }
    var currentAccount: AdminAccount? { get async { person } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        lock.withLock { tenants.append(tenantId.lowercased()) }
        if tenantId.lowercased() == home { throw URLError(.notConnectedToInternet) }
        throw RegistrationSource.customersUnavailable
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

@MainActor
final class MSPBackgroundCheckUnderConfigurationTests: XCTestCase {
    private var saved: (any NotificationPreferencesStoring, any LastSeenStoring, any AlertCheckLogging, SessionEndRecord, Bool,
                        @MainActor () async -> AlertsRunner.Plan, RegistrationsInUse)!

    override func setUp() async throws {
        try await super.setUp()
        saved = (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds,
                 DigestAlerts.isOn, AlertsRunner.currentPlan, AlertsRunner.registrationsInUse)
        let name = "MSPBackgroundCheckUnderConfigurationTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let store = UserDefaultsLastSeenStore(defaults: defaults)
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: home, label: "contoso.com", enabled: true, kinds: [.serviceIncident, .breakGlassSignIn],
                                   breakGlassUPNs: ["bg@contoso.com"]),
            TenantAlertPreferences(tenantId: customer, label: "fabrikam.com", enabled: true, kinds: [.serviceIncident, .breakGlassSignIn],
                                   breakGlassUPNs: ["bg@fabrikam.com"]),
        ]))
        AlertsRunner.lastSeen = store
        AlertsRunner.checkLog = store
        AlertsRunner.sessionEnds = SessionEndRecord(defaults: defaults)
        // The digest reads public feeds over the network: not here.
        DigestAlerts.isOn = false
        AlertsRunner.currentPlan = {
            AlertsRunner.Plan(subscription: SubscriptionEntitlement(activeProducts: [.proMonthly]), licenceTier: { _ in .free },
                              licenceBoundTo: nil)
        }
    }

    override func tearDown() async throws {
        (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds, DigestAlerts.isOn,
         AlertsRunner.currentPlan, AlertsRunner.registrationsInUse) = saved
        try await super.tearDown()
    }

    private func use(_ source: RegistrationSource) {
        let inUse = RegistrationsInUse(defaults: nil)
        inUse.adopt(source)
        AlertsRunner.registrationsInUse = inUse
    }

    private func organization(tenant: String = home) throws -> RegistrationSource {
        RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readApp, writeClientId: writeApp, origin: .enteredInApp))
    }

    /// The control: with Kainor's registrations the customer is checked like the home
    /// organization, so the counts below can see a customer that is checked.
    func testWithKainorsRegistrationsTheCustomerIsChecked() async {
        use(.kainor)
        let auth = RefusingCustomersAuth()
        for _ in 0 ..< 3 { _ = await AlertsRunner.run(auth: auth) }
        XCTAssertTrue(auth.asked.contains(customer))
        XCTAssertGreaterThan(AlertsRunner.checkLog.unreachedRuns(tenantId: customer), 0)
        XCTAssertGreaterThan(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 0)
    }

    /// Under the organization's own, three runs: the customer is never asked for and never
    /// counted, so no "Couldn't reach Microsoft" notice can name it; the home organization is
    /// still checked every run, and is the only one the third run's notice is for.
    func testUnderTheOrganizationsOwnTheCustomerIsLeftOutOfTheRun() async throws {
        use(try organization())
        let auth = RefusingCustomersAuth()
        var posted: [Int] = []
        for _ in 0 ..< 3 { posted.append(await AlertsRunner.run(auth: auth)) }
        XCTAssertFalse(auth.asked.contains(customer), "no request for the customer")
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: customer), 0, "no unreached run counted for it")
        XCTAssertTrue(auth.asked.contains(home), "the home organization is still checked")
        XCTAssertGreaterThan(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 0)
        XCTAssertEqual(posted, [0, 0, 1], "one notice, at the third run, for the home organization alone")
        XCTAssertEqual(try AlertsRunner.preferencesStore.load().tenant(customer)?.enabled, true, "its choices are kept")
    }

    /// Nobody signed in, Microsoft not reached at the restore: under the organization's own,
    /// given as a tenant ID, only the organization's tenant counts the run.
    func testWithNobodySignedInTheCustomerIsLeftOutToo() async throws {
        use(try organization())
        _ = await AlertsRunner.run(restore: { .nobody(.unreachable) })
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: customer), 0)
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 1)
    }

    /// Given as a domain, the organization's tenant cannot be told from a customer with
    /// nobody signed in, so both count the run, as before.
    func testWithNobodySignedInAndATenantGivenAsADomainEveryOrganizationIsKept() async throws {
        use(try organization(tenant: "contoso.com"))
        _ = await AlertsRunner.run(restore: { .nobody(.unreachable) })
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: customer), 1)
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 1)
    }
}
