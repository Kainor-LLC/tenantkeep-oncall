import XCTest
import AuthKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// A2 (CUSTOM-APP-PLAN.md, The Design 2): changing or clearing the organization's own app
// registrations signs out first, because MSAL keeps its cache per client ID, and the next
// sign-in then goes through the new configuration.
//
// Each test runs `AppRootModel.useOrganizationRegistration` on a root with a stand-in for the
// sign-in manager and a stand-in for the store the configuration is kept in, both writing to
// one record of what happened in what order. The stand-in sign-in reads the source from the
// same store when it is asked to sign in, as `MSALAuthManager` reads
// `RegistrationSource.onThisDevice` for every request. What no test here reaches: the real
// manager building its MSAL clients from that source (`MSALAuthManager.application(for:)`),
// which needs MSAL and a device.

private let home = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                  username: "admin@contoso.com")
private let readApp = "11111111-2222-4333-8444-555555555555"
private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

/// What happened, in order, across the sign-in and the store.
private final class Happened: @unchecked Sendable {
    private let lock = NSLock()
    private var steps: [String] = []
    func note(_ step: String) { lock.withLock { steps.append(step) } }
    var all: [String] { lock.withLock { steps } }
}

/// The configuration entered in the app, kept in memory, noting each save and clear.
private final class NotingStore: OrganizationRegistrationStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var kept: OrganizationRegistration?
    private let happened: Happened
    init(_ kept: OrganizationRegistration?, happened: Happened) {
        self.kept = kept
        self.happened = happened
    }
    func load() -> OrganizationRegistration? { lock.withLock { kept } }
    func save(_ registration: OrganizationRegistration) -> Bool {
        guard registration.origin == .enteredInApp else { return false }
        happened.note("save")
        lock.withLock { kept = registration }
        return true
    }
    func clear() {
        happened.note("clear")
        lock.withLock { kept = nil }
    }
}

/// The sign-in manager, stood in for, acting as `person` on the ledger as the real one does.
/// Its sign-out ends the session in the ledger, as the real one's removal of every account
/// does, and its sign-in notes the source it would build its clients from at that moment.
/// `cached` is MSAL's cache for the read client: a restore finds the person only while it
/// holds them, and `forgetEveryone` empties it, as the real erase empties every client's
/// cache and the Keychain group. A sign-in or a restore can be held open until released.
private actor NotingSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private let happened: Happened
    private let store: any OrganizationRegistrationStoring
    private var signedIn = SignedInPerson()
    private(set) var sourcesAtSignIn: [RegistrationSource] = []
    /// Whom the cache holds.
    private(set) var cached: AdminAccount?
    /// Whether a restore that finds `cached` goes live, or fails as an expired token with no
    /// network does, leaving the cache as it is.
    private let restoreAnswers: Bool
    private let forgets: Bool
    private var holding: Set<String> = []
    private var held: [String: CheckedContinuation<Void, Never>] = [:]

    init(ledger: SharedSessionLedger, happened: Happened, store: any OrganizationRegistrationStoring,
         cached: AdminAccount?, restoreAnswers: Bool, forgets: Bool = true) {
        self.ledger = ledger
        self.happened = happened
        self.store = store
        self.cached = cached
        self.restoreAnswers = restoreAnswers
        self.forgets = forgets
    }

    /// The next `step` ("signIn", "restore", "forgetEveryone") waits until `release(step)`.
    func hold(_ step: String) { holding.insert(step) }
    func release(_ step: String) {
        holding.remove(step)
        held.removeValue(forKey: step)?.resume()
    }
    /// Whether `step` has begun and is waiting.
    func isHeld(_ step: String) -> Bool { held[step] != nil }
    private func wait(_ step: String) async {
        guard holding.contains(step) else { return }
        await withCheckedContinuation { held[step] = $0 }
    }

    var currentAccount: AdminAccount? { signedIn.current(in: ledger) }
    var operatingTenantId: String? { currentAccount?.tenantId.lowercased() }
    var currentSession: (account: AdminAccount, session: Int)? { signedIn.currentSession(in: ledger) }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var lastSessionStanding: SessionStanding? { nil }
    var grantedReadScopes: [String]? { nil }
    var pendingReadUpdate: ReadUpdate? { nil }
    func restoreSession() async -> AdminAccount? {
        await wait("restore")
        guard let cached else { return nil }
        // As the real manager's restore does: it acts as the cached person before asking for
        // a token, and a token that fails without Microsoft ending the session lets go of
        // them, which leaves the ledger naming them (`MSALAuthManager.restore(through:)`).
        signedIn.set(cached, in: ledger)
        guard restoreAnswers else {
            signedIn.set(nil, in: ledger)
            return nil
        }
        return cached
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        happened.note("signIn")
        sourcesAtSignIn.append(RegistrationSource.onThisDevice(entered: store))
        await wait("signIn")
        cached = person
        signedIn.set(person, in: ledger)
        return (person, nil)
    }
    func refuseSignIn(account: AdminAccount) async throws { end() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool {
        happened.note("forgetEveryone")
        await wait("forgetEveryone")
        guard forgets else { return false }
        cached = nil
        end()
        return true
    }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {
        happened.note("signOut")
        cached = nil
        end()
    }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { nil }

    private func end() {
        ledger.endSession()
        signedIn.set(nil, in: ledger)
    }
}

/// What several windows of one process share: the ledger, the sign-ins and sign-outs under
/// way, the store the configuration is kept in, and the record of what happened.
@MainActor
private struct OneProcess {
    let ledger = SharedSessionLedger()
    let signIns = SignInsUnderWay()
    let signOuts = SignOutsUnderWay()
    let happened = Happened()
    let store: NotingStore
    init(kept: OrganizationRegistration?) {
        store = NotingStore(kept, happened: happened)
    }
}

@MainActor
final class RegistrationConfigurationChangeTests: XCTestCase {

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

    private func organization(write: String? = writeApp,
                              origin: OrganizationRegistration.Origin = .enteredInApp) throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: home, readClientId: readApp, writeClientId: write, origin: origin)
    }

    /// Instant alerts off, with nothing to tell the alert service at sign-out.
    private func relay() -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.registrationChange." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore()), defaults: UserDefaults(suiteName: suite)!,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { _ in throw URLError(.notConnectedToInternet) }, push: { _ in }, reminder: { _ in }))
    }

    /// One window's root in `process`, over `signIn`, with its launch restore not yet run.
    private func window(in process: OneProcess, signIn: NotingSignIn) -> AppRootModel {
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: process.ledger, relay: relay(),
                                signIn: signIn, signOuts: process.signOuts, signIns: process.signIns)
        root.registrationStore = process.store
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        roots.append(root)
        return root
    }

    private func manager(in process: OneProcess, cached: AdminAccount?, restoreAnswers: Bool,
                        forgets: Bool = true) -> NotingSignIn {
        NotingSignIn(ledger: process.ledger, happened: process.happened, store: process.store,
                     cached: cached, restoreAnswers: restoreAnswers, forgets: forgets)
    }

    /// A root whose configuration kept is `kept`, restored as `person` when `live`, or at the
    /// sign-in screen after a restore that found nobody.
    private func root(kept: OrganizationRegistration?, live: Bool) async throws -> (AppRootModel, NotingSignIn, NotingStore, OneProcess) {
        let process = OneProcess(kept: kept)
        let signIn = manager(in: process, cached: live ? person : nil, restoreAnswers: live)
        let root = window(in: process, signIn: signIn)
        // The launch restore: `person`, or nobody and the sign-in screen.
        await root.restoreSession()
        XCTAssertEqual(root.mode, live ? .live(person) : .signedOut)
        return (root, signIn, process.store, process)
    }

    /// Waits, a turn at a time, until `condition` holds.
    private func until(_ condition: () async -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        for _ in 0..<2000 {
            if await condition() { return }
            await Task.yield()
        }
        XCTFail("never came about", file: file, line: line)
    }

    // MARK: - the change, signed in and at the sign-in screen

    /// Signed in through Kainor's registrations: entering the organization's own signs out
    /// first, empties every cache, then keeps it, and the next sign-in goes through it.
    func testEnteringOneSignsOutFirstThenTheNextSignInUsesIt() async throws {
        let (root, signIn, store, process) = try await root(kept: nil, live: true)
        XCTAssertEqual(root.registrations, .kainor)

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertTrue(changed)
        XCTAssertEqual(process.happened.all, ["signOut", "forgetEveryone", "save"],
                       "signed out and every cache emptied before the new configuration is kept")
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(store.load(), try organization())
        XCTAssertEqual(root.registrations, RegistrationSource(organization: try organization()))
        let link = try XCTUnwrap(root.consentURL)
        XCTAssertTrue(link.absoluteString.contains("client_id=" + readApp))
        XCTAssertTrue(link.absoluteString.hasPrefix("https://login.microsoftonline.com/" + home + "/"))

        await root.signIn()
        XCTAssertEqual(process.happened.all, ["signOut", "forgetEveryone", "save", "signIn"])
        let asked = await signIn.sourcesAtSignIn
        XCTAssertEqual(asked, [RegistrationSource(organization: try organization())])
        XCTAssertEqual(asked.first?.resolve(.read)?.authority.absoluteString, "https://login.microsoftonline.com/" + home)
    }

    /// Signed in through the organization's own: clearing it signs out first, then the next
    /// sign-in goes through Kainor's registrations at `common`.
    func testClearingItSignsOutFirstThenTheNextSignInUsesKainors() async throws {
        let (root, signIn, store, process) = try await root(kept: try organization(), live: true)
        XCTAssertEqual(root.registrations.organization, try organization())

        let changed = await root.useOrganizationRegistration(nil)

        XCTAssertTrue(changed)
        XCTAssertEqual(process.happened.all, ["signOut", "forgetEveryone", "clear"])
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertNil(store.load())
        XCTAssertEqual(root.registrations, .kainor)

        await root.signIn()
        let asked = await signIn.sourcesAtSignIn
        XCTAssertEqual(asked, [.kainor])
        XCTAssertEqual(asked.first?.resolve(.read)?.authority.absoluteString, "https://login.microsoftonline.com/common")
    }

    /// Changing one organization configuration for another signs out first too: the write
    /// app is a different client ID with a cache of its own.
    func testReplacingOneWithAnotherSignsOutFirst() async throws {
        let (root, _, store, process) = try await root(kept: try organization(write: nil), live: true)

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertTrue(changed)
        XCTAssertEqual(process.happened.all, ["signOut", "forgetEveryone", "save"])
        XCTAssertEqual(store.load()?.writeClientId, writeApp)
    }

    /// The configuration already kept: nothing changes and nobody is signed out.
    func testTheSameConfigurationSignsNobodyOut() async throws {
        let (root, _, _, process) = try await root(kept: try organization(), live: true)

        let same = await root.useOrganizationRegistration(try organization())

        XCTAssertTrue(same)
        XCTAssertEqual(process.happened.all, [])
        XCTAssertEqual(root.mode, .live(person))
    }

    /// At the sign-in screen with nobody cached: every cache is emptied all the same, the
    /// configuration is kept, and the next sign-in goes through it.
    func testAtTheSignInScreenItEmptiesTheCachesThenKeepsIt() async throws {
        let (root, signIn, _, process) = try await root(kept: nil, live: false)

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertTrue(changed)
        XCTAssertEqual(process.happened.all, ["forgetEveryone", "save"])
        await root.signIn()
        let asked = await signIn.sourcesAtSignIn
        XCTAssertEqual(asked, [RegistrationSource(organization: try organization())])
    }

    /// R1-1: a launch whose restore failed without Microsoft ending the session (an expired
    /// token with no network) leaves the person in the old configuration's cache and shows
    /// the sign-in screen. A change there empties that cache before the new configuration is
    /// kept, so changing back later restores nobody.
    func testAtTheSignInScreenTheOldConfigurationsCachedSessionGoes() async throws {
        let process = OneProcess(kept: nil)
        let signIn = manager(in: process, cached: person, restoreAnswers: false)
        let root = window(in: process, signIn: signIn)
        await root.restoreSession()
        XCTAssertEqual(root.mode, .signedOut)
        let before = await signIn.cached
        XCTAssertEqual(before, person, "the failed restore left the person cached")
        XCTAssertEqual(process.ledger.person, person.id, "the failed restore leaves the ledger naming them, as the real one does")
        XCTAssertFalse(process.ledger.anyoneActs)

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertTrue(changed)
        XCTAssertEqual(process.happened.all, ["forgetEveryone", "save"])
        let after = await signIn.cached
        XCTAssertNil(after, "the old configuration's cached session was left where no sign-out reaches it")
    }

    /// Every cache could not be emptied: the configuration is not changed.
    func testCachesThatCannotBeEmptiedRefuseTheChange() async throws {
        let process = OneProcess(kept: nil)
        let signIn = manager(in: process, cached: nil, restoreAnswers: false, forgets: false)
        let root = window(in: process, signIn: signIn)
        await root.restoreSession()

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, ["forgetEveryone"])
        XCTAssertNil(process.store.load())
    }

    /// A managed configuration is never kept on the device, so nothing is signed out for it.
    func testAManagedConfigurationIsRefusedWithNothingChanged() async throws {
        let (root, _, store, process) = try await root(kept: nil, live: true)

        let changed = await root.useOrganizationRegistration(try organization(origin: .managedConfiguration))

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, [])
        XCTAssertEqual(root.mode, .live(person))
        XCTAssertNil(store.load())
    }

    // MARK: - refused while something reads the configuration (R1-2, R1-4)

    /// This window's launch restore has not answered yet: refused, nothing done.
    func testRefusedBeforeThisWindowsRestoreHasAnswered() async throws {
        let process = OneProcess(kept: nil)
        let root = window(in: process, signIn: manager(in: process, cached: nil, restoreAnswers: false))
        XCTAssertTrue(root.isRestoringSession)

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, [])
        XCTAssertNil(process.store.load())
    }

    /// A sign-in open in this window: refused, nothing done, and the sign-in still goes
    /// through the configuration it began with.
    func testRefusedWhileThisWindowsSignInIsOpen() async throws {
        let process = OneProcess(kept: nil)
        let signIn = manager(in: process, cached: nil, restoreAnswers: false)
        let root = window(in: process, signIn: signIn)
        await root.restoreSession()
        await signIn.hold("signIn")
        let signingIn = Task { await root.signIn() }
        await until { await signIn.isHeld("signIn") }

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, ["signIn"])
        XCTAssertNil(process.store.load())
        await signIn.release("signIn")
        await signingIn.value
        XCTAssertEqual(root.mode, .live(person))
    }

    /// iPad, two windows: a sign-in open in the other window, this one at the sign-in screen.
    /// Refused, nothing done: the other window's sign-in took the old configuration's client.
    func testRefusedWhileAnotherWindowsSignInIsOpen() async throws {
        let process = OneProcess(kept: nil)
        let otherSignIn = manager(in: process, cached: nil, restoreAnswers: false)
        let other = window(in: process, signIn: otherSignIn)
        await other.restoreSession()
        let root = window(in: process, signIn: manager(in: process, cached: nil, restoreAnswers: false))
        await root.restoreSession()
        XCTAssertFalse(root.isSigningIn)
        await otherSignIn.hold("signIn")
        let signingIn = Task { await other.signIn() }
        await until { await otherSignIn.isHeld("signIn") }

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, ["signIn"])
        XCTAssertNil(process.store.load())
        await otherSignIn.release("signIn")
        await signingIn.value
        XCTAssertEqual(other.mode, .live(person))
    }

    /// Signed in here, with a sign-in open in another window: refused before anyone is
    /// signed out, so this window stays signed in for a change that would be refused.
    func testRefusedWithNobodySignedOutWhileAnotherWindowsSignInIsOpen() async throws {
        let (root, _, store, process) = try await root(kept: nil, live: true)
        let otherSignIn = manager(in: process, cached: nil, restoreAnswers: false)
        let other = window(in: process, signIn: otherSignIn)
        await other.restoreSession()
        await otherSignIn.hold("signIn")
        let signingIn = Task { await other.signIn() }
        await until { await otherSignIn.isHeld("signIn") }

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, ["signIn"])
        XCTAssertEqual(root.mode, .live(person))
        XCTAssertNil(store.load())
        await otherSignIn.release("signIn")
        await signingIn.value
    }

    /// A sign-in that begins in another window while the caches are being emptied (the
    /// change's last wait): the change is refused, and the configuration that sign-in read
    /// stays the one kept (R1-2, the hop after the first check).
    func testASignInThatBeginsWhileTheCachesAreEmptiedRefusesTheChange() async throws {
        let process = OneProcess(kept: nil)
        let signIn = manager(in: process, cached: nil, restoreAnswers: false)
        let root = window(in: process, signIn: signIn)
        await root.restoreSession()
        let otherSignIn = manager(in: process, cached: nil, restoreAnswers: false)
        let other = window(in: process, signIn: otherSignIn)
        await other.restoreSession()
        await signIn.hold("forgetEveryone")
        await otherSignIn.hold("signIn")
        let wanted = try organization()
        let changing = Task { await root.useOrganizationRegistration(wanted) }
        await until { await signIn.isHeld("forgetEveryone") }
        let signingIn = Task { await other.signIn() }
        await until { await otherSignIn.isHeld("signIn") }

        await signIn.release("forgetEveryone")
        let changed = await changing.value

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, ["forgetEveryone", "signIn"])
        XCTAssertNil(process.store.load())
        let asked = await otherSignIn.sourcesAtSignIn
        XCTAssertEqual(asked, [.kainor])
        await otherSignIn.release("signIn")
        await signingIn.value
    }

    /// A restore under way in another window, just opened: refused, nothing done.
    func testRefusedWhileAnotherWindowsRestoreIsUnderWay() async throws {
        let process = OneProcess(kept: nil)
        let root = window(in: process, signIn: manager(in: process, cached: nil, restoreAnswers: false))
        await root.restoreSession()
        let otherSignIn = manager(in: process, cached: person, restoreAnswers: true)
        let other = window(in: process, signIn: otherSignIn)
        await otherSignIn.hold("restore")
        let restoring = Task { await other.restoreSession() }
        await until { await otherSignIn.isHeld("restore") }

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, [])
        XCTAssertNil(process.store.load())
        await otherSignIn.release("restore")
        await restoring.value
        XCTAssertEqual(other.mode, .live(person))
    }

    /// iPad, two windows: the other window is signed in, this one shows the sign-in screen.
    /// Refused, nothing done: the change would empty the cache under the other window's
    /// session, and nobody here can sign it out.
    func testRefusedWhileSomeoneIsSignedInThatThisWindowDoesNotShow() async throws {
        let process = OneProcess(kept: nil)
        let root = window(in: process, signIn: manager(in: process, cached: nil, restoreAnswers: false))
        await root.restoreSession()
        let other = window(in: process, signIn: manager(in: process, cached: person, restoreAnswers: true))
        await other.restoreSession()
        XCTAssertEqual(other.mode, .live(person))
        XCTAssertEqual(root.mode, .signedOut)

        let changed = await root.useOrganizationRegistration(try organization())

        XCTAssertFalse(changed)
        XCTAssertEqual(process.happened.all, [])
        XCTAssertNil(process.store.load())
        XCTAssertEqual(other.mode, .live(person))
    }
}
