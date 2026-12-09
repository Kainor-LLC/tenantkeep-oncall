import XCTest
import AuthKit
import DiagnosticsKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// A4: the sign-in screen's typed entry, the confirmation screen, Settings' line and the way
// back, the managed lock, and the words for what A2 and A3 left silent (a refused change and
// why, a managed change that signed the person out, a sign-in waiting on a change).
//
// Each runs the real `AppRootModel` with a stand-in for the sign-in manager
// (`A4StandInSignIn`, shared with RegistrationLinkTests and
// TenantSwitcherCustomerSectionTests) and the real `OrganizationRegistrationStore` over a
// suite of its own. What no test here reaches: the SwiftUI views drawing these values
// (`RegistrationEntryView`, `RegistrationConfirmationView`, `AppRegistrationsSection`, the
// sign-in screen's button and busy title, and `AppRootView`'s sheet and alert), which need
// a person or a UI test, and `MSALAuthManager` under any of it, which needs MSAL and a device.

let a4Home = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
let a4Customer = "9b1e3c55-0d7a-4f43-8e57-2a6c0f4d9e11"
let a4Person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + a4Home, tenantId: a4Home,
                            username: "admin@contoso.com")
let a4ReadApp = "11111111-2222-4333-8444-555555555555"
let a4WriteApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

/// The sign-in manager, stood in for, acting as `a4Person` on the ledger as the real one does.
/// A restore finds the person while `cached` holds them; sign-out and `forgetEveryone` empty
/// it. A sign-in can be held open. Each switch and each change of cache is noted.
actor A4StandInSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private var signedIn = SignedInPerson()
    private var active: String?
    private(set) var cached: AdminAccount?
    private(set) var steps: [String] = []
    private(set) var switches: [String] = []
    private var holdSignIn = false
    private var heldSignIn: CheckedContinuation<Void, Never>?
    /// `forgetEveryone` empties the cache and still answers that something may be left.
    private var forgetAnswersFalse = false

    init(ledger: SharedSessionLedger, cached: AdminAccount?) {
        self.ledger = ledger
        self.cached = cached
    }

    func holdNextSignIn() { holdSignIn = true }
    func makeForgetAnswerFalse() { forgetAnswersFalse = true }
    var keepsAnyone: Bool { cached != nil }
    func releaseSignIn() {
        holdSignIn = false
        heldSignIn?.resume()
        heldSignIn = nil
    }
    var isSignInHeld: Bool { heldSignIn != nil }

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
        guard let cached else { return nil }
        signedIn.set(cached, in: ledger)
        return cached
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        steps.append("signIn")
        if holdSignIn { await withCheckedContinuation { heldSignIn = $0 } }
        cached = a4Person
        signedIn.set(a4Person, in: ledger)
        return (a4Person, nil)
    }
    func refuseSignIn(account: AdminAccount) async throws { end() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {
        guard currentAccount != nil else { throw AuthError.noAccount }
        switches.append(tenantId?.lowercased() ?? "home")
        active = tenantId?.lowercased()
    }
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool {
        steps.append("forgetEveryone")
        cached = nil
        end()
        return !forgetAnswersFalse
    }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {
        steps.append("signOut")
        cached = nil
        end()
    }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { nil }

    private func end() {
        ledger.endSession()
        signedIn.set(nil, in: ledger)
        active = nil
    }
}

/// The organization's managed configuration, which a test changes as Intune would.
@MainActor
final class A4ManagedChannel {
    var signIn: ManagedSignIn
    init(_ signIn: ManagedSignIn) { self.signIn = signIn }
}

/// Builds roots over the stand-in, with the real store over a suite of its own, and puts
/// back what the app's statics held.
@MainActor
class A4RootTestCase: XCTestCase {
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

    func organization(write: String? = a4WriteApp,
                      origin: OrganizationRegistration.Origin = .enteredInApp) throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: a4Home, readClientId: a4ReadApp, writeClientId: write, origin: origin)
    }

    func store() -> OrganizationRegistrationStore {
        let suite = "TenantKeepOnCallTests.a4.store." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        return OrganizationRegistrationStore(defaults: defaults)
    }

    private func relay() -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.a4.relay." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore()), defaults: UserDefaults(suiteName: suite)!,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { _ in throw URLError(.notConnectedToInternet) }, push: { _ in }, reminder: { _ in }))
    }

    struct Window {
        let root: AppRootModel
        let signIn: A4StandInSignIn
        let store: OrganizationRegistrationStore
        let inUse: RegistrationsInUse
        let managed: A4ManagedChannel
        let tokenRequests: TokenRequestsInFlight
    }

    /// A root with `saved` kept and in use (unless `inUse` says otherwise), `managed` from
    /// the management channel, restored as `a4Person` when `live`, otherwise at the sign-in
    /// screen. `restore` false leaves the launch restore not yet run.
    func makeWindow(saved: OrganizationRegistration? = nil, managed: ManagedSignIn = .absent,
                inUse: RegistrationSource? = nil, live: Bool, restore: Bool = true,
                ledger: SharedSessionLedger = SharedSessionLedger(),
                signIns: SignInsUnderWay? = nil,
                signOuts: SignOutsUnderWay? = nil) async throws -> Window {
        // Each window its own unless shared: a default argument cannot build a main-actor type.
        let signIns = signIns ?? SignInsUnderWay()
        let signOuts = signOuts ?? SignOutsUnderWay()
        let store = store()
        if let saved { XCTAssertTrue(store.save(saved)) }
        let used = RegistrationsInUse(defaults: nil)
        used.adopt(inUse ?? .choosing(managed: managed, entered: saved))
        let channel = A4ManagedChannel(managed)
        let signIn = A4StandInSignIn(ledger: ledger, cached: live ? a4Person : nil)
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger, relay: relay(),
                                signIn: signIn, signOuts: signOuts, signIns: signIns)
        root.registrationStore = store
        root.registrationsInUse = used
        root.managedSignIn = { channel.signIn }
        let requests = TokenRequestsInFlight()
        root.tokenRequests = requests
        root.tokenRequestsLimit = .milliseconds(300)
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        roots.append(root)
        if restore {
            await root.restoreSession()
            XCTAssertEqual(root.mode, live ? .live(a4Person) : .signedOut)
        }
        return Window(root: root, signIn: signIn, store: store, inUse: used, managed: channel, tokenRequests: requests)
    }

    /// Waits, a turn at a time, until `condition` holds.
    func until(_ condition: () async -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        for _ in 0..<4000 {
            if await condition() { return }
            await Task.yield()
        }
        XCTFail("never came about", file: file, line: line)
    }
}

@MainActor
final class RegistrationScreensTests: A4RootTestCase {

    // MARK: - typed entry

    func testTypedEntryAcceptsAGoodConfigurationNormalizedWithTheWriteAppOptional() throws {
        var entry = RegistrationEntry(tenant: "  Contoso.COM ", readClientId: a4ReadApp.uppercased(), writeClientId: "")
        XCTAssertEqual(entry.check(), .success(try OrganizationRegistration(
            tenant: "contoso.com", readClientId: a4ReadApp, writeClientId: nil, origin: .enteredInApp)))
        entry.writeClientId = a4WriteApp
        let typed = try entry.check().get()
        XCTAssertEqual(typed.writeClientId, a4WriteApp)
        XCTAssertEqual(typed.origin, .enteredInApp)
    }

    func testTypedEntryRefusesEachFieldByKindInPlainWordsUnderThatField() {
        let cases: [(RegistrationEntry, OrganizationRegistration.Problem, RegistrationEntry.Field)] = [
            (RegistrationEntry(tenant: "", readClientId: a4ReadApp), .tenantMissing, .tenant),
            (RegistrationEntry(tenant: "organizations", readClientId: a4ReadApp), .tenantNotRecognized, .tenant),
            (RegistrationEntry(tenant: a4Home, readClientId: ""), .readClientIdMissing, .read),
            (RegistrationEntry(tenant: a4Home, readClientId: "not-an-id"), .readClientIdNotGUID, .read),
            (RegistrationEntry(tenant: a4Home, readClientId: a4ReadApp, writeClientId: "12345"), .writeClientIdNotGUID, .write),
            (RegistrationEntry(tenant: a4Home, readClientId: a4ReadApp, writeClientId: a4ReadApp), .writeClientIdSameAsRead, .write),
        ]
        var sentences = Set<String>()
        for (entry, problem, field) in cases {
            XCTAssertEqual(entry.check(), .failure(problem))
            XCTAssertEqual(RegistrationEntry.field(of: problem), field)
            let sentence = RegistrationEntry.sentence(for: problem)
            XCTAssertFalse(sentence.contains("\u{2014}"), "no em dash: " + sentence)
            XCTAssertFalse(sentence.contains("!"), sentence)
            XCTAssertTrue(sentence.hasSuffix("."), sentence)
            sentences.insert(sentence)
        }
        XCTAssertEqual(sentences.count, cases.count, "each problem has its own words")
        XCTAssertTrue(RegistrationEntry.sentence(for: .writeClientIdSameAsRead).contains("different app"))
    }

    // MARK: - confirmation

    func testTheConfirmationShowsEveryIDInFullAndSaysWhatHappens() throws {
        let screen = RegistrationConfirmation(registration: try organization(), change: { _ in .changed })
        XCTAssertEqual(screen.rows.map(\.value), [a4Home, a4ReadApp, a4WriteApp])
        let noWrite = RegistrationConfirmation(registration: try organization(write: nil), change: { _ in .changed })
        XCTAssertEqual(noWrite.rows.last?.value, RegistrationConfirmation.noWriteApp)
        let said = RegistrationConfirmation.whatHappens.joined(separator: " ")
        XCTAssertTrue(said.contains("signed out"))
        XCTAssertTrue(said.contains("empties its sign-in records"))
        XCTAssertTrue(said.contains("Customer organizations are not available"))
        // A5b, A5c item 6: the IDs are checked at every sign-in, as `AppRootModel.signIn` runs
        // the checks, and the screen no longer says they are not, or only at the first.
        XCTAssertTrue(RegistrationConfirmation.checkedAtEverySignIn.hasPrefix("TenantKeep checks these IDs at every sign-in"))
        XCTAssertFalse(RegistrationConfirmation.checkedAtEverySignIn.contains("not yet checked"))
        XCTAssertFalse(RegistrationConfirmation.checkedAtEverySignIn.contains("first sign-in"))
    }

    /// Confirm saves through the root's change, which signs out first and empties every
    /// cache; nothing is saved before it.
    func testConfirmSignsOutEmptiesTheCachesThenSavesAndPutsItInUse() async throws {
        let window = try await makeWindow(live: true)
        let screen = RegistrationConfirmation(registration: try organization(),
                                              change: { await window.root.changeOrganizationRegistration($0) })
        XCTAssertNil(window.store.load(), "nothing saved before the confirm")

        let made = await screen.confirm()

        XCTAssertTrue(made)
        XCTAssertTrue(screen.isDone)
        XCTAssertNil(screen.refusal)
        XCTAssertEqual(window.store.load(), try organization())
        XCTAssertEqual(window.root.registrations.organization, try organization())
        XCTAssertEqual(window.root.mode, .signedOut)
        let steps = await window.signIn.steps
        XCTAssertEqual(steps, ["signOut", "forgetEveryone"])
    }

    /// Cancel is the screen closing without its confirm: the change is never asked for and
    /// nothing is kept.
    func testCancelSavesNothing() async throws {
        let window = try await makeWindow(live: false)
        var asked = 0
        let screen = RegistrationConfirmation(registration: try organization(), change: { registration in
            asked += 1
            return await window.root.changeOrganizationRegistration(registration)
        })
        _ = screen.rows
        XCTAssertEqual(asked, 0)
        XCTAssertNil(window.store.load())
        XCTAssertEqual(window.root.registrations, .kainor)
        let steps = await window.signIn.steps
        XCTAssertEqual(steps, [])
    }

    // MARK: - a refused change says why (A2 R2-3, R3-1)

    /// A sign-in open in another window refuses the change before anyone is signed out.
    func testARefusedChangeWithASignInUnderWaySaysSoAndSignedNobodyOut() async throws {
        let signIns = SignInsUnderWay()
        let ledger = SharedSessionLedger()
        let other = try await makeWindow(live: false, ledger: ledger, signIns: signIns)
        let here = try await makeWindow(live: false, ledger: ledger, signIns: signIns)
        await other.signIn.holdNextSignIn()
        let signingIn = Task { await other.root.signIn() }
        await until { await other.signIn.isSignInHeld }

        let screen = RegistrationConfirmation(registration: try organization(),
                                              change: { await here.root.changeOrganizationRegistration($0) })
        let made = await screen.confirm()

        XCTAssertFalse(made)
        XCTAssertEqual(screen.refusal, "Nothing was changed. " + RegistrationChangeRefusal.underWay.sentence)
        XCTAssertTrue(screen.refusal?.contains("sign-in or a session restore is under way") ?? false)
        XCTAssertNil(here.store.load())
        await other.signIn.releaseSignIn()
        await signingIn.value
    }

    /// Someone acting as a person in another window refuses it, with words naming that.
    func testARefusedChangeWithSomeoneSignedInElsewhereSaysSo() async throws {
        let ledger = SharedSessionLedger()
        _ = try await makeWindow(live: true, ledger: ledger)
        let here = try await makeWindow(live: false, ledger: ledger)

        let answer = await here.root.changeOrganizationRegistration(try organization())

        XCTAssertEqual(answer, .refused(.someoneSignedIn, signedOut: false))
        XCTAssertEqual(answer.sentence, "Nothing was changed. " + RegistrationChangeRefusal.someoneSignedIn.sentence)
        XCTAssertTrue(answer.sentence?.contains("another window or in the background notification check") ?? false)
        XCTAssertNil(here.store.load())
    }

    /// Refused after this window was signed out: the words say the person was signed out
    /// and the registrations were not changed.
    func testARefusalAfterTheSignOutSaysThePersonWasSignedOut() async throws {
        let window = try await makeWindow(live: true)
        window.tokenRequests.begin()
        defer { window.tokenRequests.end() }

        let answer = await window.root.changeOrganizationRegistration(try organization())

        XCTAssertEqual(answer, .refused(.requestsStillOut, signedOut: true))
        XCTAssertEqual(answer.sentence, "You were signed out, but the app registrations were not changed. "
                       + RegistrationChangeRefusal.requestsStillOut.sentence)
        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertNil(window.store.load())
        XCTAssertEqual(window.root.registrations, .kainor)
    }

    // MARK: - a managed change that signed the person out (A3 R1-3)

    func testAManagedChangeThatSignedThePersonOutSaysSoOnTheSignInScreen() async throws {
        let window = try await makeWindow(live: true)
        window.managed.signIn = .configured(try organization(origin: .managedConfiguration))

        let settled = await window.root.settleRegistrations()

        XCTAssertTrue(settled)
        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertEqual(window.root.signInError, RegistrationChangeAnswer.managedChangeSignedOut(refused: nil))
        XCTAssertTrue(window.root.signInError?.hasPrefix("Your organization changed which app registrations") ?? false)

        // Once: the next sign-in clears it.
        await window.root.signIn()
        XCTAssertEqual(window.root.mode, .live(a4Person))
        XCTAssertNil(window.root.signInError)
    }

    func testAManagedChangeRefusedAfterTheSignOutSaysBoth() async throws {
        let window = try await makeWindow(live: true)
        window.managed.signIn = .configured(try organization(origin: .managedConfiguration))
        window.tokenRequests.begin()

        let settled = await window.root.settleRegistrations()
        window.tokenRequests.end()

        XCTAssertFalse(settled)
        XCTAssertEqual(window.root.signInError, RegistrationChangeAnswer.managedChangeSignedOut(refused: .requestsStillOut))
        XCTAssertTrue(window.root.signInError?.contains("couldn't be finished yet") ?? false)
        XCTAssertEqual(window.root.registrations, .kainor, "the change is not in use")
    }

    /// A managed change applied at a cold launch, before the restore, ends the sign-in kept
    /// from the last launch: the sign-in screen says so, as it does for one made while the app
    /// was open (R1-1).
    func testAManagedChangeAtLaunchThatEndsAKeptSignInSaysSo() async throws {
        let window = try await makeWindow(managed: .configured(try organization(origin: .managedConfiguration)),
                                          inUse: .kainor, live: true, restore: false)

        await window.root.restoreSession()

        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertEqual(window.root.registrations.organization, try organization(origin: .managedConfiguration))
        XCTAssertEqual(window.root.signInError, RegistrationChangeAnswer.managedChangeSignedOut(refused: nil))
        let steps = await window.signIn.steps
        XCTAssertEqual(steps, ["forgetEveryone"])
    }

    /// The same at launch with nobody kept says nothing: nobody was signed out.
    func testAManagedChangeAtLaunchWithNobodyKeptSaysNothing() async throws {
        let window = try await makeWindow(managed: .configured(try organization(origin: .managedConfiguration)),
                                          inUse: .kainor, live: false, restore: false)

        await window.root.restoreSession()

        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertEqual(window.root.registrations.organization, try organization(origin: .managedConfiguration))
        XCTAssertNil(window.root.signInError)
    }

    /// Refused at launch after the caches were emptied: the kept sign-in is gone, so the
    /// sign-in screen says so, and why the change is not finished (R1-1).
    func testAManagedChangeAtLaunchRefusedAfterEmptyingSaysBoth() async throws {
        let window = try await makeWindow(managed: .configured(try organization(origin: .managedConfiguration)),
                                          inUse: .kainor, live: true, restore: false)
        await window.signIn.makeForgetAnswerFalse()

        await window.root.restoreSession()

        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertEqual(window.root.registrations, .kainor)
        XCTAssertEqual(window.root.signInError,
                       RegistrationChangeAnswer.managedChangeSignedOut(refused: .cachesNotEmptied))
    }

    /// Refused at launch before anything was emptied: the kept sign-in is restored through the
    /// registrations in use, and nothing is said about being signed out.
    func testAManagedChangeAtLaunchRefusedBeforeEmptyingRestoresAndSaysNothing() async throws {
        let window = try await makeWindow(managed: .configured(try organization(origin: .managedConfiguration)),
                                          inUse: .kainor, live: true, restore: false)
        window.tokenRequests.begin()

        await window.root.restoreSession()

        XCTAssertEqual(window.root.mode, .live(a4Person))
        XCTAssertEqual(window.root.registrations, .kainor)
        XCTAssertNil(window.root.signInError)
        window.tokenRequests.end()
    }

    /// Two changes overlapping in one window: the sign-in screen shows progress until the
    /// last of them ends, not the first (R1-4).
    func testTwoOverlappingChangesShowProgressUntilTheLastEnds() async throws {
        let window = try await makeWindow(live: false)
        window.tokenRequests.begin()
        let first = Task { await window.root.changeOrganizationRegistration(try! self.organization()) }
        await until { window.root.isChangingRegistrations }
        // The first is waiting on the request with the window's short limit; the second waits longer.
        try await Task.sleep(for: .milliseconds(50))
        window.root.tokenRequestsLimit = .seconds(10)
        window.managed.signIn = .configured(try organization(origin: .managedConfiguration))
        let second = Task { await window.root.settleRegistrations() }

        let firstAnswer = await first.value
        XCTAssertEqual(firstAnswer, .refused(.requestsStillOut, signedOut: false))
        XCTAssertTrue(window.root.isChangingRegistrations, "the second change is still under way")

        window.tokenRequests.end()
        let settled = await second.value
        XCTAssertTrue(settled)
        XCTAssertFalse(window.root.isChangingRegistrations)
    }

    /// A managed change with nobody signed in here says nothing: nobody was signed out.
    func testAManagedChangeAtTheSignInScreenSaysNothing() async throws {
        let window = try await makeWindow(live: false)
        window.managed.signIn = .configured(try organization(origin: .managedConfiguration))

        let settled = await window.root.settleRegistrations()

        XCTAssertTrue(settled)
        XCTAssertNil(window.root.signInError)
    }

    // MARK: - a sign-in waiting on a change shows progress (A3 R2-3)

    func testASignInWaitingOnAChangeIsShownAsChangingRegistrations() async throws {
        let window = try await makeWindow(live: false)
        window.root.tokenRequestsLimit = .seconds(10)
        window.managed.signIn = .configured(try organization(origin: .managedConfiguration))
        window.tokenRequests.begin()
        XCTAssertFalse(window.root.isChangingRegistrations)

        let signingIn = Task { await window.root.signIn() }
        await until { window.root.isChangingRegistrations }
        XCTAssertFalse(window.root.isSigningIn, "the change, not the sign-in, is what waits")
        window.tokenRequests.end()
        await signingIn.value

        XCTAssertFalse(window.root.isChangingRegistrations)
        XCTAssertEqual(window.root.mode, .live(a4Person))
        XCTAssertEqual(window.root.registrations.organization, try organization(origin: .managedConfiguration))
        XCTAssertFalse(SignInView.changingRegistrationsTitle.isEmpty)
    }

    // MARK: - Settings' line, the way back and the managed lock

    func testSettingsSaysTheSameKindTheDiagnosticsReportSays() async throws {
        let kainors = try await makeWindow(live: false)
        let saved = try await makeWindow(saved: try organization(), live: false)
        let managedOrganization = try organization(origin: .managedConfiguration)
        let managed = try await makeWindow(managed: .configured(managedOrganization), live: false)

        for (window, kind) in [(kainors, DiagnosticRegistrations.InUse.kainors),
                               (saved, .organizationsSaved), (managed, .organizationsManaged)] {
            let setting = try XCTUnwrap(window.root.appRegistrationsSetting())
            XCTAssertEqual(setting.kind, kind)
            let report = DiagnosticsExport.registrations(inUse: window.inUse, managed: window.managed.signIn,
                                                         entered: window.store)
            XCTAssertEqual(setting.kind, report.inUse)
        }
        XCTAssertEqual(try XCTUnwrap(kainors.root.appRegistrationsSetting()).line, "TenantKeep's")
        XCTAssertEqual(try XCTUnwrap(saved.root.appRegistrationsSetting()).line, "Your organization's, saved on this device")
        XCTAssertEqual(try XCTUnwrap(managed.root.appRegistrationsSetting()).line, "Your organization's, from Intune")
    }

    /// For a saved one: the way back is offered, and taken it goes back to TenantKeep's,
    /// signing out first.
    func testTheWayBackFromASavedOneSignsOutAndUsesTenantKeepsAgain() async throws {
        let window = try await makeWindow(saved: try organization(), live: true)
        let setting = try XCTUnwrap(window.root.appRegistrationsSetting())
        XCTAssertTrue(setting.offersWayBack)
        XCTAssertFalse(setting.isLocked)
        XCTAssertNil(setting.lockReason)

        let answer = await setting.goBack?()

        XCTAssertEqual(answer, .changed)
        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertNil(window.store.load())
        XCTAssertEqual(window.root.registrations, .kainor)
        let steps = await window.signIn.steps
        XCTAssertEqual(steps, ["signOut", "forgetEveryone"])
        let after = try XCTUnwrap(window.root.appRegistrationsSetting())
        XCTAssertEqual(after.kind, .kainors)
        XCTAssertFalse(after.offersWayBack, "nothing to go back from")
    }

    /// Settings' way back taken while signed in, refused after the sign-out: Settings went
    /// with the live shell, so the sign-in screen says why, and the next sign-in clears it
    /// (A4 R2-1).
    func testTheWayBackRefusedAfterTheSignOutSaysWhyOnTheSignInScreen() async throws {
        let saved = try organization()
        let window = try await makeWindow(saved: saved, live: true)
        let setting = try XCTUnwrap(window.root.appRegistrationsSetting())
        XCTAssertNil(window.root.signInError)
        window.tokenRequests.begin()

        let answer = await setting.goBack?()
        window.tokenRequests.end()

        XCTAssertEqual(answer, .refused(.requestsStillOut, signedOut: true))
        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertEqual(window.store.load(), saved, "refused: nothing was changed")
        XCTAssertEqual(window.root.signInError, "You were signed out, but the app registrations were not changed. "
                       + RegistrationChangeRefusal.requestsStillOut.sentence)

        await window.root.signIn()
        XCTAssertNil(window.root.signInError, "the next sign-in clears it")
    }

    /// The way back refused after the sign-out, then taken again and made: the sign-in
    /// screen stops saying the app registrations were not changed (R3-1).
    func testAWayBackMadeAfterARefusedOneTakesTheRefusalAway() async throws {
        let window = try await makeWindow(saved: try organization(), live: true)
        let setting = try XCTUnwrap(window.root.appRegistrationsSetting())
        window.tokenRequests.begin()
        let first = await setting.goBack?()
        window.tokenRequests.end()
        XCTAssertEqual(first, .refused(.requestsStillOut, signedOut: true))
        XCTAssertNotNil(window.root.signInError)

        let again = try XCTUnwrap(window.root.appRegistrationsSetting())
        let second = await again.goBack?()

        XCTAssertEqual(second, .changed)
        XCTAssertNil(window.store.load())
        XCTAssertEqual(window.root.registrations, .kainor)
        XCTAssertNil(window.root.signInError, "the change was made, so nothing says it was not")
    }

    /// The same for a link's confirmation made after a refused one (R3-1).
    func testAConfirmationMadeAfterARefusedOneTakesTheRefusalAway() async throws {
        let window = try await makeWindow(live: true)
        window.tokenRequests.begin()
        let first = await window.root.changeOrganizationRegistration(try organization())
        window.tokenRequests.end()
        XCTAssertEqual(first, .refused(.requestsStillOut, signedOut: true))
        XCTAssertNotNil(window.root.signInError)

        let second = await window.root.changeOrganizationRegistration(try organization())

        XCTAssertEqual(second, .changed)
        XCTAssertEqual(window.store.load(), try organization())
        XCTAssertNil(window.root.signInError)
    }

    /// A reason that is not about app registrations, put on the sign-in screen after the
    /// refusal, stays when a later change is made (R3-1).
    func testAChangeMadeAfterARefusedOneKeepsAnotherReason() async throws {
        let window = try await makeWindow(saved: try organization(), live: true)
        window.tokenRequests.begin()
        _ = await window.root.changeOrganizationRegistration(nil)
        window.tokenRequests.end()
        XCTAssertNotNil(window.root.signInError)
        window.root.signInError = SignInFailureLine.didNotComplete

        let second = await window.root.changeOrganizationRegistration(nil)

        XCTAssertEqual(second, .changed)
        XCTAssertEqual(window.root.signInError, SignInFailureLine.didNotComplete)
    }

    /// A managed change refused after the sign-out, then settled while signed out: the
    /// sign-in screen no longer says it couldn't be finished, and still says why the person
    /// was signed out (R3-1).
    func testAManagedChangeSettledAfterARefusedOneSaysOnlyTheSignOut() async throws {
        let window = try await makeWindow(live: true)
        window.managed.signIn = .configured(try organization(origin: .managedConfiguration))
        window.tokenRequests.begin()
        let first = await window.root.settleRegistrations()
        window.tokenRequests.end()
        XCTAssertFalse(first)
        XCTAssertEqual(window.root.signInError, RegistrationChangeAnswer.managedChangeSignedOut(refused: .requestsStillOut))

        let second = await window.root.settleRegistrations()

        XCTAssertTrue(second)
        XCTAssertEqual(window.root.registrations, window.root.wantedRegistrations)
        XCTAssertEqual(window.root.signInError, RegistrationChangeAnswer.managedChangeSignedOut(refused: nil))
    }

    /// A refusal before anyone was signed out leaves the sign-in screen alone: the screen
    /// that asked is still showing and says it.
    func testARefusalBeforeTheSignOutLeavesTheSignInScreenAlone() async throws {
        let window = try await makeWindow(saved: try organization(), live: false)
        window.tokenRequests.begin()

        let answer = await window.root.changeOrganizationRegistration(nil)
        window.tokenRequests.end()

        XCTAssertEqual(answer, .refused(.requestsStillOut, signedOut: false))
        XCTAssertNil(window.root.signInError)
    }

    /// Managed: locked, with the reason, and no way back, and a change is refused with words.
    func testManagedIsLockedWithTheReasonAndOffersNoWayBack() async throws {
        let managedOrganization = try organization(origin: .managedConfiguration)
        let window = try await makeWindow(saved: try organization(write: nil), managed: .configured(managedOrganization),
                                      live: false)
        let setting = try XCTUnwrap(window.root.appRegistrationsSetting())
        XCTAssertTrue(setting.isLocked)
        XCTAssertFalse(setting.offersWayBack)
        XCTAssertEqual(setting.lockReason, "Your organization sets these through Intune, so they can't be changed here.")

        let answer = await window.root.changeOrganizationRegistration(nil)
        XCTAssertEqual(answer, .refused(.managed, signedOut: false))
        XCTAssertEqual(answer.sentence, "Nothing was changed. " + RegistrationChangeRefusal.managed.sentence)
        XCTAssertEqual(window.store.load(), try organization(write: nil), "what was entered is kept, not cleared")

        let clash = try await makeWindow(managed: .refused(.clashesWithTenantPin), live: false)
        let clashSetting = try XCTUnwrap(clash.root.appRegistrationsSetting())
        XCTAssertEqual(clashSetting.kind, .kainors)
        XCTAssertTrue(clashSetting.isLocked)
        XCTAssertTrue(clashSetting.lockReason?.contains("not the one TenantKeep is pinned to") ?? false)
        XCTAssertTrue(clashSetting.lockReason?.contains("so TenantKeep's are used") ?? false)
    }

    // MARK: - the demo path never reaches the store

    func testDemoDataNeverReachesTheStore() async throws {
        let window = try await makeWindow(live: false)
        window.root.enterDemoMode()

        let answer = await window.root.changeOrganizationRegistration(try organization())

        XCTAssertEqual(answer, .refused(.demo, signedOut: false))
        XCTAssertNil(window.store.load())
        XCTAssertEqual(window.root.registrations, .kainor)
        XCTAssertNil(window.root.appRegistrationsSetting(), "Settings has no line in demo")
        let steps = await window.signIn.steps
        XCTAssertEqual(steps, [], "nothing signed out or emptied")
    }

    // MARK: - the words

    func testEveryRefusalHasItsOwnPlainWords() {
        let all: [RegistrationChangeRefusal] = [.managed, .demo, .underWay, .someoneSignedIn, .requestsStillOut,
                                                 .cachesNotEmptied, .notSaved, .unavailable]
        XCTAssertEqual(Set(all.map(\.sentence)).count, all.count)
        for sentence in all.map(\.sentence) + [RegistrationChangeAnswer.managedChangeSignedOut(refused: nil),
                                                AppRegistrationsSetting.wayBackExplanation] {
            XCTAssertFalse(sentence.contains("\u{2014}"), "no em dash: " + sentence)
            XCTAssertFalse(sentence.contains("!"), sentence)
        }
    }
}
