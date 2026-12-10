import XCTest
import AuthKit
import DiagnosticsKit
import ManagedConfigKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// A6c, the leftovers of A6b (app protection through the organization's own app):
//
// 1. `signIn.` keys only kept through an unenrolment (`AppChannelKeep`) do not lock the
//    registration setting; only keys a policy delivers now do. A change made in the app then
//    ends the keeping, so wrong keys that came only in a managed apps policy can be replaced
//    without a reinstall (A6b R2-1's recommendation, taken 2026-12-09).
// 2. Turning app protection on names the app the token comes from (A6b R2-3).
// 3. The mark that a sign-out is part of a change of app registrations is the window's own,
//    so a sign-out in a second window while one changes keeps nothing (A6b R1-6).
//
// Each runs the real `AppRootModel`: over A4's stand-in for the sign-in manager for item 1,
// with the kept keys in a defaults suite of their own written as `AppProtection` writes them
// around Microsoft's SDK, and over a stand-in whose person has an object ID for items 2 and 3
// and for item 1 in a live window (R1-1), since only such a person reaches the SDK at sign-out. What no test reaches: the SDK itself
// (`AppProtection.signingOut` with a real enrolment, which is where the mark is turned into
// a keeping), `AppRegistrationsSection` drawing the setting and its new line, and
// `appRegistrationsSetting()` reading the kept keys from the app's own defaults, which a test
// does not write.

@MainActor
final class AppProtectionLeftoversTests: A4RootTestCase {

    private var suite = ""
    private var defaults: UserDefaults!

    override func setUp() async throws {
        try await super.setUp()
        suite = "AppProtectionLeftoversTests." + UUID().uuidString
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    override func tearDown() async throws {
        UserDefaults().removePersistentDomain(forName: suite)
        try await super.tearDown()
    }

    private var keys: [String: Any] { ["signIn.tenantId": a4Home, "signIn.readClientId": a4ReadApp] }

    private func managedOrganization() throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: a4Home, readClientId: a4ReadApp, writeClientId: nil, origin: .managedConfiguration)
    }

    /// The keys arrive through the app channel, then a change's unenrolment keeps them, as
    /// `refresh`, `signingOut` and the SDK's empty answer leave them.
    private func keepKeysThroughAnUnenrolment(_ raw: [String: Any]? = nil) {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([raw ?? keys]), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
    }

    private var heldOfTheAppChannel: Any? { defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey) }
    private var keepState: String? { defaults.string(forKey: AppChannelKeep.defaultsKey) }

    /// A window whose managed configuration and kept keys are read from the suite.
    private func windowOverTheSuite(live: Bool) async throws -> Window {
        // The launch restore settles the registrations by the same reading, so it changes nothing.
        let window = try await makeWindow(managed: ManagedConfigStore.managedSignIn(in: defaults), live: live)
        window.root.managedSignIn = { [defaults] in ManagedConfigStore.managedSignIn(in: defaults!) }
        window.root.keptSignIn = KeptSignInKeys(defaults: defaults)
        return window
    }

    // MARK: - 1. kept keys do not lock

    func testKeysOnlyKeptDoNotLockAndTheWayBackEndsTheirKeeping() async throws {
        keepKeysThroughAnUnenrolment()
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue)
        XCTAssertTrue(ManagedConfigStore.signInOnlyKept(in: defaults))
        let window = try await windowOverTheSuite(live: false)
        let theirs = RegistrationSource(organization: try managedOrganization())
        XCTAssertEqual(window.root.registrations, theirs, "the kept keys set the registrations")
        XCTAssertEqual(window.root.wantedRegistrations, theirs)

        XCTAssertFalse(window.root.registrationLocked)
        let entered = try organization()
        XCTAssertEqual(window.root.answer(toLink: .success(entered)), .confirm(entered), "a link is not refused as managed")

        // Settings' way back, as `appRegistrationsSetting()` builds it, with what the suite says.
        let setting = AppRegistrationsSetting(inUse: window.root.registrations, managed: window.root.managedSignIn(),
                                              wanted: window.root.wantedRegistrations,
                                              signInOnlyKept: window.root.keptSignIn.onlyKept(),
                                              goBack: { await window.root.changeOrganizationRegistration(nil) })
        XCTAssertEqual(setting.kind, .organizationsManaged)
        XCTAssertFalse(setting.isLocked)
        XCTAssertNil(setting.lockReason)
        XCTAssertTrue(setting.offersWayBack)
        XCTAssertEqual(setting.keptLine, AppRegistrationsSetting.keptOnlyLine)

        let answer = try await XCTUnwrap(setting.goBack)()
        XCTAssertEqual(answer, .changed)
        XCTAssertEqual(window.root.registrations, .kainor)
        XCTAssertEqual(window.root.wantedRegistrations, .kainor)
        XCTAssertNil(heldOfTheAppChannel, "what was kept went with the keeping")
        XCTAssertNil(keepState)
        XCTAssertEqual(window.root.managedSignIn(), .absent)
        XCTAssertFalse(ManagedConfigStore.signInOnlyKept(in: defaults))
    }

    func testTypedEntryReplacesKeysOnlyKept() async throws {
        keepKeysThroughAnUnenrolment(["signIn.tenantId": a4Home, "signIn.readClientId": a4WriteApp, "tenant.pin": a4Home])
        let window = try await windowOverTheSuite(live: false)
        XCTAssertFalse(window.root.registrationLocked)
        let entered = try organization(write: nil)

        let answer = await window.root.changeOrganizationRegistration(entered)

        XCTAssertEqual(answer, .changed)
        XCTAssertEqual(window.store.load(), entered)
        XCTAssertEqual(window.root.registrations, RegistrationSource(organization: entered))
        XCTAssertNil(heldOfTheAppChannel, "the kept pin went with the kept keys")
        XCTAssertNil(keepState)
    }

    /// The same keys, delivered now by the app channel's answer, lock as before: nothing is
    /// changed and nothing is ended.
    func testKeysAPolicyDeliversStillLock() async throws {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([keys]), in: defaults)
        XCTAssertNil(keepState)
        XCTAssertFalse(ManagedConfigStore.signInOnlyKept(in: defaults))
        let window = try await windowOverTheSuite(live: false)
        XCTAssertTrue(window.root.registrationLocked)
        XCTAssertEqual(window.root.answer(toLink: .success(try organization())), .notice(.managed))

        let answer = await window.root.changeOrganizationRegistration(nil)

        XCTAssertEqual(answer, .refused(.managed, signedOut: false))
        XCTAssertEqual(window.root.registrations, RegistrationSource(organization: try managedOrganization()))
        XCTAssertNotNil(heldOfTheAppChannel)
        let setting = AppRegistrationsSetting(inUse: window.root.registrations, managed: window.root.managedSignIn(),
                                              wanted: window.root.wantedRegistrations,
                                              signInOnlyKept: window.root.keptSignIn.onlyKept(), goBack: { .changed })
        XCTAssertTrue(setting.isLocked)
        XCTAssertFalse(setting.offersWayBack)
        XCTAssertNil(setting.keptLine)
        XCTAssertEqual(setting.lockReason, "Your organization sets these through Intune, so they can't be changed here.")
    }

    /// Keys a managed devices policy delivers lock while app channel keys are kept beside
    /// them, and the kept ones are not ended.
    func testDeviceKeysLockBesideKeptOnes() async throws {
        keepKeysThroughAnUnenrolment()
        defaults.set(keys, forKey: ManagedConfiguration.userDefaultsKey)
        XCTAssertFalse(ManagedConfigStore.signInOnlyKept(in: defaults))
        let window = try await windowOverTheSuite(live: false)
        XCTAssertTrue(window.root.registrationLocked)

        let answer = await window.root.changeOrganizationRegistration(nil)

        XCTAssertEqual(answer, .refused(.managed, signedOut: false))
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue, "the keeping goes on")
        XCTAssertNotNil(heldOfTheAppChannel)
    }

    /// A pin kept alone sets no registrations: it neither unlocks nor is ended by a change.
    func testAPinKeptAloneIsLeftAlone() async throws {
        keepKeysThroughAnUnenrolment(["tenant.pin": a4Home, "appLock.required": true])
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue)
        XCTAssertFalse(ManagedConfigStore.signInOnlyKept(in: defaults))
        let window = try await windowOverTheSuite(live: false)
        XCTAssertFalse(window.root.registrationLocked)

        let answer = await window.root.changeOrganizationRegistration(try organization())

        XCTAssertEqual(answer, .changed)
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue)
        XCTAssertNotNil(heldOfTheAppChannel)
    }


    // MARK: - 3. the keeping that follows from the change mark

    /// A marked sign-out keeps the keys; an unmarked one with the registrations wanted already
    /// in use keeps nothing.
    func testTheMarkDecidesWhetherTheKeysAreKept() throws {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([keys]), in: defaults)
        let theirs = RegistrationSource(organization: try managedOrganization())
        XCTAssertFalse(AppProtection.isChangeOfRegistrations(marked: false, inUse: theirs, wanted: theirs))
        _ = AppProtection.atSignOut(registered: true, changeOfRegistrations: false, in: defaults)
        XCTAssertNil(keepState)
        _ = AppProtection.atSignOut(registered: true, changeOfRegistrations: true, in: defaults)
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue)
    }
}

// MARK: - a window whose person has an object ID

/// The person, with the object ID Microsoft's SDK is told of at sign-out.
private let a6cPerson = AdminAccount(id: "aaaaaaaa-0000-4000-8000-0000000000a6." + a4Home, tenantId: a4Home,
                                     username: "admin@contoso.com", objectId: "aaaaaaaa-0000-4000-8000-0000000000a6")

/// A sign-in manager acting as `a6cPerson` on its ledger, as A4's stand-in does for its
/// person: a restore finds them while the cache holds them, and a sign-out or
/// `forgetEveryone` empties it. Every token request fails with `failure`.
private actor A6cSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private var signedIn = SignedInPerson()
    private var cached: AdminAccount? = a6cPerson
    private var failure: AuthError = .noAccount
    init(ledger: SharedSessionLedger) { self.ledger = ledger }
    func failing(with error: AuthError) { failure = error }

    var keepsAnyone: Bool { cached != nil }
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
        guard let cached else { return nil }
        signedIn.set(cached, in: ledger)
        return cached
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        throw AuthError.userCancelled
    }
    func refuseSignIn(account: AdminAccount) async throws { end() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool {
        cached = nil
        end()
        return true
    }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw failure }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { throw failure }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {
        cached = nil
        end()
    }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String { throw failure }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { nil }

    private func end() {
        ledger.endSession()
        signedIn.set(nil, in: ledger)
    }
}

/// A root over `signIn` with `source` in use, saved in the app, and no managed configuration,
/// restored as `a6cPerson`, with its token requests its own.
@MainActor
private func a6cRoot(_ source: RegistrationSource, signIn: A6cSignIn, ledger: SharedSessionLedger,
                     in test: XCTestCase) async -> (root: AppRootModel, tokenRequests: TokenRequestsInFlight) {
    let relaySuite = "AppProtectionLeftoversTests.relay." + UUID().uuidString
    test.addTeardownBlock { UserDefaults().removePersistentDomain(forName: relaySuite) }
    let relay = RelayCoordinator(RelayDependencies(
        phone: RelayPhone(store: MemoryRelayStateStore()), defaults: UserDefaults(suiteName: relaySuite)!,
        preferences: InMemoryNotificationPreferencesStore(),
        send: { _ in throw URLError(.notConnectedToInternet) }, push: { _ in }, reminder: { _ in }))
    let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger, relay: relay,
                            signIn: signIn, signOuts: SignOutsUnderWay(), signIns: SignInsUnderWay())
    let storeSuite = "AppProtectionLeftoversTests.store." + UUID().uuidString
    test.addTeardownBlock { UserDefaults().removePersistentDomain(forName: storeSuite) }
    let store = OrganizationRegistrationStore(defaults: UserDefaults(suiteName: storeSuite)!)
    // Saved in the app, so the launch restore finds the registrations wanted already in use.
    if let organization = source.organization { XCTAssertTrue(store.save(organization)) }
    root.registrationStore = store
    let used = RegistrationsInUse(defaults: nil)
    used.adopt(source)
    root.registrationsInUse = used
    root.managedSignIn = { .absent }
    let requests = TokenRequestsInFlight()
    root.tokenRequests = requests
    root.eraseStandIn = { true }
    root.inFrontStandIn = { true }
    root.tenantStoreStandIn = InMemoryTenantStore()
    test.addTeardownBlock { @MainActor in root.wentToBackground() }
    await root.restoreSession()
    return (root, requests)
}

/// Puts back the notification preferences store the app's statics held.
@MainActor
private func withPreferencesStandIn(in test: XCTestCase) {
    let before = AlertsRunner.preferencesStore
    AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore()
    test.addTeardownBlock { @MainActor in AlertsRunner.preferencesStore = before }
}

/// Waits, a turn at a time, until `condition` holds.
@MainActor
private func waitUntil(_ condition: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
    for _ in 0..<4000 {
        if condition() { return }
        await Task.yield()
    }
    XCTFail("never came about", file: file, line: line)
}

// MARK: - 3. the change mark is the window's own

@MainActor
final class AppProtectionChangeMarkTests: XCTestCase {

    override func setUp() async throws {
        try await super.setUp()
        withPreferencesStandIn(in: self)
    }

    /// A sign-out in a second window while the first is changing its app registrations is an
    /// ordinary one, and the first window's own sign-out for its change is marked. Before A6c
    /// the mark was one count for the process, so the second window's was marked too.
    func testOnlyTheWindowChangingMarksItsSignOut() async throws {
        let changingLedger = SharedSessionLedger()
        let changing = await a6cRoot(.kainor, signIn: A6cSignIn(ledger: changingLedger), ledger: changingLedger, in: self)
        let otherLedger = SharedSessionLedger()
        let other = await a6cRoot(.kainor, signIn: A6cSignIn(ledger: otherLedger), ledger: otherLedger, in: self)
        XCTAssertEqual(changing.root.mode, .live(a6cPerson))
        XCTAssertEqual(other.root.mode, .live(a6cPerson))
        var told: [String: [Bool]] = [:]
        changing.root.appProtectionMarkedSigningOutStandIn = { told["changing", default: []].append($1) }
        other.root.appProtectionMarkedSigningOutStandIn = { told["other", default: []].append($1) }

        // The confirmation screen's change signs its own window out, then waits on a token
        // request still out.
        changing.root.tokenRequestsLimit = .seconds(30)
        changing.tokenRequests.begin()
        let entered = try OrganizationRegistration(tenant: a4Home, readClientId: a4ReadApp, writeClientId: nil, origin: .enteredInApp)
        let screen = RegistrationConfirmation(registration: entered) { await changing.root.changeOrganizationRegistration($0) }
        let change = Task { await screen.confirm() }
        await waitUntil { told["changing"] != nil }
        XCTAssertEqual(told["changing"], [true], "the change's own sign-out is marked")
        XCTAssertTrue(changing.root.isChangingRegistrations)

        await other.root.signOut()
        XCTAssertEqual(other.root.mode, .signedOut)
        XCTAssertEqual(told["other"], [false], "another window's sign-out is not taken for the change")
        XCTAssertTrue(changing.root.isChangingRegistrations, "the change is still under way")

        changing.tokenRequests.end()
        let done = await change.value
        XCTAssertTrue(done, screen.refusal ?? "")
        XCTAssertEqual(changing.root.registrations, RegistrationSource(organization: entered))
        XCTAssertEqual(told["changing"], [true])
    }

    func testAnOrdinarySignOutIsNotMarked() async throws {
        let ledger = SharedSessionLedger()
        let window = await a6cRoot(.kainor, signIn: A6cSignIn(ledger: ledger), ledger: ledger, in: self)
        var told: [Bool] = []
        window.root.appProtectionMarkedSigningOutStandIn = { told.append($1) }
        await window.root.signOut()
        XCTAssertEqual(window.root.mode, .signedOut)
        XCTAssertEqual(told, [false])
    }
}

// MARK: - 1, in a live window: what the change's own sign-out keeps (A6c R1-1)

/// A live window's change signs its person out first, and that sign-out, marked as the
/// change's, keeps whatever app channel keys are held then. "Only kept" is read before it, so
/// keys a policy delivers while the change runs still refuse the change, and keys only kept
/// before it are ended by it. The SDK is stood in for by what `AppProtection.signingOut` does
/// around it: `atSignOut` over the suite.
@MainActor
final class AppProtectionKeptKeysLiveTests: XCTestCase {

    private var suite = ""
    private var defaults: UserDefaults!
    private let keys: [String: Any] = ["signIn.tenantId": a4Home, "signIn.readClientId": a4ReadApp]

    override func setUp() async throws {
        try await super.setUp()
        withPreferencesStandIn(in: self)
        suite = "AppProtectionKeptKeysLiveTests." + UUID().uuidString
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    override func tearDown() async throws {
        UserDefaults().removePersistentDomain(forName: suite)
        try await super.tearDown()
    }

    private var heldOfTheAppChannel: Any? { defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey) }
    private var keepState: String? { defaults.string(forKey: AppChannelKeep.defaultsKey) }

    /// A live window as `a6cPerson`, reading its managed configuration and kept keys from the
    /// suite, with `source` in use.
    private func liveWindowOverTheSuite(_ source: RegistrationSource) async -> AppRootModel {
        let ledger = SharedSessionLedger()
        let root = await a6cRoot(.kainor, signIn: A6cSignIn(ledger: ledger), ledger: ledger, in: self).root
        XCTAssertEqual(root.mode, .live(a6cPerson))
        root.registrationsInUse.adopt(source)
        root.managedSignIn = { [defaults] in ManagedConfigStore.managedSignIn(in: defaults!) }
        root.keptSignIn = KeptSignInKeys(defaults: defaults)
        return root
    }

    func testKeysDeliveredDuringTheChangeStillRefuseIt() async throws {
        let root = await liveWindowOverTheSuite(.kainor)
        XCTAssertFalse(root.registrationLocked)
        XCTAssertEqual(root.registrations, root.wantedRegistrations)
        var marked: [Bool] = []
        // While the change signs out, a policy delivers the organization's keys, and the
        // change's own marked sign-out then keeps them.
        root.appProtectionMarkedSigningOutStandIn = { [defaults] _, change in
            marked.append(change)
            _ = AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([self.keys]), in: defaults!)
            _ = AppProtection.atSignOut(registered: true, changeOfRegistrations: change, in: defaults!)
        }

        let answer = await root.changeOrganizationRegistration(try OrganizationRegistration(
            tenant: a4Home, readClientId: a4WriteApp, writeClientId: nil, origin: .enteredInApp))

        XCTAssertEqual(marked, [true])
        XCTAssertTrue(ManagedConfigStore.signInOnlyKept(in: defaults), "after the sign-out they look only kept")
        XCTAssertEqual(answer, .refused(.managed, signedOut: true))
        XCTAssertNil(root.registrationStore.load(), "nothing entered is kept")
        XCTAssertEqual(root.registrations, .kainor)
        XCTAssertNotNil(heldOfTheAppChannel, "the keys delivered stay")
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue, "and their keeping goes on")
    }

    func testKeysOnlyKeptBeforeTheChangeAreEndedByItInALiveWindow() async throws {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([keys]), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertTrue(ManagedConfigStore.signInOnlyKept(in: defaults))
        let theirs = RegistrationSource(organization: try OrganizationRegistration(
            tenant: a4Home, readClientId: a4ReadApp, writeClientId: nil, origin: .managedConfiguration))
        let root = await liveWindowOverTheSuite(theirs)
        XCTAssertEqual(root.wantedRegistrations, theirs)
        XCTAssertFalse(root.registrationLocked)
        var marked: [Bool] = []
        root.appProtectionMarkedSigningOutStandIn = { [defaults] _, change in
            marked.append(change)
            _ = AppProtection.atSignOut(registered: true, changeOfRegistrations: change, in: defaults!)
        }

        let answer = await root.changeOrganizationRegistration(nil)

        XCTAssertEqual(marked, [true])
        XCTAssertEqual(answer, .changed)
        XCTAssertEqual(root.registrations, .kainor)
        XCTAssertNil(heldOfTheAppChannel, "what was kept went with the keeping")
        XCTAssertNil(keepState)
    }
}

// MARK: - 2. turning app protection on names the app

@MainActor
final class AppProtectionTurnOnWordsTests: XCTestCase {

    private let protectionApp = "cccccccc-0000-4000-8000-000000000003"

    override func setUp() async throws {
        try await super.setUp()
        withPreferencesStandIn(in: self)
    }

    /// Each refusal names the organization's own app protection app under its registrations,
    /// and TenantKeep App Protection, word for word as before, under TenantKeep's.
    func testEachRefusalNamesTheAppTheTokenComesFrom() async throws {
        let organization = try OrganizationRegistration(tenant: a4Home, readClientId: a4ReadApp, writeClientId: nil,
                                                        appProtectionClientId: protectionApp, origin: .enteredInApp)
        let theirs = RegistrationSource(organization: organization)
        let failures: [AuthError] = [.consentRequired, .userCancelled, .noAccount]
        for (source, expected) in [
            (theirs, [AppProtectionWords.approvalNeeded(theirs), AppProtectionWords.cancelled(theirs), AppProtectionWords.couldNotSignIn(theirs)]),
            (RegistrationSource.kainor, [
                "Your organization hasn't approved TenantKeep App Protection. An Entra administrator can approve it at tenantkeep.app/consent.",
                "Sign-in wasn't completed. If Microsoft said approval is needed: Your organization hasn't approved TenantKeep App Protection. An Entra administrator can approve it at tenantkeep.app/consent.",
                "Couldn't sign in to TenantKeep App Protection. Check your connection and try again.",
            ]),
        ] {
            let ledger = SharedSessionLedger()
            let signIn = A6cSignIn(ledger: ledger)
            let root = await a6cRoot(source, signIn: signIn, ledger: ledger, in: self).root
            XCTAssertEqual(root.mode, .live(a6cPerson))
            for (failure, line) in zip(failures, expected) {
                await signIn.failing(with: failure)
                let said = await root.turnOnAppProtection()
                XCTAssertEqual(said, line, "\(failure)")
                if source == theirs {
                    XCTAssertFalse(said?.contains("TenantKeep App Protection") ?? true, "\(failure)")
                    XCTAssertFalse(said?.contains("tenantkeep.app/consent") ?? true, "\(failure)")
                }
            }
        }
    }
}
