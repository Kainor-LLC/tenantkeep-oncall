import XCTest
import CryptoKit
import AuthKit
import NotificationsKit
import RelayKit
@testable import lapslock

// The root model run against stand-ins (V2.1-PLAN.md, item 1; second review, R2-30): its
// sign-in manager (`AppSignIn`), its Instant alerts coordinator, the erase and "in front".
// Until these, what the root does with the session check's answers, at sign-out, with a
// switch and with Instant alerts at a session's start was held by tests that read the app's
// source as text (`AppWiringTests`), and those passed with the code beside them broken.
//
// Nothing here signs anyone in, reaches Microsoft or Kainor's alert service, or writes a
// credential: the manager, the alert key, the service, the notification preferences and
// the erase are all stood in for, and each test keeps its answers and its sessions in a
// record and a ledger of its own. The root still reads the simulator's tenant list and
// entitlement as it does in the app, and a sign-out clears its saved searches, as the
// earlier root tests do.

private let home = "11111111-1111-4111-8111-111111111111"
private let customerA = "22222222-2222-4222-8222-222222222222"
private let customerB = "33333333-3333-4333-8333-333333333333"

private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                  username: "admin@contoso.com")
private let someoneElse = AdminAccount(id: "bbbbbbbb-0000-4000-8000-000000000002." + home, tenantId: home,
                                       username: "other@contoso.com")

/// What happened, in order, across the stand-ins: the manager and the alert service.
private final class Events: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [String] = []
    func add(_ event: String) { lock.withLock { list.append(event) } }
    var all: [String] { lock.withLock { list } }
}

/// A stand-in for a Microsoft token issued in `tenant`: a header, the claims and a signature,
/// each base64url. Nothing here checks its signature.
private func standInToken(issuedIn tenant: String) -> String {
    func part(_ object: [String: Any]) -> String {
        ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    return part(["alg": "RS256", "typ": "JWT"]) + "." + part(["tid": tenant]) + "." + part(["stand-in": true])
}

/// The sign-in manager, stood in for. It acts as whoever it restored or signed in, answers
/// the session check as told, and keeps an answer that ends the session in the record, as
/// the sign-in library's manager does when Microsoft's refusal reaches it. It never gives a
/// token for Microsoft Graph, so nothing the root starts in the background reaches the
/// network.
private actor StandInSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private let kept: SessionEndRecord
    private let events: Events

    /// Who it acts as.
    private var person: AdminAccount?
    /// What a restore at launch finds, and what Microsoft said at it.
    private var restores: AdminAccount?
    private(set) var lastSessionStanding: SessionStanding?
    /// Who the next interactive sign-in signs in, and the token of the person recorded with
    /// Instant alerts, by the sign-in library's identifier, it hands over when asked.
    private var signsIn: AdminAccount?
    private var cached: (id: String, token: String)?
    /// Whether the manager has no session once a restore is done, as when another window
    /// signed out in between.
    private var loseSessionAfterRestore = false

    /// The session check's answer, and how many times it was asked.
    private var answer: SessionStanding = .current
    private(set) var checks = 0
    private var holdNextCheck = false
    private var heldCheck: CheckedContinuation<Void, Never>?

    /// A switch's tail is held at its first await after reading the tenant, when asked.
    private var operating: String?
    private var holdNextReadUpdate = false
    private var heldReadUpdate: CheckedContinuation<Void, Never>?

    private(set) var drops = 0
    /// How many times a session's write routes were set: once for each session the root
    /// began to build.
    private(set) var sessionsBegun = 0

    init(ledger: SharedSessionLedger, kept: SessionEndRecord, events: Events) {
        self.ledger = ledger
        self.kept = kept
        self.events = events
    }

    // MARK: - what a test sets

    func restoring(_ account: AdminAccount?, said standing: SessionStanding? = nil, thenLoseSession: Bool = false) {
        restores = account
        lastSessionStanding = standing
        loseSessionAfterRestore = thenLoseSession
    }
    func signingIn(_ account: AdminAccount, cached: (id: String, token: String)?) {
        signsIn = account
        self.cached = cached
    }
    func answering(_ standing: SessionStanding, hold: Bool = false) {
        answer = standing
        holdNextCheck = hold
    }
    var isHoldingCheck: Bool { heldCheck != nil }
    func releaseCheck() { heldCheck?.resume(); heldCheck = nil }
    func holdTheNextTail() { holdNextReadUpdate = true }
    var isHoldingTail: Bool { heldReadUpdate != nil }
    func releaseTail() { heldReadUpdate?.resume(); heldReadUpdate = nil }

    // MARK: - AppSignIn

    var currentAccount: AdminAccount? { person }
    var currentSession: (account: AdminAccount, session: Int)? { person.map { ($0, ledger.ended) } }
    var operatingTenantId: String? { operating ?? person?.tenantId.lowercased() }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }

    var pendingReadUpdate: ReadUpdate? {
        get async {
            if holdNextReadUpdate {
                holdNextReadUpdate = false
                await withCheckedContinuation { heldReadUpdate = $0 }
            }
            return nil
        }
    }

    func restoreSession() async -> AdminAccount? {
        person = restores
        defer { if loseSessionAfterRestore { person = nil } }
        return restores
    }

    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?)
        async throws -> (account: AdminAccount, earlierToken: String?) {
        guard let signsIn else { throw AuthError.userCancelled }
        events.add("signIn")
        let handed = cached.flatMap { cached in earlier?(cached.id) == true ? cached.token : nil }
        person = signsIn
        return (signsIn, handed)
    }

    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }

    func signOut(account: AdminAccount) async throws {
        events.add("signOut")
        person = nil
    }

    func refuseSignIn(account: AdminAccount) async throws { person = nil }
    func refuseRestore(account: AdminAccount) async throws { person = nil }

    func setActiveTenant(_ tenantId: String?) async throws {
        operating = tenantId?.lowercased()
    }

    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async { sessionsBegun += 1 }

    func checkSession() async -> SessionStanding {
        checks += 1
        if holdNextCheck {
            holdNextCheck = false
            await withCheckedContinuation { heldCheck = $0 }
        }
        if answer.endsTheSession { _ = kept.keep(answer, endingSession: ledger.ended) }
        lastSessionStanding = answer
        return answer
    }

    func dropSession() async {
        drops += 1
        person = nil
    }

    func forgetEveryone() async -> Bool { person = nil; return true }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}

    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { throw AuthError.noAccount }

    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard let person else { throw AuthError.noAccount }
        return standInToken(issuedIn: person.tenantId)
    }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { true }
}

/// Kainor's alert service, stood in for: every request answered with success, each one kept.
private final class AlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var received: [URLRequest] = []
    private let events: Events
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    init(events: Events) { self.events = events }

    func send(_ request: URLRequest) -> (Data, URLResponse) {
        lock.withLock { received.append(request) }
        events.add(request.httpMethod ?? "?")
        let body: [String: Any] = ["tenantId": home, "label": "Contoso", "senderKey": senderKey,
                                   "breakGlassAccounts": 0, "canConfigure": true]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        return (data, HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }

    /// Each request's method and the organization its token was issued in.
    @MainActor var requests: [String] {
        lock.withLock { received }.map { request in
            let bearer = (request.value(forHTTPHeaderField: "Authorization") ?? "").replacingOccurrences(of: "Bearer ", with: "")
            return (request.httpMethod ?? "?") + " " + (RelayCoordinator.organization(ofToken: bearer) ?? bearer)
        }
    }
}

/// Whether iOS was asked to notify, and what the phone had made by then.
@MainActor
private final class Asked {
    var answer = true
    var keyMadeWhenAsked: [Bool] = []
    var pushes: [Bool] = []
    weak var alerts: RelayCoordinator?
}

@MainActor
class RootModelSeamTestCase: XCTestCase {
    fileprivate var events = Events()
    fileprivate var ledger = SharedSessionLedger()
    fileprivate var kept = SessionEndRecord(defaults: nil)
    fileprivate var signIn: StandInSignIn!
    fileprivate var service: AlertService!
    fileprivate var asked = Asked()
    fileprivate var alerts: RelayCoordinator!
    fileprivate var root: AppRootModel!
    fileprivate var erasures = 0
    private var preferencesBefore: (any NotificationPreferencesStoring)?

    /// A window's root with every stand-in. Instant alerts are on and were turned on by
    /// `registeredBy`, or off when nil.
    fileprivate func makeRoot(registeredBy registrant: AdminAccount? = person) {
        let suite = "lapslockTests.rootSeams." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        events = Events()
        ledger = SharedSessionLedger()
        kept = SessionEndRecord(defaults: defaults)
        signIn = StandInSignIn(ledger: ledger, kept: kept, events: events)
        service = AlertService(events: events)
        asked = Asked()

        // The notification preferences the root's restore and sign-in un-pause: a store of
        // the test's own, not the simulator's Keychain item.
        if preferencesBefore == nil { preferencesBefore = AlertsRunner.preferencesStore }
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore()

        let relayDefaults = UserDefaults(suiteName: suite + ".relay")!
        addTeardownBlock { relayDefaults.removePersistentDomain(forName: suite + ".relay") }
        let state: RelayState? = registrant.map { _ in
            RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                       deviceToken: String(repeating: "ab", count: 32), environment: "sandbox", pins: [home: "pinned"])
        }
        if let registrant {
            let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: home)
            relayDefaults.set(try? JSONEncoder().encode(answer), forKey: RelayCoordinator.stateKey)
            relayDefaults.set(RelayCoordinator.digest(registrant.id), forKey: RelayCoordinator.personKey)
        }
        let asked = self.asked
        let service = self.service!
        var dependencies = RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: relayDefaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { service.send($0) },
            push: { on in
                asked.pushes.append(on)
                // Apple's answer, at once.
                if on { asked.alerts?.registered(token: Data(repeating: 0xab, count: 32)) }
            },
            reminder: { _ in })
        dependencies.turnedOffByOrganization = { false }
        dependencies.withholdAlertContent = { _ in }
        dependencies.notificationSettings = { .authorized }
        dependencies.askToNotify = {
            asked.keyMadeWhenAsked.append(asked.alerts?.phone.isOn ?? false)
            return asked.answer
        }
        alerts = RelayCoordinator(dependencies)
        asked.alerts = alerts

        root = AppRootModel(sessionEnds: kept, ledger: ledger, relay: alerts, signIn: signIn)
        root.eraseStandIn = { [weak self] in self?.erasures += 1; return true }
        root.inFrontStandIn = { true }
        erasures = 0
    }

    override func tearDown() async throws {
        root?.wentToBackground()
        if let preferencesBefore { AlertsRunner.preferencesStore = preferencesBefore }
        preferencesBefore = nil
        try await super.tearDown()
    }

    /// The root restored at launch as `account`, through its own restore.
    fileprivate func restored(as account: AdminAccount = person) async {
        await signIn.restoring(account)
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(account), "restored")
    }

    fileprivate func waitUntil(_ condition: () async -> Bool) async throws {
        for _ in 0 ..< 300 where !(await condition()) { try await Task.sleep(for: .milliseconds(10)) }
    }

    /// Until the session check's answer has come back to the root and the root is done
    /// with it, acted on or not: only then does a test look at what it did.
    fileprivate func waitForAnswer(_ count: Int = 1) async throws {
        try await waitUntil { root.sessionChecksAnswered >= count }
        XCTAssertEqual(root.sessionChecksAnswered, count, "the answer came back to the root")
    }

    fileprivate func settle() async {
        for _ in 0 ..< 200 { await Task.yield() }
    }
}

// MARK: - the session check's answers

/// What the root does with Microsoft's answer to the session check (CAE-PLAN.md, decisions 2
/// and 3), asked through its own manager on coming to the front.
final class SessionCheckOnTheRootTests: RootModelSeamTestCase {

    func testAnEndedSessionSignsOutWithTheSentenceAndErasesNothing() async throws {
        makeRoot()
        root.beginShowing(person)
        await signIn.answering(.ended)
        root.cameToFront()
        try await waitUntil { root.mode == .signedOut }

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(root.signInError, SessionStanding.endedSentence)
        let checks = await signIn.checks
        let drops = await signIn.drops
        XCTAssertEqual(checks, 1, "asked once, on coming to the front")
        XCTAssertEqual(drops, 1, "the person's sign-in is removed")
        XCTAssertEqual(erasures, 0, "a revoke erases nothing")
        XCTAssertTrue(alerts.checkInNeedsSignIn, "Instant alerts say Update is needed")
        XCTAssertNil(kept.pending, "acted on")
    }

    func testADisabledOrDeletedAccountIsErased() async throws {
        for standing in [SessionStanding.disabled, .removed] {
            makeRoot()
            root.beginShowing(person)
            await signIn.answering(standing)
            root.cameToFront()
            try await waitUntil { erasures > 0 && root.mode == .signedOut }

            XCTAssertEqual(erasures, 1, "erased, as for an Intune wipe: \(standing)")
            XCTAssertEqual(root.mode, .signedOut)
            XCTAssertEqual(root.signInError, try XCTUnwrap(standing.sentence))
            let drops = await signIn.drops
            XCTAssertEqual(drops, 0, "the erase removes the sign-in, not a session drop")
            root.wentToBackground()
        }
    }

    func testASessionThatStandsIsLeftAsItIs() async throws {
        for standing in [SessionStanding.current, .unknown] {
            makeRoot()
            root.beginShowing(person)
            await signIn.answering(standing)
            root.cameToFront()
            try await waitForAnswer()

            XCTAssertEqual(root.mode, .live(person), "\(standing)")
            XCTAssertNil(root.signInError)
            let drops = await signIn.drops
            XCTAssertEqual(drops, 0)
            XCTAssertEqual(erasures, 0)
            root.wentToBackground()
        }
    }

    func testTheDemoAndASignedOutWindowAreNeverAsked() async throws {
        makeRoot()
        root.enterDemoMode()
        root.cameToFront()
        await settle()
        root.wentToBackground()
        let inTheDemo = await signIn.checks
        XCTAssertEqual(inTheDemo, 0, "the demo")

        makeRoot()
        root.cameToFront()
        await settle()
        let signedOut = await signIn.checks
        XCTAssertEqual(signedOut, 0, "signed out")
    }

    /// The answer is for the person it was asked about: someone else signed in while it was
    /// out, and nothing is done to their session.
    func testAnAnswerForSomeoneWhoHasGoneIsNotActedOn() async throws {
        makeRoot()
        root.beginShowing(person)
        await signIn.answering(.ended, hold: true)
        root.cameToFront()
        try await waitUntil { await self.signIn.isHoldingCheck }

        root.beginShowing(someoneElse)
        await signIn.releaseCheck()
        try await waitForAnswer()

        XCTAssertEqual(root.mode, .live(someoneElse))
        let drops = await signIn.drops
        XCTAssertEqual(drops, 0)
        XCTAssertEqual(erasures, 0)
        XCTAssertNil(root.signInError)
    }

    /// At a launch the restore asks, and its answer is acted on the same way.
    func testTheRestoreActsOnMicrosoftsAnswer() async throws {
        makeRoot()
        _ = kept.keep(.ended, endingSession: ledger.ended)
        await signIn.restoring(nil, said: .ended)
        await root.restoreSession()

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertNil(root.liveSession)
        XCTAssertEqual(root.signInError, SessionStanding.endedSentence)
        let drops = await signIn.drops
        XCTAssertEqual(drops, 1)
        XCTAssertFalse(root.isRestoringSession)
    }

    /// An end kept while the app was not in front is acted on at the launch restore, before
    /// any screen loads, whether or not anyone could be restored.
    func testAnEndKeptElsewhereIsActedOnBeforeTheRestoreShowsAnyone() async throws {
        for found in [person, nil] as [AdminAccount?] {
            makeRoot()
            _ = kept.keep(.disabled)
            await signIn.restoring(found)
            await root.restoreSession()

            XCTAssertEqual(root.mode, .signedOut, "found \(found?.username ?? "nobody")")
            XCTAssertNil(root.liveSession, "no screen loads")
            let begun = await signIn.sessionsBegun
            XCTAssertEqual(begun, 0, "acted on before any session was built")
            XCTAssertEqual(erasures, 1)
            XCTAssertEqual(root.signInError, SessionStanding.disabled.sentence)
            XCTAssertNil(kept.pending)
        }
    }

    /// A restore goes live only on the session the manager has: one that ended before the
    /// window went live is not shown (R4-2).
    func testARestoreWhoseSessionEndedMeanwhileIsNotShown() async throws {
        makeRoot()
        await signIn.restoring(person, thenLoseSession: true)
        await root.restoreSession()
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertNil(root.liveSession)
        XCTAssertNil(alerts.setup, "Instant alerts have no session to act through")
    }
}

// MARK: - sign-out

final class SignOutOnTheRootTests: RootModelSeamTestCase {

    /// A phone registered for an organization's Instant alerts keeps receiving them until it
    /// is unregistered, and unregistering needs the sign-in: so the service is told first,
    /// with the session's own token, and the sign-in goes after.
    func testSigningOutTurnsInstantAlertsOffBeforeTheSignInGoes() async throws {
        makeRoot()
        await restored()
        XCTAssertNotNil(alerts.setup, "the session gives Instant alerts its sign-in")
        XCTAssertTrue(alerts.phone.isOn)

        await root.signOut()

        XCTAssertEqual(events.all, ["DELETE", "signOut"])
        XCTAssertEqual(service.requests, ["DELETE " + home], "with a token the session's sign-in gave, for the own organization")
        XCTAssertFalse(alerts.phone.isOn, "the alert key is gone")
        XCTAssertNil(alerts.setup)
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertNil(root.liveSession)
        XCTAssertNil(root.operatingTenantId)
    }

    /// Leaving the demo after a sign-in that could not be restored touches no real alert key
    /// and signs nobody out (second review, R2-17).
    func testLeavingTheDemoTouchesNoAlertKey() async {
        makeRoot()
        root.enterDemoMode()
        await root.signOut()
        XCTAssertEqual(events.all, [])
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertEqual(root.mode, .signedOut)
    }
}

// MARK: - Instant alerts at a session's start, and turning them on

final class InstantAlertsOnTheRootTests: RootModelSeamTestCase {

    /// iOS gives an app no push address until it may show notifications. Turning on asks
    /// first, and when the answer is no, no key is made and no address asked for.
    func testTurningOnAsksToNotifyFirstAndStopsThereWhenRefused() async {
        makeRoot(registeredBy: nil)
        await restored()
        asked.answer = false

        await alerts.turnOn()

        XCTAssertEqual(asked.keyMadeWhenAsked, [false], "asked once, before any key")
        XCTAssertEqual(alerts.status, .problem(RelayCoordinator.notificationsOffMessage))
        XCTAssertFalse(alerts.phone.isOn, "no alert key is made")
        XCTAssertEqual(asked.pushes, [], "no push address asked for")
        XCTAssertEqual(service.requests, [])
    }

    /// Allowed, turning on registers the person's own organization through the sign-in the
    /// root's session gave Instant alerts.
    func testTurningOnRegistersThroughTheSessionsSignIn() async {
        makeRoot(registeredBy: nil)
        await restored()

        await alerts.turnOn()

        XCTAssertEqual(asked.keyMadeWhenAsked, [false], "asked before the key was made")
        XCTAssertEqual(asked.pushes, [true])
        XCTAssertEqual(service.requests, ["POST " + home])
        XCTAssertTrue(alerts.isRegistered)
        XCTAssertNotNil(alerts.registrant, "recorded as this person's")
        XCTAssertEqual(alerts.registrant?(person.id), true)
    }

    /// Instant alerts someone else turned on are theirs: a restore as another person turns
    /// them off (R2-9).
    func testARestoreAsAnotherPersonTurnsTheEarlierPersonsAlertsOff() async {
        makeRoot(registeredBy: someoneElse)
        await restored(as: person)
        XCTAssertEqual(service.requests, ["DELETE " + home])
        XCTAssertFalse(alerts.phone.isOn)
    }

    func testARestoreAsThePersonWhoTurnedThemOnKeepsThem() async {
        makeRoot(registeredBy: person)
        await restored(as: person)
        XCTAssertEqual(service.requests, [])
        XCTAssertTrue(alerts.phone.isOn)
    }

    /// A sign-in as another person asks the sign-in for the earlier person's token, named by
    /// the root's Instant alerts, and the phone is removed with that token (Q12).
    func testASignInAsAnotherPersonRemovesThePhoneWithTheEarlierPersonsToken() async throws {
        makeRoot(registeredBy: someoneElse)
        await signIn.signingIn(person, cached: (id: someoneElse.id, token: "token-of-the-earlier-person"))

        await root.signIn()

        XCTAssertEqual(root.mode, .live(person))
        XCTAssertEqual(events.all, ["signIn", "DELETE"])
        XCTAssertEqual(service.requests, ["DELETE token-of-the-earlier-person"])
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertNotNil(alerts.setup)
    }
}

// MARK: - two switches at once (Q1b review, R1-2)

final class OverlappingSwitchesOnTheRootTests: RootModelSeamTestCase {

    /// A switch to customer A commits and its tail waits; a switch to customer B commits
    /// meanwhile. However they finish, the app's session ends in the tenant the manager is in.
    func testTwoOverlappingSwitchesLeaveTheSessionWhereTheManagerIs() async throws {
        makeRoot()
        await restored()

        await signIn.holdTheNextTail()
        let first = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.isHoldingTail }

        let second = Task { await root.switchTenant(to: customerB) }
        try await waitUntil { await self.signIn.operatingTenantId == customerB }
        await settle()

        await signIn.releaseTail()
        _ = await first.value
        let answer = await second.value

        let manager = await signIn.operatingTenantId
        XCTAssertEqual(manager, customerB)
        XCTAssertEqual(root.liveSession?.tenantId, manager, "the app's session is in the tenant the manager is in")
        XCTAssertEqual(root.operatingTenantId, manager)
        XCTAssertEqual(answer, .switched)
    }

    func testAReturnHomeWhileASwitchWaitsLeavesTheSessionHome() async throws {
        makeRoot()
        await restored()

        await signIn.holdTheNextTail()
        let first = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.isHoldingTail }

        let back = Task { await root.switchTenant(to: nil) }
        try await waitUntil { await self.signIn.operatingTenantId == home }
        await settle()

        await signIn.releaseTail()
        _ = await first.value
        _ = await back.value

        XCTAssertEqual(root.liveSession?.tenantId, home)
        XCTAssertEqual(root.operatingTenantId, home)
    }
}
