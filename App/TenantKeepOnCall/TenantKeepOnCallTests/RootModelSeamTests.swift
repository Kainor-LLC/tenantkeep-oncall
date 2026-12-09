import XCTest
import SwiftUI
import CryptoKit
import AuthKit
import ApprovalsKit
import ConditionalAccessKit
import GroupWritesKit
import InventoryKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
import ThreatDigestKit
import NotificationsKit
import PrivilegedAccessKit
import DiagnosticsKit
import RelayKit
import SavedSearchKit
@testable import TenantKeepOnCall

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
///
/// One that `followsTheLedger` holds its person as the sign-in library's manager does
/// (`SignedInPerson`): its sign-out ends the session in the ledger, and once any manager on
/// the ledger ends a session it acts as nobody, as a second iPad window's manager does.
private actor StandInSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private let kept: SessionEndRecord
    private let events: Events
    private let followsTheLedger: Bool

    /// Who it acts as.
    private var person: AdminAccount? {
        get { followsTheLedger ? signedIn.current(in: ledger) : held }
        set { if followsTheLedger { signedIn.set(newValue, in: ledger) } else { held = newValue } }
    }
    private var held: AdminAccount?
    private var signedIn = SignedInPerson()
    /// What a restore at launch finds, and what Microsoft said at it.
    private var restores: AdminAccount?
    private var tokenScopes: Set<String> = []
    private(set) var lastSessionStanding: SessionStanding?
    /// Who the next interactive sign-in signs in, and the token of the person recorded with
    /// Instant alerts, by the sign-in library's identifier, it hands over when asked.
    private var signsIn: AdminAccount?
    private var cached: (id: String, token: String)?
    /// What the next interactive sign-in throws, when set, as Microsoft's page or the
    /// sign-in library would.
    private var signInFailure: AuthError?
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
    /// Customers still on the earlier sign-in: `pendingReadUpdate` answers `.thisCustomer`
    /// while the manager is in one of them, and nil anywhere else.
    private var waitingCustomers: Set<String> = []

    /// A switch is validated and committed as the sign-in library's manager does it, by
    /// `TenantSwitch`: the latest request wins. Its validation is held when asked, as
    /// Microsoft's answer can take a while.
    private let tenantSwitch = TenantSwitch()
    private var holdNextValidation = false
    private var heldValidation: CheckedContinuation<Void, Never>?
    private(set) var validations = 0
    /// The manager's tenant is read and then held before it is handed back, when asked.
    private var holdNextTenantRead = false
    private var heldTenantRead: CheckedContinuation<Void, Never>?

    /// What the read registration holds, for the session it was heard in.
    private var granted = GrantedReadScopes()
    /// What Microsoft says the read registration holds at each sign-in, restore and session
    /// check that succeeds, kept as the sign-in library's manager keeps it then. Nil keeps
    /// nothing, as a session on the original registration does.
    private var heardGranted: [String]?
    /// The allowlisted detail the last failed sign-in left, as the sign-in library's manager
    /// keeps it (`AuthFailureDetail`).
    private var failureDetail: AuthFailureDetail?
    /// Whether the person's own organization still reads through the original registration.
    private var ownWaiting = false

    private(set) var drops = 0
    /// How many times a session's write routes were set: once for each session the root
    /// began to build.
    private(set) var sessionsBegun = 0

    init(ledger: SharedSessionLedger, kept: SessionEndRecord, events: Events, followsTheLedger: Bool = false) {
        self.ledger = ledger
        self.kept = kept
        self.events = events
        self.followsTheLedger = followsTheLedger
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
    func failingSignIn(with error: AuthError?) { signInFailure = error }
    /// Graph tokens for these scopes only, asked for with a prompt allowed. None by default.
    func givingTokens(for scopes: [String]) { tokenScopes = Set(scopes) }
    /// The next sign-in fails with `error`, leaving `detail` as its kept failure.
    func failingSignIn(with error: AuthError, detail: AuthFailureDetail?) {
        signInFailure = error
        failureDetail = detail
    }
    /// The next switch fails with `error`, leaving `detail` as its kept failure, as the
    /// manager's probes and prompt for a switch do (loop task 44).
    func failingSwitch(with error: AuthError, detail: AuthFailureDetail?) {
        switchFailure = error
        failureDetail = detail
    }
    private var switchFailure: AuthError?
    /// Every token request fails with `error`, leaving `detail` as the kept failure, as a
    /// renewal that failed in the sign-in library does (loop task 44).
    func failingTokens(with error: AuthError, detail: AuthFailureDetail?) {
        tokenFailure = error
        failureDetail = detail
    }
    private var tokenFailure: AuthError?
    /// What the next sign-ins, restores and session checks hear the read registration holds.
    func hearing(granted scopes: [String]?) { heardGranted = scopes }
    /// The person's own organization has not moved to the read registration yet:
    /// `pendingReadUpdate` answers `.ownOrganization` at home.
    func ownOrganizationWaiting() { ownWaiting = true }
    func answering(_ standing: SessionStanding, hold: Bool = false) {
        answer = standing
        holdNextCheck = hold
    }
    var isHoldingCheck: Bool { heldCheck != nil }
    func releaseCheck() { heldCheck?.resume(); heldCheck = nil }
    func holdTheNextTail() { holdNextReadUpdate = true }
    func customersWaiting(_ tenants: Set<String>) { waitingCustomers = Set(tenants.map { $0.lowercased() }) }
    var isHoldingTail: Bool { heldReadUpdate != nil }
    func releaseTail() { heldReadUpdate?.resume(); heldReadUpdate = nil }
    func holdTheNextValidation() { holdNextValidation = true }
    var isHoldingValidation: Bool { heldValidation != nil }
    func releaseValidation() { heldValidation?.resume(); heldValidation = nil }
    func holdTheNextTenantRead() { holdNextTenantRead = true }
    var isHoldingTenantRead: Bool { heldTenantRead != nil }
    func releaseTenantRead() { heldTenantRead?.resume(); heldTenantRead = nil }
    /// The next restore is held until `releaseRestore()`, as a slow answer from Microsoft is
    /// (loop task 41). How many restores were asked of the manager.
    func holdTheNextRestore() { holdNextRestore = true }
    var isHoldingRestore: Bool { heldRestore != nil }
    func releaseRestore() { heldRestore?.resume(); heldRestore = nil }
    private(set) var restoresAsked = 0
    private var holdNextRestore = false
    private var heldRestore: CheckedContinuation<Void, Never>?
    /// The manager acts as nobody, as when another window signed out, while this window's
    /// root still holds its session.
    func actAsNobody() { person = nil }
    /// What the read registration holds, kept for the session going on as the sign-in
    /// library's manager keeps it after a sign-in or a session check (`GrantedReadScopes`).
    func granting(_ scopes: [String]) { granted.keep(scopes, for: currentSession) }

    // MARK: - AppSignIn

    var currentAccount: AdminAccount? { person }
    var currentSession: (account: AdminAccount, session: Int)? {
        followsTheLedger ? signedIn.currentSession(in: ledger) : person.map { ($0, ledger.ended) }
    }
    var operatingTenantId: String? {
        get async {
            let value = operating ?? person?.tenantId.lowercased()
            // Held after the value is taken, when asked: whatever commits meanwhile lands
            // just after the reader looked.
            if holdNextTenantRead {
                holdNextTenantRead = false
                await withCheckedContinuation { heldTenantRead = $0 }
            }
            return value
        }
    }
    /// Whether the manager is at home, read without the hold.
    var committedHome: Bool { operating == nil }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { waitingCustomers }
    var lastAuthFailure: AuthFailureDetail? { failureDetail }
    var grantedReadScopes: [String]? { granted.current(for: currentSession) }

    /// Keeps what was heard for the session going on, as the sign-in library's manager does
    /// after a sign-in or a session check through the read registration.
    private func keepHeard() {
        if let heardGranted { granted.keep(heardGranted, for: currentSession) }
    }

    var pendingReadUpdate: ReadUpdate? {
        get async {
            // Taken where the manager is when asked, then held when asked: whatever commits
            // meanwhile lands after the reader looked.
            let value: ReadUpdate? = operating == nil
                ? (ownWaiting ? .ownOrganization : nil)
                : (operating.map { waitingCustomers.contains($0.lowercased()) } == true ? .thisCustomer : nil)
            if holdNextReadUpdate {
                holdNextReadUpdate = false
                await withCheckedContinuation { heldReadUpdate = $0 }
            }
            return value
        }
    }

    func restoreSession() async -> AdminAccount? {
        restoresAsked += 1
        // Held before it finds anyone, when asked, as Microsoft's answer can take a while.
        if holdNextRestore {
            holdNextRestore = false
            await withCheckedContinuation { heldRestore = $0 }
            // A restore whose task was cancelled while it waited finds nobody, as the sign-in
            // library's does: its silent request throws at once, and the restore answers nil
            // without asking anyone (loop task 41 review, R1-2).
            if Task.isCancelled { return nil }
        }
        person = restores
        keepHeard()
        defer { if loseSessionAfterRestore { person = nil } }
        return restores
    }

    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?)
        async throws -> (account: AdminAccount, earlierToken: String?) {
        if let signInFailure {
            events.add("signIn")
            throw signInFailure
        }
        guard let signsIn else { throw AuthError.userCancelled }
        events.add("signIn")
        let handed = cached.flatMap { cached in earlier?(cached.id) == true ? cached.token : nil }
        person = signsIn
        keepHeard()
        return (signsIn, handed)
    }

    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }

    /// Asked as the sign-out reaches the manager, when set; its answer is kept.
    private var atSignOut: (@Sendable () -> Bool)?
    private(set) var seenAtSignOut: Bool?
    func asking(atSignOut check: @escaping @Sendable () -> Bool) { atSignOut = check }

    func signOut(account: AdminAccount) async throws {
        seenAtSignOut = atSignOut?()
        events.add("signOut")
        if followsTheLedger { ledger.endSession() }
        person = nil
    }

    func refuseSignIn(account: AdminAccount) async throws { person = nil }
    func refuseRestore(account: AdminAccount) async throws { person = nil }

    func setActiveTenant(_ tenantId: String?) async throws {
        guard let asking = person else { throw AuthError.noAccount }
        guard let tenantId else {
            tenantSwitch.goHome { operating = nil }
            return
        }
        guard let pin = TenantPin(expected: tenantId) else { throw AuthError.underlying("not a tenant id") }
        if let switchFailure {
            self.switchFailure = nil
            throw switchFailure
        }
        try await tenantSwitch.move(
            to: pin,
            current: operatingTenantId.flatMap(TenantPin.init(expected:)),
            validate: { _ in
                validations += 1
                if holdNextValidation {
                    holdNextValidation = false
                    await withCheckedContinuation { heldValidation = $0 }
                }
            },
            sessionStands: { person?.id == asking.id },
            commit: { operating = $0.expected })
    }

    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async { sessionsBegun += 1 }

    func checkSession() async -> SessionStanding {
        checks += 1
        if holdNextCheck {
            holdNextCheck = false
            await withCheckedContinuation { heldCheck = $0 }
        }
        if answer.endsTheSession { _ = kept.keep(answer, endingSession: ledger.ended) }
        if answer == .current { keepHeard() }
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

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        if let tokenFailure { throw tokenFailure }
        // Only for the scopes a test named (loop task 37), and only to the person signed in.
        guard let person, !scopes.isEmpty, Set(scopes).isSubset(of: tokenScopes) else { throw AuthError.noAccount }
        return standInToken(issuedIn: person.tenantId)
    }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        // The same, for a read's silent token (review R2-1): only for scopes a test named,
        // and only in the signed-in person's own tenant.
        guard let person, person.tenantId.lowercased() == tenantId.lowercased() else { throw AuthError.noAccount }
        return try await token(scopes: scopes, allowInteractive: false)
    }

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
    fileprivate func makeRoot(registeredBy registrant: AdminAccount? = person, followingTheLedger: Bool = false) {
        let suite = "TenantKeepOnCallTests.rootSeams." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        events = Events()
        ledger = SharedSessionLedger()
        kept = SessionEndRecord(defaults: defaults)
        signIn = StandInSignIn(ledger: ledger, kept: kept, events: events, followsTheLedger: followingTheLedger)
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

    /// A second iPad window's root: its own sign-in manager, which follows the ledger, on the
    /// first window's ledger and record, with the app's one alert coordinator. The test
    /// sends it to the background when it is done with it.
    fileprivate func secondWindow() -> (AppRootModel, StandInSignIn) {
        let manager = StandInSignIn(ledger: ledger, kept: kept, events: events, followsTheLedger: true)
        let window = AppRootModel(sessionEnds: kept, ledger: ledger, relay: alerts, signIn: manager)
        window.eraseStandIn = { true }
        window.inFrontStandIn = { true }
        return (window, manager)
    }

    /// Waits until `condition` holds, and fails at the line that waited when three seconds
    /// pass first. Stops as soon as the test is cancelled and throws, as the sleep it had did.
    fileprivate func waitUntil(_ condition: () async -> Bool, file: StaticString = #filePath, line: UInt = #line) async throws {
        await waitFor(within: .seconds(3), every: .milliseconds(10), file: file, line: line, condition)
        try Task.checkCancellation()
    }

    /// Until the session check's answer has come back to the root and the root is done
    /// with it, acted on or not: only then does a test look at what it did.
    fileprivate func waitForAnswer(_ count: Int = 1, file: StaticString = #filePath, line: UInt = #line) async throws {
        try await waitUntil({ root.sessionChecksAnswered >= count }, file: file, line: line)
        XCTAssertEqual(root.sessionChecksAnswered, count, "the answer came back to the root", file: file, line: line)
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

    /// Third review, W4: an end heard through a customer organization signs out as any end
    /// does, erases nothing, and the sign-in screen says it was heard in a customer. The home
    /// sentence stays for an end heard at home (the test above).
    func testAnEndHeardThroughACustomerSaysSo() async throws {
        makeRoot()
        root.beginShowing(person)
        await signIn.answering(.endedInCustomer)
        root.cameToFront()
        try await waitUntil { root.mode == .signedOut }

        XCTAssertEqual(root.signInError, SessionStanding.endedInCustomerSentence)
        XCTAssertNotEqual(root.signInError, SessionStanding.endedSentence)
        let drops = await signIn.drops
        XCTAssertEqual(drops, 1, "the person's sign-in is removed")
        XCTAssertEqual(erasures, 0, "a customer's answer never erases")
        XCTAssertNil(kept.pending, "acted on")
        XCTAssertEqual(kept.promptAtSignIn, .credentials, "the next sign-in asks for credentials")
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

    /// The read registration's granted permissions reach the root's sign-in through
    /// `AppSignIn`, for the session they were heard in, and go with it (V2.1-ITEM9-PLANS.md,
    /// part 9b, loop 2). Nothing on screen reads them yet.
    func testTheGrantedReadPermissionsAreCarriedForTheSessionAndGoWithIt() async throws {
        makeRoot()
        let seam: any AppSignIn = signIn
        let nothingYet = await seam.grantedReadScopes
        XCTAssertNil(nothingYet, "nothing before a session")
        await restored()
        let granted = ["DeviceManagementManagedDevices.Read.All", "Device.Read.All", "BitLockerKey.Read.All"]
        await signIn.granting(granted)
        let carried = await seam.grantedReadScopes
        XCTAssertEqual(carried, granted)

        await root.signOut()

        let afterSignOut = await seam.grantedReadScopes
        XCTAssertNil(afterSignOut, "gone with the session")
    }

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

// MARK: - a switch's tail reads the manager again (Q1b review, R1-1)

final class SwitchTailReadsAgainOnTheRootTests: RootModelSeamTestCase {

    /// A switch to customer A commits and its tail reads A, then waits; a switch to customer
    /// B commits meanwhile. The first switch's answer is that it was replaced, not that it
    /// switched: whoever asked for it (an alert, a search) does not open in A.
    func testATailWhoseManagerMovedDuringItsAwaitsAnswersReplaced() async throws {
        makeRoot()
        await restored()

        await signIn.holdTheNextTail()
        let first = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.isHoldingTail }

        let second = Task { await root.switchTenant(to: customerB) }
        try await waitUntil { await self.signIn.operatingTenantId == customerB }
        await settle()

        await signIn.releaseTail()
        let firstAnswer = await first.value
        let secondAnswer = await second.value

        XCTAssertEqual(firstAnswer, .replaced, "the tenant it read was left during its awaits")
        XCTAssertEqual(secondAnswer, .switched)
        XCTAssertEqual(root.liveSession?.tenantId, customerB)
        XCTAssertEqual(root.operatingTenantId, customerB)
    }

    /// The same through a saved search's row: the search asked for in A is not put on screen,
    /// and nothing says it switched to A.
    func testASearchWhoseSwitchWasOvertakenDuringItsTailIsNotOpened() async throws {
        makeRoot()
        await restored()
        let search = SavedSearch(name: "Laptops", scope: .devices, query: "LAP")

        await signIn.holdTheNextTail()
        let opening = Task { await root.openSavedSearch(search, in: CrossTenantTarget(tenantId: customerA, label: "Customer A")) }
        try await waitUntil { await self.signIn.isHoldingTail }

        let other = Task { await root.switchTenant(to: customerB) }
        try await waitUntil { await self.signIn.operatingTenantId == customerB }
        await settle()

        await signIn.releaseTail()
        await opening.value
        _ = await other.value

        XCTAssertNil(root.pendingSearch, "not opened in a tenant the manager left")
        XCTAssertNil(root.alertNotice, "and not said to have switched")
        XCTAssertNil(root.searchFailure, "a replaced switch is not a failure")
        XCTAssertEqual(root.liveSession?.tenantId, customerB)
    }
}

// MARK: - what is waiting, read across a sign-out (L1 (2), from the Q23e implementer)

final class UpdateWaitingAcrossASignOutOnTheRootTests: RootModelSeamTestCase {

    /// Customer A has not moved to the read-only registration. A switch to A commits and its
    /// tail reads Finish updating there; the person signs out during that read. The answer
    /// is about a session that has gone, so nothing is written: no update is said to be
    /// waiting on the sign-in screen or in the next session.
    func testASignOutDuringTheReadOfWhatIsWaitingLeavesNothingWaiting() async throws {
        makeRoot()
        await restored()
        await signIn.customersWaiting([customerA])

        await signIn.holdTheNextTail()
        let picker = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.isHoldingTail }

        await root.signOut()
        XCTAssertNil(root.liveSession)
        XCTAssertNil(root.updateWaiting, "cleared by the sign-out")

        await signIn.releaseTail()
        let answer = await picker.value

        XCTAssertEqual(answer, .replaced)
        XCTAssertNil(root.updateWaiting, "not written after the session went")
        XCTAssertFalse(root.readsThroughOriginalRegistration)
        // The manager says A is waiting to move: not written either (L1 review, R1-2).
        let waiting = await signIn.customersWaitingToMove
        XCTAssertEqual(waiting, [customerA])
        XCTAssertTrue(root.customersWaitingToMove.isEmpty, "the organization list names nobody waiting")
    }

    /// L1 review, R1-1: two iPad windows, each with its own sign-in manager on the process's
    /// one ledger. The second window's switch to customer A, which has not moved, commits,
    /// and its tail is held at its read of the manager's tenant, before it reads what is
    /// waiting. The first window signs out, which ends the session for both managers, and
    /// the second window's session ends with it. The read then starts with nobody signed
    /// in, and its answer is about no session: nothing is written, so the second window's
    /// sign-in screen names no update waiting and its organization list nobody to move.
    func testAReadThatStartsAfterAnotherWindowSignedOutWritesNothing() async throws {
        makeRoot(followingTheLedger: true)
        await restored()
        let (second, manager) = secondWindow()
        defer { second.wentToBackground() }
        await manager.restoring(person)
        await second.restoreSession()
        XCTAssertEqual(second.mode, .live(person), "both windows show the session")
        second.observeSessionEnds()
        await manager.customersWaiting([customerA])

        await manager.holdTheNextValidation()
        let picker = Task { await second.switchTenant(to: customerA) }
        try await waitUntil { await manager.isHoldingValidation }
        // The next read of the manager's tenant is the tail's first.
        await manager.holdTheNextTenantRead()
        await manager.releaseValidation()
        try await waitUntil { await manager.isHoldingTenantRead }

        await root.signOut()
        try await waitUntil { second.mode == .signedOut }
        XCTAssertEqual(second.mode, .signedOut, "the sign-out in the first window ended the second's session")
        let during = await manager.currentSession
        XCTAssertNil(during, "the second window's manager acts as nobody before the read starts")

        await manager.releaseTenantRead()
        let answer = await picker.value

        XCTAssertEqual(answer, .replaced)
        let pending = await manager.pendingReadUpdate
        XCTAssertEqual(pending, .thisCustomer, "the manager still answers that A's update is waiting")
        XCTAssertNil(second.updateWaiting, "not written for a session that had gone before the read")
        XCTAssertFalse(second.readsThroughOriginalRegistration)
        XCTAssertTrue(second.customersWaitingToMove.isEmpty)
    }

    /// With nothing landing during the read, the same switch says A's update is waiting.
    func testTheSameReadWithNoSignOutSaysTheUpdateIsWaiting() async throws {
        makeRoot()
        await restored()
        await signIn.customersWaiting([customerA])

        await signIn.holdTheNextTail()
        let picker = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.isHoldingTail }
        await signIn.releaseTail()
        let answer = await picker.value

        XCTAssertEqual(answer, .switched)
        XCTAssertEqual(root.updateWaiting, .thisCustomer)
        XCTAssertEqual(root.customersWaitingToMove, [customerA])
    }
}

// MARK: - staying put is a request (Q1b review, R1-3)

final class StayingPutOnTheRootTests: RootModelSeamTestCase {

    private func alert(about tenant: String) -> AlertRoute {
        AlertRoute(["module": AppModule.security.rawValue, "tenantId": tenant])!
    }

    override func tearDown() async throws {
        AlertRoute.pending = nil
        try await super.tearDown()
    }

    /// The picker's switch to customer A is out, waiting on Microsoft; an alert about the
    /// organization the app is in is tapped. It opens where it is, and the picker's switch
    /// commits nothing under it, as a later request replaces it.
    func testAnAlertAboutTheCurrentOrganizationReplacesASwitchStillOut() async throws {
        makeRoot()
        await restored()
        let begun = await signIn.sessionsBegun

        await signIn.holdTheNextValidation()
        let picker = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.isHoldingValidation }

        AlertRoute.pending = alert(about: home)
        await root.handlePendingAlert()
        XCTAssertEqual(root.openRoute, alert(about: home), "opened where it is")
        XCTAssertNil(root.alertNotice, "no switch to speak of")

        await signIn.releaseValidation()
        let answer = await picker.value

        XCTAssertEqual(answer, .replaced, "the picker's switch was asked for before the alert")
        let manager = await signIn.operatingTenantId
        XCTAssertEqual(manager, home)
        XCTAssertEqual(root.liveSession?.tenantId, home, "the session stays under the opened alert")
        XCTAssertEqual(root.operatingTenantId, home)
        let after = await signIn.sessionsBegun
        XCTAssertEqual(after, begun, "staying put builds no new session")
    }

    /// The same for a saved search's row in the organization the app is in.
    func testASearchInTheCurrentOrganizationReplacesASwitchStillOut() async throws {
        makeRoot()
        await restored()
        let search = SavedSearch(name: "Laptops", scope: .devices, query: "LAP")

        await signIn.holdTheNextValidation()
        let picker = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.isHoldingValidation }

        await root.openSavedSearch(search, in: CrossTenantTarget(tenantId: home, label: "Contoso"))
        XCTAssertEqual(root.pendingSearch, search)

        await signIn.releaseValidation()
        let answer = await picker.value

        XCTAssertEqual(answer, .replaced)
        let manager = await signIn.operatingTenantId
        XCTAssertEqual(manager, home)
        XCTAssertEqual(root.liveSession?.tenantId, home)
    }

    /// Q23a review, R1-1: the app is in customer A; the picker's switch to B commits and its
    /// tail is held after reading B; a saved search in A is opened, and its stay is held in
    /// validation, since the manager is in B. The tail builds the session in B, then the
    /// stay commits A. The session ends where the manager is, and the search opens there.
    func testAStayThatCommitsAfterASwitchsTailBuiltElsewhereBringsTheSessionBack() async throws {
        makeRoot()
        await restored()
        _ = await root.switchTenant(to: customerA)
        let search = SavedSearch(name: "Laptops", scope: .devices, query: "LAP")

        await signIn.holdTheNextTail()
        let picker = Task { await root.switchTenant(to: customerB) }
        try await waitUntil { await self.signIn.isHoldingTail }

        await signIn.holdTheNextValidation()
        let opening = Task { await root.openSavedSearch(search, in: CrossTenantTarget(tenantId: customerA, label: "Customer A")) }
        try await waitUntil { await self.signIn.isHoldingValidation }

        await signIn.releaseTail()
        _ = await picker.value
        XCTAssertEqual(root.liveSession?.tenantId, customerB, "the picker's tail built B before the stay committed")

        await signIn.releaseValidation()
        await opening.value

        let manager = await signIn.operatingTenantId
        XCTAssertEqual(manager, customerA)
        XCTAssertEqual(root.liveSession?.tenantId, manager, "the session is where the manager is")
        XCTAssertEqual(root.operatingTenantId, manager)
        XCTAssertEqual(root.pendingSearch, search, "opened in A, where both are")
        XCTAssertNil(root.searchFailure)
    }

    /// The same at home with an alert: the return home lands just after the picker's tail
    /// read the manager again, so that tail builds the session in B. The alert's stay
    /// brings the session home, where the manager is, and opens the alert there.
    func testAnAlertWhoseStayLandsJustAfterATailsReadBringsTheSessionHome() async throws {
        makeRoot()
        await restored()

        await signIn.holdTheNextTail()
        let picker = Task { await root.switchTenant(to: customerB) }
        try await waitUntil { await self.signIn.isHoldingTail }

        // The next read of the manager's tenant is the tail's second one.
        await signIn.holdTheNextTenantRead()
        await signIn.releaseTail()
        try await waitUntil { await self.signIn.isHoldingTenantRead }

        AlertRoute.pending = alert(about: home)
        let opening = Task { await root.handlePendingAlert() }
        try await waitUntil { await self.signIn.committedHome }

        await signIn.releaseTenantRead()
        _ = await picker.value
        await opening.value

        let manager = await signIn.operatingTenantId
        XCTAssertEqual(manager, home)
        XCTAssertEqual(root.liveSession?.tenantId, manager, "the session is where the manager is")
        XCTAssertEqual(root.operatingTenantId, manager)
        XCTAssertEqual(root.openRoute, alert(about: home), "opened at home, where both are")
    }

    /// Q23 item (23), from Q23a review R2-1: the picker's switch to customer B, which has
    /// not moved to the read-only registration, commits and its tail reads Finish updating
    /// in B; an alert about home is tapped and its return home lands before the tail reads
    /// the manager again. The tail stops, and the stay finds the session already home. What
    /// is waiting is read again at home, so the banner does not name B's update there.
    func testAStayThatStopsASwitchsTailReadsWhatIsWaitingWhereTheManagerIs() async throws {
        makeRoot()
        await restored()
        XCTAssertNil(root.updateWaiting, "nothing waiting at home")
        await signIn.customersWaiting([customerB])

        await signIn.holdTheNextTail()
        let picker = Task { await root.switchTenant(to: customerB) }
        try await waitUntil { await self.signIn.isHoldingTail }

        AlertRoute.pending = alert(about: home)
        let opening = Task { await root.handlePendingAlert() }
        try await waitUntil { await self.signIn.committedHome }

        await signIn.releaseTail()
        let answer = await picker.value
        await opening.value

        XCTAssertEqual(answer, .replaced, "the tail read B and the manager went home")
        XCTAssertEqual(root.liveSession?.tenantId, home)
        XCTAssertEqual(root.openRoute, alert(about: home))
        XCTAssertNil(root.updateWaiting, "read again at home, not left as customer B's")
    }

    /// Q23 item (26), from Q23b review R1-3: an alert about home is tapped and its stay finds
    /// the session already home, then reads what is waiting; the person signs out during
    /// that read. The stay answers that it was replaced, so the alert is not opened under a
    /// session that has gone.
    func testAStaySignedOutDuringItsReadOfWhatIsWaitingDoesNotOpenTheAlert() async throws {
        makeRoot()
        await restored()

        await signIn.holdTheNextTail()
        AlertRoute.pending = alert(about: home)
        let opening = Task { await root.handlePendingAlert() }
        try await waitUntil { await self.signIn.isHoldingTail }

        await root.signOut()
        XCTAssertNil(root.liveSession)
        await signIn.releaseTail()
        await opening.value

        XCTAssertNil(root.openRoute, "not opened once the session has gone")
        XCTAssertNil(root.alertNotice)
        XCTAssertNil(root.alertFailure, "a replaced stay is not a failure")
    }

    /// The same when a switch to customer A commits during that read: the stay is replaced,
    /// the alert about home is not opened while the manager is in A, and A's own tail builds
    /// the session there.
    func testAStayReplacedByASwitchDuringItsReadOfWhatIsWaitingDoesNotOpenTheAlert() async throws {
        makeRoot()
        await restored()

        await signIn.holdTheNextTail()
        AlertRoute.pending = alert(about: home)
        let opening = Task { await root.handlePendingAlert() }
        try await waitUntil { await self.signIn.isHoldingTail }

        let picker = Task { await root.switchTenant(to: customerA) }
        try await waitUntil { await self.signIn.operatingTenantId == customerA }
        await settle()

        await signIn.releaseTail()
        await opening.value
        let answer = await picker.value

        XCTAssertNil(root.openRoute, "not opened at home while the manager is in A")
        XCTAssertEqual(answer, .switched)
        XCTAssertEqual(root.liveSession?.tenantId, customerA)
        XCTAssertEqual(root.operatingTenantId, customerA)
    }

    /// Q23a review, R1-4: staying put now asks the manager. When it acts as nobody (another
    /// window signed out), the alert is not opened, the failure says so, and the session
    /// is left as it was for the sign-out to clear.
    func testAnAlertWhoseStayFailsIsNotOpenedAndSaysSo() async throws {
        makeRoot()
        await restored()
        let begun = await signIn.sessionsBegun
        await signIn.actAsNobody()

        AlertRoute.pending = alert(about: home)
        await root.handlePendingAlert()

        XCTAssertNil(root.openRoute, "not opened")
        XCTAssertNil(root.alertNotice)
        let failure = try XCTUnwrap(root.alertFailure)
        XCTAssertTrue(failure.hasSuffix(". The alert was not opened."), failure)
        XCTAssertEqual(root.liveSession?.tenantId, home, "nothing was rebuilt")
        let after = await signIn.sessionsBegun
        XCTAssertEqual(after, begun)
    }

    /// In a customer, staying put asks Microsoft nothing: the manager is already there.
    func testStayingInACustomerAsksNothing() async throws {
        makeRoot()
        await restored()
        _ = await root.switchTenant(to: customerA)
        let validated = await signIn.validations
        let begun = await signIn.sessionsBegun

        let search = SavedSearch(name: "Laptops", scope: .devices, query: "LAP")
        await root.openSavedSearch(search, in: CrossTenantTarget(tenantId: customerA, label: "Customer A"))

        XCTAssertEqual(root.pendingSearch, search)
        XCTAssertNil(root.alertNotice)
        let validatedAfter = await signIn.validations
        let begunAfter = await signIn.sessionsBegun
        XCTAssertEqual(validatedAfter, validated, "no validation for the tenant it is in")
        XCTAssertEqual(begunAfter, begun, "no new session")
        XCTAssertEqual(root.liveSession?.tenantId, customerA)
    }
}

// MARK: - the tour's Sign in (seen on a phone, 2026-12-01)

/// The tour's last page has a Sign in button. It starts the same sign-in as the sign-in
/// screen's Sign in with Microsoft, through the root's one `signIn()`, so Microsoft's page
/// opens at once instead of after a second sign-in button. Whatever the sign-in ends in, the
/// window lands where that button's sign-in would have left it: live, or on the sign-in
/// screen with the same error or approval banner, or none after a cancel. What these do not
/// run is the view: that `TourView`'s button calls `FirstLaunchTour.signIn(_:)` with the
/// window's root is one closure in the root view, seen in the captures and on the phone.
final class TourSignInOnTheRootTests: RootModelSeamTestCase {

    /// Where a sign-in left the window.
    private struct Landing: Equatable {
        let mode: AppRootModel.Mode
        let error: String?
        let consent: ConsentState?
        let calls: [String]
        let screen: FirstLaunchTour.SignedOutScreen?
    }

    private func landing(tourShowing: Bool) -> Landing {
        let screen: FirstLaunchTour.SignedOutScreen? = root.mode == .signedOut
            ? FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tourShowing, hasReason: root.signInError != nil)
            : nil
        return Landing(mode: root.mode, error: root.signInError, consent: root.consentState,
                       calls: events.all, screen: screen)
    }

    /// A fresh root, its first window's tour showing, and the sign-in set to end as `ending`.
    private func freshWindow(ending: AuthError?) async -> FirstLaunchTour {
        makeRoot(registeredBy: nil)
        if let ending {
            await signIn.failingSignIn(with: ending)
        } else {
            await signIn.signingIn(person, cached: nil)
        }
        let suite = "TenantKeepOnCallTests.tourSignIn." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        let tour = FirstLaunchTour(defaults: defaults, windows: TourWindows())
        tour.attach(to: root)
        return tour
    }

    /// The tour's Sign in, as its button runs it.
    private func signInFromTheTour(ending: AuthError?) async -> (Landing, FirstLaunchTour) {
        let tour = await freshWindow(ending: ending)
        XCTAssertTrue(tour.isShowing, "the tour is on screen before its Sign in")
        let started = tour.signIn(root)
        XCTAssertFalse(tour.isShowing, "the tour closes as the sign-in starts, so the sign-in screen is under Microsoft's page")
        await started.value
        return (landing(tourShowing: tour.isShowing), tour)
    }

    /// The sign-in screen's Sign in with Microsoft, as its button runs it, the tour skipped.
    private func signInFromTheSignInScreen(ending: AuthError?) async -> Landing {
        let tour = await freshWindow(ending: ending)
        tour.skip()
        await root.signIn()
        return landing(tourShowing: tour.isShowing)
    }

    func testTheToursSignInStartsTheSignInOnceAndGoesLive() async {
        let (fromTour, tour) = await signInFromTheTour(ending: nil)
        XCTAssertEqual(fromTour.calls, ["signIn"], "one sign-in, started by the tour's button")
        XCTAssertEqual(fromTour.mode, .live(person))
        XCTAssertTrue(tour.hasBeenSeen)

        let fromScreen = await signInFromTheSignInScreen(ending: nil)
        XCTAssertEqual(fromTour, fromScreen)
    }

    /// A cancel, a consent problem and the other errors leave the window on the sign-in
    /// screen, saying what a sign-in started there would say.
    func testWhateverTheSignInEndsInLandsWhereTheSignInScreensWould() async {
        let endings: [AuthError] = [
            .userCancelled,
            .consentRequired,
            .tenantMismatch,
            .underlying("the network went away"),
        ]
        for ending in endings {
            let (fromTour, tour) = await signInFromTheTour(ending: ending)
            XCTAssertEqual(fromTour.calls, ["signIn"], "\(ending)")
            XCTAssertEqual(fromTour.mode, .signedOut, "\(ending)")
            XCTAssertEqual(fromTour.screen, .signIn, "the sign-in screen, not the tour again: \(ending)")
            XCTAssertTrue(tour.hasBeenSeen, "\(ending)")
            if case .userCancelled = ending {
                XCTAssertNil(fromTour.error, "a cancel is not an error")
                XCTAssertNil(fromTour.consent)
            } else {
                XCTAssertTrue(fromTour.error != nil || fromTour.consent != nil, "something to say: \(ending)")
            }

            let fromScreen = await signInFromTheSignInScreen(ending: ending)
            XCTAssertEqual(fromTour, fromScreen, "\(ending)")
        }
    }
}

// MARK: - the read registration's approvals

/// What the root does with the read registration's granted permissions, and with an
/// approval an administrator declined (V2.1-ITEM9-PLANS.md, part 9b, loop 3): the banner
/// above the module list is `missingReadAreas`, and the sign-in screen's banner is
/// `consentState`.
final class ReadApprovalOnTheRootTests: RootModelSeamTestCase {

    /// Everything On-Call asks the read registration for, as Microsoft spells some of it.
    private var everything: [String] {
        AppRegistration.read.scopes.map { $0 == "BitLockerKey.Read.All" ? "BitlockerKey.Read.All" : $0 }
    }

    /// The same without the two BitLocker permissions, as on the device check.
    private var allButBitLocker: [String] {
        let bitLocker = Set(ReadPermissionArea.bitLockerKeys.permissions.map { $0.lowercased() })
        return AppRegistration.read.scopes.filter { !bitLocker.contains($0.lowercased()) }
    }

    /// A sign-in through the root's own Sign in, hearing `granted`.
    private func signedIn(hearing granted: [String]?) async {
        root?.wentToBackground()
        makeRoot(registeredBy: nil)
        await signIn.hearing(granted: granted)
        await signIn.signingIn(person, cached: nil)
        await root.signIn()
        XCTAssertEqual(root.mode, .live(person), "signed in")
    }

    func testASignInMissingBitLockerShowsTheBannerNamingIt() async {
        await signedIn(hearing: allButBitLocker)
        XCTAssertEqual(root.missingReadAreas, [.bitLockerKeys])
        XCTAssertEqual(root.missingReadAreas.flatMap(ReadPermissionCheck.sentence(for:)),
                       "Your organization hasn't approved BitLocker recovery keys for TenantKeep.")
    }

    func testASignInWithEverythingShowsNone() async {
        await signedIn(hearing: everything)
        XCTAssertNil(root.missingReadAreas)
        XCTAssertEqual(root.readPermissions, .allGranted)
    }

    /// An empty list, or none at all, is unknown, and unknown is never shown as missing.
    func testAnUnknownListShowsNone() async {
        for granted in [[], nil] as [[String]?] {
            await signedIn(hearing: granted)
            XCTAssertNil(root.missingReadAreas, "\(String(describing: granted))")
            XCTAssertEqual(root.readPermissions, .unknown)
        }
    }

    /// A restore at launch reads it too: the restore asked Microsoft through the session check.
    func testARestoreMissingBitLockerShowsTheBanner() async {
        makeRoot()
        await signIn.hearing(granted: allButBitLocker)
        await restored()
        XCTAssertEqual(root.missingReadAreas, [.bitLockerKeys])
    }

    /// The demo shows none, whatever the last session heard: after a sign-out, and even
    /// entered straight from a live session that heard BitLocker missing.
    func testTheDemoShowsNone() async {
        await signedIn(hearing: allButBitLocker)
        XCTAssertNotNil(root.missingReadAreas, "shown in the live session")
        await root.signOut()
        root.enterDemoMode()
        XCTAssertEqual(root.mode, .demo)
        XCTAssertNil(root.missingReadAreas, "not in the demo after a sign-out")

        await signedIn(hearing: allButBitLocker)
        root.enterDemoMode()
        XCTAssertEqual(root.mode, .demo)
        XCTAssertEqual(root.readPermissions, .missing([.bitLockerKeys]), "what the live session heard")
        XCTAssertNil(root.missingReadAreas, "not in the demo")
    }

    /// While the person's own organization still reads through the original registration,
    /// the banner is the update's, not this one.
    func testNoneWhileReadsGoThroughTheOriginalRegistration() async {
        makeRoot()
        await signIn.hearing(granted: allButBitLocker)
        await signIn.ownOrganizationWaiting()
        await restored()
        XCTAssertEqual(root.updateWaiting, .ownOrganization)
        XCTAssertEqual(root.readPermissions, .missing([.bitLockerKeys]), "known, and not shown")
        XCTAssertNil(root.missingReadAreas)
    }

    /// Customer organizations are out of scope: none while working in one, and back at home.
    func testNoneInACustomerOrganization() async {
        makeRoot()
        await signIn.hearing(granted: allButBitLocker)
        await restored()
        XCTAssertEqual(root.missingReadAreas, [.bitLockerKeys], "at home")
        let away = await root.switchTenant(to: customerA)
        XCTAssertEqual(away, .switched)
        XCTAssertTrue(root.isOperatingAwayFromHome)
        XCTAssertNil(root.missingReadAreas, "not in a customer")
        let back = await root.switchTenant(to: nil)
        XCTAssertEqual(back, .switched)
        XCTAssertEqual(root.missingReadAreas, [.bitLockerKeys], "at home again")
    }

    /// The session check reads it: a restore that heard nothing, then a check that hears
    /// BitLocker is missing.
    func testASessionCheckReadsIt() async throws {
        makeRoot()
        await restored()
        XCTAssertNil(root.missingReadAreas, "nothing heard yet")
        await signIn.hearing(granted: allButBitLocker)
        await signIn.answering(.current)
        await root.runSessionCheckForTests()
        try await waitForAnswer()
        XCTAssertEqual(root.missingReadAreas, [.bitLockerKeys])
    }

    /// An administrator approves: the next session check hears everything and the banner goes.
    func testALaterSessionCheckWithEverythingRemovesIt() async throws {
        await signedIn(hearing: allButBitLocker)
        XCTAssertEqual(root.missingReadAreas, [.bitLockerKeys])
        await signIn.hearing(granted: everything)
        await signIn.answering(.current)
        await root.runSessionCheckForTests()
        try await waitForAnswer()
        XCTAssertNil(root.missingReadAreas, "gone after the check")
        XCTAssertEqual(root.readPermissions, .allGranted)
    }

    /// Dismissed, it stays hidden for the launch, a later check that still finds BitLocker
    /// missing included, and nothing is stored: a new root, as at the next launch, starts
    /// with it shown again.
    func testDismissHidesItForTheLaunch() async throws {
        await signedIn(hearing: allButBitLocker)
        root.dismissReadApproval()
        XCTAssertNil(root.missingReadAreas, "hidden")
        XCTAssertEqual(root.readPermissions, .missing([.bitLockerKeys]), "still known")

        await root.runSessionCheckForTests()
        try await waitForAnswer()
        XCTAssertEqual(root.readPermissions, .missing([.bitLockerKeys]), "the check found the same")
        XCTAssertNil(root.missingReadAreas, "still hidden after it")

        await signedIn(hearing: allButBitLocker)
        XCTAssertEqual(root.missingReadAreas, [.bitLockerKeys], "back at the next launch")
    }

    /// A sign-in an administrator declined on Microsoft's page says so; a plain cancel says
    /// nothing, as before.
    func testADeclineAtSignInSetsTheDeclinedBannerAndACancelSetsNothing() async {
        let declines: [(AuthError, AuthFailureDetail)] = [
            (.userCancelled, AuthFailureDetail(step: .signIn, msalErrorCode: -50005, aadErrorCode: "AADSTS65004", oauthError: "access_denied")),
            (.underlying("MSAL error -50000"), AuthFailureDetail(step: .signIn, msalErrorCode: -50000, aadErrorCode: "AADSTS65004")),
            (.underlying("MSAL error -50000"), AuthFailureDetail(step: .signIn, msalErrorCode: -50000, oauthError: "access_denied")),
        ]
        for (error, detail) in declines {
            makeRoot(registeredBy: nil)
            await signIn.failingSignIn(with: error, detail: detail)
            await root.signIn()
            XCTAssertEqual(root.mode, .signedOut)
            XCTAssertEqual(root.consentState, .declined, "\(error)")
            XCTAssertNil(root.signInError, "the consent banner says it: \(error)")
        }

        let cancels: [AuthFailureDetail?] = [
            nil,
            AuthFailureDetail(step: .signIn, msalErrorCode: -50005),
            // Cancel on Microsoft's sign-in or MFA page can carry a bare access_denied: it
            // names no decline, so it is a cancel.
            AuthFailureDetail(step: .signIn, msalErrorCode: -50005, oauthError: "access_denied"),
            // An earlier request's decline is not this sign-in's.
            AuthFailureDetail(step: .tokenSilent, oauthError: "access_denied"),
        ]
        for detail in cancels {
            makeRoot(registeredBy: nil)
            await signIn.failingSignIn(with: .userCancelled, detail: detail)
            await root.signIn()
            XCTAssertEqual(root.mode, .signedOut)
            XCTAssertNil(root.consentState, "a cancel is not a decline: \(String(describing: detail))")
            XCTAssertNil(root.signInError, "a cancel is not an error")
        }
    }
}

// MARK: - the URL system's code with a sign-in library failure (loop task 44)

final class SignInURLErrorCodeOnTheRootTests: RootModelSeamTestCase {

    private func signInEvents(after before: Set<UUID>, _ operation: DiagnosticOperation) async -> [DiagnosticEvent] {
        await DiagnosticsRecorder.shared.recentEvents().filter { !before.contains($0.id) && $0.operation == operation }
    }

    /// A sign-in that failed in the sign-in library with the URL system's code, kept by the
    /// manager for this sign-in, is recorded as a transport error with the code, or a
    /// cancellation for -999. Without a code, or with one an earlier request kept, it stays
    /// unknown with none, as before. What the screen says is unchanged.
    func testASignInThatFailedInTheLibraryWithAURLCodeIsRecordedByIt() async {
        let cases: [(AuthFailureDetail?, DiagnosticOutcome, Int?)] = [
            (AuthFailureDetail(step: .signIn, urlErrorCode: -1005), .transportError, -1005),
            (AuthFailureDetail(step: .signIn, msalErrorCode: -50000, urlErrorCode: -1009), .transportError, -1009),
            (AuthFailureDetail(step: .signIn, urlErrorCode: -999), .userCancelled, -999),
            (AuthFailureDetail(step: .signIn, msalErrorCode: -50000), .unknown, nil),
            (nil, .unknown, nil),
            // An earlier silent request's code is not this sign-in's.
            (AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1005), .unknown, nil),
        ]
        for (detail, outcome, code) in cases {
            makeRoot(registeredBy: nil)
            await signIn.failingSignIn(with: .underlying("The network connection was lost."), detail: detail)
            let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
            await root.signIn()
            let events = await signInEvents(after: before, .signIn)
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(String(describing: detail))")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(String(describing: detail))")
            XCTAssertEqual(root.mode, .signedOut)
            XCTAssertEqual(root.signInError, "Sign-in didn't complete. Check your connection and try again.")
        }
        // Another refusal keeps its outcome, and takes no code from the detail.
        makeRoot(registeredBy: nil)
        await signIn.failingSignIn(with: .interactionRequired, detail: AuthFailureDetail(step: .signIn, urlErrorCode: -1005))
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        await root.signIn()
        let events = await signInEvents(after: before, .signIn)
        XCTAssertEqual(events.map(\.outcome), [.notAuthorized])
        XCTAssertEqual(events.map(\.urlErrorCode), [nil])
    }

    /// A tenant switch whose probe or prompt failed in the sign-in library with the URL
    /// system's code is recorded as a transport error with it; one without stays unknown.
    /// The answer the picker gets is unchanged.
    func testATenantSwitchThatFailedInTheLibraryWithAURLCodeIsRecordedByIt() async {
        let cases: [(AuthFailureDetail?, DiagnosticOutcome, Int?)] = [
            (AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1005), .transportError, -1005),
            (AuthFailureDetail(step: .tokenInteractive, urlErrorCode: -1001), .transportError, -1001),
            (AuthFailureDetail(step: .tokenSilent, urlErrorCode: -999), .userCancelled, -999),
            (AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50000), .unknown, nil),
            // A failed sign-in's code, kept from before this session, is not the switch's.
            (AuthFailureDetail(step: .signIn, urlErrorCode: -1005), .unknown, nil),
        ]
        for (detail, outcome, code) in cases {
            makeRoot(registeredBy: nil)
            await restored()
            let failure = AuthError.underlying("The network connection was lost.")
            await signIn.failingSwitch(with: failure, detail: detail)
            let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
            let answer = await root.switchTenant(to: customerA)
            XCTAssertEqual(answer, .failed(failure))
            let events = await signInEvents(after: before, .tenantSwitch)
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(String(describing: detail))")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(String(describing: detail))")
        }
    }

    /// An activation whose sign-in or renewal failed in the sign-in library with the URL
    /// system's code is recorded as a transport error with it; without one, unknown as
    /// before. Nothing is sent, and the form's answer is unchanged.
    func testAnActivationWhoseSignInFailedInTheLibraryWithAURLCodeIsRecordedByIt() async throws {
        let role = EligibleAccess(
            id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
            displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)
        let cases: [(AuthFailureDetail?, DiagnosticOutcome, Int?)] = [
            (AuthFailureDetail(step: .tokenInteractive, urlErrorCode: -1005), .transportError, -1005),
            (AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009), .transportError, -1009),
            (AuthFailureDetail(step: .tokenInteractive, msalErrorCode: -50000), .unknown, nil),
            (AuthFailureDetail(step: .signIn, urlErrorCode: -1005), .unknown, nil),
        ]
        for (detail, outcome, code) in cases {
            makeRoot(registeredBy: nil)
            let withObjectId = AdminAccount(id: person.id, tenantId: home, username: person.username, objectId: "oid-1")
            await restored(as: withObjectId)
            let failure = AuthError.underlying("The network connection was lost.")
            await signIn.failingTokens(with: failure, detail: detail)
            let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
            let activated = await root.activatePrivilegedAccess(role, justification: "On-call work", ticketNumber: nil, duration: "PT1H")
            XCTAssertEqual(activated, .failure(.signInDidNotFinish(failure)), "\(String(describing: detail))")
            let events = await signInEvents(after: before, .roleActivation)
            XCTAssertEqual(events.map(\.outcome), [outcome], "\(String(describing: detail))")
            XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(String(describing: detail))")
        }
    }

    func testTheOutcomeOfASignInLibraryFailureByItsURLCode() {
        let library = AuthError.underlying("MSAL error -50000")
        XCTAssertEqual(AppRootModel.outcome(for: library, urlErrorCode: -1005), .transportError)
        XCTAssertEqual(AppRootModel.outcome(for: library, urlErrorCode: -999), .userCancelled)
        XCTAssertEqual(AppRootModel.outcome(for: library, urlErrorCode: nil), .unknown)
        // Any other error by `outcome(for:)`, code or not.
        XCTAssertEqual(AppRootModel.outcome(for: .consentRequired, urlErrorCode: -1005), .consentRequired)
        XCTAssertEqual(AppRootModel.outcome(for: .userCancelled, urlErrorCode: -1005), .userCancelled)
        XCTAssertEqual(AppRootModel.urlErrorCode(for: library, kept: AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009),
                                                 from: [.tokenSilent, .tokenInteractive]), -1009)
        XCTAssertNil(AppRootModel.urlErrorCode(for: .interactionRequired, kept: AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009),
                                               from: [.tokenSilent]))
        XCTAssertNil(AppRootModel.urlErrorCode(for: library, kept: AuthFailureDetail(step: .signIn, urlErrorCode: -1009),
                                               from: [.tokenSilent, .tokenInteractive]))
    }
}

// MARK: - the session's connection at its end (loop task 35)

final class SessionEndConnectionOnTheRootTests: RootModelSeamTestCase {

    /// A sign-out ends the session's connection as it begins, before the manager signs the
    /// person out, so no read lands between the account going and the readers stopping
    /// (loop task 33's review, R2-2). The device cache is emptied after (`reset()`), which
    /// moves the inventory's count of first-page loads once more than the test's own count.
    func testASignOutEndsTheConnectionBeforeTheSignInGoesAndEmptiesTheDeviceCache() async throws {
        makeRoot()
        await restored()
        let old = try XCTUnwrap(root.liveSession)
        let connection = old.connection
        XCTAssertFalse(connection.hasEnded)
        await signIn.asking(atSignOut: { connection.hasEnded })
        let before = old.inventory.countFirstPage()

        await root.signOut()
        await root.inventoryTeardown?.value

        let seen = await signIn.seenAtSignOut
        XCTAssertEqual(seen, true, "ended before the manager was asked to sign out")
        XCTAssertTrue(connection.hasEnded)
        XCTAssertEqual(old.inventory.countFirstPage(), before + 2, "reset() ran on the old inventory")
        XCTAssertEqual(events.all, ["DELETE", "signOut"], "nothing more is asked of the sign-in or the alert service")
        do {
            _ = try await old.inventory.cachedDevices()
            XCTFail("the organization signed out of is not readable")
        } catch {
            XCTAssertTrue(error is InventoryClosed, "\(error)")
        }
    }

    /// A switch of organization ends the old session's connection and empties its device
    /// cache; the new session's connection is open.
    func testASwitchEndsTheOldConnectionAndEmptiesItsDeviceCache() async throws {
        makeRoot()
        await restored()
        let old = try XCTUnwrap(root.liveSession)
        let before = old.inventory.countFirstPage()

        let answer = await root.switchTenant(to: customerA)
        await root.inventoryTeardown?.value

        XCTAssertEqual(answer, .switched)
        let now = try XCTUnwrap(root.liveSession)
        XCTAssertEqual(now.tenantId, customerA)
        XCTAssertTrue(old.connection.hasEnded)
        XCTAssertFalse(now.connection.hasEnded)
        XCTAssertFalse(now.connection === old.connection)
        XCTAssertEqual(old.inventory.countFirstPage(), before + 2, "reset() ran on the old inventory")
    }

    /// The session's readers on its ended connection send nothing and do not stop the app:
    /// the Graph client and the name lookups, as a screen of the session that ended would
    /// ask them.
    func testTheEndedSessionsReadersSendNothing() async throws {
        makeRoot()
        await restored()
        let old = try XCTUnwrap(root.liveSession)
        await root.signOut()

        do {
            _ = try await old.graph.send(GraphRequest(path: "/deviceManagement/managedDevices", scopes: DeviceInventoryService.requiredScopes))
            XCTFail("an ended session's Graph client sends nothing")
        } catch {
            XCTAssertEqual(error as? GraphError, .cancelled)
        }
        do {
            _ = try await old.names.displayNames(forUserPrincipalNames: ["someone@contoso.com"])
            XCTFail("an ended session's name lookups send nothing")
        } catch {
            XCTAssertTrue(error is CancellationError, "\(error)")
        }
    }
}

// MARK: - Privileged Access after the session's connection ended (loop task 37)

final class PrivilegedAccessAfterTheEndOnTheRootTests: RootModelSeamTestCase {

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    /// A read or an activation refused because the session's connection ended is a
    /// cancellation, through the root's own wrappers, not `.transport` (loop 35's review,
    /// R1-1). The activation is recorded by what it was, a cancellation, and nothing is sent.
    func testTheRootsPrivilegedAccessAfterTheEndIsACancellationAndIsRecordedAsOne() async throws {
        makeRoot(registeredBy: nil)
        let withObjectId = AdminAccount(id: person.id, tenantId: home, username: person.username, objectId: "oid-1")
        await restored(as: withObjectId)
        let session = try XCTUnwrap(root.liveSession)
        session.connection.end()

        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        let activated = await root.activatePrivilegedAccess(role, justification: "On-call work", ticketNumber: nil, duration: "PT1H")
        // Not sent, and said so (C3); still recorded as a cancellation.
        XCTAssertEqual(activated, .failure(.notSent))
        let recorded = await DiagnosticsRecorder.shared.recentEvents()
            .filter { !before.contains($0.id) && $0.operation == .roleActivation }
        XCTAssertEqual(recorded.map(\.outcome), [.userCancelled], "the cancellation outcome, not transportError")
        XCTAssertEqual(recorded.first?.endpointTemplate, PrivilegedAccessGraph.roleActivationPath)

        let eligible = await root.loadEligibleAccess()
        XCTAssertEqual(eligible, .failure(.cancelled))
        let status = await root.recheckPrivilegedRequest("r1", for: role)
        XCTAssertEqual(status, .failure(.cancelled))

        // What the form then says when the window has heard no end from Microsoft: a first
        // read cut off says it was interrupted, not an empty form (C3); Activate says it was
        // not sent. On a device this connection ends only at sign-out, which puts "Signing
        // out…" in place of the shell in the same turn, or with a new session, which rebuilds
        // it (L1). After Microsoft's end: `testTheFormsReadStoppedAfterMicrosoftsEndSaysTheEnd`.
        let state = ActivateFormState()
        state.signInAgain.windowEnd = { nil }
        await state.load(ActivateFormReads(eligible: { await self.root.loadEligibleAccess() }, policy: { _ in .unknown }),
                         defaultJustification: "On-call work")
        XCTAssertEqual(state.failure, PrivilegedFailure.readInterrupted)
        XCTAssertEqual(PrivilegedFailure(.notSent).explanation, PrivilegedFailure.activationNotSentLine)
    }

    /// L1, item 4: the same read after the window heard Microsoft's end, with nobody signed
    /// in since, says the end with Sign in, as the iPhone does when the session ends
    /// elsewhere, not that the check was cut off before Microsoft answered, with a Try again
    /// that could not succeed. Nothing is sent.
    func testTheFormsReadStoppedAfterMicrosoftsEndSaysTheEnd() async throws {
        makeRoot(registeredBy: nil)
        let withObjectId = AdminAccount(id: person.id, tenantId: home, username: person.username, objectId: "oid-1")
        await restored(as: withObjectId)
        let session = try XCTUnwrap(root.liveSession)
        session.connection.end()

        let state = ActivateFormState()
        state.signInAgain.windowEnd = { .customer("Contoso") }
        await state.load(ActivateFormReads(eligible: { await self.root.loadEligibleAccess() }, policy: { _ in .unknown }),
                         defaultJustification: "On-call work")
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure, PrivilegedFailure(.sessionEnded(scopes: PrivilegedAccessGraph.readScopes, heard: .customer("Contoso"))))
        XCTAssertEqual(failure.title, "Microsoft ended your sign-in")
        XCTAssertEqual(failure.explanation, SessionStanding.endedSentence(heard: .customer("Contoso")))
        XCTAssertFalse(failure.isReadInterrupted)
        XCTAssertTrue(state.offersSignInAfterEnd, "Sign in, not Try again")
        XCTAssertFalse(state.canActivate)
        XCTAssertEqual(state.phase, .ready)
    }

    /// The URL system's code reaches the activation's event, through the root's own
    /// recording (loop task 37, review R1-1): a dropped connection records transportError
    /// with -1005, one cut off records the cancellation with -999. Each is sent once.
    func testTheRootRecordsAnActivationsURLErrorCodeWithItsOutcome() async throws {
        let cases: [(URLError.Code, PrivilegedAccessError, DiagnosticOutcome, Int)] = [
            (.networkConnectionLost, .transport, .transportError, -1005),
            (.cancelled, .cancelled, .userCancelled, -999),
        ]
        let before = AppRootModel.LiveSession.makeConnectionSession
        defer { AppRootModel.LiveSession.makeConnectionSession = before }
        AppRootModel.LiveSession.makeConnectionSession = { FailingActivationGraph.session() }

        for (code, error, outcome, number) in cases {
            FailingActivationGraph.reset(failing: code)
            makeRoot(registeredBy: nil)
            await signIn.givingTokens(for: PrivilegedAccessGraph.activateScopes)
            let withObjectId = AdminAccount(id: person.id, tenantId: home, username: person.username, objectId: "oid-1")
            await restored(as: withObjectId)

            let earlier = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
            let activated = await root.activatePrivilegedAccess(
                role, justification: "On-call work", ticketNumber: nil, duration: "PT1H",
                policy: ActivationPolicy(maximumDuration: "PT8H", justificationRequired: true))
            XCTAssertEqual(activated, .failure(error), "\(code)")
            XCTAssertEqual(FailingActivationGraph.posts, 1, "sent once, never again: \(code)")
            let recorded = await DiagnosticsRecorder.shared.recentEvents()
                .filter { !earlier.contains($0.id) && $0.operation == .roleActivation }
            XCTAssertEqual(recorded.map(\.outcome), [outcome], "\(code)")
            XCTAssertEqual(recorded.map(\.urlErrorCode), [number], "\(code)")
            XCTAssertTrue(recorded.first?.reportLine.contains("urlError=\(number)") ?? false,
                          recorded.first?.reportLine ?? "nothing recorded")
        }
        FailingActivationGraph.reset(failing: nil)
    }

    /// Review R2-1: the form had no policy, so the activation reads it itself, and that read
    /// drops. Microsoft then answers the POST with a 500. The event is the activation's
    /// outcome with no URL error code: the dropped read was not the activation.
    func testTheRootRecordsNoURLErrorCodeFromThePolicyReadBesideAnAnsweredActivation() async throws {
        let before = AppRootModel.LiveSession.makeConnectionSession
        defer {
            AppRootModel.LiveSession.makeConnectionSession = before
            FailingActivationGraph.reset(failing: nil)
        }
        AppRootModel.LiveSession.makeConnectionSession = { FailingActivationGraph.session() }
        FailingActivationGraph.reset(failing: nil, policy: .networkConnectionLost)
        makeRoot(registeredBy: nil)
        await signIn.givingTokens(for: PrivilegedAccessGraph.activateScopes + PrivilegedAccessGraph.readScopes)
        let withObjectId = AdminAccount(id: person.id, tenantId: home, username: person.username, objectId: "oid-1")
        await restored(as: withObjectId)

        let earlier = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
        let activated = await root.activatePrivilegedAccess(
            role, justification: "On-call work", ticketNumber: nil, duration: "PT1H", policy: nil)
        XCTAssertEqual(activated, .failure(.serviceError(status: 500, code: nil)))
        XCTAssertEqual(FailingActivationGraph.policyReads, 1, "the policy was read, and dropped")
        XCTAssertEqual(FailingActivationGraph.posts, 1)
        let recorded = await DiagnosticsRecorder.shared.recentEvents()
            .filter { !earlier.contains($0.id) && $0.operation == .roleActivation }
        XCTAssertEqual(recorded.map(\.outcome), [.serviceUnavailable])
        XCTAssertEqual(recorded.map(\.urlErrorCode), [nil])
        XCTAssertFalse(recorded.first?.reportLine.contains("urlError=") ?? true,
                       recorded.first?.reportLine ?? "nothing recorded")
    }
}

/// Microsoft Graph, stood in for: the activation POST fails with the URL error set, the
/// policy read with its own, and everything else is an empty 500. Counts the POSTs.
private final class FailingActivationGraph: URLProtocol {
    nonisolated(unsafe) static var failing: URLError.Code?
    nonisolated(unsafe) static var failingPolicy: URLError.Code?
    nonisolated(unsafe) static var methods: [String] = []
    nonisolated(unsafe) static var policyGets = 0
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let isActivation = request.httpMethod == "POST"
            && (request.url?.path ?? "").contains(PrivilegedAccessGraph.roleActivationPath)
        let isPolicy = request.httpMethod == "GET"
            && (request.url?.path ?? "").contains(PrivilegedAccessGraph.policyPath)
        let code: URLError.Code? = Self.lock.withLock {
            Self.methods.append(request.httpMethod ?? "")
            if isPolicy { Self.policyGets += 1 }
            return isActivation ? Self.failing : isPolicy ? Self.failingPolicy : nil
        }
        if let code {
            client?.urlProtocol(self, didFailWithError: URLError(code))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset(failing code: URLError.Code?, policy: URLError.Code? = nil) {
        lock.withLock { failing = code; failingPolicy = policy; methods = []; policyGets = 0 }
    }
    static var posts: Int { lock.withLock { methods.filter { $0 == "POST" }.count } }
    static var policyReads: Int { lock.withLock { policyGets } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [FailingActivationGraph.self]
        return URLSession(configuration: cfg)
    }
}


// MARK: - a session replaced in the same organization (loop task 41)

// TestFlight 2.1 (18), the first launch after an update over 17 under Intune app protection:
// the device list's first page and both approvals lists were cut off at once, the device
// list never loaded and Approvals never answered, until the account was removed and added
// again. That fits a second LiveSession for the same organization replacing the first: the
// first one's connection ended under the screens (loop task 35), and the module shell, keyed
// by the organization alone, kept the models it had built on it. What built the second
// session on the phone is not known from the code; a device log of an update launch is
// needed. The tests below hold what the app does whichever place replaces it, and the one
// launch path that could do it by reading, a launch task that runs again during the restore.

final class SessionReplacedInTheSameOrganizationTests: RootModelSeamTestCase {

    /// The root view's launch task runs again while the first restore is still waiting on
    /// Microsoft and the first goes on. The second waits for it: one restore is asked of the
    /// sign-in, one session is built and it is never ended under the screens.
    func testALaunchTaskThatRunsAgainDuringTheRestoreBuildsOneSession() async throws {
        makeRoot(registeredBy: nil)
        await signIn.restoring(person)
        await signIn.holdTheNextRestore()
        let first = Task { await root.restoreSession() }
        try await waitUntil { await signIn.isHoldingRestore }
        let second = Task { await root.restoreSession() }
        await settle()
        XCTAssertTrue(root.isRestoringSession, "still restoring while the first restore waits")
        await signIn.releaseRestore()
        await first.value
        await second.value

        XCTAssertEqual(root.mode, .live(person))
        let asked = await signIn.restoresAsked
        XCTAssertEqual(asked, 1, "the second launch task waited for the restore under way")
        let session = try XCTUnwrap(root.liveSession)
        XCTAssertFalse(session.connection.hasEnded, "the session the screens were built on was not ended")
        await settle()
        XCTAssertTrue(root.liveSession?.connection === session.connection, "and not replaced after")
        XCTAssertFalse(root.isRestoringSession)
    }

    /// A re-run `.task` cancels the first one. Its restore finds nobody because it was cut
    /// short, not because anyone refused, so the call waiting on it restores in its place:
    /// the person is back, through one session (loop task 41 review, R1-2).
    func testARestoreCutShortByItsCancelledTaskIsTakenOverByTheOneWaiting() async throws {
        makeRoot(registeredBy: nil)
        await signIn.restoring(person)
        await signIn.holdTheNextRestore()
        let first = Task { await root.restoreSession() }
        try await waitUntil { await signIn.isHoldingRestore }
        let second = Task { await root.restoreSession() }
        await settle()
        first.cancel()
        await signIn.releaseRestore()
        await first.value
        await second.value

        XCTAssertEqual(root.mode, .live(person), "the person is restored, not left on the sign-in screen")
        let asked = await signIn.restoresAsked
        XCTAssertEqual(asked, 2, "the waiting call asked again, once")
        let session = try XCTUnwrap(root.liveSession)
        XCTAssertFalse(session.connection.hasEnded)
        XCTAssertNil(root.signInError)
        XCTAssertFalse(root.isRestoringSession)
    }

    /// Nobody to restore, by Microsoft's answer and not a cancellation: the call waiting asks
    /// nothing again and the sign-in screen shows.
    func testARestoreThatFindsNobodyIsNotAskedAgain() async throws {
        makeRoot(registeredBy: nil)
        await signIn.restoring(nil)
        await signIn.holdTheNextRestore()
        let first = Task { await root.restoreSession() }
        try await waitUntil { await signIn.isHoldingRestore }
        let second = Task { await root.restoreSession() }
        await settle()
        await signIn.releaseRestore()
        await first.value
        await second.value

        XCTAssertEqual(root.mode, .signedOut)
        let asked = await signIn.restoresAsked
        XCTAssertEqual(asked, 1)
    }

    /// Cancelled, but Microsoft had said the session ended: that answer is acted on and the
    /// call waiting does not restore over it.
    func testACancelledRestoreThatHeardTheSessionEndIsNotAskedAgain() async throws {
        makeRoot(registeredBy: nil)
        await signIn.restoring(nil, said: .ended)
        await signIn.holdTheNextRestore()
        let first = Task { await root.restoreSession() }
        try await waitUntil { await signIn.isHoldingRestore }
        let second = Task { await root.restoreSession() }
        await settle()
        first.cancel()
        await signIn.releaseRestore()
        await first.value
        await second.value

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(root.signInError, SessionStanding.endedSentence)
        let asked = await signIn.restoresAsked
        XCTAssertEqual(asked, 1, "the end Microsoft heard is not restored over")
    }
}

/// What the screens do when the session is replaced in the same organization by a path that
/// does it: a return home from home, through the switch's tail. The live shell is hosted as
/// the root view hosts it (`LiveShellHost`), with the module shell the app builds: the old
/// screens' reads are cut off with their session, and the shell on screen is built again on
/// the new one and reads through it by itself. The watch is configured again through
/// `FollowsLiveShell`, as the root view does.
final class SessionReplacedUnderTheScreensTests: RootModelSeamTestCase {

    private var connectionBefore: (() -> URLSession)?
    private var lastUsedBefore: AppModule?
    private var windows: [UIWindow] = []

    override func setUp() async throws {
        try await super.setUp()
        connectionBefore = AppRootModel.LiveSession.makeConnectionSession
        AppRootModel.LiveSession.makeConnectionSession = { HeldGraph.session() }
        HeldGraph.reset(holding: true)
        await resetManagedConfiguration()
        lastUsedBefore = AppModule.lastUsed
    }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        AppModule.lastUsed = lastUsedBefore
        if let connectionBefore { AppRootModel.LiveSession.makeConnectionSession = connectionBefore }
        HeldGraph.reset(holding: false)
        try await super.tearDown()
    }

    /// The models the hosted shell built, each with the connection of the session it was
    /// built on, and what the watch was configured with each time.
    @MainActor
    private final class Built {
        var lists: [(model: DeviceListModel, connection: ObjectIdentifier)] = []
        var approvals: [(model: ApprovalsModel, connection: ObjectIdentifier)] = []
        var watch: [AppRootModel.LiveShellIdentity?] = []
    }

    @Observable
    final class Route { var route: AlertRoute? }

    private struct Hosted: View {
        let root: AppRootModel
        let built: Built
        @Bindable var route: Route

        var body: some View {
            LiveShellHost(root: root) { session in
                ModuleShell(
                    isDemo: false, isPro: true,
                    credentials: CredentialsColumns(
                        makeListModel: {
                            let model = DeviceListModel(inventory: session.inventory, retryWait: { _ in })
                            built.lists.append((model, ObjectIdentifier(session.connection)))
                            return model
                        },
                        detailBuilder: { _ in fatalError("no device is opened here") }),
                    conditionalAccess: ConditionalAccessColumns(
                        makeListModel: { ConditionalAccessListModel(provider: DemoConditionalAccessProvider()) },
                        makeDetailModel: { ConditionalAccessDetailModel(policy: $0, provider: DemoConditionalAccessProvider()) }),
                    signInTriage: PeopleColumns(
                        makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1))) },
                        makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1))) }),
                    groups: GroupsColumns(
                        makeDirectory: { GroupDirectoryModel(provider: DemoGroupWritesProvider()) },
                        makePage: { id, _ in GroupPageModel(groupId: id, provider: DemoGroupWritesProvider(), policy: GroupWritePolicy(mode: .all), writesAllowed: false) }),
                    tenantPulse: TenantPulseColumns(makeModel: { TenantPulseModel(provider: DemoTenantPulseProvider()) }),
                    security: SecurityColumns(
                        makeModel: { SecurityListModel(provider: DemoSecurityProvider()) },
                        makeDigestModel: { ThreatDigestModel(provider: DemoThreatDigestProvider()) }),
                    settingsBuilder: { fatalError("Settings is not opened here") },
                    privilegedColumn: nil,
                    makeApprovals: {
                        let model = ApprovalsModel(provider: session.approvals)
                        built.approvals.append((model, ObjectIdentifier(session.connection)))
                        return model
                    },
                    openRoute: $route.route,
                    savedSearches: nil)
            }
            .modifier(FollowsLiveShell(root: root, changed: { built.watch.append(root.liveShellIdentity) }))
        }
    }

    /// The live shell on screen, wide, as on an iPad or a Mac window, where the module
    /// remembered opens with the shell.
    private func host(opening route: AlertRoute? = nil) throws -> (Built, Route) {
        let built = Built()
        let routeBox = Route()
        routeBox.route = route
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 1300, height: 900)
        window.traitOverrides.horizontalSizeClass = .regular
        window.rootViewController = UIHostingController(rootView: Hosted(root: root, built: built, route: routeBox))
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return (built, routeBox)
    }

    /// A new session in the organization the app is already in: the same tenant, another
    /// connection, the old one ended.
    private func replaceInTheSameOrganization() async throws -> (old: AppRootModel.LiveSession, new: AppRootModel.LiveSession) {
        let old = try XCTUnwrap(root.liveSession)
        let answer = await root.switchTenant(to: nil)
        XCTAssertEqual(answer, .switched)
        let new = try XCTUnwrap(root.liveSession)
        XCTAssertEqual(new.tenantId, old.tenantId, "the same organization")
        XCTAssertEqual(root.operatingTenantId, old.tenantId, "the organization worked in did not change")
        XCTAssertFalse(new.connection === old.connection, "a new session")
        XCTAssertTrue(old.connection.hasEnded)
        return (old, new)
    }

    func testTheDeviceListOnScreenLoadsOnTheNewSessionWithNoFailureLine() async throws {
        makeRoot(registeredBy: nil)
        await signIn.givingTokens(for: DeviceInventoryService.requiredScopes)
        await restored()
        AppModule.lastUsed = .credentials
        let (built, _) = try host()
        try await waitUntil { HeldGraph.heldCount == 1 }
        XCTAssertEqual(built.lists.count, 1)
        XCTAssertEqual(HeldGraph.heldCount, 1, "the first page is out, on the first session")

        HeldGraph.setHolding(false)
        let (old, new) = try await replaceInTheSameOrganization()
        XCTAssertEqual(built.lists.first?.connection, ObjectIdentifier(old.connection))

        // The shell on screen is built again on the new session and its list reads by itself.
        try await waitUntil { built.lists.count == 2 && built.lists[1].model.screen == .list }
        XCTAssertEqual(built.lists.count, 2, "the shell on screen built a new device list")
        let list = try XCTUnwrap(built.lists.last)
        XCTAssertEqual(list.connection, ObjectIdentifier(new.connection), "on the new session")
        XCTAssertEqual(list.model.screen, .list)
        XCTAssertEqual(list.model.devices.map(\.deviceName), ["LT-FIELD-207"])
        XCTAssertNil(list.model.errorMessage, "no failure line")
        XCTAssertEqual(HeldGraph.answeredDevicePages, 1, "the first page came through the new session")
        try await waitUntil { HeldGraph.heldCount == 0 }
        XCTAssertEqual(HeldGraph.heldCount, 0, "the first session's page was cut off")

        // The watch is given the new session's services.
        XCTAssertEqual(built.watch.last ?? nil, root.liveShellIdentity)
        XCTAssertEqual(built.watch.last??.connection, ObjectIdentifier(new.connection))
    }

    func testApprovalsOnScreenReadOnTheNewSessionWithNoFailureLine() async throws {
        makeRoot(registeredBy: nil)
        await signIn.givingTokens(for: ApprovalScopes.module)
        await restored()
        AppModule.lastUsed = .privilegedAccess
        let approvalsRoute = try XCTUnwrap(AlertRoute(["module": AppModule.privilegedAccess.rawValue, "tab": "approvals"]))
        let (built, routeBox) = try host(opening: approvalsRoute)
        try await waitUntil { HeldGraph.heldCount == 2 }
        XCTAssertEqual(built.approvals.count, 1)
        XCTAssertEqual(HeldGraph.heldCount, 2, "both lists are out, on the first session")

        HeldGraph.setHolding(false)
        let (_, new) = try await replaceInTheSameOrganization()
        try await waitUntil { HeldGraph.heldCount == 0 }
        XCTAssertEqual(HeldGraph.heldCount, 0, "the first session's lists were cut off")

        // A rebuilt shell opens on Activate, as after a switch; Approvals opened again reads
        // on the new session.
        routeBox.route = approvalsRoute
        try await waitUntil { built.approvals.count == 2 && built.approvals[1].model.loaded }
        XCTAssertEqual(built.approvals.count, 2, "the shell on screen built a new Approvals model")
        let approvals = try XCTUnwrap(built.approvals.last)
        XCTAssertEqual(approvals.connection, ObjectIdentifier(new.connection), "on the new session")
        XCTAssertTrue(approvals.model.loaded)
        XCTAssertNil(approvals.model.errorMessage, "no failure line")
        XCTAssertEqual(HeldGraph.answeredApprovalLists, 2, "both lists came through the new session")
        XCTAssertEqual(built.watch.last??.connection, ObjectIdentifier(new.connection))
    }

    /// A switch to a customer, a sign-out and a sign-in still move the identity as before.
    func testASwitchAndASignOutStillMoveTheShell() async throws {
        makeRoot(registeredBy: nil)
        await restored()
        let atHome = try XCTUnwrap(root.liveShellIdentity)
        let answer = await root.switchTenant(to: customerA)
        XCTAssertEqual(answer, .switched)
        let away = try XCTUnwrap(root.liveShellIdentity)
        XCTAssertEqual(away.tenant, customerA)
        XCTAssertNotEqual(away, atHome)
        await root.signOut()
        XCTAssertNil(root.liveShellIdentity)
    }
}

/// Microsoft Graph, stood in for. While holding, a device page or an approvals list is kept
/// unanswered until its connection ends; otherwise each is answered: one device, or an empty
/// list. Everything else is an empty list.
private final class HeldGraph: URLProtocol {
    nonisolated(unsafe) static var holding = false
    nonisolated(unsafe) static var held: [ObjectIdentifier] = []
    nonisolated(unsafe) static var devicePages = 0
    nonisolated(unsafe) static var approvalLists = 0
    static let lock = NSLock()
    static let devicePage = #"{"value":[{"id":"m1","deviceName":"LT-FIELD-207","operatingSystem":"Windows","azureADDeviceId":"e1"}]}"#

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let path = request.url?.path ?? ""
        let isDevices = path.contains("/deviceManagement/managedDevices")
        let isApprovals = path.contains("filterByCurrentUser")
        let hold: Bool = Self.lock.withLock {
            guard Self.holding, isDevices || isApprovals else {
                if isDevices { Self.devicePages += 1 }
                if isApprovals { Self.approvalLists += 1 }
                return false
            }
            Self.held.append(ObjectIdentifier(self))
            return true
        }
        if hold { return }
        let body = isDevices ? Self.devicePage : #"{"value":[]}"#
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {
        let me = ObjectIdentifier(self)
        Self.lock.withLock { Self.held.removeAll { $0 == me } }
    }

    static func reset(holding: Bool) {
        lock.withLock { self.holding = holding; held = []; devicePages = 0; approvalLists = 0 }
    }
    static func setHolding(_ on: Bool) { lock.withLock { holding = on } }
    static var heldCount: Int { lock.withLock { held.count } }
    static var answeredDevicePages: Int { lock.withLock { devicePages } }
    static var answeredApprovalLists: Int { lock.withLock { approvalLists } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [HeldGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// Loop task 42c, from 42b's review: the live session's Graph client reads the record of
/// Microsoft's end the root itself keeps (`AppRootModel.sessionEnds`), counted by the root's
/// ledger, where it took the app's own record and the process ledger. A read waiting out a
/// 429 while Microsoft's end is kept in the root's record and the root's ledger moves then
/// says the session ended, with where it was heard. Taking the app's record, it carried on
/// and was answered.
final class SessionEndRecordOnTheLiveClientTests: RootModelSeamTestCase {

    private var connectionBefore: (() -> URLSession)?

    override func setUp() async throws {
        try await super.setUp()
        connectionBefore = AppRootModel.LiveSession.makeConnectionSession
        AppRootModel.LiveSession.makeConnectionSession = { EndingInAWait.session() }
    }

    override func tearDown() async throws {
        if let connectionBefore { AppRootModel.LiveSession.makeConnectionSession = connectionBefore }
        EndingInAWait.reset(onFirst: nil)
        try await super.tearDown()
    }

    func testTheLiveClientReadsTheRootsRecordOfTheEnd() async throws {
        makeRoot(registeredBy: nil)
        await signIn.givingTokens(for: ["Policy.Read.All"])
        await restored()
        let session = try XCTUnwrap(root.liveSession)
        let ledger = self.ledger
        let kept = self.kept
        EndingInAWait.reset(onFirst: {
            kept.keep(.endedInCustomer, endingSession: ledger.ended)
            ledger.endSession()
        })

        do {
            _ = try await session.graph.send(GraphRequest(path: "/identity/conditionalAccess/policies", scopes: ["Policy.Read.All"]))
            XCTFail("the read was answered after the session ended")
        } catch let error as GraphError {
            XCTAssertEqual(error, .sessionEnded(.customer(nil)))
        }
        XCTAssertEqual(EndingInAWait.requests, 1, "not sent again with the ended session's token")
    }
}

/// Microsoft Graph, stood in for: the first request is answered with a 429 asking for a
/// second's wait, after running what the test set, and every later one with an empty list.
private final class EndingInAWait: URLProtocol {
    nonisolated(unsafe) static var onFirst: (@Sendable () -> Void)?
    nonisolated(unsafe) static var count = 0
    static let lock = NSLock()

    static func reset(onFirst: (@Sendable () -> Void)?) {
        lock.withLock { self.onFirst = onFirst; count = 0 }
    }
    static var requests: Int { lock.withLock { count } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let (first, hook): (Bool, (@Sendable () -> Void)?) = Self.lock.withLock {
            Self.count += 1
            return (Self.count == 1, Self.onFirst)
        }
        if first { hook?() }
        let status = first ? 429 : 200
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: first ? ["Retry-After": "1"] : [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"value":[]}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [EndingInAWait.self]
        return URLSession(configuration: cfg)
    }
}
