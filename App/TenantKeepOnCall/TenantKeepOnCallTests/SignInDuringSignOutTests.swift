import XCTest
import CryptoKit
import AuthKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// L3, from loop C7's review (note R1-3): sign-out ends the session's connection at once,
// then waits for Instant alerts (up to 8 seconds) and the Intune App SDK (up to 10) to be
// told the account is leaving, and only then signs out through the sign-in manager and goes
// to the sign-in screen. Meanwhile the session can end elsewhere (Microsoft's end, a
// sign-out or an erase in another iPad window), the window goes to the sign-in screen, and
// a new session can begin. The end of the earlier sign-out used to end that new session:
// the manager's sign-out removes every account, and the window was ended whatever it showed.
//
// Here the tail acts only on the session it began on, and a sign-in waits for every
// sign-out still finishing in the process, before Microsoft's sign-in opens and again once it
// has answered, so it never goes live inside one. A session with the count the sign-out began
// on is the one being signed out, in whichever window shows it.
//
// Every root has a sign-in manager stood in for, on a ledger of the test's own, as the
// manager keeps it (`SignedInPerson`), and its own record of the sign-outs under way, so
// nothing here reaches the app hosting the tests. Instant alerts are on and the alert
// service's answer to the phone's removal is held, which is where sign-out waits. Nothing
// reaches Microsoft or Kainor's alert service.

private let home = "11111111-1111-4111-8111-111111111111"
private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                  username: "admin@contoso.com")

/// A stand-in for a Microsoft token issued in `tenant`. Nothing here checks its signature.
private func standInToken(issuedIn tenant: String) -> String {
    func part(_ object: [String: Any]) -> String {
        ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    return part(["alg": "RS256", "typ": "JWT"]) + "." + part(["tid": tenant]) + "." + part(["stand-in": true])
}

/// The sign-in manager, stood in for, acting as `person` on the ledger as the real one does
/// (`SignedInPerson`): nobody once any manager has ended the session. Its sign-out ends the
/// session in the ledger, as the real one's removal of every account does.
private actor LedgerSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private var signedIn = SignedInPerson()
    private(set) var signOuts = 0
    private(set) var signIns = 0
    private var holdsSignIn = false
    private var heldSignIn: CheckedContinuation<Void, Never>?
    init(ledger: SharedSessionLedger) { self.ledger = ledger }

    /// The next sign-in is held open, as Microsoft's sheet is, until `answerSignIn()`.
    func holdNextSignIn() { holdsSignIn = true }
    var isHoldingSignIn: Bool { heldSignIn != nil }
    func answerSignIn() {
        heldSignIn?.resume()
        heldSignIn = nil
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
        signedIn.set(person, in: ledger)
        return person
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        signIns += 1
        if holdsSignIn {
            holdsSignIn = false
            await withCheckedContinuation { heldSignIn = $0 }
        }
        signedIn.set(person, in: ledger)
        return (person, nil)
    }
    func refuseSignIn(account: AdminAccount) async throws { end() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool { end(); return true }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard let account = currentAccount else { throw AuthError.noAccount }
        return standInToken(issuedIn: account.tenantId)
    }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        try await token(scopes: scopes, allowInteractive: false)
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {
        signOuts += 1
        end()
    }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, allowInteractive: allowInteractive)
    }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { true }

    private func end() {
        ledger.endSession()
        signedIn.set(nil, in: ledger)
    }
}

/// Kainor's alert service, stood in for. Every request is answered with success at once,
/// except the phone's removal (DELETE), which is held until the test lets it go. Removals
/// are let go in the order they arrived.
private final class HeldAlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [CheckedContinuation<Void, Never>] = []
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    func send(_ request: URLRequest) async -> (Data, URLResponse) {
        if request.httpMethod == "DELETE" {
            await withCheckedContinuation { continuation in
                lock.withLock { held.append(continuation) }
            }
        }
        let body: [String: Any] = ["tenantId": home, "label": "Contoso", "senderKey": senderKey,
                                   "breakGlassAccounts": 0, "canConfigure": true]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        return (data, HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }

    var isHoldingRemoval: Bool { holding > 0 }
    var holding: Int { lock.withLock { held.count } }

    /// Lets the oldest held removal go.
    func release() {
        let continuation: CheckedContinuation<Void, Never>? = lock.withLock {
            held.isEmpty ? nil : held.removeFirst()
        }
        continuation?.resume()
    }
}

/// Microsoft Graph, stood in for: every request is answered at once with an empty list.
private final class EmptyGraph: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"value":[]}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [EmptyGraph.self]
        return URLSession(configuration: configuration)
    }
}

@MainActor
final class SignInDuringSignOutTests: XCTestCase {

    private var connectionBefore: (() -> URLSession)?
    private var preferencesBefore: (any NotificationPreferencesStoring)?
    private var roots: [AppRootModel] = []

    override func setUp() async throws {
        try await super.setUp()
        await resetManagedConfiguration()
        connectionBefore = AppRootModel.LiveSession.makeConnectionSession
        AppRootModel.LiveSession.makeConnectionSession = { EmptyGraph.session() }
        preferencesBefore = AlertsRunner.preferencesStore
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore()
    }

    override func tearDown() async throws {
        roots.forEach { $0.wentToBackground() }
        roots = []
        if let preferencesBefore { AlertsRunner.preferencesStore = preferencesBefore }
        if let connectionBefore { AppRootModel.LiveSession.makeConnectionSession = connectionBefore }
        await resetManagedConfiguration()
        try await super.tearDown()
    }

    /// Instant alerts, on and turned on by `person`, so sign-out tells the service to remove
    /// the phone, and waits there for as long as `service` holds the answer.
    private func alerts(service: HeldAlertService) throws -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.signInDuringSignOut." + UUID().uuidString
        let relayDefaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { relayDefaults.removePersistentDomain(forName: suite) }
        let state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                               deviceToken: String(repeating: "ab", count: 32), environment: "sandbox", pins: [home: "pinned"])
        let saved = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: home)
        relayDefaults.set(try JSONEncoder().encode(saved), forKey: RelayCoordinator.stateKey)
        relayDefaults.set(RelayCoordinator.digest(person.id), forKey: RelayCoordinator.personKey)
        var dependencies = RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: relayDefaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { await service.send($0) },
            push: { _ in },
            reminder: { _ in })
        dependencies.turnedOffByOrganization = { false }
        dependencies.withholdAlertContent = { _ in }
        dependencies.notificationSettings = { .authorized }
        dependencies.askToNotify = { true }
        return RelayCoordinator(dependencies)
    }

    /// A window's root on `ledger`, hearing every session that ends in it, as `prepare()`
    /// makes it hear them.
    private func window(ledger: SharedSessionLedger, signOuts: SignOutsUnderWay,
                        service: HeldAlertService) throws -> (AppRootModel, LedgerSignIn) {
        let signIn = LedgerSignIn(ledger: ledger)
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger,
                                relay: try alerts(service: service), signIn: signIn, signOuts: signOuts)
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        root.observeSessionEnds()
        roots.append(root)
        return (root, signIn)
    }

    /// Waits until `condition` holds, failing at the line that waited after 5 seconds.
    private func waitUntil(file: StaticString = #filePath, line: UInt = #line, _ condition: () -> Bool) async throws {
        await waitFor(within: .seconds(5), every: .milliseconds(10), file: file, line: line, condition)
    }

    /// The session ends elsewhere while this window's sign-out waits on the alert service
    /// (`ledger.endSession()`, as Microsoft's end or another window's sign-out ends it), and
    /// a new session begins in the window before the sign-out has finished. The tail leaves
    /// it: no sign-out through the manager, no end in the ledger, and the window still shows
    /// the new session on a connection that has not ended.
    ///
    /// The new session begins by a restore, which the real manager reaches after an end only
    /// when the removal that came with it failed and left the person cached (R1-3). The route
    /// a person reaches is a sign-in, in the next test.
    func testTheTailOfASignOutLeavesASessionThatBeganAfterIt() async throws {
        let ledger = SharedSessionLedger()
        let signOuts = SignOutsUnderWay()
        let service = HeldAlertService()
        let (root, signIn) = try window(ledger: ledger, signOuts: signOuts, service: service)
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person), "restored")

        let signingOut = Task { await root.signOut() }
        try await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(service.isHoldingRemoval, "sign-out is waiting on the alert service")
        XCTAssertTrue(root.isSigningOut)

        // The session ends elsewhere: this window hears it and goes to the sign-in screen.
        ledger.endSession()
        try await waitUntil { root.mode == .signedOut }
        XCTAssertEqual(root.mode, .signedOut, "the session ended elsewhere ends it here")
        XCTAssertTrue(root.signOutFinishing, "the sign-out has not finished")

        // A new session begins in the window, here by a restore, which waits for nothing.
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person), "a new session")
        let newSession = try XCTUnwrap(root.liveSession)
        let endsBefore = ledger.ended

        // The alert service answers and the sign-out finishes.
        service.release()
        await signingOut.value
        let signedOutThroughManager = await signIn.signOuts
        XCTAssertEqual(signedOutThroughManager, 0, "the manager was not asked to sign out the new session")
        XCTAssertEqual(ledger.ended, endsBefore, "the new session did not end")
        let stillCurrent = await signIn.currentAccount
        XCTAssertEqual(stillCurrent?.id, person.id, "the manager still acts as the person")
        XCTAssertEqual(root.mode, .live(person), "the window still shows the new session")
        XCTAssertTrue(root.liveSession?.connection === newSession.connection, "on the same connection")
        XCTAssertFalse(newSession.connection.hasEnded, "which the tail did not end")
        XCTAssertFalse(root.isSigningOut)
        XCTAssertFalse(root.signOutFinishing)
    }

    /// Sign in, tapped in a window before a sign-out began in another, answers while the
    /// sign-out is finishing (R1-1). It does not go live inside the sign-out's tail: the
    /// window says "Signing out…" until the sign-out has finished, so nobody is live in it
    /// while Instant alerts and the Intune App SDK are told the person is leaving. The
    /// sign-out then removes every account, as it does for the session it began on, and the
    /// window says the sign-in was overtaken instead of showing a shell that disappears.
    func testASignInOpenBeforeTheSignOutBeganDoesNotGoLiveInsideIt() async throws {
        let ledger = SharedSessionLedger()
        let signOuts = SignOutsUnderWay()
        let service = HeldAlertService()
        let (signingOutWindow, signingOutManager) = try window(ledger: ledger, signOuts: signOuts, service: service)
        await signingOutWindow.restoreSession()
        XCTAssertEqual(signingOutWindow.mode, .live(person))
        let (otherWindow, otherManager) = try window(ledger: ledger, signOuts: signOuts, service: HeldAlertService())
        XCTAssertEqual(otherWindow.mode, .signedOut)

        // Sign in in the other window: nothing is signing out, so Microsoft's sheet opens.
        await otherManager.holdNextSignIn()
        let signingIn = Task { await otherWindow.signIn() }
        await waitFor(within: .seconds(5), every: .milliseconds(10)) { await otherManager.isHoldingSignIn }
        let sheetOpen = await otherManager.isHoldingSignIn
        XCTAssertTrue(sheetOpen, "Microsoft's sign-in is open")

        // Sign out in the first window, which waits on the alert service.
        let signingOut = Task { await signingOutWindow.signOut() }
        try await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(service.isHoldingRemoval, "sign-out is waiting on the alert service")

        // The sign-in answers inside the sign-out's tail. The window does not go live.
        await otherManager.answerSignIn()
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(otherWindow.mode, .signedOut, "not live inside the sign-out's tail")
        XCTAssertNil(otherWindow.liveSession)
        XCTAssertTrue(otherWindow.signOutFinishing, "the window says it is signing out")

        // The sign-out finishes (the Intune step comes after the alert service, before the
        // sign-out counts as finished), and only then does the sign-in look again.
        service.release()
        await signingOut.value
        await signingIn.value
        let signedOutThroughManager = await signingOutManager.signOuts
        XCTAssertEqual(signedOutThroughManager, 1, "the sign-out signed out, as for the session it began on")
        XCTAssertEqual(ledger.ended, 1)
        XCTAssertEqual(otherWindow.mode, .signedOut, "the sign-in did not go live after it either")
        XCTAssertNil(otherWindow.liveSession)
        XCTAssertEqual(otherWindow.signInError, AppRootModel.signInOvertakenLine, "it says the sign-in was overtaken")
        XCTAssertEqual(signingOutWindow.mode, .signedOut)
        XCTAssertFalse(otherWindow.signOutFinishing)
    }

    /// Two sign-outs overlap in one window: the first's session ended elsewhere, a new one
    /// began, and the window began signing that out before the first had finished. The
    /// first's end leaves "Signing out…" up for the second (R1-5), which then signs out.
    func testAnEarlierSignOutLeavesALaterOneInTheSameWindowSigningOut() async throws {
        let ledger = SharedSessionLedger()
        let signOuts = SignOutsUnderWay()
        let service = HeldAlertService()
        let (root, signIn) = try window(ledger: ledger, signOuts: signOuts, service: service)
        await root.restoreSession()

        let first = Task { await root.signOut() }
        try await waitUntil { service.holding == 1 }
        XCTAssertEqual(service.holding, 1, "the first sign-out is waiting on the alert service")
        ledger.endSession()
        try await waitUntil { root.mode == .signedOut }
        XCTAssertEqual(root.mode, .signedOut)
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person), "a new session")

        let second = Task { await root.signOut() }
        try await waitUntil { service.holding == 2 }
        XCTAssertEqual(service.holding, 2, "the second sign-out is waiting on the alert service")
        XCTAssertTrue(root.isSigningOut)

        service.release()
        await first.value
        XCTAssertTrue(root.isSigningOut, "the second sign-out is still finishing")
        XCTAssertTrue(root.signOutFinishing)

        service.release()
        await second.value
        let signedOutThroughManager = await signIn.signOuts
        XCTAssertEqual(signedOutThroughManager, 1, "the second signed out its session")
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertFalse(root.isSigningOut)
        XCTAssertFalse(root.signOutFinishing)
    }

    /// Sign in, tapped in any window while a sign-out is finishing, waits for it, and the
    /// window says "Signing out…" meanwhile (`signOutFinishing`). Then it signs in, and
    /// nothing of the earlier sign-out reaches the session it began.
    func testSignInWaitsForASignOutFinishingInAnotherWindow() async throws {
        let ledger = SharedSessionLedger()
        let signOuts = SignOutsUnderWay()
        let service = HeldAlertService()
        let (signingOutWindow, firstManager) = try window(ledger: ledger, signOuts: signOuts, service: service)
        await signingOutWindow.restoreSession()
        let (otherWindow, secondManager) = try window(ledger: ledger, signOuts: signOuts, service: HeldAlertService())
        await otherWindow.restoreSession()
        XCTAssertEqual(signingOutWindow.mode, .live(person))
        XCTAssertEqual(otherWindow.mode, .live(person))

        let signingOut = Task { await signingOutWindow.signOut() }
        try await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(service.isHoldingRemoval, "sign-out is waiting on the alert service")

        // Microsoft ends the session meanwhile: both windows go to the sign-in screen, and
        // both say a sign-out is finishing.
        ledger.endSession()
        try await waitUntil { signingOutWindow.mode == .signedOut && otherWindow.mode == .signedOut }
        XCTAssertEqual(otherWindow.mode, .signedOut)
        XCTAssertTrue(otherWindow.signOutFinishing, "the other window says it is signing out")
        XCTAssertTrue(signingOutWindow.signOutFinishing)

        // Sign in in the other window: it waits.
        let signingIn = Task { await otherWindow.signIn() }
        try await Task.sleep(for: .milliseconds(300))
        let askedEarly = await secondManager.signIns
        XCTAssertEqual(askedEarly, 0, "Sign in waits for the sign-out to finish")
        XCTAssertEqual(otherWindow.mode, .signedOut)

        // The sign-out finishes, and then the sign-in goes ahead.
        service.release()
        await signingOut.value
        await signingIn.value
        let asked = await secondManager.signIns
        XCTAssertEqual(asked, 1, "signed in once the sign-out had finished")
        XCTAssertEqual(otherWindow.mode, .live(person))
        let session = try XCTUnwrap(otherWindow.liveSession)
        XCTAssertFalse(session.connection.hasEnded)
        let firstSignOuts = await firstManager.signOuts
        XCTAssertEqual(firstSignOuts, 0, "the session had ended already, so nobody was signed out again")
        XCTAssertEqual(signingOutWindow.mode, .signedOut)
        XCTAssertFalse(signingOutWindow.signOutFinishing)
        XCTAssertFalse(otherWindow.signOutFinishing)
    }

    /// With nothing in between, sign-out still signs out through the manager and ends the
    /// session, and says a sign-out is finishing only while it is.
    func testASignOutWithNothingInBetweenSignsOut() async throws {
        let ledger = SharedSessionLedger()
        let signOuts = SignOutsUnderWay()
        let service = HeldAlertService()
        let (root, signIn) = try window(ledger: ledger, signOuts: signOuts, service: service)
        await root.restoreSession()
        XCTAssertFalse(root.signOutFinishing)

        let signingOut = Task { await root.signOut() }
        try await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(root.signOutFinishing)
        XCTAssertEqual(root.mode, .live(person), "still signing out")

        service.release()
        await signingOut.value
        let signedOutThroughManager = await signIn.signOuts
        XCTAssertEqual(signedOutThroughManager, 1)
        XCTAssertEqual(ledger.ended, 1, "the session ended")
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertNil(root.liveSession)
        XCTAssertFalse(root.isSigningOut)
        XCTAssertFalse(root.signOutFinishing)
    }
}
