import XCTest
import AuthKit
import DiagnosticsKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// A5b: the checks on the organization's own app registrations, wired into the sign-in.
//
// Each runs the real `AppRootModel.signIn()` and the real checks
// (`AppRootModel.checkRegistrations`: `RegistrationChecks` over `SessionPinnedAuth` and a
// `GraphClient` of its own), with a stand-in for the sign-in manager whose read token is
// shaped as Microsoft's, and a stand-in for Microsoft Graph that answers the ownership reads.
//
// What no test here reaches: `MSALAuthManager`'s two uses of the record
// (`RegistrationChecksPassed`): the restore it refuses and the write app's tokens it holds
// back, which need MSAL and a device; their rules are run in AuthKitTests
// (RegistrationChecksPassedTests), including a manager held to no record, as the Mac menu
// bar app's is until A7. Which record each manager is given where it is made (the window's,
// the background check's, the wipe's) is not run either. Nor the SwiftUI the values feed: the
// sign-in screen's text in place of the approval link, the tour's last page, the confirmation
// screen's sentence, and the note above the write switches.

private let wiredTenant = a4Home
private let wiredRead = a4ReadApp
private let wiredWrite = a4WriteApp

/// An access token as Microsoft's is shaped, with `scp` and `tid` in its claims.
private func wiredToken(scp: [String], tid: String) -> String {
    let data = try! JSONSerialization.data(withJSONObject: ["scp": scp.joined(separator: " "), "tid": tid])
    let payload = data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    return "eyJhbGciOiJub25lIn0." + payload + ".c2ln"
}

/// The sign-in manager, stood in for: signs `a4Person` in on the ledger as the real one does,
/// answers every token request with a token holding `granted`, and notes each step.
private actor WiredSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private var signedIn = SignedInPerson()
    private(set) var cached: AdminAccount?
    private(set) var steps: [String] = []
    private(set) var tokensAsked: [[String]] = []
    var granted: [String] = AppRegistration.read.scopes

    init(ledger: SharedSessionLedger, cached: AdminAccount? = nil) {
        self.ledger = ledger
        self.cached = cached
    }

    func setGranted(_ scopes: [String]) { granted = scopes }

    var currentAccount: AdminAccount? { signedIn.current(in: ledger) }
    var operatingTenantId: String? { currentAccount?.tenantId.lowercased() }
    var currentSession: (account: AdminAccount, session: Int)? { signedIn.currentSession(in: ledger) }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var lastSessionStanding: SessionStanding? { nil }
    var grantedReadScopes: [String]? { nil }
    var pendingReadUpdate: ReadUpdate? { nil }
    var keepsAnyone: Bool { cached != nil }

    func restoreSession() async -> AdminAccount? {
        guard let cached else { return nil }
        signedIn.set(cached, in: ledger)
        return cached
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        steps.append("signIn")
        cached = a4Person
        signedIn.set(a4Person, in: ledger)
        return (a4Person, nil)
    }
    func refuseSignIn(account: AdminAccount) async throws {
        steps.append("refuseSignIn")
        cached = nil
        end()
    }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool {
        steps.append("forgetEveryone")
        cached = nil
        end()
        return true
    }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard currentAccount != nil else { throw AuthError.noAccount }
        tokensAsked.append(scopes)
        return wiredToken(scp: granted, tid: wiredTenant)
    }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        try await token(scopes: scopes, allowInteractive: false)
    }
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
    }
}

/// Microsoft Graph, stood in for: answers by a part of the address, in a world of its own
/// per test.
private final class WiredGraph: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var replies: [String: [String: (Int, String)]] = [:]
    nonisolated(unsafe) private static var seen: [String: [String]] = [:]
    static let header = "X-Wired-World"

    static func set(_ world: String, _ answers: [String: (Int, String)]) { lock.withLock { replies[world] = answers; seen[world] = [] } }
    static func requests(_ world: String) -> [String] { lock.withLock { seen[world] ?? [] } }
    static func drop(_ world: String) { lock.withLock { replies[world] = nil; seen[world] = nil } }

    override class func canInit(with request: URLRequest) -> Bool { request.value(forHTTPHeaderField: header) != nil }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let world = request.value(forHTTPHeaderField: Self.header) ?? ""
        let url = request.url?.absoluteString.removingPercentEncoding ?? ""
        let (status, body): (Int, String) = Self.lock.withLock {
            Self.seen[world, default: []].append(url)
            return Self.replies[world]?.first { url.contains($0.key) }?.value ?? (599, "{}")
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func session(_ world: String) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [WiredGraph.self]
        cfg.httpAdditionalHeaders = [header: world]
        return URLSession(configuration: cfg)
    }
}

@MainActor
final class RegistrationChecksWiredTests: A4RootTestCase {

    private var world = ""

    override func setUp() async throws {
        try await super.setUp()
        world = UUID().uuidString
        WiredGraph.set(world, [:])
    }

    override func tearDown() async throws {
        WiredGraph.drop(world)
        try await super.tearDown()
    }

    private func principal(_ id: String) -> String { "servicePrincipals(appId='" + id + "')" }
    private func owned(by tenant: String) -> (Int, String) { (200, #"{"appOwnerOrganizationId":""# + tenant + #""}"#) }

    private struct Wired {
        let root: AppRootModel
        let signIn: WiredSignIn
        let checked: RegistrationChecksPassed
        /// What the window saw at the moment the checks began.
        let seen: Seen
    }

    final class Seen {
        var checksRun = 0
        var liveAtChecks: [Bool] = []
    }

    private func relay() -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.a5b.relay." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore()), defaults: UserDefaults(suiteName: suite)!,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { _ in throw URLError(.notConnectedToInternet) }, push: { _ in }, reminder: { _ in }))
    }

    /// A window at the sign-in screen with `source` in use, whose sign-in runs the real checks
    /// against the stand-in Graph.
    private func window(_ source: RegistrationSource, cached: AdminAccount? = nil,
                        checked: RegistrationChecksPassed = RegistrationChecksPassed(defaults: nil)) async -> Wired {
        let ledger = SharedSessionLedger()
        let signIn = WiredSignIn(ledger: ledger, cached: cached)
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger, relay: relay(),
                                signIn: signIn, signOuts: SignOutsUnderWay(), signIns: SignInsUnderWay())
        let used = RegistrationsInUse(defaults: nil)
        used.adopt(source)
        root.registrationsInUse = used
        root.registrationStore = store()
        root.managedSignIn = { .absent }
        if let organization = source.organization, organization.origin == .enteredInApp {
            XCTAssertTrue(root.registrationStore.save(organization))
        }
        root.tokenRequests = TokenRequestsInFlight()
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        root.registrationChecksPassed = checked
        let seen = Seen()
        let session = WiredGraph.session(world)
        let processLedger = ledger
        root.registrationChecks = { [weak root] organization, pin, account, auth in
            seen.checksRun += 1
            seen.liveAtChecks.append(root?.liveSession != nil || root?.mode != .signedOut)
            return await AppRootModel.checkRegistrations(organization, tenantPin: pin, account: account, auth: auth,
                                                         session: session, ledger: processLedger,
                                                         sessionEnds: SessionEndRecord(defaults: nil))
        }
        await root.restoreSession()
        return Wired(root: root, signIn: signIn, checked: checked, seen: seen)
    }

    private var requests: [String] { WiredGraph.requests(world) }

    // MARK: - passed

    /// Item 3: the checks run after the sign-in and before anything reads Graph: the window
    /// is not live, no session exists, and the only reads are the checks' own. Passed, the
    /// window goes live and the pass is recorded for the restore and the write app.
    func testTheChecksRunBeforeAnythingIsReadAndAPassGoesLive() async throws {
        WiredGraph.set(world, [principal(wiredRead): owned(by: wiredTenant), principal(wiredWrite): owned(by: wiredTenant)])
        let organization = try organization()
        let wired = await window(RegistrationSource(organization: organization))

        await wired.root.signIn()

        XCTAssertEqual(wired.seen.checksRun, 1)
        XCTAssertEqual(wired.seen.liveAtChecks, [false], "nothing live while the checks ran")
        let sent = requests
        guard sent.count >= 2 else { return XCTFail("the checks' two reads were not made: " + String(describing: sent)) }
        XCTAssertTrue(sent[0].contains(principal(wiredRead)), sent[0])
        XCTAssertTrue(sent[1].contains(principal(wiredWrite)), sent[1])
        let asked = await wired.signIn.tokensAsked
        XCTAssertEqual(asked.first, SignInScopes.all, "the read app's own token first")
        XCTAssertEqual(wired.root.mode, .live(a4Person))
        XCTAssertNil(wired.root.signInError)
        XCTAssertTrue(wired.checked.passed(organization))
        XCTAssertTrue(wired.checked.writeAppChecked(organization))
        XCTAssertFalse(wired.root.writeAppNotSetUp)
        XCTAssertNil(wired.root.writeAppNote)
    }

    /// With Kainor's registrations nothing is checked.
    func testKainorsRegistrationsAreNotChecked() async throws {
        let wired = await window(.kainor)
        await wired.root.signIn()
        XCTAssertEqual(wired.seen.checksRun, 0)
        XCTAssertEqual(wired.root.mode, .live(a4Person))
        XCTAssertTrue(requests.isEmpty)
    }

    // MARK: - refused

    /// Item 3: a refusal signs the person out, empties every sign-in cache, says the line on
    /// the sign-in screen and records the kind in diagnostics. Nothing goes live, and nothing
    /// is recorded as passed, even where an earlier sign-in had passed.
    func testARefusalSignsOutEmptiesTheCachesSaysWhyAndRecordsTheKind() async throws {
        WiredGraph.set(world, [principal(wiredRead): owned(by: "99999999-8888-4777-8666-555555555555")])
        let organization = try organization()
        let checked = RegistrationChecksPassed(defaults: nil)
        checked.record(organization, writeAppSetUp: true)
        let wired = await window(RegistrationSource(organization: organization), checked: checked)
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))

        await wired.root.signIn()

        XCTAssertEqual(wired.root.mode, .signedOut)
        XCTAssertNil(wired.root.liveSession)
        XCTAssertEqual(wired.root.signInError, RegistrationRefusal.notOwned(.read).line)
        let steps = await wired.signIn.steps
        XCTAssertEqual(steps, ["signIn", "refuseSignIn", "forgetEveryone"])
        let cached = await wired.signIn.cached
        XCTAssertNil(cached)
        XCTAssertFalse(checked.passed(organization), "a refused sign-in leaves no pass behind")
        XCTAssertEqual(requests.count, 1, "the read app's owner, and nothing after the refusal")
        let added = await DiagnosticsRecorder.shared.recentEvents().filter { !before.contains($0.id) }
        XCTAssertTrue(added.contains { $0.operation == .signIn && $0.outcome == .registrationRefused
                                       && $0.registrationRefusal == "notOwned.read" },
                      String(describing: added.map(\.reportLine)))
    }

    /// Item 1, through the sign-in: a read app holding Directory.ReadWrite.All is refused,
    /// named on the sign-in screen, before any Graph read.
    func testAReadAppHoldingMoreThanTheAllowListIsRefusedAtSignIn() async throws {
        // Built in two parts so AppRegistrationTests' scan of the source, which looks for
        // permissions written as one quoted literal, does not count a test value as one the app asks for.
        let extra = "Directory." + "ReadWrite.All"
        let wired = await window(RegistrationSource(organization: try organization()))
        await wired.signIn.setGranted(AppRegistration.read.scopes + [extra])

        await wired.root.signIn()

        XCTAssertEqual(wired.root.mode, .signedOut)
        XCTAssertEqual(wired.root.signInError, RegistrationRefusal.notAllowedOnReadApp([extra]).line)
        XCTAssertTrue(wired.root.signInError?.contains(extra) ?? false)
        XCTAssertTrue(requests.isEmpty)
    }

    // MARK: - the write app not set up (A5 R1-2)

    /// Item 5: a write app Microsoft has no service principal for does not refuse the read
    /// sign-in. The write switches say it is not set up, and nothing is asked of it.
    func testAWriteAppNotYetSetUpLetsTheReadSignInGoOnAndHoldsTheSwitches() async throws {
        WiredGraph.set(world, [principal(wiredRead): owned(by: wiredTenant), principal(wiredWrite): (404, "{}")])
        let organization = try organization()
        let wired = await window(RegistrationSource(organization: organization))

        await wired.root.signIn()

        XCTAssertEqual(wired.root.mode, .live(a4Person))
        XCTAssertTrue(wired.root.writeAppNotSetUp)
        XCTAssertEqual(wired.root.writeAppNote, RegistrationCheckResult.writeAppNotSetUpLine)
        XCTAssertTrue(wired.checked.passed(organization))
        XCTAssertFalse(wired.checked.writeAppChecked(organization))
        XCTAssertFalse(wired.checked.allowsTokens(through: .deviceActions, under: RegistrationSource(organization: organization)))

        let askedBefore = await wired.signIn.tokensAsked.count
        let said = await wired.root.requestDeviceActionsConsent()
        XCTAssertEqual(said, RegistrationCheckResult.writeAppNotSetUpLine)
        let asked = await wired.signIn.tokensAsked.dropFirst(askedBefore)
        let writeScopes = Set(AppRegistration.allCases.filter { $0 != .read }.flatMap(\.scopes))
        XCTAssertFalse(asked.contains { $0.contains(where: writeScopes.contains) },
                       "nothing asked of the write app: " + String(describing: Array(asked)))

        // Gone with the session.
        await wired.root.signOut()
        XCTAssertFalse(wired.root.writeAppNotSetUp)
    }

    /// The restore reads what the checks found of the write app at the sign-in.
    func testARestoreKeepsWhatTheChecksFoundOfTheWriteApp() async throws {
        let organization = try organization()
        let checked = RegistrationChecksPassed(defaults: nil)
        checked.record(organization, writeAppSetUp: false)
        let wired = await window(RegistrationSource(organization: organization), cached: a4Person, checked: checked)
        XCTAssertEqual(wired.root.mode, .live(a4Person))
        XCTAssertTrue(wired.root.writeAppNotSetUp)

        let other = await window(RegistrationSource(organization: organization), cached: a4Person, checked: {
            let set = RegistrationChecksPassed(defaults: nil)
            set.record(organization, writeAppSetUp: true)
            return set
        }())
        XCTAssertFalse(other.root.writeAppNotSetUp)
    }

    // MARK: - the approval link (A4 R1-5, R1-2)

    /// Item 6: under the organization's own registrations the sign-in screen offers no
    /// approval link, and says where its administrator grants consent instead.
    func testTheSignInScreenOffersNoApprovalLinkUnderTheOrganizationsRegistrations() async throws {
        let own = await window(RegistrationSource(organization: try organization()))
        XCTAssertNil(own.root.readApprovalURL)
        XCTAssertNil(own.root.signInApproval.link, "the sign-in screen is given no link")
        XCTAssertEqual(own.root.signInApproval.organization, try organization())
        let kainors = await window(.kainor)
        XCTAssertEqual(kainors.root.readApprovalURL, kainors.root.signInApproval.link)
        XCTAssertEqual(kainors.root.signInApproval.link,
                       AdminConsentLink.url(registration: .read, tenant: kainors.root.signedInTenantId, source: .kainor))
        XCTAssertNotNil(kainors.root.readApprovalURL)
        XCTAssertTrue(SignInView.organizationApprovalLine.contains("Entra admin center"))
        XCTAssertFalse(SignInView.organizationApprovalLine.contains("\u{2014}"))
    }

    /// R1-2: the tour's last page, as the tour builds it from the root, offers no approval
    /// under the organization's own registrations, and Kainor's link with Kainor's.
    func testTheToursLastPageOffersNoApprovalLinkUnderTheOrganizationsRegistrations() async throws {
        func approval(_ ending: TourView.Ending) -> URL? {
            if case .firstLaunch(_, _, let url) = ending { return url }
            XCTFail("not the first launch's ending")
            return nil
        }
        let suite = "TenantKeepOnCallTests.a5b.tour." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        let tour = FirstLaunchTour(defaults: defaults, windows: TourWindows())

        let own = await window(RegistrationSource(organization: try organization()))
        XCTAssertNil(approval(tour.ending(for: own.root)))
        let kainors = await window(.kainor)
        XCTAssertEqual(approval(tour.ending(for: kainors.root)), AdminConsentLink.url(registration: .read, source: .kainor))
    }

    // MARK: - nothing read while the checks run (R1-3)

    /// R1-3: while a sign-in's checks are running, the window's manager already acts as the
    /// person, but the background check and the wrist are handed no manager
    /// (`SessionAuth.forCheck`, as `restoring()` calls it, with the root's own record and
    /// configuration). Once the checks pass, the window's manager is handed out as before.
    func testNoManagerIsHandedOutWhileTheChecksRun() async throws {
        WiredGraph.set(world, [principal(wiredRead): owned(by: wiredTenant), principal(wiredWrite): owned(by: wiredTenant)])
        let wired = await window(RegistrationSource(organization: try organization()))
        let root = wired.root
        let manager = wired.signIn
        let checks = root.registrationChecks
        var during: (acting: AdminAccount?, handedOut: WiredSignIn?)?
        root.registrationChecks = { organization, pin, account, auth in
            let acting = await manager.currentAccount
            let chosen = await SessionAuth.forCheck(
                windows: [manager], earlier: nil,
                allowed: SessionAuth.sessionsAllowed(under: root.registrations, checked: root.registrationChecksPassed)
            ) { (nil, nil) }
            during = (acting, chosen.manager)
            return await checks(organization, pin, account, auth)
        }

        await root.signIn()

        XCTAssertEqual(during?.acting, a4Person, "the window's manager acts as the person while the checks run")
        XCTAssertNil(during?.handedOut, "nothing is handed to the background check or the wrist meanwhile")
        XCTAssertEqual(root.mode, .live(a4Person))
        let after = await SessionAuth.forCheck(
            windows: [manager], earlier: nil,
            allowed: SessionAuth.sessionsAllowed(under: root.registrations, checked: root.registrationChecksPassed)
        ) { (nil, nil) }
        XCTAssertTrue(after.manager === manager, "passed, the window's manager is handed out as before")
    }

    /// R1-3, the rule by value: Kainor's registrations always, the organization's own only
    /// once that configuration passed.
    func testSessionsAreAllowedUnderAnOrganizationsRegistrationsOnlyOnceThePassIsRecorded() throws {
        let organization = try organization()
        let source = RegistrationSource(organization: organization)
        let checked = RegistrationChecksPassed(defaults: nil)
        XCTAssertTrue(SessionAuth.sessionsAllowed(under: .kainor, checked: checked))
        XCTAssertFalse(SessionAuth.sessionsAllowed(under: source, checked: checked))
        checked.record(organization, writeAppSetUp: false)
        XCTAssertTrue(SessionAuth.sessionsAllowed(under: source, checked: checked))
        checked.clear()
        XCTAssertFalse(SessionAuth.sessionsAllowed(under: source, checked: checked))
    }
}
