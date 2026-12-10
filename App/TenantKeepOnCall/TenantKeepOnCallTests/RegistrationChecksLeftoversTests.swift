import XCTest
import SwiftUI
import CryptoKit
import AuthKit
import CredentialKit
import InventoryKit
import NotificationsKit
import RelayKit
import ActionGateKit
import PrivilegedAccessKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// A5c: what A5b's review left of the checks on the organization's own app registrations.
//
// Each runs the real `AppRootModel` (two of them for the iPad's two windows), the real
// `DeviceDetailModel`, the real background check (`AlertsRunner.run` over
// `SessionAuth.forCheck`), or hosts the real SwiftUI view in a window and reads what it shows
// through accessibility, with a stand-in for the sign-in manager and for Kainor's alert
// service.
//
// What no test here reaches: `MSALAuthManager`, which reads the record of a pass before it
// restores or asks through the write app (its rules are run by value in AuthKitTests); a
// real second iPad window and the next launch's restore on a device; the device screen's and
// Settings' SwiftUI around the values tested here (the BitLocker section's line, Settings'
// Update Waiting link); the confirmation screen's drawing of its sentence.

/// The sign-in manager, stood in for: signs `a4Person` in on the ledger as the real one
/// does, unless `cancels`, when Microsoft's sign-in is closed. Hands back `earlierToken` as
/// the token asked for whoever turned Instant alerts on here. Every token request after it
/// finds nobody, as `A4StandInSignIn`'s does.
private actor LeftoverSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private var signedIn = SignedInPerson()
    private(set) var cached: AdminAccount?
    private let cancels: Bool
    private let earlierToken: String?

    init(ledger: SharedSessionLedger, cancels: Bool = false, earlierToken: String? = nil) {
        self.ledger = ledger
        self.cancels = cancels
        self.earlierToken = earlierToken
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
    var keepsAnyone: Bool { cached != nil }

    func restoreSession() async -> AdminAccount? {
        guard let cached else { return nil }
        signedIn.set(cached, in: ledger)
        return cached
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        if cancels { throw AuthError.userCancelled }
        cached = a4Person
        signedIn.set(a4Person, in: ledger)
        return (a4Person, earlierToken)
    }
    func refuseSignIn(account: AdminAccount) async throws { cached = nil; end() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool { cached = nil; end(); return true }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws { cached = nil; end() }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { nil }

    private func end() {
        ledger.endSession()
        signedIn.set(nil, in: ledger)
    }
}

/// Kainor's alert service, stood in for: keeps every request and answers 200.
private final class RecordingAlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var received: [URLRequest] = []

    func send(_ request: URLRequest) -> (Data, URLResponse) {
        lock.withLock { received.append(request) }
        return (Data("{}".utf8), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }

    /// Each request's method and the Microsoft token it carried, in order.
    var calls: [(method: String, token: String)] {
        lock.withLock { received }.map { request in
            (request.httpMethod ?? "", (request.value(forHTTPHeaderField: "Authorization") ?? "").replacingOccurrences(of: "Bearer ", with: ""))
        }
    }
}

/// Signed in as nobody, for the background check's choice of manager.
private final class NobodyAuth: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// BitLocker for an organization that has not granted the list: the list needs permission,
/// and the ask for it ends with Microsoft saying an administrator must approve.
private struct ApprovalNeededBitLocker: BitLockerKeyProviding {
    var listScopes: [String] { ["BitLockerKey.ReadBasic.All"] }
    var revealScopes: [String] { ["BitLockerKey.Read.All"] }
    func keys(forEntraDeviceId entraDeviceId: String) async throws -> [BitLockerKeyInfo] { throw AuthError.interactionRequired }
    func requestListPermission() async throws { throw AuthError.consentRequired }
    func reveal(keyId: String, info: BitLockerKeyInfo) async throws -> RevealedRecoveryKey { throw CredentialError.notAuthorized }
}

@MainActor
private final class Count {
    var value = 0
}

@MainActor
final class RegistrationChecksLeftoversTests: A4RootTestCase {

    private var windows: [UIWindow] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        try await super.tearDown()
    }

    private func relay(_ service: RecordingAlertService = RecordingAlertService(), registeredAs: String? = nil) -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.a5c.relay." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let defaults = UserDefaults(suiteName: suite)!
        var state: RelayState?
        if let registeredAs {
            // Instant alerts turned on, on this phone, by `registeredAs`.
            state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                               deviceToken: String(repeating: "ab", count: 32), environment: "sandbox",
                               pins: [a4Home: "pinned"])
            defaults.set(RelayCoordinator.digest(registeredAs), forKey: RelayCoordinator.personKey)
        }
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: defaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { service.send($0) }, push: { _ in }, reminder: { _ in }))
    }

    /// A window's root under `source`, at the sign-in screen, held to `checked`, over `signIn`
    /// on `ledger`. The checks pass, as every window made with a stand-in's do, unless a test
    /// gives its own.
    private func window(_ source: RegistrationSource, signIn: LeftoverSignIn, ledger: SharedSessionLedger,
                        checked: RegistrationChecksPassed, relay: RelayCoordinator? = nil) async -> AppRootModel {
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger, relay: relay ?? self.relay(),
                                signIn: signIn, signOuts: SignOutsUnderWay(), signIns: SignInsUnderWay())
        let used = RegistrationsInUse(defaults: nil)
        used.adopt(source)
        root.registrationsInUse = used
        root.registrationStore = store()
        if let organization = source.organization { XCTAssertTrue(root.registrationStore.save(organization)) }
        root.managedSignIn = { .absent }
        root.tokenRequests = TokenRequestsInFlight()
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        root.registrationChecksPassed = checked
        await root.restoreSession()
        return root
    }

    // MARK: - item 4: a sign-in cancelled in a second window (A5b R1-6, R2-1)

    /// iPad, two windows, the organization's own app registrations. The first is signed in
    /// and passed; a sign-in begun in the second and cancelled at Microsoft's page leaves the
    /// first window's pass as it was: its write app's tokens, the background check and the
    /// wrist, and the next launch's restore all still have it.
    func testASignInCancelledInASecondWindowLeavesTheFirstWindowsPass() async throws {
        let organization = try organization()
        let source = RegistrationSource(organization: organization)
        let ledger = SharedSessionLedger()
        let checked = RegistrationChecksPassed(defaults: nil)
        let first = await window(source, signIn: LeftoverSignIn(ledger: ledger), ledger: ledger, checked: checked)
        let second = await window(source, signIn: LeftoverSignIn(ledger: ledger, cancels: true), ledger: ledger, checked: checked)

        await first.signIn()
        XCTAssertEqual(first.mode, .live(a4Person))
        XCTAssertTrue(checked.passed(organization))
        XCTAssertEqual(second.mode, .signedOut)

        await second.signIn()

        XCTAssertEqual(second.mode, .signedOut)
        XCTAssertEqual(first.mode, .live(a4Person))
        XCTAssertTrue(checked.passed(organization), "the cancelled sign-in took nothing from the first window")
        XCTAssertTrue(checked.writeAppChecked(organization))
        XCTAssertTrue(checked.allowsTokens(through: .deviceActions, under: source), "the first window's write app")
        XCTAssertTrue(checked.allowsRestore(under: source), "the next launch's restore")
        XCTAssertTrue(SessionAuth.sessionsAllowed(under: source, checked: checked), "the background check and the wrist")
    }

    /// The record is cleared once Microsoft's sign-in completes under a configuration other
    /// than the one it names, before the checks run: nothing restores the session that
    /// sign-in began, or asks through its write app, until they pass.
    func testASignInUnderAnotherConfigurationClearsThePassBeforeItsChecks() async throws {
        let organization = try organization()
        let earlier = try OrganizationRegistration(tenant: a4Home, readClientId: "22222222-3333-4444-8555-666666666666",
                                                   writeClientId: nil, origin: .enteredInApp)
        let ledger = SharedSessionLedger()
        let checked = RegistrationChecksPassed(defaults: nil)
        checked.record(earlier, writeAppSetUp: false)
        let root = await window(RegistrationSource(organization: organization), signIn: LeftoverSignIn(ledger: ledger),
                                ledger: ledger, checked: checked)
        var atTheChecks: (earlier: Bool, this: Bool)?
        root.registrationChecks = { _, _, _, _ in
            atTheChecks = (checked.passed(earlier), checked.passed(organization))
            return .passed(writeAppNotSetUp: false)
        }

        await root.signIn()

        XCTAssertEqual(atTheChecks?.earlier, false, "the earlier configuration's pass was cleared before the checks")
        XCTAssertEqual(atTheChecks?.this, false)
        XCTAssertFalse(checked.passed(earlier))
        XCTAssertTrue(checked.passed(organization), "recorded once they passed")
    }

    /// Under the configuration that passed, the pass stands while a later sign-in's checks
    /// run, and a check that fails clears it.
    func testUnderTheSameConfigurationThePassStandsUntilACheckFails() async throws {
        let organization = try organization()
        let ledger = SharedSessionLedger()
        let checked = RegistrationChecksPassed(defaults: nil)
        checked.record(organization, writeAppSetUp: true)
        let root = await window(RegistrationSource(organization: organization), signIn: LeftoverSignIn(ledger: ledger),
                                ledger: ledger, checked: checked)
        var passedAtTheChecks: Bool?
        root.registrationChecks = { _, _, _, _ in
            passedAtTheChecks = checked.passed(organization)
            return .refused(.notOwned(.read))
        }

        await root.signIn()

        XCTAssertEqual(passedAtTheChecks, true)
        XCTAssertFalse(checked.passed(organization), "a failed check clears it")
        XCTAssertEqual(root.mode, .signedOut)
    }

    // MARK: - item 6: the Instant alerts hand-over after a refusal (A5b R1-8)

    /// A refused sign-in does not start a session, so the hand-over a session start makes is
    /// made here: Instant alerts that someone else turned on, on this phone, are turned off
    /// with that person's own token, which the sign-in asked for before it removed them.
    func testARefusalHandsInstantAlertsOverWithTheEarlierPersonsToken() async throws {
        let service = RecordingAlertService()
        let alerts = relay(service, registeredAs: "person-1")
        XCTAssertTrue(alerts.phone.isOn)
        let ledger = SharedSessionLedger()
        let root = await window(RegistrationSource(organization: try organization()),
                                signIn: LeftoverSignIn(ledger: ledger, earlierToken: "token-of-person-1"),
                                ledger: ledger, checked: RegistrationChecksPassed(defaults: nil), relay: alerts)
        root.registrationChecks = { _, _, _, _ in .refused(.notOwned(.read)) }

        await root.signIn()

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(root.signInError, RegistrationRefusal.notOwned(.read).line)
        XCTAssertEqual(service.calls.map(\.method), ["DELETE"])
        XCTAssertEqual(service.calls.map(\.token), ["token-of-person-1"])
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertNil(alerts.registrant)
    }

    /// No earlier token, as when the person signing in is the one who turned them on:
    /// nothing is sent and Instant alerts stay as they were.
    func testARefusalWithNoEarlierTokenLeavesInstantAlertsAlone() async throws {
        let service = RecordingAlertService()
        let alerts = relay(service, registeredAs: a4Person.id)
        let ledger = SharedSessionLedger()
        let root = await window(RegistrationSource(organization: try organization()), signIn: LeftoverSignIn(ledger: ledger),
                                ledger: ledger, checked: RegistrationChecksPassed(defaults: nil), relay: alerts)
        root.registrationChecks = { _, _, _, _ in .refused(.notOwned(.read)) }

        await root.signIn()

        XCTAssertTrue(service.calls.isEmpty)
        XCTAssertTrue(alerts.phone.isOn)
    }

    // MARK: - item 2: the approval links that used the source in use (A5b R2-4)

    /// Under the organization's own app registrations, the links for one registration
    /// (Settings' Update Waiting), for BitLocker (the device screen) and for a customer (the
    /// tenant switcher) are none; under Kainor's they are as before.
    func testNoApprovalLinkIsBuiltUnderTheOrganizationsOwnRegistrations() async throws {
        let ledger = SharedSessionLedger()
        let own = await window(RegistrationSource(organization: try organization()), signIn: LeftoverSignIn(ledger: ledger),
                               ledger: ledger, checked: RegistrationChecksPassed(defaults: nil))
        await own.signIn()
        XCTAssertEqual(own.mode, .live(a4Person))
        XCTAssertNil(own.consentURL(for: .read))
        XCTAssertNil(own.consentURL(for: .deviceActions))
        let bitLocker = await own.bitLockerApprovalURL()
        XCTAssertNil(bitLocker)
        XCTAssertNil(own.liveTenantSwitcher().consentURL(a4Customer))
        XCTAssertNil(own.readApprovalURL)

        let otherLedger = SharedSessionLedger()
        let kainors = await window(.kainor, signIn: LeftoverSignIn(ledger: otherLedger), ledger: otherLedger,
                                   checked: RegistrationChecksPassed(defaults: nil))
        await kainors.signIn()
        XCTAssertEqual(kainors.mode, .live(a4Person))
        XCTAssertNotNil(kainors.consentURL(for: .read))
        let kainorsBitLocker = await kainors.bitLockerApprovalURL()
        XCTAssertNotNil(kainorsBitLocker)
        XCTAssertNotNil(kainors.liveTenantSwitcher().consentURL(a4Customer))
    }

    /// The device screen under the organization's own app registrations: where an
    /// administrator must approve, no link is built, and the section says where the
    /// organization's administrator grants consent. Under Kainor's, the link as before.
    func testTheBitLockerSectionSaysWhereToApproveUnderTheOrganizationsRegistrations() async {
        let built = Count()
        let link = URL(string: "https://login.microsoftonline.com/tenant-1/v2.0/adminconsent")
        func screen(inEntra: Bool) -> DeviceDetailModel {
            DeviceDetailModel(device: DemoInventoryProvider.fleet[0],
                              provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                              bitLocker: ApprovalNeededBitLocker(), isDemo: false,
                              bitLockerApprovalLink: { built.value += 1; return link },
                              bitLockerApprovalInEntra: inEntra)
        }
        let own = screen(inEntra: true)
        await own.loadBitLockerKeys()
        await own.askForBitLockerListPermission()
        XCTAssertTrue(own.bitLockerApprovalInEntraShown)
        XCTAssertNil(own.bitLockerApprovalURL)
        XCTAssertEqual(built.value, 0, "no link built")

        let kainors = screen(inEntra: false)
        await kainors.loadBitLockerKeys()
        await kainors.askForBitLockerListPermission()
        XCTAssertFalse(kainors.bitLockerApprovalInEntraShown)
        XCTAssertEqual(kainors.bitLockerApprovalURL, link)
    }

    // MARK: - item 6: the sign-in screen

    /// The sign-in screen's organization and its link come from one reading of the source in
    /// use, so while a managed change waits they still agree: the organization's own and no
    /// link, or Kainor's and its link.
    func testTheSignInScreensOrganizationAndLinkAgreeWhileAManagedChangeWaits() async throws {
        let organization = try organization()
        let ledger = SharedSessionLedger()
        let own = await window(RegistrationSource(organization: organization), signIn: LeftoverSignIn(ledger: ledger),
                               ledger: ledger, checked: RegistrationChecksPassed(defaults: nil))
        own.managedSignIn = { .absent }
        own.registrationStore = store()
        XCTAssertNotEqual(own.wantedRegistrations, own.registrations, "a change waits")
        XCTAssertEqual(own.signInApproval.organization, organization)
        XCTAssertNil(own.signInApproval.link)
        XCTAssertNil(own.readApprovalURL)

        let kainors = await window(.kainor, signIn: LeftoverSignIn(ledger: ledger), ledger: ledger,
                                   checked: RegistrationChecksPassed(defaults: nil))
        let entered = store()
        XCTAssertTrue(entered.save(organization))
        kainors.registrationStore = entered
        XCTAssertNotEqual(kainors.wantedRegistrations, kainors.registrations, "a change waits")
        XCTAssertNil(kainors.signInApproval.organization)
        XCTAssertEqual(kainors.signInApproval.link, AdminConsentLink.url(registration: .read, tenant: nil, source: .kainor))
        XCTAssertEqual(kainors.readApprovalURL, kainors.signInApproval.link)
    }

    /// The source in use read twice with a different answer each time, as a change committed
    /// between two reads would give (A5d item 6, from A5c's review R2-1): the organization and
    /// the link still agree, because they come from one read. The earlier shape, the
    /// organization from one read and the link from `readApprovalURL`'s own reads, gave the
    /// organization's own with Kainor's link here.
    func testTheSignInScreensOrganizationAndLinkComeFromOneRead() async throws {
        let organization = try organization()
        let ledger = SharedSessionLedger()
        let root = await window(RegistrationSource(organization: organization), signIn: LeftoverSignIn(ledger: ledger),
                                ledger: ledger, checked: RegistrationChecksPassed(defaults: nil))
        let answers = [RegistrationSource(organization: organization), .kainor]
        var reads = 0
        root.registrationsReadStandIn = {
            defer { reads += 1 }
            return answers[reads % 2]
        }
        defer { root.registrationsReadStandIn = nil }

        let first = root.signInApproval
        XCTAssertEqual(reads, 1, "one read")
        XCTAssertEqual(first.organization, organization)
        XCTAssertNil(first.link, "the organization's own, and no link")

        let second = root.signInApproval
        XCTAssertEqual(reads, 2)
        XCTAssertNil(second.organization)
        XCTAssertEqual(second.link, AdminConsentLink.url(registration: .read, tenant: nil, source: .kainor),
                       "Kainor's, and its link")

        // The link the tour and the notice are given is the same one read.
        reads = 0
        XCTAssertNil(root.readApprovalURL)
        XCTAssertEqual(reads, 1)
    }

    /// Under the organization's own app registrations, with a consent problem to say, where
    /// its administrator grants consent is said once on the screen, not in the banner and the
    /// section below it both.
    func testTheSignInScreenSaysWhereToApproveOnce() async throws {
        try await withAccessibility {
            let own = try host(SignInView(consentState: .declined, organizationRegistration: try organization()) {})
            let ownRoot = try XCTUnwrap(own.rootViewController?.view)
            await settle { !self.elements(ownRoot, labelled: SignInView.organizationApprovalLine).isEmpty }
            // The walk meets each element once for each way in (its view and its
            // accessibility elements), so the count is compared with a header's, shown once.
            let header = elements(ownRoot, labelled: "First Time in Your Organization?").count
            XCTAssertGreaterThan(header, 0)
            XCTAssertEqual(elements(ownRoot, labelled: SignInView.organizationApprovalLine).count, header,
                           labels(ownRoot).joined(separator: " | "))
            XCTAssertTrue(elements(ownRoot, labelled: "Get the approval link").isEmpty)

            let kainors = try host(SignInView(consentState: .declined, consentURL: AdminConsentLink.url(registration: .read, source: .kainor)) {})
            let kainorsRoot = try XCTUnwrap(kainors.rootViewController?.view)
            await settle { !self.elements(kainorsRoot, labelled: "Get the approval link").isEmpty }
            XCTAssertTrue(elements(kainorsRoot, labelled: SignInView.organizationApprovalLine).isEmpty)
        }
    }

    // MARK: - item 3: the read approval sheet with no link (A5b R2-2)

    /// With no link, as under the organization's own app registrations, the sheet says where
    /// its administrator approves. With one, it offers the link and not that sentence.
    func testTheReadApprovalSheetWithNoLinkSaysWhereToApprove() async throws {
        try await withAccessibility {
            let none = try host(ReadApprovalSheet(notice: ReadApprovalNotice(areas: [.bitLockerKeys], consentURL: nil, dismiss: {})))
            let noneRoot = try XCTUnwrap(none.rootViewController?.view)
            await settle { !self.elements(noneRoot, labelled: SignInView.organizationApprovalLine).isEmpty }
            // Compared with the opening sentence's count, shown once (see the sign-in test).
            let opening = elements(noneRoot, labelled: "Your organization hasn't approved these for TenantKeep, so it can't show them:").count
            XCTAssertGreaterThan(opening, 0)
            XCTAssertEqual(elements(noneRoot, labelled: SignInView.organizationApprovalLine).count, opening)

            let link = AdminConsentLink.url(registration: .read, source: .kainor)
            let with = try host(ReadApprovalSheet(notice: ReadApprovalNotice(areas: [.bitLockerKeys], consentURL: link, dismiss: {})))
            let withRoot = try XCTUnwrap(with.rootViewController?.view)
            await settle { !self.elements(withRoot, labelled: "Share with an administrator").isEmpty }
            XCTAssertTrue(elements(withRoot, labelled: SignInView.organizationApprovalLine).isEmpty)
        }
    }

    // MARK: - item 7: the background check with no pass recorded (A5b R2-3)

    /// Under the organization's own app registrations with no pass recorded, the background
    /// check is handed no manager, and says a sign-in is needed, as it did before A5b: the
    /// organization is paused and its notice posted, once.
    func testWithNoPassTheBackgroundCheckPostsItsSignInNotice() async throws {
        let saved = (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds,
                     DigestAlerts.isOn, AlertsRunner.currentPlan)
        defer {
            (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds,
             DigestAlerts.isOn, AlertsRunner.currentPlan) = saved
        }
        let name = "TenantKeepOnCallTests.a5c.alerts." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let store = UserDefaultsLastSeenStore(defaults: defaults)
        let prefs = InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: a4Home, label: "contoso.com", enabled: true, kinds: [.serviceIncident]),
        ]))
        AlertsRunner.preferencesStore = prefs
        AlertsRunner.lastSeen = store
        AlertsRunner.checkLog = store
        AlertsRunner.sessionEnds = SessionEndRecord(defaults: defaults)
        DigestAlerts.isOn = false
        AlertsRunner.currentPlan = { .apple }

        let source = RegistrationSource(organization: try organization())
        let checked = RegistrationChecksPassed(defaults: nil)
        let allowed = SessionAuth.sessionsAllowed(under: source, checked: checked)
        XCTAssertFalse(allowed)
        let restored = Count()
        let (manager, problem) = await SessionAuth.forCheck(windows: [NobodyAuth()], earlier: nil, allowed: allowed) {
            await MainActor.run { restored.value += 1 }
            return (nil, nil)
        }
        XCTAssertNil(manager, "nothing handed out")
        XCTAssertEqual(restored.value, 0, "nothing restored")
        XCTAssertEqual(problem, .noAccount)

        let posted = await AlertsRunner.run(restore: { await SessionAuth.restored(manager, problem) })

        XCTAssertEqual(posted, 1, "the sign-in notice, once")
        XCTAssertEqual(try prefs.load().tenant(a4Home)?.paused, true)
    }

    // MARK: - item 5: the write app's refusal outside the switches (A5b R1-7)

    /// Role activation whose token the sign-in manager refused through the organization's
    /// unchecked write app says the write switches' plain line and that nothing was
    /// activated, through the form's failure as the service hands it over; any other
    /// sign-in error keeps Microsoft's words.
    func testAnActivationRefusedAtTheWriteAppSaysThePlainLine() {
        let refused = PrivilegedFailure(.signInDidNotFinish(RegistrationChecksPassed.writeAppNotChecked))
        XCTAssertEqual(refused.explanation, RegistrationCheckResult.writeAppNotSetUpLine + " Nothing was activated.")
        XCTAssertFalse(refused.explanation.contains("passed the checks"), "no internal wording")

        let other = PrivilegedFailure(.signInDidNotFinish(.underlying("AADSTS50053")))
        XCTAssertTrue(other.explanation.hasPrefix("Microsoft stopped the sign-in with an error"))
    }

    /// A Temporary Access Pass whose token was refused the same way says the plain line and
    /// that nothing was issued, and is logged as refused before sending with that line.
    func testAPassRefusedAtTheWriteAppSaysThePlainLine() {
        let (failure, line) = UserActionsModel.passRefusedAtSignIn(RegistrationChecksPassed.writeAppNotChecked)
        XCTAssertEqual(line, RegistrationCheckResult.writeAppNotSetUpLine + " Nothing was issued.")
        XCTAssertEqual(failure, .refused(reason: RegistrationCheckResult.writeAppNotSetUpLine))
        XCTAssertFalse(failure.mayHaveHappened)

        let other = UserActionsModel.passRefusedAtSignIn(.underlying("something else"))
        XCTAssertEqual(other.line, "Couldn't issue a pass: the sign-in failed before anything was sent. Nothing was issued.")
    }

    /// The Mac admin password and FileVault key reveals ask for their permission through
    /// the organization's write app. A refusal there says the write switches' line and what
    /// was not shown, not that Microsoft stopped the sign-in with an error (R1-1); any other
    /// sign-in error keeps Microsoft's words.
    func testAMacRevealRefusedAtTheWriteAppSaysThePlainLine() {
        let refused = RegistrationChecksPassed.writeAppNotChecked
        let line = RegistrationCheckResult.writeAppNotSetUpLine
        XCTAssertEqual(DeviceDetailModel.describe(refused, platform: .macOS), line + " The password wasn't shown.")
        XCTAssertEqual(DeviceDetailModel.describeFileVaultReveal(refused), line + " The recovery key wasn't shown.")
        for said in [DeviceDetailModel.describe(refused, platform: .macOS), DeviceDetailModel.describeFileVaultReveal(refused)] {
            XCTAssertFalse(said.contains("passed the checks"), "no internal wording: " + said)
            XCTAssertFalse(said.contains("Microsoft stopped"), said)
        }

        let other = AuthError.underlying("AADSTS50053")
        XCTAssertTrue(DeviceDetailModel.describe(other, platform: .macOS).hasPrefix("Microsoft stopped the sign-in for the password"))
        XCTAssertTrue(DeviceDetailModel.describeFileVaultReveal(other).hasPrefix("Microsoft stopped the sign-in for the recovery key"))
    }

    /// Role activation from the watch refused the same way says the plain line on the
    /// wrist, not "Activate it on your iPhone", where it would be refused too (R1-1).
    func testAWatchActivationRefusedAtTheWriteAppSaysThePlainLine() {
        let reply = WatchHandlers.activationFailed(PrivilegedAccessError.signInDidNotFinish(RegistrationChecksPassed.writeAppNotChecked),
                                                   name: "Reports Reader")
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, RegistrationCheckResult.writeAppNotSetUpLine + " Reports Reader was not activated.")
        XCTAssertFalse(reply.message.contains("on your iPhone"), reply.message)

        let other = WatchHandlers.activationFailed(PrivilegedAccessError.signInDidNotFinish(.underlying("x")), name: "Reports Reader")
        XCTAssertEqual(other.message, "The sign-in this needed didn't finish, so Reports Reader was not activated. Activate it on your iPhone.")
    }

    // MARK: - hosting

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

    /// `view` in a window as wide as this simulator's screen and tall enough that all of it
    /// is laid out.
    private func host(_ view: some View) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: scene.screen.bounds.width, height: 4000)
        window.rootViewController = UIHostingController(rootView: view.dynamicTypeSize(.large))
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return window
    }

    private func elements(_ object: NSObject, labelled label: String) -> [NSObject] {
        var all: [NSObject] = []
        if object.accessibilityLabel == label { all.append(object) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += elements(element, labelled: label) }
        if let view = object as? UIView { for subview in view.subviews { all += elements(subview, labelled: label) } }
        return all
    }

    private func labels(_ object: NSObject) -> [String] {
        var all: [String] = []
        if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
        if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
        return all
    }

    private func settle(_ done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(40), file: file, line: line,
                      meanwhile: { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }, done)
    }
}
