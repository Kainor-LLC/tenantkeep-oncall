import XCTest
import CryptoKit
import AuthKit
import NotificationsKit
import LicensingKit
import SubscriptionKit
@testable import TenantKeepOnCall

// A lapsed plan pauses the phone's own notifications without changing the switches (decided
// by Connor 2026-12-04, loop 18's review note R2-1). The background check asks the plan at
// the start of every run (`AlertsRunner.currentPlan`): without a plan for anyone nothing is
// restored, read or posted, and the switches stay as the person set them; with one, the plan
// is asked again for the person the run checks as, as the root asks it (loop 26 review,
// R1-1), and the same switches run as before. The Settings words for each state are here
// too, as values.
//
// What these do not reach: StoreKit's answer itself (`AlertsRunner.livePlan` asks
// `SubscriptionStore`, which has no seam a test can stand in for), the licence's Keychain
// item, and a background launch on a real phone. The licence half is run here with a real
// `EntitlementManager` holding a licence signed by a throwaway key.

private let home = "11111111-1111-4111-8111-111111111111"
private let other = "22222222-2222-4222-8222-222222222222"

/// A signed-in person whose every silent request fails with `error`, counting each time it
/// is asked anything.
private final class CountingAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let error: Error
    let tenant: String
    init(_ error: Error, tenant: String = home) { self.error = error; self.tenant = tenant }
    var asked: Int { lock.withLock { count } }
    private func ask() { lock.withLock { count += 1 } }
    var currentAccount: AdminAccount? {
        get async { ask(); return AdminAccount(id: "p." + tenant, tenantId: tenant, username: "admin@contoso.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { ask(); throw error }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { ask(); throw error }
    func signIn() async throws -> AdminAccount { ask(); throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws { ask() }
}

/// A server that is never asked: reading a licence's state never fetches.
private struct NoFetch: EntitlementFetching {
    func fetch(tenantId: String) async throws -> EntitlementResponse { throw EntitlementFetchError.network }
}

/// An organization licence as the Keychain item would hold it, signed by a throwaway key and
/// read by a real `EntitlementManager`, so the tenant binding is LicensingKit's own. The
/// token is built at runtime: the release scanner flags token-shaped strings.
@MainActor
private func licence(_ tier: String, activatedFor tenant: String) -> EntitlementManager {
    let key = P256.Signing.PrivateKey()
    let kid = "test-key"
    func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    let iat = Int(Date().timeIntervalSince1970)
    let claims: [String: Any] = ["iss": "https://kainor.com/lapslock", "aud": "com.kainor.tenantkeep.oncall", "sub": tenant,
                                 "tier": tier, "iat": iat, "nbf": iat - 60, "exp": iat + 30 * 86_400, "jti": UUID().uuidString]
    let header: [String: Any] = ["alg": "ES256", "typ": "JWT", "kid": kid]
    let h = b64url(try! JSONSerialization.data(withJSONObject: header))
    let p = b64url(try! JSONSerialization.data(withJSONObject: claims))
    let sig = try! key.signature(for: Data((h + "." + p).utf8))
    let token = h + "." + p + "." + b64url(sig.rawRepresentation)
    return EntitlementManager(store: InMemoryEntitlementStore(EntitlementRecord(boundTenantId: tenant, token: token)),
                              client: NoFetch(),
                              verifier: EntitlementVerifier(keyring: EntitlementKeyring(keys: [kid: key.publicKey])))
}

extension AlertsRunner.Plan {
    /// No subscription and no licence.
    static var lapsed: Self { Self(subscription: .none, licenceTier: { _ in .free }, licenceBoundTo: nil) }
    /// An Apple subscription to Pro, whoever is signed in.
    static var apple: Self { Self(subscription: SubscriptionEntitlement(activeProducts: [.proMonthly]), licenceTier: { _ in .free },
                                  licenceBoundTo: nil) }
}

@MainActor
final class AlertsRunnerPlanTests: XCTestCase {
    private var saved: (any NotificationPreferencesStoring, any LastSeenStoring, any AlertCheckLogging, SessionEndRecord, Bool,
                        @MainActor () async -> AlertsRunner.Plan)!
    private var prefs: InMemoryNotificationPreferencesStore!

    override func setUp() async throws {
        saved = (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds, DigestAlerts.isOn,
                 AlertsRunner.currentPlan)
        let name = "AlertsRunnerPlanTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let store = UserDefaultsLastSeenStore(defaults: defaults)
        prefs = InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: home, label: "contoso.com", enabled: true, kinds: [.serviceIncident, .breakGlassSignIn],
                                   breakGlassUPNs: ["bg@contoso.com"]),
        ]))
        AlertsRunner.preferencesStore = prefs
        AlertsRunner.lastSeen = store
        AlertsRunner.checkLog = store
        AlertsRunner.sessionEnds = SessionEndRecord(defaults: defaults)
        // The digest is not checked here: it reads public feeds over the network.
        DigestAlerts.isOn = false
    }

    override func tearDown() async throws {
        (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds, DigestAlerts.isOn,
         AlertsRunner.currentPlan) = saved
    }

    /// Lapsed: the run asks nobody, restores nobody, posts nothing and changes no switch,
    /// however often it runs. Renewed: the same switches run, and Microsoft's end of the
    /// session is heard and said, as before the plan was asked.
    func testTheCheckDoesNotRunWhileLapsedAndRunsAfterRenewal() async throws {
        let stored = try prefs.load()
        let auth = CountingAuth(AuthError.sessionEnded(.home))
        var restores = 0

        AlertsRunner.currentPlan = { .lapsed }
        for _ in 0 ..< 3 {
            let checked = await AlertsRunner.run(auth: auth)
            let restored = await AlertsRunner.run(restore: { restores += 1; return .nobody(.needsSignIn) })
            XCTAssertEqual(checked, 0)
            XCTAssertEqual(restored, 0)
        }
        XCTAssertEqual(auth.asked, 0, "nothing asked of the sign-in")
        XCTAssertEqual(restores, 0, "nobody restored")
        XCTAssertEqual(try prefs.load(), stored, "no switch changed, nothing paused")
        XCTAssertNil(AlertsRunner.checkLog.lastFinished(tenantId: home), "nothing read")

        AlertsRunner.currentPlan = { .apple }
        let renewed = await AlertsRunner.run(auth: auth)
        XCTAssertEqual(renewed, 1, "the end is said once")
        XCTAssertGreaterThan(auth.asked, 0, "the organization was probed")
        XCTAssertEqual(try prefs.load().tenant(home)?.paused, true)
        XCTAssertEqual(try prefs.load().tenant(home)?.enabled, true)
    }

    /// The plan is asked at every run, not once: a lapse after a run that went ahead stops
    /// the next one.
    func testThePlanIsAskedAtEveryRun() async {
        var asked = 0
        var allows = true
        AlertsRunner.currentPlan = { asked += 1; return allows ? .apple : .lapsed }
        let auth = CountingAuth(AuthError.underlying("MSAL error -50000"))
        _ = await AlertsRunner.run(auth: auth)
        let afterFirst = auth.asked
        XCTAssertGreaterThan(afterFirst, 0)
        allows = false
        let second = await AlertsRunner.run(auth: auth)
        XCTAssertEqual(second, 0)
        XCTAssertEqual(auth.asked, afterFirst, "the second run read nothing")
        XCTAssertEqual(asked, 2)
    }

    // MARK: - the plan, as the root works it out (review R1-1)

    /// A Pro or Enterprise licence counts only for the organization it was activated for,
    /// and not with nobody signed in; an MSP licence and Apple's count whoever is signed in;
    /// nothing at all counts for nobody.
    func testThePlanChecksTheLicenceAgainstWhoIsSignedIn() {
        for tier in ["pro", "enterprise"] {
            let plan = AlertsRunner.plan(subscription: .none, licence: licence(tier, activatedFor: home))
            XCTAssertTrue(plan.allows(signedInTenantId: home), tier + ": activated for this organization")
            XCTAssertTrue(plan.allows(signedInTenantId: home.uppercased()), tier + ": the same organization in capitals")
            XCTAssertFalse(plan.allows(signedInTenantId: other), tier + ": activated for another organization")
            XCTAssertFalse(plan.allows(signedInTenantId: nil), tier + ": nobody signed in")
            XCTAssertTrue(plan.couldAllow, tier + ": a plan for someone")
        }

        let msp = AlertsRunner.plan(subscription: .none, licence: licence("msp", activatedFor: home))
        XCTAssertTrue(msp.allows(signedInTenantId: other))
        XCTAssertTrue(msp.allows(signedInTenantId: nil))

        let apple = AlertsRunner.plan(subscription: SubscriptionEntitlement(activeProducts: [.proYearly]),
                                      licence: licence("enterprise", activatedFor: home))
        XCTAssertTrue(apple.allows(signedInTenantId: other), "Apple's plan whatever the licence is bound to")
        XCTAssertTrue(apple.allows(signedInTenantId: nil))

        let none = AlertsRunner.plan(subscription: .none, licence: EntitlementManager(store: InMemoryEntitlementStore(), client: NoFetch()))
        XCTAssertFalse(none.couldAllow)
        XCTAssertFalse(none.allows(signedInTenantId: home))
    }

    /// The reviewer's case: a licence activated for one organization, the person signed in
    /// as an administrator of another, no subscription. The root reads that as no plan, so
    /// the run reads nothing, pauses nothing and posts nothing, whatever the switches say.
    /// Signed in as the licensed organization, the same switches run.
    func testTheRunAsksThePlanForThePersonItChecksAs() async throws {
        let stored = try prefs.load()
        AlertsRunner.currentPlan = { AlertsRunner.plan(subscription: .none, licence: licence("enterprise", activatedFor: other)) }
        let elsewhere = CountingAuth(AuthError.sessionEnded(.home), tenant: home)
        let posted = await AlertsRunner.run(auth: elsewhere)
        XCTAssertEqual(posted, 0)
        XCTAssertEqual(elsewhere.asked, 1, "only who is signed in was asked: no organization was probed")
        XCTAssertEqual(try prefs.load(), stored, "nothing paused, no switch changed")
        XCTAssertNil(AlertsRunner.checkLog.lastFinished(tenantId: home), "nothing read")

        AlertsRunner.currentPlan = { AlertsRunner.plan(subscription: .none, licence: licence("enterprise", activatedFor: home)) }
        let licensed = CountingAuth(AuthError.sessionEnded(.home), tenant: home)
        let ran = await AlertsRunner.run(auth: licensed)
        XCTAssertEqual(ran, 1, "the end is said once")
        XCTAssertGreaterThan(licensed.asked, 1, "the organization was probed")
        XCTAssertEqual(try prefs.load().tenant(home)?.paused, true)
    }

    /// The same through a restored session, as a background launch does it: the plan is
    /// asked for the tenant of the account the restore found.
    func testARestoredSessionIsCheckedAgainstTheLicence() async throws {
        let stored = try prefs.load()
        AlertsRunner.currentPlan = { AlertsRunner.plan(subscription: .none, licence: licence("pro", activatedFor: other)) }
        let elsewhere = CountingAuth(AuthError.sessionEnded(.home), tenant: home)
        var restores = 0
        let posted = await AlertsRunner.run(restore: { restores += 1; return .restored(elsewhere) })
        XCTAssertEqual(posted, 0)
        XCTAssertEqual(restores, 1)
        XCTAssertEqual(elsewhere.asked, 1, "no organization was probed")
        XCTAssertEqual(try prefs.load(), stored)
    }

    /// Nobody signed in is not a lapse: with a licence for some organization, a session
    /// Microsoft ended is still said, so the licensed person learns to sign in again. With no
    /// plan for anyone it is not.
    func testNobodySignedInStillHearsTheSessionEndedWithALicence() async throws {
        AlertsRunner.currentPlan = { AlertsRunner.plan(subscription: .none, licence: licence("enterprise", activatedFor: home)) }
        let said = await AlertsRunner.run(restore: { .nobody(.needsSignIn) })
        XCTAssertEqual(said, 1)
        XCTAssertEqual(try prefs.load().tenant(home)?.paused, true)
    }

    /// With no organization switched on only the digest is left. A licence bound to one
    /// organization depends on who is signed in, so only then is a session restored to find
    /// out; Apple's plan restores nobody, and no plan restores nobody.
    func testTheDigestAloneRestoresOnlyWhenTheLicenceDependsOnWhoIsSignedIn() async {
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: []))
        var restores = 0
        let restore: () async -> AlertsRunner.Restored = { restores += 1; return .nobody(nil) }

        AlertsRunner.currentPlan = { .apple }
        _ = await AlertsRunner.run(restore: restore)
        XCTAssertEqual(restores, 0, "Apple's plan: nobody restored")

        AlertsRunner.currentPlan = { .lapsed }
        _ = await AlertsRunner.run(restore: restore)
        XCTAssertEqual(restores, 0, "no plan: nobody restored")

        AlertsRunner.currentPlan = { AlertsRunner.plan(subscription: .none, licence: licence("pro", activatedFor: home)) }
        _ = await AlertsRunner.run(restore: restore)
        XCTAssertEqual(restores, 1, "a bound licence: who is signed in is found out")
    }

    // MARK: - the words

    /// The Notifications section without Pro: the Pro line always, and the paused line only
    /// while some organization's Notify me is on, as the person left it.
    func testTheNotificationsWordsWhileLapsed() {
        XCTAssertEqual(NotificationsSettingsSection.partOfPro, "Notifications are part of Pro: service health, Message Center deadlines, break-glass sign-ins, expiring credentials, Secure Score, Conditional Access changes and security incidents, per organization.")
        XCTAssertEqual(NotificationsSettingsSection.pausedWithThePlan, "They are paused until Pro is active again. Your choices are kept, and notifications come back as you left them, with nothing to turn back on.")

        let tenants = [NotificationTenant(id: home, label: "contoso.com"), NotificationTenant(id: "t-customer", label: "Fabrikam")]
        let on = NotificationsSettingsModel(tenants: tenants, store: prefs, askToNotify: { true })
        on.loadIfNeeded()
        XCTAssertTrue(on.anyNotifyMeOn)
        let off = NotificationsSettingsModel(
            tenants: tenants,
            store: InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
                TenantAlertPreferences(tenantId: home, label: "contoso.com", enabled: false, kinds: [.serviceIncident]),
            ])),
            askToNotify: { true })
        off.loadIfNeeded()
        XCTAssertFalse(off.anyNotifyMeOn, "nothing on: nothing is paused, and only the Pro line shows")
    }

    /// The digest's footer: paused while its switch is on without Pro, as before otherwise.
    func testTheDigestFooterInEachState() {
        XCTAssertEqual(DigestAlertsSection.footer(isPro: false, isDemo: false, isOn: true),
                       "Part of Pro, with the other notifications, so it is paused until Pro is active again. It comes back as you left it, with nothing to turn back on.")
        XCTAssertEqual(DigestAlertsSection.footer(isPro: false, isDemo: false, isOn: false), "Part of Pro, with the other notifications.")
        XCTAssertEqual(DigestAlertsSection.footer(isPro: true, isDemo: false, isOn: true),
                       "Checked in the background with the other notifications, when iOS allows. The same public feeds as the digest; nothing about your organization goes with the request. The first check only notes what is there, so it never announces the backlog.")
        XCTAssertEqual(DigestAlertsSection.footer(isPro: false, isDemo: true, isOn: true), "Not in demo mode.")
    }
}
