import XCTest
import AuthKit
import DiagnosticsKit
import NotificationsKit
import SubscriptionKit
import LicensingKit
import WatchBridgeKit
import RelayKit
@testable import TenantKeepOnCall

// Loop task 46. A background launch before the phone has been unlocked since it restarted can
// read nothing protected. The background check and a request from the watch ask
// `FirstUnlock.hasHappened` first: before the first unlock they stop, read and write nothing,
// leave one diagnostics event, the check asks for its next run and the wrist is told why;
// after it they run as before. These run both paths with the readings set for each state,
// the state with nothing stored included (review R1-1), the answer from every reading, and
// the Keychain query with a Keychain that answers as told.
//
// What these do not reach: iOS itself refusing a read before the first unlock, and whether
// Microsoft's SDK honours the cap on a phone under a policy. Both are device checks.

private let home = "11111111-1111-4111-8111-111111111111"

/// A signed-in person whose every silent request fails with `error`, counting each time it
/// is asked anything.
private final class CountingAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let error: Error
    init(_ error: Error) { self.error = error }
    var asked: Int { lock.withLock { count } }
    private func ask() { lock.withLock { count += 1 } }
    var currentAccount: AdminAccount? {
        get async { ask(); return AdminAccount(id: "p." + home, tenantId: home, username: "admin@contoso.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { ask(); throw error }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { ask(); throw error }
    func signIn() async throws -> AdminAccount { ask(); throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws { ask() }
}

/// Readings as the phone gives them in each state, none of them a notification switch.
@MainActor private func readings(protectedData: Bool, keychain: OSStatus, settings: Bool) -> FirstUnlock.Readings {
    FirstUnlock.Readings(protectedDataAvailable: { protectedData }, keychain: { keychain }, settingsReadable: { settings })
}
/// Locked, never unlocked since the restart, with someone signed in: the Keychain refuses.
@MainActor private var notYet: FirstUnlock.Readings { readings(protectedData: false, keychain: errSecInteractionNotAllowed, settings: false) }
/// Locked, after the first unlock: protected data unavailable, an item reads.
@MainActor private var lockedSinceUnlock: FirstUnlock.Readings { readings(protectedData: false, keychain: errSecSuccess, settings: true) }
/// Locked, with no after-first-unlock item anywhere and no setting read back (review R1-1).
@MainActor private var nothingStored: FirstUnlock.Readings { readings(protectedData: false, keychain: errSecItemNotFound, settings: false) }

private func eventsSoFar() async -> Set<UUID> {
    Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
}

private func skipsRecorded(after before: Set<UUID>) async -> [DiagnosticEvent] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.outcome == .notUnlockedSinceRestart }
}

@MainActor
final class FirstUnlockTests: XCTestCase {
    private var saved: (any NotificationPreferencesStoring, any LastSeenStoring, any AlertCheckLogging, SessionEndRecord, Bool,
                        @MainActor () async -> AlertsRunner.Plan, (Date) -> Void, FirstUnlock.Readings)!
    private var prefs: InMemoryNotificationPreferencesStore!
    private var submitted: [Date] = []

    override func setUp() async throws {
        // The counts below are read from the shared recorder, and a full ring folds a new
        // event into an identical newest one at once, so events other tests left there could
        // hide one of these (C10d, C10c-b's review R3-2). Each test starts with it empty.
        await DiagnosticsRecorder.shared.clear()
        saved = (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds, DigestAlerts.isOn,
                 AlertsRunner.currentPlan, AlertsRunner.submitNext, FirstUnlock.readings)
        let name = "FirstUnlockTests." + UUID().uuidString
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
        AlertsRunner.currentPlan = {
            AlertsRunner.Plan(subscription: SubscriptionEntitlement(activeProducts: [.proMonthly]), licenceTier: { _ in .free },
                              licenceBoundTo: nil)
        }
        submitted = []
        AlertsRunner.submitNext = { [unowned self] in self.submitted.append($0) }
    }

    override func tearDown() async throws {
        (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds, DigestAlerts.isOn,
         AlertsRunner.currentPlan, AlertsRunner.submitNext, FirstUnlock.readings) = saved
    }

    // MARK: - the background check

    /// Before the first unlock: the plan is not asked, nobody is restored or probed, nothing
    /// is paused, read or posted, one event says why, and the next run is asked for, however
    /// often iOS runs it. After it, the same switches run as before.
    func testTheCheckStopsBeforeTheFirstUnlockAndRunsAfter() async throws {
        let stored = try prefs.load()
        let auth = CountingAuth(AuthError.sessionEnded(.home))
        var plans = 0
        var restores = 0
        let plan = AlertsRunner.currentPlan
        AlertsRunner.currentPlan = { plans += 1; return await plan() }
        let before = await eventsSoFar()

        FirstUnlock.readings = notYet
        for _ in 0 ..< 2 {
            let checked = await AlertsRunner.run(auth: auth)
            let restored = await AlertsRunner.run(restore: { restores += 1; return .nobody(.needsSignIn) })
            XCTAssertEqual(checked, 0)
            XCTAssertEqual(restored, 0)
        }
        XCTAssertEqual(plans, 0, "the plan was not asked")
        XCTAssertEqual(auth.asked, 0, "nothing asked of the sign-in")
        XCTAssertEqual(restores, 0, "nobody restored")
        XCTAssertEqual(try prefs.load(), stored, "no switch changed, nothing paused")
        XCTAssertNil(AlertsRunner.checkLog.lastFinished(tenantId: home), "nothing read")
        let skips = await skipsRecorded(after: before)
        XCTAssertEqual(skips.count, 4, "one event for each run")
        XCTAssertEqual(skips.map(\.operation), Array(repeating: .tokenSilent, count: 4))
        XCTAssertEqual(submitted.count, 4, "each run asks for the next")
        for date in submitted {
            XCTAssertEqual(date.timeIntervalSinceNow, AlertsRunner.interval, accuracy: 60, "no sooner than an ordinary run")
        }

        FirstUnlock.readings = lockedSinceUnlock
        let afterUnlock = await eventsSoFar()
        submitted = []
        let ran = await AlertsRunner.run(auth: auth)
        XCTAssertEqual(ran, 1, "the end is said once, as before")
        XCTAssertEqual(plans, 1)
        XCTAssertGreaterThan(auth.asked, 0, "the organization was probed")
        XCTAssertEqual(try prefs.load().tenant(home)?.paused, true)
        let skipsAfter = await skipsRecorded(after: afterUnlock)
        XCTAssertTrue(skipsAfter.isEmpty, "no skip recorded")
        // As after every run, the switches decide: the one organization is paused now, so
        // nothing is left to check and no run is asked for, where the skip asked regardless.
        XCTAssertEqual(submitted.count, 0, "the switches decide, as after every run")
    }

    // MARK: - a request from the watch

    /// Before the first unlock: the wrist is told why and nothing is read, through the screens'
    /// handlers or a session restored for the wrist. After it, the same request is answered.
    func testAWatchRequestStopsBeforeTheFirstUnlockAndRunsAfter() async {
        var glances = 0
        let handlers = WatchConnector.Handlers(
            glance: { glances += 1; return WatchGlance(updatedAt: Date(), tenant: "contoso.com", isDemo: false) },
            decide: { _, _, _ in XCTFail("nothing decided"); return WatchReply(outcome: .failed, message: "") },
            activate: { _, _, _ in XCTFail("nothing activated"); return WatchReply(outcome: .failed, message: "") })
        let configured = WatchConnector()
        configured.configure(handlers)
        // No screen has configured this one: answering would restore a session for the wrist.
        let unconfigured = WatchConnector()
        let before = await eventsSoFar()

        FirstUnlock.readings = notYet
        for connector in [configured, unconfigured] {
            for request in [WatchRequest.refresh, .decide(approvalId: "r1", approve: true, reason: "on call"),
                            .activate(eligibleId: "e1", reason: "on call", hours: 1)] {
                let reply = await connector.handle(request)
                XCTAssertEqual(reply.outcome, .failed)
                XCTAssertEqual(reply.message, "Your iPhone hasn't been unlocked since it restarted. Unlock it, then try again.")
                XCTAssertNil(reply.glance)
            }
        }
        XCTAssertEqual(glances, 0, "nothing read")
        let skips = await skipsRecorded(after: before)
        XCTAssertEqual(skips.count, 6, "one event for each request")

        FirstUnlock.readings = lockedSinceUnlock
        let afterUnlock = await eventsSoFar()
        let reply = await configured.handle(.refresh)
        XCTAssertEqual(reply.outcome, .done)
        XCTAssertEqual(reply.message, "Updated.")
        XCTAssertEqual(reply.glance?.tenant, "contoso.com")
        XCTAssertEqual(glances, 1)
        let skipsAfter = await skipsRecorded(after: afterUnlock)
        XCTAssertTrue(skipsAfter.isEmpty)
    }

    // MARK: - nothing stored (review R1-1)

    /// Locked, with no after-first-unlock Keychain item anywhere (nobody signed in, no switch
    /// saved) and no setting read back: the answer does not wait on an item the person may
    /// never have made. Both paths stop, as before the first unlock.
    func testBothPathsStopWhenNothingIsStoredAndNothingReadsBack() async {
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore()
        let auth = CountingAuth(AuthError.sessionEnded(.home))
        var plans = 0
        var restores = 0
        let plan = AlertsRunner.currentPlan
        AlertsRunner.currentPlan = { plans += 1; return await plan() }
        let configured = WatchConnector()
        var glances = 0
        configured.configure(WatchConnector.Handlers(
            glance: { glances += 1; return WatchGlance(updatedAt: Date(), tenant: "contoso.com", isDemo: false) },
            decide: { _, _, _ in XCTFail("nothing decided"); return WatchReply(outcome: .failed, message: "") },
            activate: { _, _, _ in XCTFail("nothing activated"); return WatchReply(outcome: .failed, message: "") }))
        let unconfigured = WatchConnector()
        let before = await eventsSoFar()

        FirstUnlock.readings = nothingStored
        let checked = await AlertsRunner.run(auth: auth)
        let restored = await AlertsRunner.run(restore: { restores += 1; return .nobody(.needsSignIn) })
        XCTAssertEqual(checked, 0)
        XCTAssertEqual(restored, 0)
        XCTAssertEqual(plans, 0, "the plan was not asked")
        XCTAssertEqual(auth.asked, 0)
        XCTAssertEqual(restores, 0)
        XCTAssertEqual(submitted.count, 2, "each run asks for the next, nothing cancelled")
        for connector in [configured, unconfigured] {
            let reply = await connector.handle(.refresh)
            XCTAssertEqual(reply.outcome, .failed)
            XCTAssertEqual(reply.message, FirstUnlock.watchMessage)
        }
        XCTAssertEqual(glances, 0, "nothing read")
        let skips = await skipsRecorded(after: before)
        XCTAssertEqual(skips.count, 4)

        // The same Keychain, with the settings read back: the phone has been unlocked.
        FirstUnlock.readings = readings(protectedData: false, keychain: errSecItemNotFound, settings: true)
        let reply = await configured.handle(.refresh)
        XCTAssertEqual(reply.outcome, .done)
        XCTAssertEqual(glances, 1)
    }

    // MARK: - the phone's own answer

    /// Every state the readings can be in, by value.
    func testTheAnswerFromEachReading() {
        // Unlocked now.
        XCTAssertTrue(FirstUnlock.answer(readings(protectedData: true, keychain: errSecInteractionNotAllowed, settings: false)))
        // Locked: the Keychain refuses only before the first unlock.
        XCTAssertFalse(FirstUnlock.answer(notYet))
        XCTAssertFalse(FirstUnlock.answer(readings(protectedData: false, keychain: errSecInteractionNotAllowed, settings: true)))
        XCTAssertTrue(FirstUnlock.answer(lockedSinceUnlock))
        XCTAssertTrue(FirstUnlock.answer(readings(protectedData: false, keychain: errSecSuccess, settings: false)))
        // Another failure is not the refusal: the path runs as before.
        XCTAssertTrue(FirstUnlock.answer(readings(protectedData: false, keychain: errSecAuthFailed, settings: false)))
        // No such item at all: the settings decide.
        XCTAssertTrue(FirstUnlock.answer(readings(protectedData: false, keychain: errSecItemNotFound, settings: true)))
        XCTAssertFalse(FirstUnlock.answer(nothingStored))
    }

    /// The groups asked are the app's own, with the team's prefix, and never the Intune App
    /// SDK's (review R2-1). Without a prefix none is asked.
    func testTheKeychainReadingAsksOnlyTheAppsOwnGroups() {
        let groups = FirstUnlock.ownGroups(teamPrefix: "TEAM.", bundleIdentifier: "com.kainor.tenantkeep.oncall")
        XCTAssertEqual(groups, ["TEAM.com.microsoft.adalcache", "TEAM." + RelayContract.accessGroupSuffix, "TEAM.com.kainor.tenantkeep.oncall"])
        XCTAssertFalse(groups.contains { $0.contains("intune") })
        XCTAssertEqual(FirstUnlock.ownGroups(teamPrefix: nil, bundleIdentifier: "com.kainor.tenantkeep.oncall"), [])
        XCTAssertEqual(FirstUnlock.ownGroups(teamPrefix: "", bundleIdentifier: "com.kainor.tenantkeep.oncall"), [])

        // Even handed the SDK's group, the reading does not ask it.
        var askedGroups: [String] = []
        let status = FirstUnlock.readAnyAfterFirstUnlockItem(groups: ["TEAM.com.microsoft.intune.mam", "TEAM.own"]) { query in
            askedGroups.append(query[kSecAttrAccessGroup as String] as? String ?? "none")
            return errSecItemNotFound
        }
        XCTAssertEqual(status, errSecItemNotFound)
        XCTAssertEqual(askedGroups, ["TEAM.own", "TEAM.own"])
        // No group at all: nothing asked, not found.
        XCTAssertEqual(FirstUnlock.readAnyAfterFirstUnlockItem(groups: []) { _ in XCTFail("asked"); return errSecSuccess }, errSecItemNotFound)
    }

    /// The Keychain reading asks for the contents of one generic password at each
    /// after-first-unlock class, group by group, naming the group, and stops at the first that
    /// answers with a read or the refusal.
    func testTheKeychainReadingAsksEachGroupAtBothAfterFirstUnlockClasses() {
        var asked: [String] = []
        let groups = ["TEAM.a", "TEAM.b"]
        func reading(_ answers: [OSStatus]) -> OSStatus {
            var left = answers
            asked = []
            return FirstUnlock.readAnyAfterFirstUnlockItem(groups: groups) { query in
                XCTAssertEqual(query[kSecClass as String] as? String, kSecClassGenericPassword as String)
                XCTAssertEqual(query[kSecReturnData as String] as? Bool, true, "the contents, which iOS refuses")
                XCTAssertEqual(query[kSecMatchLimit as String] as? String, kSecMatchLimitOne as String)
                let group = query[kSecAttrAccessGroup as String] as? String ?? "none"
                let accessible = query[kSecAttrAccessible as String] as? String ?? ""
                asked.append(group + " " + accessible)
                return left.removeFirst()
            }
        }
        let afu = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
        let afuSync = kSecAttrAccessibleAfterFirstUnlock as String
        XCTAssertEqual(reading([errSecInteractionNotAllowed]), errSecInteractionNotAllowed)
        XCTAssertEqual(asked, ["TEAM.a " + afu])
        XCTAssertEqual(reading([errSecSuccess]), errSecSuccess)
        XCTAssertEqual(reading([errSecItemNotFound, errSecItemNotFound, errSecInteractionNotAllowed]), errSecInteractionNotAllowed)
        XCTAssertEqual(asked, ["TEAM.a " + afu, "TEAM.a " + afuSync, "TEAM.b " + afu])
        XCTAssertEqual(reading([errSecItemNotFound, errSecItemNotFound, errSecItemNotFound, errSecItemNotFound]), errSecItemNotFound)
        XCTAssertEqual(asked.count, 4)
        XCTAssertEqual(reading([errSecAuthFailed, errSecItemNotFound, errSecItemNotFound, errSecItemNotFound]), errSecAuthFailed)
        XCTAssertEqual(reading([errSecAuthFailed, errSecSuccess]), errSecSuccess)
    }

    /// The real Keychain accepts the query: on an unlocked simulator each of the app's groups
    /// reads an item, finds none, or (on a build signed without them) is not the app's, never a
    /// malformed-query status. What it answers before a first unlock is a device check.
    func testTheRealKeychainAcceptsTheQuery() {
        let groups = FirstUnlock.ownGroups(teamPrefix: "TEAM.", bundleIdentifier: Bundle.main.bundleIdentifier)
        let status = FirstUnlock.readAnyAfterFirstUnlockItem(groups: groups, copy: FirstUnlock.copyMatching)
        XCTAssertTrue([errSecSuccess, errSecItemNotFound, errSecMissingEntitlement].contains(status), "status \(status)")
        XCTAssertNotEqual(status, errSecParam)
        XCTAssertNotEqual(status, errSecInteractionNotAllowed)
        XCTAssertTrue(FirstUnlock.answer(.live), "unlocked now")
    }
}
