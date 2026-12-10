import XCTest
import CryptoKit
import LicensingKit
import NotificationsKit
import RelayKit
import AuthKit
import ActionGateKit
import SavedSearchKit
@testable import TenantKeepOnCall

// An Intune selective wipe answers complete only when every Keychain store it clears is gone
// (third review, S5). Before it, turning Instant alerts off, resetting the reveal meter and
// removing the licence record reported nothing, so the erase could answer complete with any
// of the three still in the Keychain, and Intune then left the app's files for the app to
// delete. These run the coordinator, the meter and the licence manager on stores of the
// test's own, never the simulator's Keychain, and the erase's steps on stand-ins for the
// stores a test must not empty (the sign-ins, the files and the settings).

/// The alert key's store, whose delete fails as a Keychain delete can.
private final class UndeletableRelayStore: RelayStateStoring, @unchecked Sendable {
    struct Refused: Error {}
    private let state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                                   deviceToken: nil, environment: "sandbox")
    func load() throws -> RelayState? { state }
    func save(_ state: RelayState) throws {}
    func delete() throws { throw Refused() }
}

private struct RefusingLedgerStore: RevealLedgerStore {
    struct Refused: Error {}
    func load() throws -> RevealLedger? { nil }
    func save(_ ledger: RevealLedger) throws {}
    func reset() throws { throw Refused() }
}

private final class RefusingEntitlementStore: EntitlementStoring, @unchecked Sendable {
    struct Refused: Error {}
    func load() throws -> EntitlementRecord? { nil }
    func save(_ record: EntitlementRecord) throws {}
    func clear() throws { throw Refused() }
}

/// Never asked: an erase does not reach Kainor's licence service.
private struct NoLicenceService: EntitlementFetching {
    struct NotHere: Error {}
    func fetch(tenantId: String) async throws -> EntitlementResponse { throw NotHere() }
}

@MainActor
final class OrganizationEraseTests: XCTestCase {

    /// A coordinator on `store`, with no sign-in to tell the alert service with, so it sends
    /// nothing, and stand-ins for the push registration and the reminder.
    private func relay(_ store: any RelayStateStoring) -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.organizationErase." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: store), defaults: UserDefaults(suiteName: suite)!,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { _ in throw URLError(.notConnectedToInternet) }, push: { _ in }, reminder: { _ in }))
    }

    private func meter(_ store: any RevealLedgerStore) -> RevealMeter { RevealMeter(store: store) }

    private func licence(_ store: any EntitlementStoring) -> EntitlementManager {
        EntitlementManager(store: store, client: NoLicenceService())
    }

    /// Which steps ran, in order.
    private final class Steps {
        var ran: [String] = []
    }

    /// An erase whose three stores under test are `alerts`, `ledger` and `record`, and whose
    /// other steps answer true and are recorded as they run.
    private func erase(alerts: RelayCoordinator, ledger: RevealMeter, record: EntitlementManager, steps: Steps) -> OrganizationErase {
        OrganizationErase(
            alertKey: { steps.ran.append("alertKey"); return await alerts.turnOff() },
            signIns: { steps.ran.append("signIns"); return true },
            revealMeter: { steps.ran.append("revealMeter"); return ledger.resetLedger() },
            entitlement: { steps.ran.append("entitlement"); return record.remove() },
            tenants: { steps.ran.append("tenants"); return true },
            preferences: { steps.ran.append("preferences"); return true },
            feedback: { steps.ran.append("feedback"); return true },
            heldInMemory: { steps.ran.append("heldInMemory") },
            filesAndSettings: { steps.ran.append("filesAndSettings"); return true })
    }

    /// The feedback item last, after the files and settings (W2 item 7).
    private let every = ["alertKey", "signIns", "revealMeter", "entitlement", "tenants", "preferences",
                         "heldInMemory", "filesAndSettings", "feedback"]

    // MARK: - each of the three says whether its item is gone

    func testTurningOffSaysWhetherTheAlertKeyIsGone() async {
        let kept = MemoryRelayStateStore(RelayState(keyReference: Data([1]), enclave: false,
                                                    deviceToken: nil, environment: "sandbox"))
        let deleted = await relay(kept).turnOff()
        XCTAssertTrue(deleted, "a key that was deleted is gone")
        let never = await relay(MemoryRelayStateStore()).turnOff()
        XCTAssertTrue(never, "a key that was never there counts as gone")
        let refused = await relay(UndeletableRelayStore()).turnOff()
        XCTAssertFalse(refused, "a key whose delete failed is not gone")
    }

    func testTurningOffFinishesWhenTheKeyCannotBeDeleted() async {
        let alerts = relay(UndeletableRelayStore())
        _ = await alerts.turnOff()
        XCTAssertEqual(alerts.status, .off, "the rest of turning off is done either way")
    }

    // MARK: - the erase folds them into complete

    func testAnEraseWithEveryStoreGoneIsComplete() async {
        let steps = Steps()
        let complete = await erase(alerts: relay(MemoryRelayStateStore()), ledger: meter(InMemoryRevealLedgerStore()),
                                   record: licence(InMemoryEntitlementStore()), steps: steps).run()
        XCTAssertTrue(complete)
        XCTAssertEqual(steps.ran, every)
    }

    func testAnAlertKeyLeftInTheKeychainIsNotComplete() async {
        let steps = Steps()
        let complete = await erase(alerts: relay(UndeletableRelayStore()), ledger: meter(InMemoryRevealLedgerStore()),
                                   record: licence(InMemoryEntitlementStore()), steps: steps).run()
        XCTAssertFalse(complete)
        XCTAssertEqual(steps.ran, every, "a failure never stops the rest")
    }

    func testARevealMeterLeftInTheKeychainIsNotComplete() async {
        let steps = Steps()
        let complete = await erase(alerts: relay(MemoryRelayStateStore()), ledger: meter(RefusingLedgerStore()),
                                   record: licence(InMemoryEntitlementStore()), steps: steps).run()
        XCTAssertFalse(complete)
        XCTAssertEqual(steps.ran, every, "a failure never stops the rest")
    }

    func testALicenceRecordLeftInTheKeychainIsNotComplete() async {
        let steps = Steps()
        let complete = await erase(alerts: relay(MemoryRelayStateStore()), ledger: meter(InMemoryRevealLedgerStore()),
                                   record: licence(RefusingEntitlementStore()), steps: steps).run()
        XCTAssertFalse(complete)
        XCTAssertEqual(steps.ran, every, "a failure never stops the rest")
    }

    /// The four the erase already counted still count, each on its own.
    func testEachOfTheOtherStepsFailingIsNotComplete() async {
        for failing in ["signIns", "tenants", "preferences", "feedback", "filesAndSettings"] {
            let steps = Steps()
            var erase = erase(alerts: relay(MemoryRelayStateStore()), ledger: meter(InMemoryRevealLedgerStore()),
                              record: licence(InMemoryEntitlementStore()), steps: steps)
            switch failing {
            case "signIns": erase.signIns = { steps.ran.append("signIns"); return false }
            case "tenants": erase.tenants = { steps.ran.append("tenants"); return false }
            case "preferences": erase.preferences = { steps.ran.append("preferences"); return false }
            case "feedback": erase.feedback = { steps.ran.append("feedback"); return false }
            default: erase.filesAndSettings = { steps.ran.append("filesAndSettings"); return false }
            }
            let complete = await erase.run()
            XCTAssertFalse(complete, failing)
            XCTAssertEqual(steps.ran, every, failing)
        }
    }
}

// An Intune selective wipe that arrives in a launch with no window erases the app's stores
// all the same (third review, S4). Before it, the handler was set only when a window built
// its sign-in manager and answered false with no window, so the Keychain stayed as it was
// and nothing recorded that a wipe had been asked for. These run the choice between a
// window's erase and the erase with none, and the erase with none over stores of the test's
// own: the coordinator on a memory key, the meter and the licence on stores that say whether
// they were cleared, the customer list, the preferences, a shift log in a folder of the
// test's, the saved searches in memory. The sign-ins and the files are stand-ins: emptying
// the sign-in cache's Keychain group and the app's folders is not a test's to do.

/// A store of each kind that says whether the erase cleared it, and can refuse as a Keychain
/// delete can.
private final class Cleared: RevealLedgerStore, EntitlementStoring, TenantStoring, NotificationPreferencesStoring,
                             @unchecked Sendable {
    struct Refused: Error {}
    var refuse = false
    private(set) var cleared = false
    private func clearing() throws {
        if refuse { throw Refused() }
        cleared = true
    }
    func load() throws -> RevealLedger? { nil }
    func save(_ ledger: RevealLedger) throws {}
    func reset() throws { try clearing() }
    func load() throws -> EntitlementRecord? { nil }
    func save(_ record: EntitlementRecord) throws {}
    func load() throws -> [TenantReference] { [] }
    func save(_ tenants: [TenantReference]) throws {}
    func load() throws -> NotificationPreferences { NotificationPreferences() }
    func save(_ preferences: NotificationPreferences) throws {}
    func clear() throws { try clearing() }
}

/// Stands in for a window: whether its erase ran.
private final class StandInWindow {
    var erased = 0
}

@MainActor
final class WipeWithNoWindowTests: XCTestCase {

    private struct Stores {
        let key = MemoryRelayStateStore(RelayState(keyReference: Data([1]), enclave: false,
                                                   deviceToken: nil, environment: "sandbox"))
        let ledger = Cleared()
        let record = Cleared()
        let tenants = Cleared()
        let preferences = Cleared()
        let searches = MemorySavedSearchStore([SavedSearch(name: "Stale", scope: .devices, query: "LAPS")])
        /// A feedback item of the test's own, never the app's.
        let feedback = KeychainFeedbackStore(service: KeychainFeedbackStore.service + ".tests.wipe", account: UUID().uuidString)
        let folder: URL
        var signInsGone = true
        var filesGone = true
        var signInsRan = false
        var filesRan = false
    }

    private final class Box { var stores: Stores; init(_ stores: Stores) { self.stores = stores } }

    private func stores() throws -> Box {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("WipeWithNoWindow." + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let box = Box(Stores(folder: folder))
        let feedback = box.stores.feedback
        addTeardownBlock { feedback.remove() }
        try feedback.save(FeedbackKeychainRecord(requests: [], attestKeyId: "kept-key", attestKeyAttested: true))
        return box
    }

    private func relay(_ store: any RelayStateStoring) -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.wipeWithNoWindow." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: store), defaults: UserDefaults(suiteName: suite)!,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { _ in throw URLError(.notConnectedToInternet) }, push: { _ in }, reminder: { _ in }))
    }

    /// The erase with no window over `box`'s stores, built as the app builds its own.
    private func withoutWindow(_ box: Box, log: FileShiftLog, library: SavedSearchLibrary,
                               tours: TourWindows? = nil,
                               settings: @escaping @MainActor () -> Void = {}) -> OrganizationErase {
        OrganizationErase.over(
            alerts: relay(box.stores.key),
            signIns: { box.stores.signInsRan = true; return box.stores.signInsGone },
            meter: RevealMeter(store: box.stores.ledger),
            licence: EntitlementManager(store: box.stores.record, client: NoLicenceService()),
            tenants: box.stores.tenants, preferences: box.stores.preferences,
            shiftLog: log, searches: library,
            filesAndSettings: { box.stores.filesRan = true; settings(); return box.stores.filesGone },
            tours: tours ?? TourWindows(),
            feedback: box.stores.feedback,
            inbox: FeedbackInbox(store: box.stores.feedback, route: { .emailOnly(.notInThisBuild) },
                                 makeSender: { FeedbackSender(base: $0, transport: F4Service(), attest: F4Attest(), store: box.stores.feedback) }),
            feedbackGate: FeedbackCallGate())
    }

    /// The erase tells every window's tour once the settings are gone (L4): a window already
    /// on the sign-in screen with nothing to say shows the tour at once, and one with a
    /// reason to give keeps it. Settings and tours of the test's own.
    func testTheEraseTellsEveryWindowsTourOnceTheSettingsAreGone() async throws {
        let box = try stores()
        let name = "WipeWithNoWindowTests.tour." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let tours = TourWindows()
        let quiet = AppRootModel(sessionEnds: SessionEndRecord(defaults: defaults), ledger: SharedSessionLedger())
        let withReason = AppRootModel(sessionEnds: SessionEndRecord(defaults: defaults), ledger: SharedSessionLedger())
        withReason.signInError = "Microsoft ended the sign-in."
        // The window with a reason first, so it would be the one to show the tour if its
        // reason were not heard.
        let reasonTour = FirstLaunchTour(defaults: defaults, windows: tours)
        reasonTour.attach(to: withReason)
        reasonTour.reasonShown()
        let quietTour = FirstLaunchTour(defaults: defaults, windows: tours)
        quietTour.attach(to: quiet)
        quietTour.skip()
        XCTAssertFalse(quietTour.isShowing)
        XCTAssertFalse(reasonTour.isShowing)
        var toldBeforeErase = false
        let erase = withoutWindow(box, log: FileShiftLog(directory: box.stores.folder),
                                  library: SavedSearchLibrary(store: box.stores.searches), tours: tours,
                                  settings: {
                                      toldBeforeErase = quietTour.isShowing
                                      AppProtection.eraseSettings(in: defaults, domain: name)
                                  })
        let complete = await erase.run()
        XCTAssertTrue(complete)
        XCTAssertFalse(toldBeforeErase)
        XCTAssertTrue(quietTour.isShowing, "the window on the sign-in screen with nothing to say shows it at once")
        XCTAssertFalse(reasonTour.isShowing, "a sign-in screen with a reason is never covered")
    }

    private func entry() -> ShiftLogEntry {
        ShiftLogEntry(at: Date(), tenantId: "tenant", actionId: "action", actionTitle: "Action", targetLabel: "Device",
                      targetId: "device", outcome: "done", requestId: nil)
    }

    /// No window: every store is cleared, and the answer is complete.
    func testAWipeWithNoWindowClearsEveryStore() async throws {
        let box = try stores()
        let log = FileShiftLog(directory: box.stores.folder)
        await log.append(entry())
        let library = SavedSearchLibrary(store: box.stores.searches)
        library.loadIfNeeded()
        XCTAssertFalse(library.all.isEmpty)
        var windowErases = 0
        let complete = await OrganizationWipe.run(
            for: "person", window: { _ in StandInWindow?.none }, erase: { _ in windowErases += 1; return true },
            withoutWindow: { self.withoutWindow(box, log: log, library: library) })
        XCTAssertTrue(complete)
        XCTAssertEqual(windowErases, 0, "no window's erase runs")
        XCTAssertNil(try box.stores.key.load(), "the alert key")
        XCTAssertTrue(box.stores.signInsRan, "every sign-in and the sign-in cache's group")
        XCTAssertTrue(box.stores.ledger.cleared, "the reveal meter")
        XCTAssertTrue(box.stores.record.cleared, "the licence record")
        XCTAssertTrue(box.stores.tenants.cleared, "the customer organizations")
        XCTAssertTrue(box.stores.preferences.cleared, "the notification choices and break-glass accounts")
        var query = box.stores.feedback.baseQuery
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &item), errSecItemNotFound, "the feedback item")
        let lines = await log.entries(tenantId: "tenant")
        XCTAssertTrue(lines.isEmpty, "the shift log")
        XCTAssertFalse(FileManager.default.fileExists(atPath: box.stores.folder.appendingPathComponent(FileShiftLog.fileName).path))
        XCTAssertTrue(library.all.isEmpty, "the saved searches in memory")
        XCTAssertTrue(try box.stores.searches.load().isEmpty, "the saved searches")
        XCTAssertTrue(box.stores.filesRan, "the files and settings")
    }

    /// No window, and a store left behind: not complete, as S5's rule says, with the rest
    /// cleared all the same.
    func testAWipeWithNoWindowThatLeavesAStoreIsNotComplete() async throws {
        for leaving in ["ledger", "record", "tenants", "preferences", "signIns", "files"] {
            let box = try stores()
            switch leaving {
            case "ledger": box.stores.ledger.refuse = true
            case "record": box.stores.record.refuse = true
            case "tenants": box.stores.tenants.refuse = true
            case "preferences": box.stores.preferences.refuse = true
            case "signIns": box.stores.signInsGone = false
            default: box.stores.filesGone = false
            }
            let log = FileShiftLog(directory: box.stores.folder)
            let library = SavedSearchLibrary(store: box.stores.searches)
            let complete = await OrganizationWipe.run(
                for: "person", window: { _ in StandInWindow?.none }, erase: { _ in true },
                withoutWindow: { self.withoutWindow(box, log: log, library: library) })
            XCTAssertFalse(complete, leaving)
            XCTAssertNil(try box.stores.key.load(), leaving)
            XCTAssertTrue(box.stores.filesRan, leaving)
        }
    }

    /// The sign-ins with no window: the manager the background check restored when there
    /// is one, else a new one, let go of first, and the answer that manager's.
    func testTheSignInsWithNoWindowUseTheRestoredManagerAndLetItGo() async {
        for answer in [true, false] {
            let restored = StandInWindow()
            var made = 0
            var letGo = 0
            var forgot: [StandInWindow] = []
            let complete = await SessionAuth.forgetEveryone(
                restored: restored, letGo: { letGo += 1 }, make: { made += 1; return StandInWindow() },
                forget: { forgot.append($0); return answer })
            XCTAssertEqual(complete, answer, "the manager's own answer")
            XCTAssertTrue(forgot.count == 1 && forgot[0] === restored, "the restored manager forgets")
            XCTAssertEqual(made, 0, "no new manager while one is restored")
            XCTAssertEqual(letGo, 1, "the restored manager is let go")
        }
    }

    func testTheSignInsWithNoWindowAndNoneRestoredUseANewManager() async {
        for answer in [true, false] {
            let new = StandInWindow()
            var forgot: [StandInWindow] = []
            let complete = await SessionAuth.forgetEveryone(
                restored: StandInWindow?.none, letGo: {}, make: { new },
                forget: { forgot.append($0); return answer })
            XCTAssertEqual(complete, answer, "the new manager's own answer")
            XCTAssertTrue(forgot.count == 1 && forgot[0] === new, "a new manager forgets")
        }
    }

    func testTheSignInsWithNoWindowAndNoManagerAreNotGone() async {
        var forgot = 0
        let complete = await SessionAuth.forgetEveryone(
            restored: StandInWindow?.none, letGo: {}, make: { StandInWindow?.none },
            forget: { _ in forgot += 1; return true })
        XCTAssertFalse(complete, "no sign-in system to empty the cache")
        XCTAssertEqual(forgot, 0)
    }

    /// A window that still exists: its erase, as before, and nothing without one. The
    /// answer is the window's.
    func testAWipeWithAWindowErasesThroughIt() async {
        for answer in [true, false] {
            let window = StandInWindow()
            var withoutOne = 0
            var asked: String?
            let complete = await OrganizationWipe.run(
                for: "person", window: { asked = $0; return window }, erase: { $0.erased += 1; return answer },
                withoutWindow: {
                    withoutOne += 1
                    return OrganizationErase(alertKey: { true }, signIns: { true }, revealMeter: { true },
                                             entitlement: { true }, tenants: { true }, preferences: { true },
                                             feedback: { true }, heldInMemory: {}, filesAndSettings: { true })
                })
            XCTAssertEqual(complete, answer)
            XCTAssertEqual(asked, "person", "the window signed in as the person Intune names")
            XCTAssertEqual(window.erased, 1)
            XCTAssertEqual(withoutOne, 0)
        }
    }

    /// The app's own window: its erase runs, as the handler gives it.
    func testAWipeWithTheAppsWindowRunsItsErase() async {
        let name = "TenantKeepOnCallTests.wipeWithNoWindow." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: defaults), ledger: SharedSessionLedger())
        var erased = 0
        root.eraseStandIn = { erased += 1; return true }
        var withoutOne = 0
        let complete = await OrganizationWipe.run(
            for: "person", window: { _ in root }, erase: { await $0.eraseForOrganization() },
            withoutWindow: {
                withoutOne += 1
                return OrganizationErase(alertKey: { true }, signIns: { true }, revealMeter: { true },
                                         entitlement: { true }, tenants: { true }, preferences: { true },
                                         feedback: { true }, heldInMemory: {}, filesAndSettings: { true })
            })
        XCTAssertTrue(complete)
        XCTAssertEqual(erased, 1)
        XCTAssertEqual(withoutOne, 0)
    }
}
