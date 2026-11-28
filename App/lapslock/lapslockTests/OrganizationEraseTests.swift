import XCTest
import CryptoKit
import LicensingKit
import NotificationsKit
import RelayKit
@testable import lapslock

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
        let suite = "lapslockTests.organizationErase." + UUID().uuidString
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
            heldInMemory: { steps.ran.append("heldInMemory") },
            filesAndSettings: { steps.ran.append("filesAndSettings"); return true })
    }

    private let every = ["alertKey", "signIns", "revealMeter", "entitlement", "tenants", "preferences",
                         "heldInMemory", "filesAndSettings"]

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
        for failing in ["signIns", "tenants", "preferences", "filesAndSettings"] {
            let steps = Steps()
            var erase = erase(alerts: relay(MemoryRelayStateStore()), ledger: meter(InMemoryRevealLedgerStore()),
                              record: licence(InMemoryEntitlementStore()), steps: steps)
            switch failing {
            case "signIns": erase.signIns = { steps.ran.append("signIns"); return false }
            case "tenants": erase.tenants = { steps.ran.append("tenants"); return false }
            case "preferences": erase.preferences = { steps.ran.append("preferences"); return false }
            default: erase.filesAndSettings = { steps.ran.append("filesAndSettings"); return false }
            }
            let complete = await erase.run()
            XCTAssertFalse(complete, failing)
            XCTAssertEqual(steps.ran, every, failing)
        }
    }
}
