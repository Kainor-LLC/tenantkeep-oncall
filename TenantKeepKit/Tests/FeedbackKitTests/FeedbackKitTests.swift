import XCTest
import UserNotifications
@testable import FeedbackKit

// FeedbackKit (loop F6a): what changed when the feedback code left the iPhone app. The rest of
// its behaviour is run by the app's own tests (TenantKeepOnCallTests), unchanged, through the
// app, which exports FeedbackKit.
//
// - The Keychain item is the one the app names: FeedbackKit names none.
// - The inbox hears a session end through `FeedbackSessionEnds`, since FeedbackKit imports no
//   AuthKit and so cannot name `SharedSessionLedger`.
// - Turning Notify me of replies on still asks iOS first, and goes on to Apple only when
//   notifications are allowed (the statuses are now a statement with the iOS-only one apart).

@MainActor
final class FeedbackKitTests: XCTestCase {

    private let base = URL(string: "https://feedback.example.invalid")!

    // MARK: - the Keychain item

    func testTheStoreNamesTheItemTheAppPassesInAndNoOther() {
        let store = KeychainFeedbackStore(service: "com.example.feedback.tests")
        XCTAssertEqual(store.baseQuery[kSecAttrService as String] as? String, "com.example.feedback.tests")
        XCTAssertEqual(store.baseQuery[kSecAttrAccount as String] as? String, KeychainFeedbackStore.account)
        XCTAssertEqual(store.baseQuery[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(store.baseQuery[kSecUseDataProtectionKeychain as String] as? Bool, true)

        let other = KeychainFeedbackStore(service: "com.example.other", account: "elsewhere")
        XCTAssertEqual(other.baseQuery[kSecAttrService as String] as? String, "com.example.other")
        XCTAssertEqual(other.baseQuery[kSecAttrAccount as String] as? String, "elsewhere")
    }

    // MARK: - a session end, heard without AuthKit

    private func inbox(ledger: TestLedger?) -> FeedbackInbox {
        let store = InMemoryFeedbackStore(FeedbackKeychainRecord(
            requests: [.init(reference: "TK-1", token: "token-1", sent: Date(timeIntervalSince1970: 1_800_000_000))],
            attestKeyId: "kept-key", attestKeyAttested: true))
        let gate = FeedbackCallGate()
        let transport = ThreadsService()
        return FeedbackInbox(store: store, route: { [base] in .inApp(base) }, makeSender: { base in
            FeedbackSender(base: base, transport: transport, attest: Attest(), store: store, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate, ledger: ledger)
    }

    /// Waits for the main queue's observers, which a post on the main thread may run later.
    private func settle(rounds: Int = 200, until done: () -> Bool) async {
        for _ in 0..<rounds where !done() {
            try? await Task.sleep(for: .milliseconds(5))
        }
    }

    func testASessionEndFromItsLedgerDropsTheThreadsHeldInMemory() async {
        let ledger = TestLedger()
        let inbox = inbox(ledger: ledger)
        let asked = await inbox.refresh(.opened)
        XCTAssertTrue(asked)
        XCTAssertEqual(inbox.statusWords("TK-1"), "Planned")

        NotificationCenter.default.post(name: TestLedger.endedNotification, object: TestLedger())
        await settle(rounds: 20) { false }
        XCTAssertEqual(inbox.statusWords("TK-1"), "Planned", "another ledger's end is not this process's")

        NotificationCenter.default.post(name: TestLedger.endedNotification, object: ledger)
        await settle { inbox.statusWords("TK-1") == "Not Checked Yet" }
        XCTAssertEqual(inbox.statusWords("TK-1"), "Not Checked Yet")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-1"], "the list is the Keychain item's, and stays")
    }

    func testAnInboxWithNoLedgerHearsNoEnd() async {
        let inbox = inbox(ledger: nil)
        await inbox.refresh(.opened)
        NotificationCenter.default.post(name: TestLedger.endedNotification, object: nil)
        await settle(rounds: 20) { false }
        XCTAssertEqual(inbox.statusWords("TK-1"), "Planned")
    }

    // MARK: - Notify me of replies asks iOS first

    private final class Calls {
        var asked = 0
        var registered = 0
    }

    private func turnOn(_ status: UNAuthorizationStatus, mayAsk: Bool = false) async -> (FeedbackPush, Calls) {
        let calls = Calls()
        let store = InMemoryFeedbackStore(FeedbackKeychainRecord(
            requests: [.init(reference: "TK-1", token: "token-1", sent: Date(timeIntervalSince1970: 1_800_000_000))]))
        let push = FeedbackPush(store: store, route: { [base] in .inApp(base) }, makeSender: { base in
            FeedbackSender(base: base, transport: ThreadsService(), attest: Attest(), store: store, failures: FeedbackFailureLog())
        }, gate: FeedbackCallGate(), failures: FeedbackFailureLog(), environment: "sandbox",
        notificationStatus: { status }, askToNotify: { calls.asked += 1; return mayAsk },
        register: { calls.registered += 1 }, addressWait: .milliseconds(50))
        await push.set("TK-1", on: true)
        return (push, calls)
    }

    func testAllowedNotificationsGoOnToAskAppleForTheAddress() async {
        for status in [UNAuthorizationStatus.authorized, .provisional] {
            let (push, calls) = await turnOn(status)
            XCTAssertEqual(calls.asked, 0, "\(status.rawValue)")
            XCTAssertEqual(calls.registered, 1, "\(status.rawValue)")
            XCTAssertEqual(push.line("TK-1"), FeedbackPushFailure.noAddress.line, "no address came in the wait")
        }
    }

    func testNotificationsTurnedOffStopBeforeApple() async {
        let (push, calls) = await turnOn(.denied)
        XCTAssertEqual(calls.asked, 0)
        XCTAssertEqual(calls.registered, 0)
        XCTAssertEqual(push.line("TK-1"), FeedbackPushFailure.notificationsOff.line)
        XCTAssertFalse(push.isOn("TK-1"))
    }

    func testNeverAskedAsksIOSAndGoesOnOnlyWhenAllowed() async {
        let (refused, refusedCalls) = await turnOn(.notDetermined, mayAsk: false)
        XCTAssertEqual(refusedCalls.asked, 1)
        XCTAssertEqual(refusedCalls.registered, 0)
        XCTAssertEqual(refused.line("TK-1"), FeedbackPushFailure.notificationsOff.line)

        let (_, allowedCalls) = await turnOn(.notDetermined, mayAsk: true)
        XCTAssertEqual(allowedCalls.asked, 1)
        XCTAssertEqual(allowedCalls.registered, 1)
    }
}

/// A ledger of the tests' own, announcing its ends as AuthKit's does.
private final class TestLedger: FeedbackSessionEnds {
    static let endedNotification = Notification.Name("tenantkeep.tests.feedbackKit.sessionEnded")
}

/// App Attest that signs anything.
private struct Attest: FeedbackAttesting {
    var isSupported: Bool { true }
    func generateKey() async throws -> String { "kept-key" }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("attestation".utf8) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("assertion".utf8) }
}

/// The feedback service, answering a read of the threads with TK-1 planned.
private struct ThreadsService: FeedbackTransport {
    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        guard request.url?.path == "/feedback/threads" else { return (Data("{}".utf8), 500) }
        let body = try JSONSerialization.data(withJSONObject: ["threads": [["reference": "TK-1", "status": "planned", "replies": []]]])
        return (body, 200)
    }
}
