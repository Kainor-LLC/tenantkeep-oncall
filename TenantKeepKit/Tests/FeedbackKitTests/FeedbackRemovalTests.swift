import XCTest
import UserNotifications
@testable import FeedbackKit

// FS6: a person can remove any request from My Requests, and closed ones sit apart.
//
// - Removal is offered for any request this device holds, not only one the service no longer
//   has, and the confirmation's message says which of the two it is.
// - A request whose Notify me of replies is on, holds an address as sent, or is owed an off
//   leaves the list at once, and the item keeps only the off it is owed (its reference and
//   reply token, `offsOwed`), which is sent now and, when not taken, at later launches.
// - Requests closed as Done or Won't Do are listed apart from the open ones.

@MainActor
final class FeedbackRemovalTests: XCTestCase {

    private let base = URL(string: "https://feedback.example.invalid")!
    private let sent = Date(timeIntervalSince1970: 1_800_000_000)

    private func request(_ number: Int, push: Bool = false, pushSent: String? = nil, pushOffOwed: Int? = nil,
                         daysAgo: Double = 0) -> FeedbackKeychainRecord.Request {
        .init(reference: "TK-\(number)", token: "token-\(number)", sent: sent.addingTimeInterval(-daysAgo * 86_400),
              push: push, pushSent: pushSent, pushSentAt: pushSent == nil ? nil : sent, pushOffOwed: pushOffOwed)
    }

    private func store(_ requests: [FeedbackKeychainRecord.Request]) -> InMemoryFeedbackStore {
        InMemoryFeedbackStore(FeedbackKeychainRecord(requests: requests, attestKeyId: "kept-key", attestKeyAttested: true))
    }

    private func push(_ store: InMemoryFeedbackStore, _ service: RemovalService, gate: FeedbackCallGate) -> FeedbackPush {
        FeedbackPush(store: store, route: { [base] in .inApp(base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: RemovalAttest(), store: store, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate, failures: FeedbackFailureLog(), environment: "sandbox",
        notificationStatus: { .authorized }, askToNotify: { true }, register: {}, addressWait: .milliseconds(50))
    }

    private func inbox(_ store: InMemoryFeedbackStore, _ service: RemovalService, withPush: Bool = true) -> (FeedbackInbox, FeedbackPush?) {
        let gate = FeedbackCallGate()
        let push = withPush ? push(store, service, gate: gate) : nil
        let inbox = FeedbackInbox(store: store, route: { [base] in .inApp(base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: RemovalAttest(), store: store, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate, push: push)
        inbox.reload()
        return (inbox, push)
    }

    // MARK: - remove, any time

    func testAnyRequestIsOfferedForRemovalAndTheMessageSaysWhetherTheServiceStillHasIt() async {
        let service = RemovalService()
        // TK-1 is read as planned; TK-2 is left out of an answered page: no longer on record.
        service.threads = ["token-1": "planned"]
        let (inbox, _) = inbox(store([request(1), request(2)]), service)
        XCTAssertTrue(inbox.offersRemoval("TK-1"), "before any read")
        XCTAssertEqual(inbox.removalMessage("TK-1"), FeedbackInbox.removalMessageOnRecord)

        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.statusWords("TK-1"), "Planned")
        XCTAssertEqual(inbox.statusWords("TK-2"), "No Longer on Record")
        XCTAssertTrue(inbox.offersRemoval("TK-1"), "a request the service still has")
        XCTAssertTrue(inbox.offersRemoval("TK-2"))
        XCTAssertEqual(inbox.removalMessage("TK-1"),
                       "Kainor's replies to it will no longer reach this device. The request itself stays with Kainor.")
        XCTAssertEqual(inbox.removalMessage("TK-2"), "The feedback service no longer has it, so no reply can reach it.")
        XCTAssertFalse(inbox.offersRemoval("TK-9"), "not a request this device holds")
        XCTAssertFalse(FeedbackInbox.sample(now: sent).offersRemoval(FeedbackInbox.sampleReference), "not in the demo")
    }

    func testARequestWithNoPushOnIsRemovedAndNothingIsSent() async {
        let service = RemovalService()
        let held = store([request(1), request(2)])
        let (inbox, push) = inbox(held, service)
        await inbox.remove("TK-1")
        await push?.settling?.value
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-2"])
        XCTAssertEqual(try held.load().requests.map(\.reference), ["TK-2"])
        XCTAssertEqual(try held.load().offsOwed, [], "no off owed")
        XCTAssertEqual(service.pushes.count, 0, "nothing sent, nothing deleted at the service")
    }

    func testARequestWithPushOnIsRemovedAtOnceAndItsOffIsSentAndTaken() async throws {
        let service = RemovalService()
        let held = store([request(1, push: true, pushSent: "hash"), request(2)])
        let (inbox, push) = inbox(held, service)
        let pushHandle = try XCTUnwrap(push)
        pushHandle.reload()
        XCTAssertTrue(pushHandle.isOn("TK-1"))

        await inbox.remove("TK-1")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-2"], "gone from the list before the off is answered")
        XCTAssertFalse(pushHandle.isOn("TK-1"))
        await pushHandle.settling?.value

        XCTAssertEqual(service.pushes.count, 1)
        XCTAssertEqual(service.pushes.first?["token"] as? String, "token-1")
        XCTAssertEqual(service.pushes.first?["on"] as? Bool, false, "off, with no address")
        XCTAssertNil(service.pushes.first?["deviceToken"] as? String)
        let record = try held.load()
        XCTAssertEqual(record.requests.map(\.reference), ["TK-2"])
        XCTAssertEqual(record.offsOwed, [], "taken, so nothing is kept for it")
    }

    func testAnOffNotTakenIsOwedWithoutTheRequestAndTriedAtLaterLaunchesUntilTaken() async throws {
        let service = RemovalService()
        service.pushStatus = 500
        let held = store([request(1, push: true), request(2)])
        let (inbox, push) = inbox(held, service)
        await inbox.remove("TK-1")
        await push?.settling?.value

        XCTAssertEqual(service.pushes.count, 1, "tried now")
        var record = try held.load()
        XCTAssertEqual(record.requests.map(\.reference), ["TK-2"], "the request is not kept")
        XCTAssertEqual(record.offsOwed, [.init(reference: "TK-1", token: "token-1", tries: FeedbackPush.offTries - 1)],
                       "only the reference, the token and the tries left")
        inbox.reload()
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-2"], "and nothing of it shows")

        // Later in the same launch: not tried again.
        push?.followOrganization()
        await push?.settling?.value
        XCTAssertEqual(service.pushes.count, 1)

        // The next launch, still refused.
        let gate = FeedbackCallGate()
        let next = self.push(held, service, gate: gate)
        next.followOrganization()
        await next.settling?.value
        XCTAssertEqual(service.pushes.count, 2)
        record = try held.load()
        XCTAssertEqual(record.offsOwed.map(\.tries), [FeedbackPush.offTries - 2])

        // The one after, taken.
        service.pushStatus = 200
        let third = self.push(held, service, gate: FeedbackCallGate())
        third.followOrganization()
        await third.settling?.value
        XCTAssertEqual(service.pushes.count, 3)
        XCTAssertEqual(service.pushes.last?["token"] as? String, "token-1")
        XCTAssertEqual(try held.load().offsOwed, [])
        XCTAssertEqual(try held.load().requests.map(\.reference), ["TK-2"])
    }

    func testAnOffNeverTakenIsGivenUpAfterItsTries() async throws {
        let service = RemovalService()
        service.pushStatus = 500
        let held = store([request(1, push: true)])
        let (inbox, push) = inbox(held, service)
        await inbox.remove("TK-1")
        await push?.settling?.value
        for _ in 1..<FeedbackPush.offTries {
            let launch = self.push(held, service, gate: FeedbackCallGate())
            launch.followOrganization()
            await launch.settling?.value
        }
        XCTAssertEqual(service.pushes.count, FeedbackPush.offTries)
        XCTAssertEqual(try held.load().offsOwed, [], "given up")
        let after = self.push(held, service, gate: FeedbackCallGate())
        after.followOrganization()
        await after.settling?.value
        XCTAssertEqual(service.pushes.count, FeedbackPush.offTries, "nothing more is sent")
    }

    func testARequestTheServiceNoLongerHasSettlesItsOffOnNotFound() async throws {
        let service = RemovalService()
        service.pushStatus = 404
        let held = store([request(1, pushSent: "hash")])
        let (inbox, push) = inbox(held, service)
        await inbox.remove("TK-1")
        await push?.settling?.value
        XCTAssertEqual(service.pushes.count, 1, "an address held as sent owes an off though the switch is off")
        XCTAssertEqual(try held.load().offsOwed, [], "not_found: nothing there to turn off")
        XCTAssertEqual(try held.load().requests, [])
    }

    func testAnOffAlreadyOwedKeepsItsTriesLeftWhenTheRequestIsRemoved() async throws {
        let service = RemovalService()
        service.pushStatus = 500
        // The organization turned feedback off earlier: the switch was cleared and one try is left.
        let held = store([request(1, pushOffOwed: 1)])
        let (inbox, push) = inbox(held, service)
        await inbox.remove("TK-1")
        await push?.settling?.value
        XCTAssertEqual(service.pushes.count, 1)
        XCTAssertEqual(try held.load().offsOwed, [], "its last try is used")
    }

    func testWithNoPushToSendItTheOffStaysOwedForTheNextLaunch() async throws {
        let service = RemovalService()
        let held = store([request(1, push: true)])
        let (inbox, _) = inbox(held, service, withPush: false)
        await inbox.remove("TK-1")
        XCTAssertEqual(inbox.requests, [])
        XCTAssertEqual(try held.load().offsOwed.map(\.token), ["token-1"])

        let launch = self.push(held, service, gate: FeedbackCallGate())
        launch.followOrganization()
        await launch.settling?.value
        XCTAssertEqual(service.pushes.map { $0["token"] as? String }, ["token-1"])
        XCTAssertEqual(try held.load().offsOwed, [])
    }

    func testNoRemovalWhileTheSwitchIsBeingChanged() async throws {
        let service = RemovalService()
        service.holdPush = true
        let held = store([request(1)])
        let (inbox, push) = inbox(held, service)
        let pushHandle = try XCTUnwrap(push)
        pushHandle.registered(token: Data([1, 2, 3, 4]))
        let turning = Task { await pushHandle.set("TK-1", on: true) }
        for _ in 0..<200 where !pushHandle.isChanging("TK-1") { await Task.yield() }
        XCTAssertTrue(pushHandle.isChanging("TK-1"))
        XCTAssertFalse(inbox.offersRemoval("TK-1"))
        // Run apart: a removal that went on would wait for the gate the turn-on holds.
        let removing = Task { await inbox.remove("TK-1") }
        for _ in 0..<50 { await Task.yield() }
        service.holdPush = false
        await turning.value
        await removing.value
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-1"], "left as it is")
        XCTAssertEqual(try held.load().requests.map(\.reference), ["TK-1"])
        XCTAssertTrue(inbox.offersRemoval("TK-1"))
    }

    func testWithNoServiceToSendToAnOwedOffStillCountsATryAndGoesOnceTheyAreUsed() async throws {
        // App Attest unsupported, or a build with no address: no service to send to (R1-6 b).
        let service = RemovalService()
        let held = store([request(1, push: true), request(2)])
        let gate = FeedbackCallGate()
        func noService(_ gate: FeedbackCallGate) -> FeedbackPush {
            FeedbackPush(store: held, route: { .emailOnly(.attestUnsupported) }, serviceBase: { nil }, makeSender: { base in
                FeedbackSender(base: base, transport: service, attest: RemovalAttest(), store: held, failures: FeedbackFailureLog(), gate: gate)
            }, gate: gate, failures: FeedbackFailureLog(), environment: "sandbox",
            notificationStatus: { .authorized }, askToNotify: { true }, register: {}, addressWait: .milliseconds(50))
        }
        let push = noService(gate)
        let inbox = FeedbackInbox(store: held, route: { .emailOnly(.attestUnsupported) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: RemovalAttest(), store: held, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate, push: push)
        inbox.reload()

        await inbox.remove("TK-1")
        await push.settling?.value
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-2"])
        XCTAssertEqual(try held.load().offsOwed.map(\.tries), [FeedbackPush.offTries - 1], "the try it could not make counts")

        // Later in the same launch: not counted again.
        push.followOrganization()
        await push.settling?.value
        XCTAssertEqual(try held.load().offsOwed.map(\.tries), [FeedbackPush.offTries - 1])

        for _ in 1..<FeedbackPush.offTries {
            let launch = noService(FeedbackCallGate())
            launch.followOrganization()
            await launch.settling?.value
        }
        XCTAssertEqual(try held.load().offsOwed, [], "given up, not kept for good")
        XCTAssertEqual(service.pushes.count, 0, "nothing could be sent")
        XCTAssertEqual(try held.load().requests.map(\.reference), ["TK-2"])
    }

    func testARemovalThatDoesNotGoIsSaidUnderTheList() async throws {
        let service = RemovalService()
        let held = SaveFailingStore(FeedbackKeychainRecord(requests: [request(1), request(2), request(3)]))
        let gate = FeedbackCallGate()
        let inbox = FeedbackInbox(store: held, route: { [base] in .inApp(base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: RemovalAttest(), store: held, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate)
        inbox.reload()
        XCTAssertNil(inbox.removalListLine)

        held.failSaves = true
        await inbox.remove("TK-2")
        await inbox.remove("TK-1")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-1", "TK-2", "TK-3"], "still listed")
        XCTAssertEqual(inbox.removalListLine, "This phone couldn't remove TK-1, TK-2 from My Requests. Try again.")
        XCTAssertEqual(inbox.removalLine("TK-2"), "This phone couldn't remove it from My Requests. Try again.")

        held.failSaves = false
        await inbox.remove("TK-2")
        XCTAssertEqual(inbox.removalListLine, "This phone couldn't remove TK-1 from My Requests. Try again.")
        await inbox.remove("TK-1")
        XCTAssertNil(inbox.removalListLine)
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-3"])
    }

    func testARemovalRefusedWhileTheSwitchIsBeingChangedIsSaidUnderTheList() async throws {
        let service = RemovalService()
        service.holdPush = true
        let held = store([request(1)])
        let (inbox, push) = inbox(held, service)
        let pushHandle = try XCTUnwrap(push)
        pushHandle.registered(token: Data([1, 2, 3, 4]))
        let turning = Task { await pushHandle.set("TK-1", on: true) }
        for _ in 0..<200 where !pushHandle.isChanging("TK-1") { await Task.yield() }
        XCTAssertTrue(pushHandle.isChanging("TK-1"))
        // Asked from a dialog opened before the change began.
        await inbox.remove("TK-1")
        XCTAssertEqual(inbox.removalListLine, "This phone couldn't remove TK-1 from My Requests. Try again.")
        XCTAssertNotNil(inbox.removalLine("TK-1"))
        service.holdPush = false
        await turning.value
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-1"])
    }

    // MARK: - the item

    func testTheOffsOwedAreKeptOnlyWhenThereAreAnyAndAnEarlierItemReadsWithNone() throws {
        let empty = try JSONEncoder().encode(FeedbackKeychainRecord(requests: [request(1)]))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: empty) as? [String: Any])
        XCTAssertNil(object["offsOwed"])
        XCTAssertEqual(try JSONDecoder().decode(FeedbackKeychainRecord.self, from: empty).offsOwed, [])

        var record = FeedbackKeychainRecord(requests: [request(1, push: true)])
        record.remove("TK-1", offTries: 3)
        let data = try JSONEncoder().encode(record)
        let owed = try XCTUnwrap((JSONSerialization.jsonObject(with: data) as? [String: Any])?["offsOwed"] as? [[String: Any]])
        XCTAssertEqual(owed.count, 1)
        XCTAssertEqual(Set(owed[0].keys), ["reference", "token", "tries"], "nothing else of the request")
        XCTAssertEqual(try JSONDecoder().decode(FeedbackKeychainRecord.self, from: data), record)
    }

    // MARK: - closed requests apart

    func testClosedRequestsAreListedApartFromOpenOnesAndStillShowUnreadReplies() async {
        let service = RemovalService()
        service.threads = ["token-1": "done", "token-2": "wontDo", "token-3": "planned", "token-4": "inProgress",
                           "token-5": "received"]
        service.kainorReplyOn = ["token-2"]
        let (inbox, _) = inbox(store([request(1, daysAgo: 1), request(2, daysAgo: 2), request(3, daysAgo: 3),
                                      request(4, daysAgo: 4), request(5, daysAgo: 5), request(6, daysAgo: 6)]), service)
        XCTAssertEqual(inbox.openRequests.map(\.reference), ["TK-1", "TK-2", "TK-3", "TK-4", "TK-5", "TK-6"], "nothing read yet: all open")
        XCTAssertEqual(inbox.closedRequests, [])

        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.openRequests.map(\.reference), ["TK-3", "TK-4", "TK-5", "TK-6"],
                       "newest first; one no longer on record stays with the open ones")
        XCTAssertEqual(inbox.closedRequests.map(\.reference), ["TK-1", "TK-2"])
        XCTAssertEqual(inbox.unseen("TK-2"), 1, "a closed request's unread reply still counts")
        XCTAssertEqual(inbox.unseenTotal, 1)
        XCTAssertEqual(inbox.requests.count, 6, "nothing hidden or removed")
    }
}

/// An item whose saves can be made to fail, as a Keychain write can.
private final class SaveFailingStore: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    private var _failSaves = false
    var failSaves: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _failSaves }
        set { lock.lock(); defer { lock.unlock() }; _failSaves = newValue }
    }

    init(_ value: FeedbackKeychainRecord) { self.value = value }

    func load() throws -> FeedbackKeychainRecord {
        lock.lock(); defer { lock.unlock() }
        return value
    }

    func save(_ record: FeedbackKeychainRecord) throws {
        lock.lock(); defer { lock.unlock() }
        if _failSaves { throw FeedbackKeychainError.writeFailed(-25300) }
        value = record
    }
}

/// App Attest that signs anything with the kept key.
private struct RemovalAttest: FeedbackAttesting {
    var isSupported: Bool { true }
    func generateKey() async throws -> String { "kept-key" }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("attestation".utf8) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("assertion".utf8) }
}

/// The feedback service: a threads read answers each token in `threads` with its status and
/// leaves the rest out; a push is recorded and answered with `pushStatus`.
private final class RemovalService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var _threads: [String: String] = [:]
    private var _kainorReplyOn: Set<String> = []
    private var _pushStatus = 200
    private var _pushes: [[String: Any]] = []
    private var _holdPush = false

    var threads: [String: String] { get { locked { _threads } } set { locked { _threads = newValue } } }
    var kainorReplyOn: Set<String> { get { locked { _kainorReplyOn } } set { locked { _kainorReplyOn = newValue } } }
    var pushStatus: Int { get { locked { _pushStatus } } set { locked { _pushStatus = newValue } } }
    var pushes: [[String: Any]] { locked { _pushes } }
    var holdPush: Bool { get { locked { _holdPush } } set { locked { _holdPush = newValue } } }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock(); defer { lock.unlock() }
        return body()
    }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        switch request.url?.path {
        case "/feedback/threads":
            let asked = (request.value(forHTTPHeaderField: FeedbackSender.tokensHeader) ?? "").split(separator: ",").map(String.init)
            let threads = self.threads
            let replied = kainorReplyOn
            let found: [[String: Any]] = asked.compactMap { token in
                guard let status = threads[token] else { return nil }
                let number = token.replacingOccurrences(of: "token-", with: "")
                let replies: [[String: Any]] = replied.contains(token)
                    ? [["from": "kainor", "text": "Closed, thanks.", "at": "2026-12-08T10:00:00+00:00"]] : []
                return ["reference": "TK-" + number, "status": status, "replies": replies]
            }
            return (try JSONSerialization.data(withJSONObject: ["threads": found]), 200)
        case "/feedback/push":
            let body = try XCTUnwrap(request.httpBody)
            let object = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
            locked { _pushes.append(object) }
            while holdPush { try await Task.sleep(for: .milliseconds(5)) }
            let status = pushStatus
            switch status {
            case 200: return (try JSONSerialization.data(withJSONObject: ["push": object["on"] as? Bool ?? false]), 200)
            case 404: return (try JSONSerialization.data(withJSONObject: ["error": "not_found"]), 404)
            default: return (Data("{}".utf8), status)
            }
        default:
            return (Data("{}".utf8), 500)
        }
    }
}
