import XCTest
import Observation
@testable import TenantKeepOnCall

// A dropped push address is put back (loop F7e, F7d's review notes R2-1, R2-2 and R2-4), run
// through `FeedbackPush` and `FeedbackInbox` against a stand-in for the feedback service, by
// value, with a clock the test moves:
//
// - Item 1: a threads read whose answer says the service holds no push address for a request
//   with the switch on forgets the address held as sent, so the next launch sends it again.
// - Item 2: a launch more than seven days after the service last took a request's address
//   sends it once more, though it has not changed; an F7d build's hash with no date is sent
//   once at the next launch.
// - Item 3 (R2-2): Apple returning to an earlier address after the answer to a new one was
//   lost is covered by item 2, within seven days of the earlier one's last send.
// - Item 4 (R2-4): once this launch's owed offs were tried, a change of configuration that
//   leaves feedback going from the app reads nothing; reading the switch again redraws it only
//   when it changed.
//
// The F4 stand-ins are in FeedbackThreadsTests.swift.

/// The Keychain item, as told, counting its reads.
private final class CountedStore: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    private var reads = 0
    init(_ value: FeedbackKeychainRecord) { self.value = value }
    var record: FeedbackKeychainRecord { lock.lock(); defer { lock.unlock() }; return value }
    var loads: Int { lock.lock(); defer { lock.unlock() }; return reads }
    func load() throws -> FeedbackKeychainRecord {
        lock.lock(); defer { lock.unlock() }
        reads += 1
        return value
    }
    func save(_ record: FeedbackKeychainRecord) throws {
        lock.lock(); value = record; lock.unlock()
    }
}

/// One launch of the app: a new `FeedbackPush` on the same item and service, at the clock's time.
@MainActor
private final class AddressLaunch {
    private(set) var push: FeedbackPush!
    var route: FeedbackRoute = .inApp(F4.base)

    init(store: any FeedbackRecordStoring, service: any FeedbackTransport, clock: F4Clock, apple: Data = AddressLaunch.first) {
        let attest = F4Attest()
        let gate = FeedbackCallGate()
        let log = FeedbackFailureLog()
        push = FeedbackPush(store: store, route: { [unowned self] in self.route }, serviceBase: { F4.base }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: attest, store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: "production",
        notificationStatus: { .authorized }, askToNotify: { true },
        register: { [unowned self] in self.push.registered(token: apple) }, addressWait: .seconds(2), now: { clock.now })
        push.reload()
    }

    /// Apple's address asked for at launch, and what it sends.
    func registerAndSend() async {
        push.registerIfOn()
        await push.resending?.value
    }

    static let first = Data((0..<32).map { UInt8($0 * 7 % 256) })
    static let second = Data(repeating: 0xCD, count: 32)
    static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
}

@MainActor
final class FeedbackPushAddressRefreshTests: XCTestCase {

    private func on(_ number: Int) -> FeedbackKeychainRecord.Request {
        var request = F4.request(number)
        request.push = true
        return request
    }

    /// The feedback service: a push call answered as `pushStatus` says, a threads read with a
    /// thread for each token in `threads`.
    private func service(pushStatus: @escaping () -> Int = { 200 }, threads: [String: [String: Any]] = [:]) -> F4Service {
        let service = F4Service()
        service.answer = { request, _ in
            if request.url!.path == "/feedback/threads" { return F4Service.threadsAnswer(threads)(request) }
            let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]) ?? [:]
            let status = pushStatus()
            if status == 200 { return (200, ["reference": "TK-1", "push": body["on"] as? Bool ?? false]) }
            return (status, ["error": "internal"])
        }
        return service
    }

    /// The push calls made, as `token on|off address`.
    private func pushes(_ service: F4Service) -> [String] {
        service.requests(to: "/feedback/push").map { request in
            let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]) ?? [:]
            let on = (body["on"] as? Bool) == true
            return (body["token"] as? String ?? "?") + (on ? " on " + (body["deviceToken"] as? String ?? "?") : " off")
        }
    }

    private func thread(_ reference: String, push: Bool?) -> [String: Any] {
        var thread = F4.thread(reference)
        if let push { thread["push"] = push }
        return thread
    }

    // MARK: - item 1: the service says it holds no address

    func testAThreadsReadSayingTheServiceHoldsNoAddressMakesTheNextLaunchSendIt() async {
        let store = F4.store([on(1), on(2), F4.request(3)])
        let clock = F4Clock()
        let service = service(threads: ["token-1": thread("TK-1", push: false), "token-2": thread("TK-2", push: true),
                                        "token-3": thread("TK-3", push: false)])
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        let address = AddressLaunch.hex(AddressLaunch.first)
        XCTAssertEqual(pushes(service).sorted(), ["token-1 on " + address, "token-2 on " + address])
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 2, "the same address, taken, is not sent again")

        // Apple refused the address on a reply's push and the service deleted it for TK-1.
        let inbox = F4.inbox(service, store, clock: clock)
        let asked = await inbox.refresh(.opened)
        XCTAssertTrue(asked)

        let held = store.record.requests
        XCTAssertEqual(held.map(\.push), [true, true, false], "every switch stays as the person left it")
        XCTAssertNil(held[0].pushSent, "TK-1's address is no longer held as sent")
        XCTAssertNil(held[0].pushSentAt)
        XCTAssertNotNil(held[1].pushSent, "TK-2's is, as the service still holds it")
        XCTAssertNil(held[2].pushSent)

        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).suffix(1), ["token-1 on " + address], "only TK-1 is sent again")
        XCTAssertEqual(pushes(service).count, 3)
        XCTAssertNotNil(store.record.requests[0].pushSent)
    }

    func testAThreadThatDoesNotSayOrSaysTheAddressIsHeldChangesNothing() async {
        let store = F4.store([on(1), on(2)])
        let clock = F4Clock()
        let service = service(threads: ["token-1": thread("TK-1", push: nil), "token-2": thread("TK-2", push: true)])
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        let before = store.record

        await F4.inbox(service, store, clock: clock).refresh(.opened)

        XCTAssertEqual(store.record, before, "a service from before F7e, and an address held, leave the item as it was")
    }

    // MARK: - item 2: a week after the address was last taken

    func testALaunchMoreThanAWeekAfterTheAddressWasTakenSendsItOnce() async {
        let store = F4.store([on(1)])
        let clock = F4Clock()
        let service = service()
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 1)
        XCTAssertEqual(store.record.requests[0].pushSentAt, clock.now, "the date it was taken, beside the hash")

        clock.now += FeedbackPush.resendAfter - 1
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 1, "within the week, nothing is sent")

        clock.now += 2
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 2, "past it, the same address is sent again")
        XCTAssertEqual(store.record.requests[0].pushSentAt, clock.now)

        clock.now += 60
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 2, "once: the date is the new one")
        XCTAssertEqual(FeedbackPush.resendAfter, 7 * 24 * 60 * 60)
    }

    func testAnAddressAnF7dBuildHeldWithNoDateIsSentOnceAtTheNextLaunch() async {
        let clock = F4Clock()
        var request = on(1)
        request.pushSent = AddressLaunch(store: F4.store([]), service: F4Service(), clock: clock).push.sentHash(AddressLaunch.hex(AddressLaunch.first))
        let store = F4.store([request])
        let service = service()

        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 1)
        XCTAssertEqual(store.record.requests[0].pushSentAt, clock.now)
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 1)
    }

    /// A week's resend the service does not take shows nothing under the switch, which nobody
    /// touched, and keeps the old date, so a later launch sends it again (loop Z1, item 11, from
    /// F7e's review R2-2; until Z1 the failure was shown, as for a new address, F7b R1-6).
    func testAnAddressNotTakenAtAWeeksResendShowsNothingAndKeepsItsDate() async {
        let store = F4.store([on(1)])
        let clock = F4Clock()
        var status = 200
        let service = service(pushStatus: { status })
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        let taken = clock.now

        clock.now += FeedbackPush.resendAfter + 1
        status = 500
        let launch = AddressLaunch(store: store, service: service, clock: clock)
        await launch.registerAndSend()
        XCTAssertEqual(pushes(service).count, 2)
        XCTAssertNil(launch.push.line("TK-1"), "a resend nobody asked for shows nothing (Z1)")
        XCTAssertEqual(store.record.requests[0].pushSentAt, taken, "not taken, so the next launch tries again")

        status = 200
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 3, "sent again at the next launch")
        XCTAssertEqual(store.record.requests[0].pushSentAt, clock.now)
    }

    // MARK: - item 3 (R2-2): Apple returns to an earlier address after a lost answer

    /// The service took address A. A later launch is given B, whose answer is lost (the service
    /// may hold B). Apple then gives A again: the hash says A was taken, so that launch sends
    /// nothing, and a phone whose service holds B is notified at B. Item 2 puts it right: a
    /// launch a week after A was last taken sends A. (Item 1 also puts it right sooner, should
    /// Apple refuse B on a reply's push and the service delete it.)
    func testAnEarlierAddressAfterALostAnswerIsSentAgainWithinAWeek() async {
        let store = F4.store([on(1)])
        let clock = F4Clock()
        var status = 200
        let service = service(pushStatus: { status })
        let a = AddressLaunch.hex(AddressLaunch.first)
        let b = AddressLaunch.hex(AddressLaunch.second)
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()

        clock.now += 60 * 60
        status = 500
        await AddressLaunch(store: store, service: service, clock: clock, apple: AddressLaunch.second).registerAndSend()
        XCTAssertEqual(pushes(service), ["token-1 on " + a, "token-1 on " + b])

        status = 200
        clock.now += 60 * 60
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).count, 2, "inside the week, A is taken as held")

        clock.now += FeedbackPush.resendAfter
        await AddressLaunch(store: store, service: service, clock: clock).registerAndSend()
        XCTAssertEqual(pushes(service).suffix(1), ["token-1 on " + a], "a week after A was last taken, A goes again")
    }

    // MARK: - item 4 (R2-4): the early return and the redraw only on a change

    /// F7d R1-3: once this launch's owed offs were tried while feedback goes from the app, a
    /// change of configuration that leaves it so reads nothing and sends nothing.
    func testOnceThisLaunchsOwedOffsWereTriedAChangeOfConfigurationReadsNothing() async {
        var owing = F4.request(1)
        owing.pushOffOwed = 2
        let store = CountedStore(FeedbackKeychainRecord(requests: [owing], attestKeyId: "kept-key", attestKeyAttested: true))
        let service = service()
        let launch = AddressLaunch(store: store, service: service, clock: F4Clock())

        launch.push.followOrganization()
        await launch.push.settling?.value
        XCTAssertEqual(pushes(service), ["token-1 off"], "the off owed from an earlier launch, once")
        XCTAssertNil(store.record.requests[0].pushOffOwed)

        let loads = store.loads
        for _ in 0..<5 {
            launch.push.followOrganization()
            await launch.push.settling?.value
        }
        XCTAssertEqual(store.loads, loads, "the item is not read again")
        XCTAssertEqual(pushes(service).count, 1)
    }

    /// F7d R1-3: reading the switch again sets it only when it changed, so a view that reads it
    /// is not drawn again for nothing.
    func testReadingTheSwitchAgainRedrawsOnlyWhenItChanged() async throws {
        let store = F4.store([on(1), F4.request(2)])
        let launch = AddressLaunch(store: store, service: service(), clock: F4Clock())
        XCTAssertEqual(launch.push.on, ["TK-1"])

        let changes = Changes()
        func watch() {
            withObservationTracking { _ = launch.push.on } onChange: { changes.count += 1 }
        }
        watch()
        launch.push.reload()
        XCTAssertEqual(changes.count, 0, "nothing changed, so nothing is drawn again")

        var record = store.record
        record.setPush("TK-2", on: true)
        try store.save(record)
        launch.push.reload()
        XCTAssertEqual(changes.count, 1)
        XCTAssertEqual(launch.push.on, ["TK-1", "TK-2"])
    }
}

private final class Changes: @unchecked Sendable {
    var count = 0
}
