import XCTest
import AuthKit
import ManagedConfigKit
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// Z1, the final wording and mapping sweep (taken on the standing word 2026-12-10), the parts
// that run in the app:
//
// - Item 3 (L8-c's review, R1-3): the window's reads of what can be activated and of a
//   request's status, with no live session, say the person is signed out, not that Microsoft
//   refused a request it never saw.
// - Item 8 (A6d's review, R2-1): the disagreement record is written only as a keeping begins.
// - Item 10 (A6d's review, R1-7): the keeping's end step run by `ManagedConfigStore` at its
//   start and at each change of the defaults, and by `AppProtection.refresh` through
//   `settleAppChannel`. What no test reaches: `refresh` itself, beside Microsoft's SDK, and
//   iOS writing a managed devices policy into the app's own defaults.
// - Item 11 (F7e's review, R2-2): resends of an address the service already took (F7e's
//   backstop) are spread, at most five a launch, oldest first, and one that fails shows nothing
//   under a switch nobody touched. A new address from Apple is not a resend: every request is
//   sent it at once and a failure still shows (F7b R1-6).
// - Item 14 (F7e's review, R1-5): the switch, the address's mark and a reply's seen mark write
//   nothing once an organization's erase has removed the item.
//
// Items 12 and 13 are in FeedbackLaunchLeftoversTests; the iPhone's and the watch's words for
// items 2, 4 and 6 in PrivilegedAccessCutOffScreenTests.

// MARK: - stand-ins

/// The seventh Keychain item, which an erase removes: a load then finds none, as the real
/// item answers, and a save after it writes the item back, which is counted.
private final class ErasableItem: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord?
    private var erased = false
    private var savedAfterErase = 0
    init(_ value: FeedbackKeychainRecord) { self.value = value }

    var exists: Bool { lock.withLock { value != nil } }
    var writesAfterErase: Int { lock.withLock { savedAfterErase } }
    var record: FeedbackKeychainRecord { lock.withLock { value ?? FeedbackKeychainRecord() } }

    func load() throws -> FeedbackKeychainRecord { record }
    func save(_ record: FeedbackKeychainRecord) throws {
        lock.withLock {
            if erased { savedAfterErase += 1 }
            value = record
        }
    }
    func erase() { lock.withLock { value = nil; erased = true } }
}

/// The feedback service: a push call held until `release()` while `holding`, then answered
/// with `pushStatus`; a threads read answered with `threads`.
private final class PushService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var held = false
    private var made: [URLRequest] = []
    var holding = false
    var pushStatus = 200
    var threads: [String: [String: Any]] = [:]

    var pushes: [URLRequest] { lock.withLock { made.filter { $0.url?.path == "/feedback/push" } } }
    func release() { lock.withLock { held = true } }
    private var released: Bool { lock.withLock { held } }

    /// The tokens of the push calls made, in order.
    var pushTokens: [String] {
        pushes.map { request in
            ((try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any])?["token"] as? String) ?? "?"
        }
    }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        lock.withLock { made.append(request) }
        if request.url?.path == "/feedback/threads" {
            let (status, body) = F4Service.threadsAnswer(threads)(request)
            return (try JSONSerialization.data(withJSONObject: body), status)
        }
        if holding { while !released { try await Task.sleep(nanoseconds: 1_000_000) } }
        let on = ((try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any])?["on"] as? Bool) ?? false
        let body: [String: Any] = pushStatus == 200 ? ["push": on] : ["error": pushStatus == 429 ? "rate_limited" : "internal"]
        return (try JSONSerialization.data(withJSONObject: body), pushStatus)
    }
}

@MainActor
private func waitUntil(_ condition: @MainActor () -> Bool) async {
    for _ in 0..<2000 where !condition() { try? await Task.sleep(nanoseconds: 1_000_000) }
}

@MainActor
final class Z1WordingSweepTests: XCTestCase {

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    // MARK: - item 3: the window's reads with nobody signed in

    func testTheReadsWithNoLiveSessionSaySignedOut() async throws {
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger())
        XCTAssertNil(root.liveSession)
        let eligible = await root.loadEligibleAccess()
        XCTAssertEqual(eligible, .failure(.signInDidNotFinish(.noAccount)), "not notAuthorized")
        let status = await root.recheckPrivilegedRequest("r1", for: role)
        XCTAssertEqual(status, .failure(.signInDidNotFinish(.noAccount)))

        let reads = ActivateFormReads(eligible: { await root.loadEligibleAccess() }, policy: { _ in .unknown },
                                      recheck: { id, access in await root.recheckPrivilegedRequest(id, for: access) })
        let state = ActivateFormState()
        state.signInAgain.windowEnd = { nil }
        await state.load(reads, defaultJustification: "On-call work")
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.title, "You're signed out")
        XCTAssertEqual(failure.explanation, ActivationLines.readSignedOut)
        XCTAssertFalse(failure.explanation.contains("activated."), "nothing was being activated")
        XCTAssertNotEqual(failure.title, "Microsoft refused the request")

        await state.recheck("r1", for: role, reads)
        XCTAssertTrue(state.lastCheckFailed)
        XCTAssertEqual(state.recheckSignInLine, ActivateFormState.recheckSignedOutLine)

        // After Microsoft's end, heard by the window with nobody signed in since: the end, as
        // for every other read that finds nobody (W1).
        let afterEnd = ActivateFormState()
        afterEnd.signInAgain.windowEnd = { .home }
        await afterEnd.load(reads, defaultJustification: "On-call work")
        XCTAssertEqual(afterEnd.failure, PrivilegedFailure(.sessionEnded(scopes: PrivilegedAccessGraph.readScopes, heard: .home)))
    }

    // MARK: - items 8 and 10: the keeping

    private var suite = ""
    private var defaults: UserDefaults!

    override func setUp() async throws {
        try await super.setUp()
        suite = "Z1WordingSweepTests." + UUID().uuidString
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    override func tearDown() async throws {
        UserDefaults().removePersistentDomain(forName: suite)
        try await super.tearDown()
    }

    private let keptKeys: [String: Any] = ["signIn.tenantId": a4Home, "signIn.readClientId": a4ReadApp]
    private let deviceKeys: [String: Any] = ["signIn.tenantId": a4Home, "signIn.readClientId": a4WriteApp]
    private var keepState: String? { defaults.string(forKey: AppChannelKeep.defaultsKey) }
    private var record: [String: Any]? { defaults.dictionary(forKey: AppChannelKeep.besideDisagreementKey) }

    /// The keys arrive through the app channel, then a change's unenrolment keeps them.
    private func keepKeys() {
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([keptKeys]), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue)
    }

    /// Item 8: a device policy that disagrees arrives while a keeping is under way, and a
    /// second marked unenrolment comes before any end step ran. It is not recorded as a
    /// disagreement that already stood, so the delivered keys still win and end the keeping.
    func testTheRecordIsWrittenOnlyAsAKeepingBegins() {
        keepKeys()
        XCTAssertNil(record, "no device policy when the keeping began")
        defaults.set(deviceKeys, forKey: ManagedConfiguration.userDefaultsKey)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue, "still kept")
        XCTAssertNil(record, "a policy that arrived mid-keeping is not recorded as standing")
        XCTAssertTrue(ManagedConfigStore.endKeepingWhereDeliveredDisagrees(in: defaults), "the delivered keys win")
        XCTAssertNil(keepState)

        // As it begins, with the device policy already disagreeing, it is recorded, as before.
        defaults.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        AppProtection.storeAppChannel(answer: ManagedConfiguration.appChannelPolicies([keptKeys]), in: defaults)
        defaults.set(deviceKeys, forKey: ManagedConfiguration.userDefaultsKey)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        XCTAssertNotNil(record)
    }

    /// Item 10: the store's start ends a keeping the device policy already disagrees with.
    func testTheStoreEndsADisagreeingKeepingAtItsStart() {
        keepKeys()
        defaults.set(deviceKeys, forKey: ManagedConfiguration.userDefaultsKey)
        let store = ManagedConfigStore(defaults: defaults)
        XCTAssertNil(keepState, "ended as the store started")
        XCTAssertNil(defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey))
        XCTAssertEqual(store.config.signIn.readClientId, a4WriteApp, "the delivered keys are read")
    }

    /// Item 10: a device policy written into the defaults later is heard by the store's
    /// observer, which ends the keeping and reads the delivered keys.
    func testTheStoresObserverEndsADisagreeingKeepingAtAChange() async {
        keepKeys()
        let store = ManagedConfigStore(defaults: defaults)
        XCTAssertEqual(keepState, AppChannelKeep.State.untilEnrolment.rawValue, "nothing to end yet")
        defaults.set(deviceKeys, forKey: ManagedConfiguration.userDefaultsKey)
        await waitUntil { self.keepState == nil }
        XCTAssertNil(keepState, "ended at the change")
        XCTAssertEqual(store.config.signIn.readClientId, a4WriteApp)
    }

    /// Item 10: what `refresh` does with the SDK's answer ends a disagreeing keeping too, and
    /// says nothing is held from the app channel.
    func testSettlingTheAppChannelEndsADisagreeingKeeping() {
        keepKeys()
        defaults.set(deviceKeys, forKey: ManagedConfiguration.userDefaultsKey)
        let held = AppProtection.settleAppChannel(answer: nil, in: defaults)
        XCTAssertTrue(held.isEmpty)
        XCTAssertNil(keepState)
        XCTAssertNil(defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey))

        // With nothing disagreeing it holds what the answer gave.
        defaults.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        let answered = AppProtection.settleAppChannel(answer: ManagedConfiguration.appChannelPolicies([keptKeys]), in: defaults)
        XCTAssertEqual(answered.count, 1)
    }

    // MARK: - item 11: resends spread

    private static let address = Data(repeating: 0xAB, count: 32)
    private static let now = Date(timeIntervalSince1970: 1_800_000_000)
    private static let day: TimeInterval = 24 * 60 * 60

    /// A request with the switch on. `taken` is when the service last took this launch's very
    /// address (the backstop, F7e: nil is a hash an F7d build kept with no date); `another`
    /// makes the kept hash another address's, so this launch's address is new for it.
    private func request(_ number: Int, taken: Date? = nil, another: Bool = false) -> FeedbackKeychainRecord.Request {
        let hash = another ? "another-address" : makePush(F4Store(FeedbackKeychainRecord(requests: [])), PushService(), now: Self.now)
            .sentHash(Self.address.map { String(format: "%02x", $0) }.joined())
        return .init(reference: "TK-" + String(number), token: "token-" + String(number),
                     sent: Date(timeIntervalSince1970: 1_700_000_000 + Double(number) * 60), push: true,
                     pushSent: hash, pushSentAt: taken)
    }

    private func makePush(_ store: any FeedbackRecordStoring, _ service: PushService, now: Date) -> FeedbackPush {
        let gate = FeedbackCallGate()
        let log = FeedbackFailureLog()
        var push: FeedbackPush!
        push = FeedbackPush(store: store, route: { .inApp(F4.base) }, serviceBase: { F4.base }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: F4Attest(), store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: "production",
        notificationStatus: { .authorized }, askToNotify: { true },
        register: { push.registered(token: Self.address) }, addressWait: .seconds(2), now: { now })
        return push
    }

    /// One launch: a new `FeedbackPush` on the item and service, given Apple's address.
    private func launch(_ store: any FeedbackRecordStoring, _ service: PushService, now: Date) async -> FeedbackPush {
        let push = makePush(store, service, now: now)
        push.registerIfOn()
        await push.resending?.value
        return push
    }

    func testAtMostFiveResendsALaunchOldestFirst() async {
        let now = Self.now, day = Self.day
        let store = F4Store(FeedbackKeychainRecord(requests: [
            request(1, taken: now - 10 * day), request(2, taken: now - 30 * day),
            request(3), request(4), request(5), request(6),
        ], attestKeyId: "kept-key", attestKeyAttested: true))
        let service = PushService()

        _ = await launch(store, service, now: now)
        XCTAssertEqual(service.pushTokens, ["token-3", "token-4", "token-5", "token-6", "token-2"],
                       "five, no date first, then the one taken longest ago")
        _ = await launch(store, service, now: now)
        XCTAssertEqual(service.pushTokens.suffix(1), ["token-1"], "the rest at the next launch")
        _ = await launch(store, service, now: now)
        XCTAssertEqual(service.pushTokens.count, 6, "all taken: nothing more")
        XCTAssertEqual(FeedbackPush.resendsPerLaunch, 5)
    }

    /// A new address is not a resend: it goes for every request at once, before the backstop,
    /// and is not counted against the five.
    func testANewAddressGoesForEveryRequestAndIsNotCounted() async {
        let now = Self.now
        var requests = (1...6).map { request($0, another: true) }
        requests += (7...12).map { request($0, taken: now - 8 * Self.day) }
        let store = F4Store(FeedbackKeychainRecord(requests: requests, attestKeyId: "kept-key", attestKeyAttested: true))
        let service = PushService()

        _ = await launch(store, service, now: now)
        XCTAssertEqual(service.pushTokens, (1...6).map { "token-" + String($0) } + (7...11).map { "token-" + String($0) },
                       "all six new, then five of the backstop")
    }

    func testAResendRefusedOrRateLimitedShowsNothingAndIsSentAgainLater() async {
        for status in [429, 401, 500] {
            let store = F4Store(FeedbackKeychainRecord(requests: [request(1), request(2, taken: Self.now - 8 * Self.day)],
                                                       attestKeyId: "kept-key", attestKeyAttested: true))
            let service = PushService()
            service.pushStatus = status
            let push = await launch(store, service, now: Self.now)
            XCTAssertEqual(service.pushes.count, 2, "\(status)")
            XCTAssertNil(push.line("TK-1"), "nothing under a switch nobody touched: \(status)")
            XCTAssertNil(push.line("TK-2"), "\(status)")
            XCTAssertTrue(push.isOn("TK-1"), "the switch stays on: \(status)")

            service.pushStatus = 200
            _ = await launch(store, service, now: Self.now)
            XCTAssertEqual(service.pushes.count, 4, "sent again at the next launch: \(status)")
        }
    }

    /// A new address that fails still shows under its switch (F7b R1-6, unchanged by Z1).
    func testANewAddressRefusedStillShowsUnderItsSwitch() async {
        let store = F4Store(FeedbackKeychainRecord(requests: [request(1, another: true)],
                                                   attestKeyId: "kept-key", attestKeyAttested: true))
        let service = PushService()
        service.pushStatus = 429
        let push = await launch(store, service, now: Self.now)
        XCTAssertEqual(service.pushes.count, 1)
        XCTAssertEqual(push.line("TK-1"), FeedbackPushFailure.rateLimited.line)
    }

    // MARK: - item 14: nothing written back after an erase

    /// An organization's erase, as the app's erase step makes it (`AppRootModel.eraseForOrganization`):
    /// waiting at the gate behind the call out (`waiting`), or, once its five seconds are up,
    /// without the gate while the call is still out.
    private func erase(_ store: ErasableItem, through gate: FeedbackCallGate, waiting: Bool = true) -> Task<Void, Never> {
        guard waiting else {
            store.erase()
            gate.itemErased()
            return Task {}
        }
        return Task { @MainActor in
            await gate.enter()
            store.erase()
            gate.itemErased()
            gate.leave()
        }
    }

    private func pushOn(_ store: ErasableItem, _ service: PushService, gate: FeedbackCallGate) async -> FeedbackPush {
        let log = FeedbackFailureLog()
        let push = FeedbackPush(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: F4Attest(), store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: "production",
        notificationStatus: { .authorized }, askToNotify: { true }, register: {}, addressWait: .seconds(2))
        push.registered(token: Self.address)
        await push.resending?.value
        push.reload()
        return push
    }

    /// Turning on: the service takes the address while an erase waits at the gate, or, the
    /// erase's five seconds up, goes ahead without it (`throughTheGate` false); the erase
    /// removes the item; the mark that the address was taken is then not written back.
    func testTheAddressMarkIsNotWrittenBackAfterAnErase() async {
        for throughTheGate in [true, false] {
            let store = ErasableItem(FeedbackKeychainRecord(requests: [F4.request(1)], attestKeyId: "kept-key", attestKeyAttested: true))
            let service = PushService()
            service.holding = true
            let gate = FeedbackCallGate()
            let push = await pushOn(store, service, gate: gate)

            let turning = Task { await push.set("TK-1", on: true) }
            await waitUntil { service.pushes.count == 1 }
            let erasing = erase(store, through: gate, waiting: throughTheGate)
            for _ in 0..<20 { await Task.yield() }
            service.release()
            await turning.value
            await erasing.value

            XCTAssertFalse(store.exists, "the erase's removal stands, through the gate: \(throughTheGate)")
            XCTAssertEqual(store.writesAfterErase, 0, "nothing written back, through the gate: \(throughTheGate)")
        }
    }

    /// Turning off: the service takes the off while an erase waits, or goes ahead; the switch
    /// is then not written back off into an item that is gone.
    func testTheSwitchIsNotWrittenBackAfterAnErase() async {
        for throughTheGate in [true, false] {
            var on = F4.request(1)
            on.push = true
            let store = ErasableItem(FeedbackKeychainRecord(requests: [on], attestKeyId: "kept-key", attestKeyAttested: true))
            let service = PushService()
            let gate = FeedbackCallGate()
            let push = await pushOn(store, service, gate: gate)
            let before = service.pushes.count // this launch's send of the address, taken
            service.holding = true

            let turning = Task { await push.set("TK-1", on: false) }
            await waitUntil { service.pushes.count == before + 1 }
            let erasing = erase(store, through: gate, waiting: throughTheGate)
            for _ in 0..<20 { await Task.yield() }
            service.release()
            await turning.value
            await erasing.value

            XCTAssertFalse(store.exists, "through the gate: \(throughTheGate)")
            XCTAssertEqual(store.writesAfterErase, 0, "nothing written back, through the gate: \(throughTheGate)")
        }
    }

    /// A thread opened while an erase holds the gate: its seen mark is not written back.
    func testTheSeenMarkIsNotWrittenBackAfterAnErase() async {
        let store = ErasableItem(FeedbackKeychainRecord(requests: [F4.request(1)], attestKeyId: "kept-key", attestKeyAttested: true))
        let service = PushService()
        service.threads = ["token-1": F4.thread("TK-1", replies: [F4.kainor("Thanks, it's planned.", at: "2027-01-10T09:00:00Z")])]
        let gate = FeedbackCallGate()
        let inbox = FeedbackInbox(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: F4Attest(), store: store, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate)
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.unseen("TK-1"), 1)

        await gate.enter() // the erase's turn
        let marking = Task { await inbox.markSeen("TK-1") }
        for _ in 0..<20 { await Task.yield() }
        store.erase()
        gate.itemErased()
        gate.leave()
        await marking.value

        XCTAssertFalse(store.exists)
        XCTAssertEqual(store.writesAfterErase, 0, "nothing written back")
        XCTAssertEqual(inbox.unseen("TK-1"), 0, "the badge still clears")
    }
}
