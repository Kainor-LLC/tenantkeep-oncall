import XCTest
import AuthKit
import UserNotifications
import ActionGateKit
import ApprovalsKit
import PlatformSecurity
import PrivilegedAccessKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// Z2, the last leftovers of Z1 (its review notes R1-1 to R1-7, taken on the standing word
// 2026-12-10), the parts that run in the app:
//
// - Item 1 (R1-1): the organization's owed off and removing a request write nothing once an
//   organization's erase has removed the feedback item.
// - Item 3 (R1-3): a switch change an erase overtakes shows no line and records no Keychain
//   failure.
// - Item 4 (R1-4): a backstop resend that was not taken is tried after the others at the next
//   launch, not first every time.
// - Item 5 (R1-5): Check again with nobody signed in, after the window heard Microsoft's end,
//   says the end with what the session check gives, as the read does.
// - Item 6 (R1-6): Activate's connection failure and server error sit under "Activation Not
//   Confirmed".
// - Item 7 (R1-7), the approvals half: a decision whose lookup was cancelled says the decision
//   wasn't sent, on the phone and the wrist. The other half, a resumed write whose sign-in step
//   was closed (`ActionFailure.signInStepCancelled`), is in the package:
//   ActionGateKitTests/ResumedSignInStepCancelledTests and
//   UserActionsKitTests/WipeSignInStepCancelledTests.
//
// Item 2 (the shelf follows the scene session) is in FeedbackLaunchLeftoversTests. What no
// test reaches: `AppRootView` recording its scene into `root.feedbackShelf` (a view's
// `WindowSceneReader`), and the real Keychain and APNs.

// MARK: - stand-ins

/// The seventh Keychain item, which an erase removes: a load then finds none, as the real
/// item answers, and a save after it writes the item back, which is counted.
private final class Z2Item: FeedbackRecordStoring, @unchecked Sendable {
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

/// The feedback service's push calls: held until `release()` while `holding`, then answered
/// with `status`.
private final class Z2PushService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var opened = false
    private var made: [URLRequest] = []
    var holding = false
    var status = 200

    var pushes: [URLRequest] { lock.withLock { made.filter { $0.url?.path == "/feedback/push" } } }
    func release() { lock.withLock { opened = true } }
    private var released: Bool { lock.withLock { opened } }

    /// The tokens of the push calls made, in order.
    var pushTokens: [String] {
        pushes.map { request in
            ((try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any])?["token"] as? String) ?? "?"
        }
    }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        lock.withLock { made.append(request) }
        if holding { while !released { try await Task.sleep(nanoseconds: 1_000_000) } }
        let on = ((try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any])?["on"] as? Bool) ?? false
        let body: [String: Any] = status == 200 ? ["push": on] : ["error": "internal"]
        return (try JSONSerialization.data(withJSONObject: body), status)
    }
}

/// A sign-in whose every token request is closed by the person, as a cancelled prompt is.
private final class ClosedSignIn: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.userCancelled }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

private struct Z2NoRoles: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

@MainActor
private func waitUntil(_ condition: @MainActor () -> Bool) async {
    for _ in 0..<2000 where !condition() { try? await Task.sleep(nanoseconds: 1_000_000) }
}

@MainActor
final class Z2LastLeftoversTests: XCTestCase {

    private static let address = Data(repeating: 0xCD, count: 32)
    private static let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func makePush(_ store: any FeedbackRecordStoring, _ service: Z2PushService, gate: FeedbackCallGate,
                          log: FeedbackFailureLog, now: Date? = nil,
                          notificationStatus: (@MainActor () async -> UNAuthorizationStatus)? = nil) -> FeedbackPush {
        let now = now ?? Self.now
        var made: FeedbackPush!
        made = FeedbackPush(store: store, route: { .inApp(F4.base) }, serviceBase: { F4.base }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: F4Attest(), store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: "production",
        notificationStatus: notificationStatus ?? { .authorized }, askToNotify: { true },
        register: { made.registered(token: Self.address) }, addressWait: .seconds(2), now: { now })
        return made
    }

    /// An organization's erase, as the app's erase step makes it: waiting at the gate behind
    /// the call out, or, once its five seconds are up, without the gate.
    private func erase(_ store: Z2Item, through gate: FeedbackCallGate, waiting: Bool) -> Task<Void, Never> {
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

    private func keychainFailures(_ log: FeedbackFailureLog) async -> Int {
        await log.entries.filter { $0.push == .keychain }.count
    }

    // MARK: - item 1: the owed off and a removal write nothing after an erase

    /// The organization turned feedback off and an off is owed. The service takes it while an
    /// erase waits at the gate, or goes ahead without the gate; the off is then not settled
    /// into an item that is gone, which would write the item back.
    func testAnOwedOffSettledAfterAnEraseWritesNothing() async {
        for throughTheGate in [true, false] {
            let owed = FeedbackKeychainRecord.Request(reference: "TK-1", token: "token-1", sent: Self.now - 600, pushOffOwed: 3)
            let store = Z2Item(FeedbackKeychainRecord(requests: [owed], attestKeyId: "kept-key", attestKeyAttested: true))
            let service = Z2PushService()
            service.holding = true
            let gate = FeedbackCallGate()
            let push = makePush(store, service, gate: gate, log: FeedbackFailureLog())

            push.followOrganization()
            await waitUntil { service.pushes.count == 1 }
            XCTAssertEqual(service.pushes.count, 1, "the owed off went")
            let erasing = erase(store, through: gate, waiting: throughTheGate)
            for _ in 0..<20 { await Task.yield() }
            service.release()
            await push.settling?.value
            await erasing.value

            XCTAssertFalse(store.exists, "the erase's removal stands, through the gate: \(throughTheGate)")
            XCTAssertEqual(store.writesAfterErase, 0, "nothing written back, through the gate: \(throughTheGate)")
        }
    }

    /// Remove, asked while an erase holds the gate: nothing is written back, no failure is
    /// shown, and the list is the erased item's.
    func testRemovingARequestAfterAnEraseWritesNothing() async {
        let store = Z2Item(FeedbackKeychainRecord(requests: [F4.request(1)], attestKeyId: "kept-key", attestKeyAttested: true))
        let gate = FeedbackCallGate()
        let inbox = FeedbackInbox(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: Z2PushService(), attest: F4Attest(), store: store, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate)
        inbox.reload()
        XCTAssertEqual(inbox.requests.count, 1)

        await gate.enter() // the erase's turn
        let removing = Task { await inbox.remove("TK-1") }
        for _ in 0..<20 { await Task.yield() }
        store.erase()
        gate.itemErased()
        gate.leave()
        await removing.value

        XCTAssertFalse(store.exists)
        XCTAssertEqual(store.writesAfterErase, 0, "nothing written back")
        XCTAssertNil(inbox.removalLine("TK-1"), "not a failure: the erase removed it")
        XCTAssertTrue(inbox.requests.isEmpty)

        // With no erase, a removal is written as before.
        let kept = Z2Item(FeedbackKeychainRecord(requests: [F4.request(1), F4.request(2)]))
        let other = FeedbackInbox(store: kept, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: Z2PushService(), attest: F4Attest(), store: kept, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate)
        other.reload()
        await other.remove("TK-1")
        XCTAssertEqual(kept.record.requests.map(\.reference), ["TK-2"])
    }

    // MARK: - item 3: a switch change an erase overtakes

    /// Turning on: the erase removes the item while iOS is asked whether the app may notify,
    /// before the switch is kept. Nothing is sent, nothing shows under the switch, and no
    /// Keychain failure is recorded.
    func testTurningOnOvertakenByAnEraseShowsAndRecordsNothing() async {
        let store = Z2Item(FeedbackKeychainRecord(requests: [F4.request(1)], attestKeyId: "kept-key", attestKeyAttested: true))
        let service = Z2PushService()
        let gate = FeedbackCallGate()
        let log = FeedbackFailureLog()
        let push = makePush(store, service, gate: gate, log: log, notificationStatus: {
            store.erase()
            gate.itemErased()
            return .authorized
        })

        await push.set("TK-1", on: true)

        XCTAssertEqual(service.pushes.count, 0, "nothing sent")
        XCTAssertEqual(store.writesAfterErase, 0)
        XCTAssertNil(push.line("TK-1"), "no line for a request that is gone")
        let keychain = await keychainFailures(log)
        XCTAssertEqual(keychain, 0, "not a Keychain failure")
    }

    /// Turning off: the service takes the off while an erase waits at the gate, or goes ahead
    /// without it. The switch is not written back, nothing shows under it, and no Keychain
    /// failure is recorded.
    func testTurningOffOvertakenByAnEraseShowsAndRecordsNothing() async {
        for throughTheGate in [true, false] {
            var on = F4.request(1)
            on.push = true
            let store = Z2Item(FeedbackKeychainRecord(requests: [on], attestKeyId: "kept-key", attestKeyAttested: true))
            let service = Z2PushService()
            service.holding = true
            let gate = FeedbackCallGate()
            let log = FeedbackFailureLog()
            let push = makePush(store, service, gate: gate, log: log)
            push.reload()

            let turning = Task { await push.set("TK-1", on: false) }
            await waitUntil { service.pushes.count == 1 }
            let erasing = erase(store, through: gate, waiting: throughTheGate)
            for _ in 0..<20 { await Task.yield() }
            service.release()
            await turning.value
            await erasing.value

            XCTAssertEqual(store.writesAfterErase, 0, "through the gate: \(throughTheGate)")
            XCTAssertNil(push.line("TK-1"), "no line for a request that is gone, through the gate: \(throughTheGate)")
            let keychain = await keychainFailures(log)
            XCTAssertEqual(keychain, 0, "not a Keychain failure, through the gate: \(throughTheGate)")
        }
    }

    // MARK: - item 4: the backstop rotates

    /// Six requests whose address the service took with no date kept (an F7d build's), so all
    /// six are the backstop. The first launch tries five and none is taken; the second tries
    /// the sixth first, then the five that failed, in the order they were; the third, the last.
    /// Until Z2 the five that failed came first at every launch and the sixth waited behind them.
    func testABackstopThatFailedIsTriedAfterTheOthersAtTheNextLaunch() async throws {
        let hash = makePush(F4Store(FeedbackKeychainRecord()), Z2PushService(), gate: FeedbackCallGate(), log: FeedbackFailureLog())
            .sentHash(Self.address.map { String(format: "%02x", $0) }.joined())
        let requests = (1...6).map { number in
            FeedbackKeychainRecord.Request(reference: "TK-" + String(number), token: "token-" + String(number),
                                           sent: Date(timeIntervalSince1970: 1_700_000_000 + Double(number) * 60),
                                           push: true, pushSent: hash)
        }
        let store = F4Store(FeedbackKeychainRecord(requests: requests, attestKeyId: "kept-key", attestKeyAttested: true))
        let service = Z2PushService()

        func launch(at now: Date) async {
            let push = makePush(store, service, gate: FeedbackCallGate(), log: FeedbackFailureLog(), now: now)
            push.registerIfOn()
            await push.resending?.value
        }

        service.status = 500
        await launch(at: Self.now)
        XCTAssertEqual(service.pushTokens, (1...5).map { "token-" + String($0) })
        let tried = store.record.requests.filter { $0.pushTriedAt != nil }.map(\.reference)
        XCTAssertEqual(tried, ["TK-1", "TK-2", "TK-3", "TK-4", "TK-5"], "each that failed is marked as tried")
        XCTAssertEqual(store.record.requests[0].pushTriedAt, Self.now)
        XCTAssertNil(store.record.requests[0].pushSentAt, "the date the service took it is not changed")

        service.status = 200
        await launch(at: Self.now + 60)
        XCTAssertEqual(Array(service.pushTokens.suffix(5)), ["token-6", "token-1", "token-2", "token-3", "token-4"],
                       "the one never tried first, then those that failed")
        XCTAssertNil(store.record.requests[0].pushTriedAt, "taken: no longer marked as tried")
        XCTAssertEqual(store.record.requests[0].pushSentAt, Self.now + 60)

        await launch(at: Self.now + 120)
        XCTAssertEqual(Array(service.pushTokens.suffix(1)), ["token-5"], "the last at the launch after")
        XCTAssertEqual(service.pushTokens.count, 11)
    }

    /// What the item keeps for it is a date, and it goes wherever the hash goes.
    func testTheTriedDateIsKeptOnlyBesideTheSameHash() throws {
        let at = Self.now
        var record = FeedbackKeychainRecord(requests: [
            .init(reference: "TK-1", token: "token-1", sent: at, push: true, pushSent: "hash-a", pushSentAt: at - 900_000),
        ])
        record.markPushTried("TK-1", hash: "hash-b", at: at)
        XCTAssertNil(record.requests[0].pushTriedAt, "another address's hash: not marked")
        record.markPushTried("tk-1", hash: "hash-a", at: at)
        XCTAssertEqual(record.requests[0].pushTriedAt, at)

        let data = try JSONEncoder().encode(record)
        XCTAssertEqual(try JSONDecoder().decode(FeedbackKeychainRecord.self, from: data), record)
        let kept = try XCTUnwrap(((try JSONSerialization.jsonObject(with: data) as? [String: Any])?["requests"] as? [[String: Any]])?.first)
        XCTAssertEqual(Set(kept.keys), ["reference", "token", "sent", "push", "pushSent", "pushSentAt", "pushTriedAt"],
                       "a date, never an address")

        record.forgetPushSent("TK-1")
        XCTAssertNil(record.requests[0].pushTriedAt, "forgotten with the hash")
    }

    // MARK: - item 5: Check again after Microsoft's end

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    func testCheckAgainWithNobodySignedInAfterTheEndSaysTheEnd() async {
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger())
        XCTAssertNil(root.liveSession)
        let reads = ActivateFormReads(eligible: { await root.loadEligibleAccess() }, policy: { _ in .unknown },
                                      recheck: { id, access in await root.recheckPrivilegedRequest(id, for: access) })

        let state = ActivateFormState()
        state.signInAgain.windowEnd = { .customer("Contoso") }
        await state.recheck("r1", for: role, reads)
        XCTAssertTrue(state.lastCheckFailed)
        XCTAssertEqual(state.recheckSignInLine, SessionStanding.endedSentence(heard: .customer("Contoso")),
                       "the end, as the read says it")
        XCTAssertNotEqual(state.recheckSignInLine, ActivateFormState.recheckSignedOutLine)
        XCTAssertTrue(state.offersSignInAfterEnd, "with what the session check gives")

        // With no end heard: signed out, as Z1 left it.
        let signedOut = ActivateFormState()
        signedOut.signInAgain.windowEnd = { nil }
        await signedOut.recheck("r1", for: role, reads)
        XCTAssertEqual(signedOut.recheckSignInLine, ActivateFormState.recheckSignedOutLine)
        XCTAssertFalse(signedOut.offersSignInAfterEnd)
    }

    // MARK: - item 6: the header over a failure that may have arrived

    func testActivateConnectionAndServerFailuresSitUnderActivationNotConfirmed() {
        XCTAssertEqual(PrivilegedFailure(.transport, activation: true).header, "Activation Not Confirmed")
        XCTAssertEqual(PrivilegedFailure(.serviceError(status: 502, code: nil), activation: true).header, "Activation Not Confirmed")
        XCTAssertEqual(PrivilegedFailure(.serviceError(status: 504, code: "GatewayTimeout"), activation: true).header, "Activation Not Confirmed")
        XCTAssertEqual(PrivilegedFailure(.cancelled, activation: true).header, "Activation Not Confirmed", "as before")
        // What did not arrive, or was a read, keeps its header.
        XCTAssertEqual(PrivilegedFailure(.transport).header, "Couldn't Activate", "a read changed nothing")
        XCTAssertEqual(PrivilegedFailure(.serviceError(status: 502, code: nil)).header, "Couldn't Activate")
        XCTAssertEqual(PrivilegedFailure(.serviceError(status: 400, code: nil), activation: true).header, "Couldn't Activate")
        XCTAssertEqual(PrivilegedFailure(.notSent, activation: true).header, "Couldn't Activate")
    }

    // MARK: - item 7: an approval whose lookup was cancelled

    /// Through the real approvals service: the stage lookup's sign-in is closed, so the lookup
    /// is cancelled and the decision is not sent. The phone and the wrist say the decision
    /// wasn't sent, not "Nothing was sent".
    func testADecisionWhoseLookupWasCancelledSaysTheDecisionWasNotSent() async throws {
        await resetManagedConfiguration()
        let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
        let listed = try await DemoApprovalsProvider(latency: .zero).pending()
        let approval = try XCTUnwrap(listed.first)
        func service() -> ApprovalsService {
            let graph = GraphClient(auth: ClosedSignIn(), ledger: SharedSessionLedger(), sessionEnds: SessionEndRecord(defaults: nil))
            let log = InMemoryShiftLog()
            let runner = ActionRunner(graph: graph, gate: Z2NoRoles(), log: log, tenantId: { tenant })
            return ApprovalsService(graph: graph, runner: runner, log: log, tenantId: { tenant })
        }

        let model = ApprovalsModel(provider: service(), authenticate: { _ in .authenticated })
        let sent = await model.decide(approval, .deny, justification: "Not on the rota")
        XCTAssertFalse(sent)
        XCTAssertEqual(model.failures[approval.id], ApprovalsModel.decisionCancelledLine)
        XCTAssertEqual(ApprovalsModel.decisionCancelledLine, "Cancelled. Your decision wasn't sent.")
        XCTAssertNotEqual(model.failures[approval.id], ActionFailure.cancelled.description)

        let reply = await WatchHandlers.decide(service(), id: approval.id, approve: false, reason: "Not on the rota", known: [approval])
        XCTAssertEqual(reply.outcome, WatchReply.Outcome.failed)
        XCTAssertEqual(reply.message, ApprovalsModel.decisionCancelledLine)

        // Every other failure keeps its own words.
        XCTAssertEqual(ApprovalsModel.line(for: .notFound), ActionFailure.notFound.description)
    }
}
