import XCTest
import CryptoKit
import AuthKit
import LicensingKit
import NotificationsKit
import RelayKit
import ActionGateKit
import SavedSearchKit
@testable import TenantKeepOnCall

// The leftovers of W2 and W2b on the feedback item and the shelf (loop F7e, items 5 to 15),
// by value, on the real `AppRootModel` over a stand-in for the sign-in manager and stores of
// the test's own (the feedback item is a Keychain item under a service name of the test's):
//
// - Item 5: an erase owed is dated and given up seven days later.
// - Item 7: a switch to another organization drops the replies held in memory.
// - Item 8 holds since W2b (b8c6c21): the launch look reads the item for work before it takes
//   the gate, pinned by AppFileBatchTests' testALaunchWithNothingToSettleStartsNoWork.
// - Item 9: the app's inbox, made by `FeedbackInbox.live()`, hears the process's session ledger
//   and asks on opening at most once a minute.
// - Item 10: a sign-in that goes live gives an erase owed up.
// - Item 11: leaving the demo or a switch in one window keeps another window's kept draft and
//   its token. The window is the one the draft was sent in, not one that showed it later
//   (review note R1-1), and a send waiting at the gate keeps the token it writes (R1-4).
// - Review note R1-2: a restore that goes live gives an erase owed up, as a sign-in does.
// - Item 12: a failed ask on opening does not hold the next one off.
// - Item 13: the launch's work and a sign-in in the same process both go through the gate, so
//   the work removes nothing the new session wrote.
// - Item 14: a failed read of the item at the launch look is read again in the work's turn.
// - Item 15: a sign-in cache that cannot be read does not let an erase owed run.
//
// Item 6 (a call that waited behind an erase sends and writes nothing) is in FeedbackKitTests'
// FeedbackPushAddressTests and here, through the erase's own feedback step. Nothing reaches
// Microsoft or Kainor's services.

private let home = "11111111-1111-4111-8111-111111111111"
private let customer = "22222222-2222-4222-8222-222222222222"
private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                  username: "admin@contoso.com", objectId: "aaaaaaaa-0000-4000-8000-000000000001")

/// A stand-in for a Microsoft token issued in `tenant`. Nothing here checks its signature.
private func standInToken(issuedIn tenant: String) -> String {
    func part(_ object: [String: Any]) -> String {
        ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    return part(["alg": "RS256", "typ": "JWT"]) + "." + part(["tid": tenant]) + "." + part(["stand-in": true])
}

/// The sign-in library's cache, which every window's manager shares. `unreadable` is a cache
/// the library could not read: it lists nobody, as MSAL's account list does when it fails.
/// `listUnreadable` is one whose list of people could not be read at the launch look while the
/// restore still finds the person (review note R1-2).
private final class LaunchCache: @unchecked Sendable {
    private let lock = NSLock()
    private var kept: AdminAccount?
    private var failing = false
    private var listFailing = false
    init(_ account: AdminAccount?, unreadable: Bool = false, listUnreadable: Bool = false) {
        kept = account
        failing = unreadable
        listFailing = listUnreadable
    }
    var listUnreadable: Bool { lock.withLock { listFailing } }
    var account: AdminAccount? {
        get { lock.withLock { failing ? nil : kept } }
        set { lock.withLock { kept = newValue } }
    }
    var unreadable: Bool { lock.withLock { failing } }
}

/// The sign-in manager, stood in for, as AppFileBatchTests' is, answering `keptPeople` as the
/// real manager does: nil for a cache it could not read.
private actor LaunchSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private let cache: LaunchCache
    private var signedIn = SignedInPerson()
    private var operating: String?

    init(ledger: SharedSessionLedger, cache: LaunchCache) {
        self.ledger = ledger
        self.cache = cache
    }

    var currentAccount: AdminAccount? { signedIn.current(in: ledger) }
    var operatingTenantId: String? {
        guard let account = currentAccount else { return nil }
        return operating ?? account.tenantId.lowercased()
    }
    var currentSession: (account: AdminAccount, session: Int)? { signedIn.currentSession(in: ledger) }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var lastSessionStanding: SessionStanding? { nil }
    var grantedReadScopes: [String]? { nil }
    var pendingReadUpdate: ReadUpdate? { nil }
    func restoreSession() async -> AdminAccount? {
        guard let account = cache.account else { return nil }
        signedIn.set(account, in: ledger)
        return account
    }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        cache.account = person
        signedIn.set(person, in: ledger)
        return (person, nil)
    }
    func refuseSignIn(account: AdminAccount) async throws { removeEveryone() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws { operating = tenantId?.lowercased() }
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { end() }
    func forgetEveryone() async -> Bool { removeEveryone(); return true }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard let account = currentAccount else { throw AuthError.noAccount }
        return standInToken(issuedIn: account.tenantId)
    }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        try await token(scopes: scopes, allowInteractive: false)
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws { removeEveryone() }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, allowInteractive: allowInteractive)
    }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { true }
    /// As the real manager reads its registrations' caches: one it could not read lists nobody.
    var keepsAnyone: Bool { cache.account != nil }
    /// As the real manager's: nil when a cache could not be read.
    var keptPeople: Set<String>? {
        if cache.unreadable || cache.listUnreadable { return nil }
        return cache.account.map { [$0.id] } ?? []
    }

    private func removeEveryone() {
        cache.account = nil
        end()
    }

    private func end() {
        operating = nil
        ledger.endSession()
        signedIn.set(nil, in: ledger)
    }
}

/// The feedback item, as told, whose first read fails, as a Keychain read can.
private final class FailingFirstReadItem: FeedbackItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    private var failuresLeft = 1
    init(_ value: FeedbackKeychainRecord) { self.value = value }
    var record: FeedbackKeychainRecord { lock.withLock { value } }
    func load() throws -> FeedbackKeychainRecord {
        try lock.withLock {
            if failuresLeft > 0 {
                failuresLeft -= 1
                throw FeedbackKeychainError.readFailed(errSecInteractionNotAllowed)
            }
            return value
        }
    }
    func save(_ record: FeedbackKeychainRecord) throws { lock.withLock { value = record } }
    func erase() -> Bool { lock.withLock { value = FeedbackKeychainRecord() }; return true }
}

/// The feedback service: challenges, attestations and sends answered as the service does.
private final class LaunchFeedbackService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var paths: [String] = []
    var calls: [String] { lock.withLock { paths } }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        let path = request.url?.path ?? ""
        lock.withLock { paths.append(path) }
        switch path {
        case "/feedback/attest/challenge": return (try JSONSerialization.data(withJSONObject: ["challenge": "c"]), 200)
        case "/feedback/attest": return (Data("{}".utf8), 201)
        case "/feedback": return (try JSONSerialization.data(withJSONObject: ["reference": "TK-43"]), 201)
        default: return (Data("{}".utf8), 500)
        }
    }
}

@MainActor
final class FeedbackLaunchLeftoversTests: AppFileBatchTestCase {

    private func defaults() -> UserDefaults {
        let suite = "TenantKeepOnCallTests.f7e." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        return defaults
    }

    /// A feedback item of the test's own: one request, and one send's token kept for a relaunch.
    private func item() throws -> KeychainFeedbackStore {
        let store = KeychainFeedbackStore(service: KeychainFeedbackStore.service + ".tests.f7e", account: UUID().uuidString)
        addTeardownBlock { store.remove() }
        var record = FeedbackKeychainRecord(requests: [], attestKeyId: "kept-key", attestKeyAttested: true)
        record.add(FeedbackKeychainRecord.Request(reference: "TK-42", token: "reply-token-42", sent: Date()))
        record.keepPending(token: "pending-token-f7e", draft: FeedbackDraft(kind: .bug, text: "The list is empty", report: nil, email: ""))
        try store.save(record)
        return store
    }

    private func isGone(_ store: KeychainFeedbackStore) -> Bool {
        (try? store.load()) == FeedbackKeychainRecord()
    }

    /// Instant alerts, off, on a stand-in that answers everything.
    private func relay() throws -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.f7e.relay." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        var dependencies = RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(nil)), defaults: defaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { request in (Data("{}".utf8), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!) },
            push: { _ in }, reminder: { _ in })
        dependencies.turnedOffByOrganization = { false }
        dependencies.withholdAlertContent = { _ in }
        dependencies.notificationSettings = { .authorized }
        dependencies.askToNotify = { true }
        return RelayCoordinator(dependencies)
    }

    /// A window's root over a stand-in sign-in on `ledger` and `cache`, under Kainor's
    /// registrations, with the launch look over `item` and `owed`, not yet restored.
    private func window(ledger: SharedSessionLedger, cache: LaunchCache, item: any FeedbackItemStore,
                        owed: FeedbackEraseOwed, gate: FeedbackCallGate? = nil,
                        shelf: UnansweredFeedback? = nil) throws -> AppRootModel {
        let signIn = LaunchSignIn(ledger: ledger, cache: cache)
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger, relay: try relay(), signIn: signIn,
                                signOuts: SignOutsUnderWay(), signIns: SignInsUnderWay())
        root.registrationsInUse = RegistrationsInUse(defaults: nil)
        root.registrationStore = OrganizationRegistrationStore(defaults: defaults())
        root.managedSignIn = { .absent }
        root.tokenRequests = TokenRequestsInFlight()
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        root.appProtectionSigningOutStandIn = { _ in }
        root.askForFeedbackRepliesNow = {}
        root.feedbackShelf = shelf ?? UnansweredFeedback(ledger: ledger)
        root.feedbackInbox = F4.inbox(F4Service(), F4.store([]))
        root.feedbackAtLaunch = FeedbackAtLaunch(item: item, owed: owed, gate: gate ?? FeedbackCallGate(), inbox: { nil })
        root.observeSessionEnds()
        roots.append(root)
        return root
    }

    // MARK: - item 5: an erase owed is dated

    func testAnEraseOwedIsGivenUpAWeekAfterItBecameOwed() {
        let clock = F4Clock()
        let settings = defaults()
        let owed = FeedbackEraseOwed(defaults: settings, now: { clock.now })
        owed.owe()
        XCTAssertEqual(settings.object(forKey: FeedbackEraseOwed.key) as? Date, clock.now, "a date, naming nobody")
        clock.now += FeedbackEraseOwed.givenUpAfter - 1
        XCTAssertTrue(owed.isOwed)
        clock.now += 2
        XCTAssertFalse(owed.isOwed, "given up a week later")

        settings.set(true, forKey: FeedbackEraseOwed.key)
        XCTAssertFalse(owed.isOwed, "W2's undated flag is not owed")
        XCTAssertEqual(FeedbackEraseOwed.givenUpAfter, 7 * 24 * 60 * 60)
    }

    /// A launch with nobody signed in more than a week after the erase stopped waiting does not
    /// remove the item: requests sent since stay. Only a send's token left behind goes.
    func testALaunchAfterTheEraseWasGivenUpKeepsTheRequests() async throws {
        let item = try item()
        let clock = F4Clock()
        let owed = FeedbackEraseOwed(defaults: defaults(), now: { clock.now })
        owed.owe()
        clock.now += FeedbackEraseOwed.givenUpAfter + 1
        let root = try window(ledger: SharedSessionLedger(), cache: LaunchCache(nil), item: item, owed: owed)

        await root.restoreSession()
        await root.feedbackAtLaunch.work?.value

        let record = try item.load()
        XCTAssertEqual(record.requests.map(\.reference), ["TK-42"], "the requests stay")
        XCTAssertEqual(record.pendingSends, [])
    }

    // MARK: - item 10: a sign-in gives the erase up

    func testASignInThatGoesLiveGivesUpAnEraseOwed() async throws {
        let owed = FeedbackEraseOwed(defaults: defaults())
        owed.owe()
        let root = try window(ledger: SharedSessionLedger(), cache: LaunchCache(person), item: try item(), owed: owed)
        root.feedbackAtLaunch.settle(keepsAnyone: true) // looked, as a launch with someone kept
        XCTAssertTrue(owed.isOwed)

        await root.signIn()

        XCTAssertEqual(root.mode, .live(person))
        XCTAssertFalse(owed.isOwed, "a later launch with nobody signed in cannot erase this session's requests")
    }

    /// Review note R1-2: a restore that goes live gives an erase owed up too. The launch look
    /// could not read the cache's list, so nothing was erased, and the restore then found the
    /// person. They sign out; the next launch, with nobody kept, keeps the requests.
    func testARestoreThatGoesLiveGivesUpAnEraseOwed() async throws {
        let item = try item()
        let settings = defaults()
        let owed = FeedbackEraseOwed(defaults: settings)
        owed.owe()
        let ledger = SharedSessionLedger()
        let cache = LaunchCache(person, listUnreadable: true)
        let root = try window(ledger: ledger, cache: cache, item: item, owed: owed)

        await root.restoreSession()
        await root.feedbackAtLaunch.work?.value
        XCTAssertEqual(root.mode, .live(person))
        XCTAssertFalse(owed.isOwed, "the restored session's requests are not erased at a later launch")

        await root.signOut()
        XCTAssertEqual(root.mode, .signedOut)
        let nextLaunch = try window(ledger: SharedSessionLedger(), cache: LaunchCache(nil), item: item,
                                    owed: FeedbackEraseOwed(defaults: settings))
        await nextLaunch.restoreSession()
        await nextLaunch.feedbackAtLaunch.work?.value
        XCTAssertTrue(nextLaunch.feedbackAtLaunch.looked)
        XCTAssertEqual(try item.load().requests.map(\.reference), ["TK-42"], "the requests stay")
    }

    // MARK: - item 13: the launch's work and a sign-in both go through the gate

    /// A push call out holds the gate at a launch with nobody kept and an erase owed: the
    /// launch's work waits in line. The person signs in, which gives the owed erase up, and
    /// sends a request, which waits behind the work. Once the call is done the work removes the
    /// item as it was owed, the request sent in the new session is kept after it, and nothing
    /// is owed.
    func testTheLaunchWorkAndASignInInTheSameProcessBothGoThroughTheGate() async throws {
        let item = try item()
        let owed = FeedbackEraseOwed(defaults: defaults())
        owed.owe()
        let gate = FeedbackCallGate()
        await gate.enter()
        var held = true
        defer { if held { gate.leave() } }
        let root = try window(ledger: SharedSessionLedger(), cache: LaunchCache(nil), item: item, owed: owed, gate: gate)

        await root.restoreSession()
        XCTAssertNotNil(root.feedbackAtLaunch.work, "the work waits in line")
        await root.signIn()
        XCTAssertEqual(root.mode, .live(person))
        XCTAssertFalse(owed.isOwed)

        let service = LaunchFeedbackService()
        let sender = FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: item,
                                    failures: FeedbackFailureLog(), gate: gate)
        let send = Task { await sender.send(FeedbackDraft(kind: .bug, text: "The list is empty", report: nil, email: "")) }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(service.calls, [], "the session's send waits behind the launch's work")
        XCTAssertEqual(try item.load().requests.map(\.reference), ["TK-42"], "nothing removed while the call holds the gate")

        gate.leave()
        held = false
        await root.feedbackAtLaunch.work?.value
        let outcome = await send.value

        XCTAssertEqual(outcome, .sent(reference: "TK-43", kept: true))
        let record = try item.load()
        XCTAssertEqual(record.requests.map(\.reference), ["TK-43"], "the owed erase took TK-42, and the new session's request stays")
        XCTAssertEqual(record.pendingSends, [])
        XCTAssertFalse(owed.isOwed)
    }

    // MARK: - item 14: a failed read at the launch look

    func testAFailedReadOfTheItemAtTheLaunchLookIsTriedAgainInTheWorksTurn() async throws {
        var record = FeedbackKeychainRecord(requests: [F4.request(1)], attestKeyId: "kept-key", attestKeyAttested: true)
        record.keepPending(token: "pending-token-f7e", draft: FeedbackDraft(kind: .bug, text: "The list is empty", report: nil, email: ""))
        let item = FailingFirstReadItem(record)
        let atLaunch = FeedbackAtLaunch(item: item, owed: FeedbackEraseOwed(defaults: defaults()), gate: FeedbackCallGate(), inbox: { nil })

        atLaunch.settle(keepsAnyone: false)
        XCTAssertNotNil(atLaunch.work, "a read that failed is not taken as nothing to do")
        await atLaunch.work?.value

        XCTAssertEqual(item.record.pendingSends, [], "the stale token went at the second read")
        XCTAssertEqual(item.record.requests.map(\.reference), ["TK-1"])
    }

    // MARK: - item 15: a sign-in cache that cannot be read

    func testASignInCacheThatCannotBeReadDoesNotLetAnOwedEraseRun() async throws {
        let item = try item()
        let owed = FeedbackEraseOwed(defaults: defaults())
        owed.owe()
        let root = try window(ledger: SharedSessionLedger(), cache: LaunchCache(person, unreadable: true), item: item, owed: owed)

        await root.restoreSession()
        await root.feedbackAtLaunch.work?.value

        XCTAssertTrue(root.feedbackAtLaunch.looked)
        XCTAssertNil(root.feedbackAtLaunch.work)
        XCTAssertFalse(isGone(item), "someone may still be signed in")
        XCTAssertEqual(try item.load().pendingSends.count, 1)
        XCTAssertTrue(owed.isOwed, "carried out at a launch whose cache is read and holds nobody")
    }

    // MARK: - item 6, through the erase's own step

    /// A threads read asks for its turn while the organization's erase waits for a call out,
    /// so the read is in line behind the erase. The erase removes the item; the read then sends
    /// nothing and does not write the item back with a new App Attest key ID.
    func testAReadInLineBehindTheErasesStepDoesNotWriteTheItemBack() async throws {
        let item = try item()
        let gate = FeedbackCallGate()
        await gate.enter() // a call out
        let reached = Reached()
        let inbox = FeedbackInbox(store: item, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: LaunchFeedbackService(), attest: F4Attest(), store: item,
                           failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate)
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("F7eErase." + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let erase = OrganizationErase.over(
            alerts: try relay(), signIns: { true }, meter: RevealMeter(store: InMemoryRevealLedgerStore()),
            licence: EntitlementManager(store: InMemoryEntitlementStore(), client: F7eNoLicence()),
            tenants: InMemoryTenantStore(), preferences: InMemoryNotificationPreferencesStore(),
            shiftLog: FileShiftLog(directory: folder), searches: SavedSearchLibrary(store: MemorySavedSearchStore([])),
            filesAndSettings: { reached.done = true; return true }, tours: TourWindows(), feedback: item, inbox: inbox,
            feedbackGate: gate, eraseOwed: FeedbackEraseOwed(defaults: defaults()))

        let erasing = Task { await erase.run() }
        // The feedback step follows the files and settings with no suspension before it asks
        // for its turn, so once they are done it is in line.
        await waitUntil { reached.done }
        let service = LaunchFeedbackService()
        let sender = FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: item,
                                    failures: FeedbackFailureLog(), gate: gate)
        let read = Task { await sender.threads(tokens: ["reply-token-42"]) }
        for _ in 0..<20 { await Task.yield() }
        gate.leave()

        let complete = await erasing.value
        let result = await read.value
        XCTAssertTrue(complete)
        XCTAssertEqual(result.failure, .keychain)
        XCTAssertEqual(service.calls, [], "no challenge, attestation or read went")
        XCTAssertTrue(isGone(item), "not written back with a key ID")
    }

    /// The erase's step when its wait runs out (review finding R2-1 of F7e): a call is out past
    /// the limit and a threads read is in line behind it. The erase removes the item without its
    /// turn and owes the removal; once the call out ends, the read in line sends nothing and
    /// writes nothing, and the trailing removal settles what was owed.
    func testAReadInLineWhenTheErasesWaitRunsOutSendsAndWritesNothing() async throws {
        let item = try item()
        let gate = FeedbackCallGate()
        let owed = FeedbackEraseOwed(defaults: defaults())
        await gate.enter() // a call out, past the erase's limit
        let service = LaunchFeedbackService()
        let sender = FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: item,
                                    failures: FeedbackFailureLog(), gate: gate)
        let read = Task { await sender.threads(tokens: ["reply-token-42"]) }
        for _ in 0..<20 { await Task.yield() }

        let inbox = FeedbackInbox(store: item, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: LaunchFeedbackService(), attest: F4Attest(), store: item,
                           failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate)
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("F7eEraseTimedOut." + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let erase = OrganizationErase.over(
            alerts: try relay(), signIns: { true }, meter: RevealMeter(store: InMemoryRevealLedgerStore()),
            licence: EntitlementManager(store: InMemoryEntitlementStore(), client: F7eNoLicence()),
            tenants: InMemoryTenantStore(), preferences: InMemoryNotificationPreferencesStore(),
            shiftLog: FileShiftLog(directory: folder), searches: SavedSearchLibrary(store: MemorySavedSearchStore([])),
            filesAndSettings: { true }, tours: TourWindows(), feedback: item, inbox: inbox,
            feedbackGate: gate, feedbackWait: .milliseconds(50), eraseOwed: owed)

        let complete = await erase.run()
        XCTAssertTrue(complete)
        XCTAssertTrue(isGone(item), "removed without its turn")
        XCTAssertTrue(owed.isOwed, "the wait ran out")

        gate.leave() // the call out ends
        let result = await read.value
        XCTAssertEqual(result.failure, .keychain)
        XCTAssertEqual(service.calls, [], "no challenge, attestation or read went")
        await waitUntil { !owed.isOwed }
        XCTAssertTrue(isGone(item), "not written back with a key ID")
    }

    // MARK: - item 7: a switch drops the replies held in memory

    func testASwitchToAnotherOrganizationDropsTheRepliesHeldInMemory() async throws {
        let service = F4Service()
        service.answer = { request, _ in
            F4Service.threadsAnswer(["token-1": F4.thread("TK-1", status: "planned", replies: [
                F4.kainor("Thanks, it's planned.", at: "2026-12-08T10:00:00+00:00")])])(request)
        }
        let root = try window(ledger: SharedSessionLedger(), cache: LaunchCache(person), item: try item(),
                              owed: FeedbackEraseOwed(defaults: defaults()))
        let inbox = F4.inbox(service, F4.store([F4.request(1)]))
        root.feedbackInbox = inbox
        await root.restoreSession()
        await inbox.refresh(.opened)
        XCTAssertEqual(inbox.replies("TK-1").count, 1)

        let stayed = await root.stayInCurrentTenant()
        XCTAssertEqual(stayed, .switched)
        XCTAssertEqual(inbox.replies("TK-1").count, 1, "staying keeps them")

        let switched = await root.switchTenant(to: customer)
        XCTAssertEqual(switched, .switched)
        XCTAssertEqual(inbox.replies("TK-1"), [], "no reply read in the other organization is kept")
        XCTAssertEqual(inbox.statusWords("TK-1"), "Not Checked Yet")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-1"], "the list is the item's, and stays")
    }

    /// A read out when the organization changes keeps nothing it read.
    func testAReadOutWhenTheOrganizationChangesKeepsNothing() async throws {
        let service = F4HeldService(threads: ["token-1": F4.thread("TK-1", status: "planned")])
        let inbox = F4.inbox(service, F4.store([F4.request(1)]))
        let read = Task { await inbox.refresh(.opened) }
        await waitFor(within: .seconds(2), every: .milliseconds(1)) { service.calls != 0 }
        inbox.organizationChanged()
        service.release()
        _ = await read.value
        XCTAssertNil(inbox.thread("TK-1"))
    }

    // MARK: - item 11: the shelf by window

    /// Two Send Feedback screens, one in each window, each sent with its answer lost, so the
    /// shelf keeps both with their tokens.
    private func keptSends(on shelf: UnansweredFeedback, store: PendingItem,
                           windows: (ObjectIdentifier, ObjectIdentifier)) async -> (SendFeedbackModel, SendFeedbackModel) {
        let first = open(shelf, store)
        let second = open(shelf, store)
        first.window = windows.0
        second.window = windows.1
        first.text = "Request from the first window"
        second.text = "Request from the second window"
        await first.send()
        await second.send()
        return (first, second)
    }

    /// A Send Feedback screen opened on `shelf`, whose sends' answers are lost.
    private func open(_ shelf: UnansweredFeedback, _ store: PendingItem, gate: FeedbackCallGate? = nil) -> SendFeedbackModel {
        SendFeedbackModel.opened(buildRoute: .inApp(F4.base), organizationTurnedOff: { false }, shelf: shelf) { base in
            if let gate {
                return FeedbackSender(base: base, transport: LostService(), attest: F4Attest(), store: store,
                                      failures: FeedbackFailureLog(), gate: gate)
            }
            return FeedbackSender(base: base, transport: LostService(), attest: F4Attest(), store: store, failures: FeedbackFailureLog())
        }
    }

    /// Review note R1-1: a draft sent in the first window and then shown by a screen in the
    /// second stays the first window's, so leaving the demo there lets it go with its token.
    func testADraftShownInAnotherWindowIsStillLetGoWhereItWasSent() async throws {
        let store = PendingItem()
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store, gate: FeedbackCallGate())
        let first = FirstWindow(), second = FirstWindow()
        let sent = open(shelf, store).shown(in: ObjectIdentifier(first))
        sent.text = "Request from the first window"
        await sent.send()
        XCTAssertEqual(store.record.pendingSends.count, 1)

        let inSecond = open(shelf, store).shown(in: ObjectIdentifier(second))
        XCTAssertIdentical(inSecond, sent, "the second window's screen shows the kept draft")

        shelf.demoLeft(in: ObjectIdentifier(first))
        XCTAssertNil(shelf.model, "let go where it was sent, the demo's draft does not outlive the demo")
        XCTAssertEqual(store.record.pendingSends, [])
    }

    /// The other way: a draft sent in the second window and shown in the first stays when the
    /// first leaves the demo or switches organization.
    func testADraftShownInAnotherWindowStaysWhenThatWindowLetsGo() async throws {
        let store = PendingItem()
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store, gate: FeedbackCallGate())
        let first = FirstWindow(), second = FirstWindow()
        let sent = open(shelf, store).shown(in: ObjectIdentifier(second))
        sent.text = "Request from the second window"
        await sent.send()
        let token = try XCTUnwrap(sent.unansweredToken)

        XCTAssertIdentical(open(shelf, store).shown(in: ObjectIdentifier(first)), sent)
        shelf.demoLeft(in: ObjectIdentifier(first))
        shelf.letGoOfEverything(in: ObjectIdentifier(first))

        XCTAssertIdentical(shelf.model, sent, "the second window's draft stays")
        XCTAssertEqual(store.record.pendingSends.map(\.token), [token], "and its token")
    }

    /// Review note R1-4: the second window's first send waits at the gate, so its token is not
    /// in the item yet, when the first window leaves the demo. Its send then fails unanswered
    /// and writes its token; the removal in the gate's turn, after it, leaves that token.
    func testASendWaitingAtTheGateInAnotherWindowKeepsItsToken() async throws {
        let store = PendingItem()
        let gate = FeedbackCallGate()
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store, gate: gate)
        let first = FirstWindow(), second = FirstWindow()
        let ours = open(shelf, store, gate: gate).shown(in: ObjectIdentifier(first))
        let theirs = open(shelf, store, gate: gate).shown(in: ObjectIdentifier(second))
        ours.text = "Request from the first window"
        theirs.text = "Request from the second window"
        await ours.send()
        XCTAssertEqual(store.record.pendingSends.count, 1)

        await gate.enter() // a call out
        var held = true
        defer { if held { gate.leave() } }
        let sending = Task { await theirs.send() }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(theirs.state, .sending)
        XCTAssertNil(theirs.unansweredToken, "waiting at the gate, with no token in the item yet")

        shelf.demoLeft(in: ObjectIdentifier(first))
        XCTAssertEqual(store.record.pendingSends, [], "the first window's token went at once")
        for _ in 0..<20 { await Task.yield() }
        gate.leave()
        held = false
        await sending.value
        // The shelf's removal had its turn after the send.
        await gate.enter()
        gate.leave()

        let token = try XCTUnwrap(theirs.unansweredToken)
        XCTAssertIdentical(shelf.model, theirs)
        XCTAssertEqual(store.record.pendingSends.map(\.token), [token], "the second window's token stays")
    }

    func testLeavingTheDemoInOneWindowKeepsAnotherWindowsDraftAndToken() async throws {
        let store = PendingItem()
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store, gate: FeedbackCallGate())
        let first = FirstWindow(), second = FirstWindow()
        let (_, theirs) = await keptSends(on: shelf, store: store, windows: (ObjectIdentifier(first), ObjectIdentifier(second)))
        XCTAssertEqual(store.record.pendingSends.count, 2)
        let theirToken = try XCTUnwrap(theirs.unansweredToken)

        shelf.demoLeft(in: ObjectIdentifier(first))

        XCTAssertIdentical(shelf.model, theirs, "the other window's draft stays")
        XCTAssertNil(shelf.other(than: theirs), "this window's is let go")
        XCTAssertEqual(store.record.pendingSends.map(\.token), [theirToken], "and only this window's token is removed")

        shelf.letGoOfEverything(in: ObjectIdentifier(second))
        XCTAssertNil(shelf.model)
        XCTAssertEqual(store.record.pendingSends, [])
    }

    /// Z1 (F7e's review, R2-3): iOS discarding the first window's scene lets go of the draft
    /// kept there, with its token; the second window's draft and token stay, and a scene the
    /// shelf never heard of lets go of nothing. Until Z1 only a session end let it go.
    func testADiscardedWindowsDraftIsLetGoAndAnotherWindowsStays() async throws {
        let store = PendingItem()
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store, gate: FeedbackCallGate())
        let first = FirstWindow(), second = FirstWindow()
        let (ours, theirs) = await keptSends(on: shelf, store: store, windows: (ObjectIdentifier(first), ObjectIdentifier(second)))
        shelf.window(ObjectIdentifier(first), inScene: "scene-first")
        shelf.window(ObjectIdentifier(second), inScene: "scene-second")
        let theirToken = try XCTUnwrap(theirs.unansweredToken)
        XCTAssertNotNil(ours.unansweredToken)
        XCTAssertEqual(store.record.pendingSends.count, 2)

        shelf.scenesDiscarded(["scene-unknown"])
        XCTAssertIdentical(shelf.model, ours, "a scene the shelf never heard of lets go of nothing")
        XCTAssertEqual(store.record.pendingSends.count, 2)

        shelf.scenesDiscarded(["scene-first"])
        XCTAssertIdentical(shelf.model, theirs, "the other window's draft stays")
        XCTAssertNil(shelf.other(than: theirs), "the discarded window's is let go")
        XCTAssertEqual(store.record.pendingSends.map(\.token), [theirToken], "and only its token is removed")

        shelf.scenesDiscarded(["scene-first"])
        XCTAssertIdentical(shelf.model, theirs, "discarded again, nothing more goes")
        shelf.scenesDiscarded(["scene-second"])
        XCTAssertNil(shelf.model)
        XCTAssertEqual(store.record.pendingSends, [])
    }

    /// Z2 (Z1's review, R1-2): the shelf follows the scene session, not the root model. A
    /// draft kept by a scene's first root model is let go when that scene, reconnected with a
    /// new root model since, is discarded, and when the new root leaves the demo; a draft kept
    /// in another scene stays. Until Z2 the scene remembered only its newest root, so the older
    /// draft waited for a session end.
    func testAReconnectedScenesOlderDraftFollowsTheScene() async throws {
        for leaving in ["discarded", "demoLeft"] {
            let store = PendingItem()
            let shelf = UnansweredFeedback(ledger: SharedSessionLedger(), store: store, gate: FeedbackCallGate())
            let before = FirstWindow(), other = FirstWindow(), after = FirstWindow()
            let (older, theirs) = await keptSends(on: shelf, store: store, windows: (ObjectIdentifier(before), ObjectIdentifier(other)))
            shelf.window(ObjectIdentifier(before), inScene: "scene-one")
            shelf.window(ObjectIdentifier(other), inScene: "scene-two")
            // The scene reconnects with a new root model.
            shelf.window(ObjectIdentifier(after), inScene: "scene-one")
            XCTAssertNotNil(older.unansweredToken)
            let theirToken = try XCTUnwrap(theirs.unansweredToken)

            if leaving == "discarded" {
                shelf.scenesDiscarded(["scene-one"])
            } else {
                shelf.demoLeft(in: ObjectIdentifier(after))
            }
            XCTAssertIdentical(shelf.model, theirs, "the older draft of the scene is let go: " + leaving)
            XCTAssertNil(shelf.other(than: theirs), leaving)
            XCTAssertEqual(store.record.pendingSends.map(\.token), [theirToken], "only that scene's token goes: " + leaving)
        }
    }

    /// Through a window's root: leaving the demo there keeps a draft kept in another window.
    func testAWindowLeavingTheDemoKeepsAnotherWindowsDraft() async throws {
        let ledger = SharedSessionLedger()
        let store = PendingItem()
        let shelf = UnansweredFeedback(ledger: ledger, store: store, gate: FeedbackCallGate())
        let root = try window(ledger: ledger, cache: LaunchCache(nil), item: try item(),
                              owed: FeedbackEraseOwed(defaults: defaults()), shelf: shelf)
        let other = try window(ledger: ledger, cache: LaunchCache(nil), item: try item(),
                               owed: FeedbackEraseOwed(defaults: defaults()), shelf: shelf)
        root.enterDemoMode()
        let (_, theirs) = await keptSends(on: shelf, store: store, windows: (root.feedbackWindow, other.feedbackWindow))
        XCTAssertEqual(store.record.pendingSends.count, 2)

        await root.signOut()

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertIdentical(shelf.model, theirs)
        XCTAssertEqual(store.record.pendingSends.map(\.token), [try XCTUnwrap(theirs.unansweredToken)])
        XCTAssertNil(shelf.other(than: theirs))
    }

    // MARK: - item 12: a failed ask on opening (Z1: it holds the next one off a minute)

    /// Z1 (F7e's review, R1-3): a read on opening that failed, a 429 or a 500, holds the next
    /// ask on opening off for a minute, as one that went through does, so a Help row drawn
    /// again while reads fail does not ask at every redraw. From F7e until Z1 a failed ask held
    /// nothing off.
    func testAFailedAskOnOpeningHoldsTheNextOneOffAMinute() async {
        for failing in [429, 500] {
            let service = F4Service()
            service.answer = { _, _ in (failing, ["error": failing == 429 ? "rate_limited" : "internal"]) }
            let clock = F4Clock()
            let store = F4.store([F4.request(1)])
            let gate = FeedbackCallGate()
            let inbox = FeedbackInbox(store: store, route: { .inApp(F4.base) }, makeSender: { base in
                FeedbackSender(base: base, transport: service, attest: F4Attest(), store: store, failures: FeedbackFailureLog(), gate: gate)
            }, gate: gate, now: { clock.now }, openedGap: FeedbackInbox.openedGap)

            let first = await inbox.refresh(.opened)
            XCTAssertTrue(first)
            XCTAssertNotNil(inbox.listLine, "\(failing)")
            clock.now += FeedbackInbox.openedGap - 1
            let tooSoon = await inbox.refresh(.opened)
            XCTAssertFalse(tooSoon, "a failed ask holds the next one on opening for a minute: \(failing)")
            XCTAssertEqual(service.requests(to: "/feedback/threads").count, 1)

            service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1")])(request) }
            clock.now += 1
            let later = await inbox.refresh(.opened)
            XCTAssertTrue(later, "a minute on, it asks again: \(failing)")
            XCTAssertNil(inbox.listLine)
            XCTAssertEqual(service.requests(to: "/feedback/threads").count, 2)
        }
    }

    // MARK: - item 9: the app's inbox

    /// `FeedbackInbox.live()`, with a test's item, route and service: it asks on opening at
    /// most once a minute, and the process's session ledger drops what it read. Take the gap
    /// or the ledger out of `live()` and this fails.
    func testTheAppsInboxHearsTheProcessLedgerAndAsksOnOpeningAMinuteApart() async throws {
        let ledger = SharedSessionLedger.process
        try XCTSkipIf(ledger.anyoneActs || ledger.person != nil,
                      "someone is signed in in the test host, and their session is not ended for a test")
        let service = F4Service()
        service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1", status: "planned")])(request) }
        let store = F4.store([F4.request(1)])
        let gate = FeedbackCallGate()
        let inbox = FeedbackInbox.live(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: F4Attest(), store: store, failures: FeedbackFailureLog(), gate: gate)
        })

        let first = await inbox.refresh(.opened)
        XCTAssertTrue(first)
        XCTAssertEqual(inbox.statusWords("TK-1"), "Planned")
        let scrolledBack = await inbox.refresh(.opened)
        XCTAssertFalse(scrolledBack, "inside the minute")

        ledger.endSession()
        XCTAssertNil(inbox.thread("TK-1"), "the process's session end dropped it")
        XCTAssertEqual(service.requests(to: "/feedback/threads").count, 1)
        // The shelf's pass through the app's gate after the end, so it does not land later.
        await FeedbackCallGate.shared.enter()
        FeedbackCallGate.shared.leave()
    }
}

@MainActor
private final class Reached {
    var done = false
}

/// A window, for the shelf's tests: only its identity is used.
private final class FirstWindow {}

/// The seventh Keychain item, as told.
private final class PendingItem: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value = FeedbackKeychainRecord(attestKeyId: "kept-key", attestKeyAttested: true)
    var record: FeedbackKeychainRecord { lock.withLock { value } }
    func load() throws -> FeedbackKeychainRecord { record }
    func save(_ record: FeedbackKeychainRecord) throws { lock.withLock { value = record } }
}

/// The feedback service, whose answer to every send is lost.
private final class LostService: FeedbackTransport, @unchecked Sendable {
    func perform(_ request: URLRequest) async throws -> (Data, Int) { throw URLError(.networkConnectionLost) }
}

private struct F7eNoLicence: EntitlementFetching {
    struct NotHere: Error {}
    func fetch(tenantId: String) async throws -> EntitlementResponse { throw NotHere() }
}
