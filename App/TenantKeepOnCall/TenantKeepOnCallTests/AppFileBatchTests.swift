import XCTest
import CryptoKit
import AuthKit
import LicensingKit
import NotificationsKit
import RelayKit
import ActionGateKit
import SavedSearchKit
import ManagedConfigKit
import PrivilegedAccessKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// W1: the queued edits to TenantKeepOnCallApp.swift, in one loop (2026-12-09).
//
// F3b: an organization's erase (an Intune selective wipe with or without a window, a disabled
// or deleted account) removes the seventh Keychain item, the feedback item; a plain sign-out
// keeps it. F3d: leaving the demo and a switch of organization let go of a kept Send Feedback
// draft; replies are asked for outside the demo. L10: a window opened while a sign-out
// finishes waits for it; the sign-out's Intune step leaves a session that began after it.
// L8: while the person signs out, the watch is told so. A5d: a tenant pin refusal hands
// Instant alerts over. C11: Activate from a demo device or person.
//
// Each runs the real `AppRootModel`, with a stand-in for the sign-in manager on a ledger of
// the test's own, and stores of the test's own: the feedback item is a Keychain item under a
// service name of the test's, never the app's. Nothing reaches Microsoft, Kainor's alert
// service or Kainor's feedback service.
//
// What no test here reaches: the app's own erase stores (`OrganizationErase.appsOwn`, which
// would erase the simulator's copy of the app). The feedback step is `over`'s, run here on a
// test item, and `over` takes the item with no default, so `appsOwn` cannot leave it out and
// still build; that it names the app's item rather than another is held by reading. The SwiftUI calls that start the reply ask at launch and on coming to the
// front, that configure the watch when sign-out begins, and that give the demo's device and
// person screens their Activate sheet; Microsoft's Intune App SDK itself.

private let home = "11111111-1111-4111-8111-111111111111"
private let customer = "22222222-2222-4222-8222-222222222222"
private let elsewhere = "33333333-3333-4333-8333-333333333333"
private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                  username: "admin@contoso.com", objectId: "aaaaaaaa-0000-4000-8000-000000000001")

/// MSAL 1.9.0's key names, as `MSALError.m` defines them.
private let msal = SessionStanding.AnswerKeys(
    domain: "MSALErrorDomain", codes: "MSALSTSErrorCodesKey", description: "MSALErrorDescriptionKey",
    oauthError: "MSALOAuthErrorKey", subError: "MSALOAuthSubErrorKey")

/// A stand-in for a Microsoft token issued in `tenant`. Nothing here checks its signature.
private func standInToken(issuedIn tenant: String) -> String {
    func part(_ object: [String: Any]) -> String {
        ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    return part(["alg": "RS256", "typ": "JWT"]) + "." + part(["tid": tenant]) + "." + part(["stand-in": true])
}

/// The sign-in library's cache, which every window's manager shares.
private final class SharedCache: @unchecked Sendable {
    private let lock = NSLock()
    private var kept: AdminAccount?
    init(_ account: AdminAccount?) { kept = account }
    var account: AdminAccount? {
        get { lock.withLock { kept } }
        set { lock.withLock { kept = newValue } }
    }
}

/// The sign-in manager, stood in for, acting as the person on the ledger as the real one
/// does (`SignedInPerson`). A restore finds whoever the shared cache holds; a sign-out removes
/// every account from it and ends the session in the ledger. A switch moves the organization
/// worked in. `earlierToken` is what a sign-in hands back for whoever turned Instant alerts on.
private actor StandInSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private let cache: SharedCache
    private let earlierToken: String?
    private var signedIn = SignedInPerson()
    private var operating: String?
    private(set) var signOuts = 0

    init(ledger: SharedSessionLedger, cache: SharedCache, earlierToken: String? = nil) {
        self.ledger = ledger
        self.cache = cache
        self.earlierToken = earlierToken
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
        return (person, earlierToken)
    }
    func refuseSignIn(account: AdminAccount) async throws { removeEveryone() }
    func refuseRestore(account: AdminAccount) async throws { end() }
    func setActiveTenant(_ tenantId: String?) async throws {
        operating = tenantId?.lowercased()
    }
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
    func signOut(account: AdminAccount) async throws {
        signOuts += 1
        removeEveryone()
    }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, allowInteractive: allowInteractive)
    }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { true }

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

/// Kainor's alert service, stood in for. Keeps each request's method and token. The phone's
/// removal (DELETE) is held until the test lets it go when `holdsRemovals`; everything else is
/// answered with success at once.
private final class AlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [CheckedContinuation<Void, Never>] = []
    private var received: [(method: String, token: String)] = []
    private let holdsRemovals: Bool
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    init(holdsRemovals: Bool) { self.holdsRemovals = holdsRemovals }

    func send(_ request: URLRequest) async -> (Data, URLResponse) {
        let token = (request.value(forHTTPHeaderField: "Authorization") ?? "").replacingOccurrences(of: "Bearer ", with: "")
        lock.withLock { received.append((request.httpMethod ?? "", token)) }
        if holdsRemovals, request.httpMethod == "DELETE" {
            await withCheckedContinuation { continuation in
                lock.withLock { held.append(continuation) }
            }
        }
        let body: [String: Any] = ["tenantId": home, "label": "Contoso", "senderKey": senderKey,
                                   "breakGlassAccounts": 0, "canConfigure": true]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        return (data, HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }

    var calls: [(method: String, token: String)] { lock.withLock { received } }
    var isHoldingRemoval: Bool { lock.withLock { !held.isEmpty } }

    /// Lets the oldest held removal go.
    func release() {
        let continuation: CheckedContinuation<Void, Never>? = lock.withLock {
            held.isEmpty ? nil : held.removeFirst()
        }
        continuation?.resume()
    }
}

/// Microsoft Graph, stood in for: every request is answered at once with an empty list.
private final class EmptyGraph: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"value":[]}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [EmptyGraph.self]
        return URLSession(configuration: configuration)
    }
}

/// Never asked: an erase does not reach Kainor's licence service.
private struct NoLicenceService: EntitlementFetching {
    struct NotHere: Error {}
    func fetch(tenantId: String) async throws -> EntitlementResponse { throw NotHere() }
}

@MainActor
class AppFileBatchTestCase: XCTestCase {
    private var connectionBefore: (() -> URLSession)?
    private var preferencesBefore: (any NotificationPreferencesStoring)?
    var roots: [AppRootModel] = []

    override func setUp() async throws {
        try await super.setUp()
        await resetManagedConfiguration()
        connectionBefore = AppRootModel.LiveSession.makeConnectionSession
        AppRootModel.LiveSession.makeConnectionSession = { EmptyGraph.session() }
        preferencesBefore = AlertsRunner.preferencesStore
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore()
    }

    override func tearDown() async throws {
        roots.forEach { $0.wentToBackground() }
        roots = []
        if let preferencesBefore { AlertsRunner.preferencesStore = preferencesBefore }
        if let connectionBefore { AppRootModel.LiveSession.makeConnectionSession = connectionBefore }
        await resetManagedConfiguration()
        try await super.tearDown()
    }

    /// Instant alerts on `service`: off, or on and turned on by `registeredAs`.
    fileprivate func alerts(_ service: AlertService, registeredAs: String? = nil) throws -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.appFileBatch.relay." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        var state: RelayState?
        if let registeredAs {
            state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                               deviceToken: String(repeating: "ab", count: 32), environment: "sandbox", pins: [home: "pinned"])
            let saved = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: home)
            defaults.set(try JSONEncoder().encode(saved), forKey: RelayCoordinator.stateKey)
            defaults.set(RelayCoordinator.digest(registeredAs), forKey: RelayCoordinator.personKey)
        }
        var dependencies = RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: defaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { await service.send($0) }, push: { _ in }, reminder: { _ in })
        dependencies.turnedOffByOrganization = { false }
        dependencies.withholdAlertContent = { _ in }
        dependencies.notificationSettings = { .authorized }
        dependencies.askToNotify = { true }
        return RelayCoordinator(dependencies)
    }

    /// A window's root over a stand-in sign-in on `ledger` and `cache`, under Kainor's
    /// registrations, hearing every session that ends in it, not yet restored.
    fileprivate func window(ledger: SharedSessionLedger, cache: SharedCache, signOuts: SignOutsUnderWay,
                            relay: RelayCoordinator, earlierToken: String? = nil,
                            sessionEnds: SessionEndRecord = SessionEndRecord(defaults: nil)) -> (AppRootModel, StandInSignIn) {
        let signIn = StandInSignIn(ledger: ledger, cache: cache, earlierToken: earlierToken)
        let root = AppRootModel(sessionEnds: sessionEnds, ledger: ledger, relay: relay, signIn: signIn,
                                signOuts: signOuts, signIns: SignInsUnderWay())
        root.registrationsInUse = RegistrationsInUse(defaults: nil)
        let suite = "TenantKeepOnCallTests.appFileBatch.store." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        root.registrationStore = OrganizationRegistrationStore(defaults: defaults)
        root.managedSignIn = { .absent }
        root.tokenRequests = TokenRequestsInFlight()
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        root.appProtectionSigningOutStandIn = { _ in }
        root.askForFeedbackRepliesNow = {}
        root.feedbackShelf = UnansweredFeedback(ledger: ledger)
        root.observeSessionEnds()
        roots.append(root)
        return (root, signIn)
    }

    /// Waits until `condition` holds, failing at the line that waited after 5 seconds.
    func waitUntil(file: StaticString = #filePath, line: UInt = #line, _ condition: () -> Bool) async {
        await waitFor(within: .seconds(5), every: .milliseconds(10), file: file, line: line, condition)
    }
}

/// The feedback service, holding its answer to a send until `release()`, as a slow
/// connection does, then answering it with the reference TK-43.
@MainActor
private final class Flag {
    var done = false
}

private final class HeldSendService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var open = false
    private var made = 0

    var calls: Int { lock.lock(); defer { lock.unlock() }; return made }
    func release() { lock.lock(); open = true; lock.unlock() }
    private var isOpen: Bool { lock.lock(); defer { lock.unlock() }; return open }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        lock.lock(); made += 1; lock.unlock()
        while !isOpen { try await Task.sleep(nanoseconds: 1_000_000) }
        return (try JSONSerialization.data(withJSONObject: ["reference": "TK-43"]), 201)
    }
}

// MARK: - F3b: an organization's erase removes the feedback item

@MainActor
final class FeedbackItemEraseTests: AppFileBatchTestCase {

    /// A feedback item of the test's own, holding one request and an attested key, removed
    /// when the test ends.
    private func feedbackItem() throws -> KeychainFeedbackStore {
        let store = KeychainFeedbackStore(service: KeychainFeedbackStore.service + ".tests.w1", account: UUID().uuidString)
        addTeardownBlock { store.remove() }
        var record = FeedbackKeychainRecord(requests: [], attestKeyId: "kept-key", attestKeyAttested: true)
        record.add(FeedbackKeychainRecord.Request(reference: "TK-42", token: "reply-token-42", sent: Date(), push: false))
        try store.save(record)
        XCTAssertEqual(try store.load().requests.map(\.reference), ["TK-42"], "the item is there to start with")
        return store
    }

    /// Whether the item is gone: nothing at its service and account.
    private func isGone(_ store: KeychainFeedbackStore) -> Bool {
        var query = store.baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        return SecItemCopyMatching(query as CFDictionary, &item) == errSecItemNotFound
    }

    /// My Requests' list over `item`, as the app's inbox is over the app's item.
    private func inbox(_ item: KeychainFeedbackStore, gate: FeedbackCallGate) -> FeedbackInbox {
        FeedbackInbox(store: item, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: F4Service(), attest: F4Attest(), store: item, failures: FeedbackFailureLog(), gate: gate)
        }, gate: gate)
    }

    /// The erase over stores of the test's own, built by `OrganizationErase.over` as the app
    /// builds its own: `item` as the feedback item, `inbox` as the list on screen and `gate`
    /// as the feedback service's one-call-at-a-time gate.
    private func erase(signIns: @escaping @MainActor () async -> Bool = { true }, item: KeychainFeedbackStore,
                       inbox: FeedbackInbox? = nil, gate: FeedbackCallGate? = nil) throws -> OrganizationErase {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("W1Erase." + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let gate = gate ?? FeedbackCallGate()
        return OrganizationErase.over(
            alerts: try alerts(AlertService(holdsRemovals: false)), signIns: signIns,
            meter: RevealMeter(store: InMemoryRevealLedgerStore()),
            licence: EntitlementManager(store: InMemoryEntitlementStore(), client: NoLicenceService()),
            tenants: InMemoryTenantStore(), preferences: InMemoryNotificationPreferencesStore(),
            shiftLog: FileShiftLog(directory: folder), searches: SavedSearchLibrary(store: MemorySavedSearchStore([])),
            filesAndSettings: { true }, tours: TourWindows(),
            feedback: item, inbox: inbox ?? self.inbox(item, gate: gate), feedbackGate: gate)
    }

    func testTheEraseRemovesTheFeedbackItemAndIsComplete() async throws {
        let item = try feedbackItem()
        let complete = try await erase(item: item).run()
        XCTAssertTrue(complete)
        XCTAssertTrue(isGone(item), "the seventh Keychain item")
    }

    func testAFeedbackItemLeftBehindIsNotComplete() async throws {
        let complete = await OrganizationErase(
            alertKey: { true }, signIns: { true }, revealMeter: { true }, entitlement: { true }, tenants: { true },
            preferences: { true }, feedback: { false }, heldInMemory: {}, filesAndSettings: { true }).run()
        XCTAssertFalse(complete, "as for any other item the erase could not remove")
    }

    /// The list on screen is read again from the item once it is gone, so no request's
    /// reference stays in My Requests.
    func testTheEraseEmptiesTheListOnScreen() async throws {
        let item = try feedbackItem()
        let gate = FeedbackCallGate()
        let list = inbox(item, gate: gate)
        list.reload()
        XCTAssertEqual(list.requests.map(\.reference), ["TK-42"])
        let complete = try await erase(item: item, inbox: list, gate: gate).run()
        XCTAssertTrue(complete)
        XCTAssertEqual(list.requests, [])
    }

    /// R1-2: a send to the feedback service is waiting on its answer when the erase runs. The
    /// send loaded the record before its call and saves it after the answer; the erase waits
    /// its turn behind it, so the item is still gone afterwards rather than written back with
    /// its reply tokens and key ID.
    func testAFeedbackCallInFlightDoesNotWriteTheItemBackAfterTheErase() async throws {
        let item = try feedbackItem()
        let gate = FeedbackCallGate()
        let service = HeldSendService()
        let sender = FeedbackSender(base: F4.base, transport: service, attest: F4Attest(), store: item,
                                    failures: FeedbackFailureLog(), gate: gate)
        let send = Task { await sender.send(FeedbackDraft(kind: .bug, text: "The list is empty", report: nil, email: "")) }
        await waitUntil { service.calls == 1 }

        let erase = try erase(item: item, gate: gate)
        let finished = Flag()
        let erasing = Task { () -> Bool in
            let complete = await erase.run()
            finished.done = true
            return complete
        }
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertFalse(finished.done, "the erase waits for the call that holds the record")
        service.release()

        let outcome = await send.value
        XCTAssertEqual(outcome, .sent(reference: "TK-43", kept: true), "the send saved its record before the erase")
        let complete = await erasing.value
        XCTAssertTrue(complete)
        XCTAssertTrue(isGone(item), "not written back by the send that was in flight")
    }

    func testRemovingAnItemThatIsNotThereCountsAsGone() throws {
        let store = KeychainFeedbackStore(service: KeychainFeedbackStore.service + ".tests.w1", account: UUID().uuidString)
        XCTAssertTrue(store.erase())
    }

    /// An Intune selective wipe that finds a window: that window's erase, which runs over
    /// the stores it is given, and the item goes.
    func testAWipeThroughAWindowRemovesTheFeedbackItem() async throws {
        let item = try feedbackItem()
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger: ledger, cache: SharedCache(person), signOuts: SignOutsUnderWay(),
                               relay: try alerts(AlertService(holdsRemovals: false)))
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person))
        root.eraseStandIn = nil
        root.eraseStoresStandIn = { signIns in (try? self.erase(signIns: signIns, item: item))! }
        var withoutWindow = 0
        let complete = await OrganizationWipe.run(
            for: "person", window: { _ in root }, erase: { await $0.eraseForOrganization() },
            withoutWindow: {
                withoutWindow += 1
                return OrganizationErase(alertKey: { true }, signIns: { true }, revealMeter: { true }, entitlement: { true },
                                         tenants: { true }, preferences: { true }, feedback: { true }, heldInMemory: {},
                                         filesAndSettings: { true })
            })
        XCTAssertTrue(complete)
        XCTAssertEqual(withoutWindow, 0)
        XCTAssertTrue(isGone(item))
        XCTAssertEqual(root.mode, .signedOut)
    }

    /// An Intune selective wipe in a launch with no window: the erase with none, over the
    /// same list, and the item goes.
    func testAWipeWithNoWindowRemovesTheFeedbackItem() async throws {
        let item = try feedbackItem()
        let erase = try erase(item: item)
        let complete = await OrganizationWipe.run(
            for: "person", window: { _ in AppRootModel?.none }, erase: { _ in XCTFail("no window"); return false },
            withoutWindow: { erase })
        XCTAssertTrue(complete)
        XCTAssertTrue(isGone(item))
    }

    /// A disabled or deleted account, heard in the background and acted on in front: the
    /// window's erase, and the item goes.
    func testADisabledOrDeletedAccountsEraseRemovesTheFeedbackItem() async throws {
        for code in [50057, 50034] {
            let item = try feedbackItem()
            let ledger = SharedSessionLedger()
            let suite = "TenantKeepOnCallTests.appFileBatch.ends." + UUID().uuidString
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
            let kept = SessionEndRecord(defaults: defaults)
            let refused = NSError(domain: "MSALErrorDomain", code: -50002, userInfo: [
                "MSALErrorDescriptionKey": "User interaction is required", "MSALOAuthErrorKey": "invalid_grant",
                "MSALSTSErrorCodesKey": [NSNumber(value: code)]])
            _ = kept.hear(refused, keys: msal, askedIn: home, home: home,
                          ask: ledger.ask(through: .read, interactive: false), ledger: ledger)
            let noObjectId = AdminAccount(id: person.id, tenantId: home, username: person.username)
            let (root, _) = window(ledger: ledger, cache: SharedCache(noObjectId), signOuts: SignOutsUnderWay(),
                                   relay: try alerts(AlertService(holdsRemovals: false)), sessionEnds: kept)
            root.eraseStandIn = nil
            root.eraseStoresStandIn = { signIns in (try? self.erase(signIns: signIns, item: item))! }
            root.beginShowing(noObjectId)

            let acted = await root.actOnRecordedEnd(for: noObjectId)

            XCTAssertTrue(acted, String(code))
            XCTAssertEqual(root.mode, .signedOut, String(code))
            XCTAssertTrue(isGone(item), "erased, as for an Intune wipe: \(code)")
        }
    }

    /// A sign-out is not an erase: the person's own requests, their references and reply
    /// tokens, stay on the phone.
    func testAPlainSignOutKeepsTheFeedbackItem() async throws {
        let item = try feedbackItem()
        let ledger = SharedSessionLedger()
        let (root, signIn) = window(ledger: ledger, cache: SharedCache(person), signOuts: SignOutsUnderWay(),
                                    relay: try alerts(AlertService(holdsRemovals: false)))
        var erased = 0
        root.eraseStandIn = { erased += 1; return true }
        root.eraseStoresStandIn = { signIns in erased += 1; return (try? self.erase(signIns: signIns, item: item))! }
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person))

        await root.signOut()

        let signedOut = await signIn.signOuts
        XCTAssertEqual(signedOut, 1)
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(erased, 0)
        XCTAssertFalse(isGone(item))
        XCTAssertEqual(try item.load().requests.map(\.token), ["reply-token-42"])
    }
}

// MARK: - F3d: a kept draft, and the daily ask for replies

@MainActor
final class KeptFeedbackDraftTests: AppFileBatchTestCase {

    /// A Send Feedback screen with something typed, kept on `shelf` as after a send with no answer.
    private func keep(on shelf: UnansweredFeedback) -> SendFeedbackModel {
        let model = SendFeedbackModel(route: .emailOnly(.notInThisBuild), sender: nil)
        model.text = "The device list stops at the second page"
        shelf.keep(model)
        XCTAssertIdentical(shelf.model, model)
        return model
    }

    /// Item 1: leaving the demo ends no session in the ledger, so the shelf would keep the
    /// draft by itself; it is let go.
    func testLeavingTheDemoLetsGoOfAKeptDraft() async throws {
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger: ledger, cache: SharedCache(nil), signOuts: SignOutsUnderWay(),
                               relay: try alerts(AlertService(holdsRemovals: false)))
        root.enterDemoMode()
        _ = keep(on: root.feedbackShelf)
        let endsBefore = ledger.ended

        await root.signOut()

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(ledger.ended, endsBefore, "no session ended in the ledger")
        XCTAssertNil(root.feedbackShelf.model, "the draft and its token went with the demo")
    }

    /// Item 2: a switch to another organization lets go of it; staying where the session is
    /// does not.
    func testASwitchToAnotherOrganizationLetsGoOfAKeptDraft() async throws {
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger: ledger, cache: SharedCache(person), signOuts: SignOutsUnderWay(),
                               relay: try alerts(AlertService(holdsRemovals: false)))
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person))

        let kept = keep(on: root.feedbackShelf)
        let stayed = await root.stayInCurrentTenant()
        XCTAssertEqual(stayed, .switched)
        XCTAssertIdentical(root.feedbackShelf.model, kept, "staying keeps it")

        let switched = await root.switchTenant(to: customer)
        XCTAssertEqual(switched, .switched)
        XCTAssertEqual(root.liveSession?.tenantId, customer)
        XCTAssertNil(root.feedbackShelf.model, "not carried into another organization")

        _ = keep(on: root.feedbackShelf)
        let back = await root.switchTenant(to: nil)
        XCTAssertEqual(back, .switched)
        XCTAssertNil(root.feedbackShelf.model, "nor back home")
    }

    /// Item 2, in the demo: a switch of sample customer lets go of it, as a live switch does.
    func testASwitchOfSampleCustomerLetsGoOfAKeptDraft() async throws {
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger: ledger, cache: SharedCache(nil), signOuts: SignOutsUnderWay(),
                               relay: try alerts(AlertService(holdsRemovals: false)))
        root.enterDemoMode()
        let kept = keep(on: root.feedbackShelf)
        XCTAssertNil(root.switchDemoCustomer(to: AppRootModel.DemoCustomer.contoso.rawValue))
        XCTAssertIdentical(root.feedbackShelf.model, kept, "the same sample customer keeps it")
        XCTAssertNil(root.switchDemoCustomer(to: AppRootModel.DemoCustomer.fabrikam.rawValue))
        XCTAssertNil(root.feedbackShelf.model)
    }

    /// Items 6 and 7: replies are asked for when the app asks (at launch and on coming to the
    /// front), signed in or out, and never in the demo.
    func testRepliesAreAskedForOutsideTheDemoOnly() async throws {
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger: ledger, cache: SharedCache(person), signOuts: SignOutsUnderWay(),
                               relay: try alerts(AlertService(holdsRemovals: false)))
        var asked = 0
        root.askForFeedbackRepliesNow = { asked += 1 }

        root.askForFeedbackReplies()
        await waitUntil { asked == 1 }
        XCTAssertEqual(asked, 1, "signed out")

        await root.restoreSession()
        root.askForFeedbackReplies()
        await waitUntil { asked == 2 }
        XCTAssertEqual(asked, 2, "signed in")

        var inFront = false
        root.inFrontStandIn = { inFront }
        root.askForFeedbackReplies()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(asked, 2, "not from the background")
        inFront = true

        await root.signOut()
        root.enterDemoMode()
        root.askForFeedbackReplies()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(asked, 2, "not in the demo")
    }
}

// MARK: - L10: a window opened while a sign-out finishes, and the Intune step

@MainActor
final class SignOutWindowLeftoversTests: AppFileBatchTestCase {

    /// R2-2: an iPad window opened while a sign-out is finishing in another waits for it,
    /// saying "Signing out…", and then finds nobody, rather than restoring the session being
    /// signed out and dropping to the sign-in screen a moment later.
    func testAWindowOpenedWhileASignOutFinishesWaitsForIt() async throws {
        let ledger = SharedSessionLedger()
        let cache = SharedCache(person)
        let signOuts = SignOutsUnderWay()
        let service = AlertService(holdsRemovals: true)
        let (first, _) = window(ledger: ledger, cache: cache, signOuts: signOuts,
                                relay: try alerts(service, registeredAs: person.id))
        await first.restoreSession()
        XCTAssertEqual(first.mode, .live(person))

        let signingOut = Task { await first.signOut() }
        await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(first.isSigningOut)

        // A second window opens.
        let (second, _) = window(ledger: ledger, cache: cache, signOuts: signOuts,
                                 relay: try alerts(AlertService(holdsRemovals: false)))
        let restoring = Task { await second.restoreSession() }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(second.mode, .signedOut, "not restored inside the sign-out")
        XCTAssertNil(second.liveSession)
        XCTAssertTrue(second.signOutFinishing, "the signed-out screen says Signing out…")
        XCTAssertEqual(second.showingSession, 0, "it never showed a session")

        service.release()
        await signingOut.value
        await restoring.value
        XCTAssertEqual(second.mode, .signedOut, "the sign-out removed the person, so nobody is restored")
        XCTAssertNil(second.liveSession)
        XCTAssertEqual(second.showingSession, 0)
        XCTAssertFalse(second.isRestoringSession)
        XCTAssertFalse(second.signOutFinishing)
    }

    /// R2-3: the sign-out's Intune step leaves a session that began after the sign-out did
    /// (the person restored again in this window after the removal failed and left them
    /// cached), and still tells Intune when nothing came in between.
    func testTheIntuneStepActsOnlyOnTheSessionItBeganWith() async throws {
        let ledger = SharedSessionLedger()
        let service = AlertService(holdsRemovals: true)
        let (root, signIn) = window(ledger: ledger, cache: SharedCache(person), signOuts: SignOutsUnderWay(),
                                    relay: try alerts(service, registeredAs: person.id))
        var told: [String] = []
        root.appProtectionSigningOutStandIn = { told.append($0) }
        await root.restoreSession()

        let signingOut = Task { await root.signOut() }
        await waitUntil { service.isHoldingRemoval }
        // The session ends elsewhere, and a new one begins in this window.
        ledger.endSession()
        await waitUntil { root.mode == .signedOut }
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person), "a new session")

        service.release()
        await signingOut.value
        XCTAssertEqual(told, [], "Intune is not told the person left the session that began after the sign-out")
        let signedOut = await signIn.signOuts
        XCTAssertEqual(signedOut, 0)
        XCTAssertEqual(root.mode, .live(person))

        // A sign-out with nothing in between tells Intune, once. Instant alerts went off with
        // the first sign-out, so nothing is held this time.
        await root.signOut()
        XCTAssertEqual(told, [try XCTUnwrap(person.objectId)])
        XCTAssertEqual(root.mode, .signedOut)
    }
}

// MARK: - L8 item 1: the watch while the person signs out

@MainActor
final class WatchWhileSigningOutTests: AppFileBatchTestCase {

    func testWhileSigningOutTheWatchIsToldSoAndSendsNothing() async throws {
        let ledger = SharedSessionLedger()
        let service = AlertService(holdsRemovals: true)
        let (root, _) = window(ledger: ledger, cache: SharedCache(person), signOuts: SignOutsUnderWay(),
                               relay: try alerts(service, registeredAs: person.id))
        XCTAssertNil(root.liveWatchHandlers(activationEnabled: true), "nothing signed out")
        await root.restoreSession()
        XCTAssertNotNil(root.liveWatchHandlers(activationEnabled: true), "the session's")

        let signingOut = Task { await root.signOut() }
        await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(root.isSigningOut)
        let handlers = try XCTUnwrap(root.liveWatchHandlers(activationEnabled: true))

        let glance = await handlers.glance()
        XCTAssertEqual(glance.problem, AppRootModel.watchSigningOutLine)
        XCTAssertEqual(glance.problem, "TenantKeep is signing out on your iPhone.")
        XCTAssertEqual(glance.tenant, "", "no organization named")
        XCTAssertTrue(glance.eligible.isEmpty, "nothing offered to activate")
        XCTAssertTrue(glance.approvals.isEmpty)
        let activated = await handlers.activate("role-1", "On-call work", 1)
        XCTAssertEqual(activated.outcome, .failed)
        XCTAssertEqual(activated.message, "TenantKeep is signing out on your iPhone, so nothing was activated.")
        let decided = await handlers.decide("request-1", true, "")
        XCTAssertEqual(decided.outcome, .failed)
        XCTAssertEqual(decided.message, "TenantKeep is signing out on your iPhone, so nothing was approved or denied.")

        service.release()
        await signingOut.value
        XCTAssertNil(root.liveWatchHandlers(activationEnabled: true), "signed out: the watch is told to sign in")
    }

    func testTheWordsFollowTheRules() {
        for line in [AppRootModel.watchSigningOutLine, AppRootModel.watchSigningOutDecideMessage,
                     AppRootModel.watchSigningOutActivateMessage] {
            XCTAssertFalse(line.contains("\u{2014}"), line)
            XCTAssertFalse(line.contains("!"), line)
        }
    }
}

// MARK: - A5d item 2: the tenant pin refusal hands Instant alerts over

@MainActor
final class TenantPinRefusalAlertsTests: AppFileBatchTestCase {

    private func pin(_ tenant: String) {
        UserDefaults.standard.set(["tenant.pin": tenant], forKey: ManagedConfiguration.userDefaultsKey)
    }

    /// A sign-in from outside the organization's pinned tenant does not start a session, so
    /// the hand-over a session start makes is made here: Instant alerts that someone else
    /// turned on, on this phone, are turned off with that person's own token.
    func testAPinRefusalTurnsTheEarlierPersonsAlertsOffWithTheirToken() async throws {
        pin(elsewhere)
        XCTAssertEqual(ManagedConfigStore.read().tenantPin, elsewhere)
        let service = AlertService(holdsRemovals: false)
        let alerts = try alerts(service, registeredAs: "person-1")
        XCTAssertTrue(alerts.phone.isOn)
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger: ledger, cache: SharedCache(nil), signOuts: SignOutsUnderWay(), relay: alerts,
                               earlierToken: "token-of-person-1")
        await root.restoreSession()

        await root.signIn()

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(root.signInError, "Your organization has set TenantKeep to work only with its own Microsoft tenant. Sign in with your work account there.")
        XCTAssertEqual(service.calls.map(\.method), ["DELETE"])
        XCTAssertEqual(service.calls.map(\.token), ["token-of-person-1"])
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertNil(alerts.registrant)
    }

    /// No earlier token, as when the person signing in is the one who turned them on:
    /// nothing is sent and Instant alerts stay as they were.
    func testAPinRefusalWithNoEarlierTokenLeavesInstantAlertsAlone() async throws {
        pin(elsewhere)
        let service = AlertService(holdsRemovals: false)
        let alerts = try alerts(service, registeredAs: person.id)
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger: ledger, cache: SharedCache(nil), signOuts: SignOutsUnderWay(), relay: alerts)
        await root.restoreSession()

        await root.signIn()

        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertTrue(service.calls.isEmpty)
        XCTAssertTrue(alerts.phone.isOn)
    }
}

// MARK: - C11: Activate from a demo device or person

@MainActor
final class DemoActivateSheetTests: XCTestCase {

    func testTheDemoSheetIsTheDemoScreenAsASheet() async throws {
        let make = try XCTUnwrap(AppRootView.demoActivateSheet(DemoPrivilegedAccessProvider(), moduleOn: true))
        let sheet = make()
        XCTAssertTrue(sheet.isDemo, "the demo provider behind every closure")
        XCTAssertFalse(sheet.isEmbedded, "a sheet, with its own Cancel and Done")
        XCTAssertNil(sheet.requestConsent, "nothing asks Microsoft")
        XCTAssertNil(sheet.signInAfterEnd)
        let eligible = try await sheet.loadEligible().get()
        XCTAssertFalse(eligible.isEmpty, "the demo's roles")
    }

    func testNotOfferedWhenPrivilegedAccessIsOff() {
        XCTAssertNil(AppRootView.demoActivateSheet(DemoPrivilegedAccessProvider(), moduleOn: false))
    }
}
