import XCTest
import CryptoKit
import ActionGateKit
import ApprovalsKit
import AuthKit
import CredentialKit
import ManagedConfigKit
import NotificationsKit
import RelayKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// The app target's own tests, run inside the app on a simulator (second review, R2-30). Until
// 2.1 every guard in the app target was held by a test that reads its source as text, and the
// second review's break-it runs passed with those guards broken. These run the code instead.

/// Approvals that only count what is sent.
private actor CountingApprovals: ApprovalsProviding {
    private(set) var decisions = 0
    let waiting: [PendingApproval]
    init(waiting: [PendingApproval]) { self.waiting = waiting }
    func pending() async throws -> [PendingApproval] { waiting }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        decisions += 1
        return .requested(requestId: nil)
    }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

final class WatchPrivilegedAccessTests: XCTestCase {
    private let request = PendingApproval(id: "r-1", kind: .role, approvalId: "a-1", requester: "Sam Rivera",
                                          requesterUPN: "sam@example.com", target: "Global Reader", justification: "Ticket",
                                          ticket: nil, requested: Date(), start: nil, duration: "PT1H")

    override func setUp() async throws { await resetManagedConfiguration() }

    override func tearDown() async throws { await resetManagedConfiguration() }

    /// R2-3: an organization that turned Privileged Access off gets no decision from the wrist.
    func testADecisionIsRefusedBeforeAnythingIsSentWhenPrivilegedAccessIsOff() async {
        UserDefaults.standard.set(["modules.disabled": ["privilegedAccess"]], forKey: ManagedConfiguration.userDefaultsKey)
        let approvals = CountingApprovals(waiting: [request])
        let reply = await WatchHandlers.decide(approvals, id: request.id, approve: true, reason: "On call", known: [request])
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, WatchHandlers.privilegedAccessOffMessage)
        let sent = await approvals.decisions
        XCTAssertEqual(sent, 0)
    }

    func testADecisionIsSentWhenPrivilegedAccessIsOn() async {
        let approvals = CountingApprovals(waiting: [request])
        let reply = await WatchHandlers.decide(approvals, id: request.id, approve: true, reason: "On call", known: [request])
        XCTAssertEqual(reply.outcome, .done)
        let sent = await approvals.decisions
        XCTAssertEqual(sent, 1)
    }
}

@MainActor
final class InstantAlertsSignOutTests: XCTestCase {
    /// R2-18: sign-out gives up waiting for a token after its limit.
    func testTheWaitForATokenHasALimitOfItsOwn() async {
        let started = Date()
        let late: String? = await RelayCoordinator.within(seconds: 0.2) {
            try? await Task.sleep(for: .seconds(5))
            return "late"
        }
        XCTAssertNil(late)
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
        let quick: String? = await RelayCoordinator.within(seconds: 2) { "now" }
        XCTAssertEqual(quick, "now")
    }

    /// R2-9: who turned Instant alerts on is kept as a digest, the same for the same person.
    func testThePersonIsKeptAsADigest() {
        let a = RelayCoordinator.digest("AAAA-1111.TENANT")
        XCTAssertEqual(a, RelayCoordinator.digest("aaaa-1111.tenant"))
        XCTAssertNotEqual(a, RelayCoordinator.digest("bbbb-2222.tenant"))
        XCTAssertEqual(a.count, 64)
        XCTAssertFalse(a.contains("aaaa"))
    }
}

@MainActor
final class TemporaryAccessPassLogTests: XCTestCase {
    /// R2-22: a pass that may exist is logged as not known, and a refusal as a refusal.
    func testAPassLostOnTheWayIsNotKnownAndARefusalIsARefusal() {
        if case .failed(let failure) = UserActionsModel.passOutcome(for: .transport(status: 0)) {
            XCTAssertTrue(failure.mayHaveHappened)
        } else { XCTFail("expected a failure") }
        if case .failed(let failure) = UserActionsModel.passOutcome(for: .decodeFailure) {
            XCTAssertTrue(failure.mayHaveHappened, "Microsoft accepted it; the answer could not be read")
        } else { XCTFail("expected a failure") }
        if case .failed(let failure) = UserActionsModel.passOutcome(for: .throttled(retryAfter: 5)) {
            XCTAssertFalse(failure.mayHaveHappened)
        } else { XCTFail("expected a failure") }
        XCTAssertEqual(UserActionsModel.passOutcome(for: .notAuthorized), .notAuthorized(eligible: []))
    }
}

/// Kainor's alert service, stood in for: it answers each request as told and keeps what it
/// was sent. Nothing in these tests reaches the real service.
private final class StandInAlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var received: [URLRequest] = []
    private var status = 200
    private var answersFor = "t-home"
    /// Run while a registration is on its way, as something else on the phone could be.
    private var meanwhile: (@Sendable () -> Void)?
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    /// How the next requests are answered: `status`, and on 200 a registration for `tenant`.
    func answer(status: Int = 200, for tenant: String = "t-home", meanwhile: (@Sendable () -> Void)? = nil) {
        lock.withLock {
            self.status = status
            answersFor = tenant
            self.meanwhile = meanwhile
        }
    }

    func send(_ request: URLRequest) -> (Data, URLResponse) {
        let (status, tenant, meanwhile) = lock.withLock { () -> (Int, String, (@Sendable () -> Void)?) in
            received.append(request)
            return (self.status, answersFor, self.meanwhile)
        }
        meanwhile?()
        let body: [String: Any] = status == 200
            ? ["tenantId": tenant, "label": "Contoso", "senderKey": senderKey, "breakGlassAccounts": 0, "canConfigure": true]
            : [:]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        return (data, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
    }

    /// The break-glass list each registration carried, in order: nil where it sent none.
    var lists: [[String]?] {
        lock.withLock { received }.filter { $0.httpMethod == "POST" }.map { request in
            let json = request.httpBody.flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any] ?? [:]
            return json["breakGlass"] as? [String]
        }
    }

    /// How many times the phone asked to be removed.
    var removals: Int { lock.withLock { received }.filter { $0.httpMethod == "DELETE" }.count }

    /// Each request's method and the Microsoft token it carried, in order.
    var tokens: [(method: String, token: String)] {
        lock.withLock { received }.map { request in
            (request.httpMethod ?? "", (request.value(forHTTPHeaderField: "Authorization") ?? "").replacingOccurrences(of: "Bearer ", with: ""))
        }
    }
}

/// Holds the first caller of `first()` until `release()`, and lets every later one pass. Put
/// where turning Instant alerts off waits on Microsoft for its token, it lets a test act while
/// turning off waits.
@MainActor
private final class Hold {
    private var held: CheckedContinuation<Void, Never>?
    private var watcher: CheckedContinuation<Void, Never>?
    private var used = false

    func first() async {
        guard !used else { return }
        used = true
        await withCheckedContinuation { continuation in
            held = continuation
            watcher?.resume()
            watcher = nil
        }
    }

    /// Returns once the first caller is held.
    func untilHeld() async {
        guard !used else { return }
        await withCheckedContinuation { watcher = $0 }
    }

    func release() {
        held?.resume()
        held = nil
    }
}

/// V2.1-PLAN.md, item 6, decided by Connor on 2026-11-24: removing the organization's last
/// break-glass account, on a phone whose administrator may change its list, asks first, then
/// sends Kainor's alert service an empty list once. A list never filled sends nothing. A clear
/// goes only with the registration it was confirmed under, by the person who confirmed it.
/// Each test runs Instant alerts' own code, over stand-ins for the alert key, the service and
/// the app's settings, so none touches this simulator's alert key or calls the real service.
@MainActor
final class BreakGlassListClearingTests: XCTestCase {
    private let contoso = NotificationTenant(id: "t-home", label: "contoso.com")

    /// The preferences on this phone: `t-home` with `accounts`, and a confirmed clear waiting
    /// to be sent there when `pending`; `t-other`, with none, and a clear waiting when
    /// `otherPending`.
    private func store(_ accounts: [String], pending: Bool = false, otherPending: Bool = false) -> InMemoryNotificationPreferencesStore {
        InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: "t-home", label: "contoso.com", enabled: true, kinds: [.breakGlassSignIn],
                                   breakGlassUPNs: accounts, breakGlassClearPending: pending),
            TenantAlertPreferences(tenantId: "t-other", label: "fabrikam.com", enabled: true, kinds: [.breakGlassSignIn],
                                   breakGlassClearPending: otherPending),
        ]))
    }

    private func kept(_ store: InMemoryNotificationPreferencesStore, _ tenant: String = "t-home") -> TenantAlertPreferences? {
        (try? store.load())?.tenant(tenant)
    }

    /// Instant alerts over stand-ins: an alert key in memory, settings of their own, `store`
    /// for the preferences and `service` for Kainor's alert service. When `registered`, they
    /// were turned on as `registeredAs` and the service answered for `t-home`, saying whether
    /// this administrator may change the list; otherwise no answer is kept, as after a turn-off,
    /// or a reinstall, which keeps the Keychain and loses the app's other settings. The session
    /// is `signedIn`'s, in `t-home`, with `managed` as the organization's accounts from Intune.
    /// Its tokens are issued in `tokenIssuedIn`, as during a switch of organization they can
    /// be in another one than the session's; nil gives a token whose organization cannot be read.
    private func relay(_ store: InMemoryNotificationPreferencesStore, _ service: StandInAlertService,
                       registered: Bool = true, registeredAs: String? = "person-1", signedIn: String? = "person-1",
                       canConfigure: Bool = true, managed: [String] = [], tokenIssuedIn: String? = "t-home") -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.instantAlerts." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let defaults = UserDefaults(suiteName: suite)!
        let state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                               deviceToken: String(repeating: "ab", count: 32), environment: "sandbox",
                               pins: registered ? ["t-home": "pinned"] : [:])
        if registered {
            let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: canConfigure, tenantId: "t-home")
            defaults.set(try? JSONEncoder().encode(answer), forKey: RelayCoordinator.stateKey)
            if let registeredAs { defaults.set(RelayCoordinator.digest(registeredAs), forKey: RelayCoordinator.personKey) }
        }
        let coordinator = RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: defaults, preferences: store,
            send: { service.send($0) }, push: { _ in }, reminder: { _ in }))
        coordinator.setup = InstantAlertsSetup(
            token: { _ in tokenIssuedIn.map { Self.token(["tid": $0]) } ?? "stand-in" }, tenantId: "t-home",
            watching: { _, own in TenantAlertPreferences.cleanUPNs(own + managed) },
            person: { signedIn })
        return coordinator
    }

    /// A stand-in for a Microsoft token carrying `claims`: a header, the claims and a
    /// signature, each base64url, as Entra's are. Nothing here checks its signature, and the
    /// stand-in service does not read it.
    private static func token(_ claims: [String: Any]) -> String {
        func part(_ object: [String: Any]) -> String {
            ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        return part(["alg": "RS256", "typ": "JWT"]) + "." + part(claims) + "." + part(["stand-in": true])
    }

    /// One registration, as the daily check-in or Update makes it.
    private func register(_ alerts: RelayCoordinator) async throws {
        let setup = try XCTUnwrap(alerts.setup)
        await alerts.register(try alerts.phone.pairingCode(), setup: setup, interactive: false, quiet: true)
    }

    /// A clear waiting for `t-home` with no accounts left, written into what is stored as
    /// confirming one writes it.
    private func waitingClear(in store: InMemoryNotificationPreferencesStore) {
        var all = (try? store.load()) ?? NotificationPreferences()
        var home = all.tenant("t-home") ?? TenantAlertPreferences(tenantId: "t-home", label: "contoso.com")
        home.breakGlassUPNs = []
        home.breakGlassClearPending = true
        all.upsert(home)
        try? store.save(all)
    }

    /// Turns `alerts` off, and runs `meanwhile` while turning off waits on Microsoft for its
    /// token, before the service is told. The switch still reads On then, and the service's
    /// answer and the person are still kept.
    private func whileTurningOff(_ alerts: RelayCoordinator, _ meanwhile: () async throws -> Void) async throws {
        let setup = try XCTUnwrap(alerts.setup)
        let hold = Hold()
        alerts.setup = InstantAlertsSetup(token: { interactive in
            await hold.first()
            return try await setup.token(interactive)
        }, tenantId: setup.tenantId, watching: setup.watching, person: setup.person)
        let off = Task { await alerts.turnOff() }
        await hold.untilHeld()
        do {
            try await meanwhile()
        } catch {
            hold.release()
            await off.value
            throw error
        }
        hold.release()
        await off.value
    }

    // MARK: - the question, on the Notifications screen

    func testRemovingTheLastAccountAsksFirstAndCancellingKeepsIt() async throws {
        let store = store(["bg@contoso.com"])
        var asked: [(String, [String])] = []
        let model = NotificationsSettingsModel(tenants: [contoso], store: store, clearsOrganizationList: { tenant, own in
            asked.append((tenant, own))
            return true
        })
        model.removeUPN("bg@contoso.com", for: contoso)
        XCTAssertEqual(model.confirmingClear, NotificationsSettingsModel.ListClearing(upn: "bg@contoso.com", tenant: contoso))
        XCTAssertEqual(asked.map(\.0), ["t-home"])
        XCTAssertEqual(asked.first?.1, [], "asked about what would be left")
        XCTAssertEqual(kept(store)?.breakGlassUPNs, ["bg@contoso.com"], "nothing changes before the answer")

        model.cancelClear()
        XCTAssertNil(model.confirmingClear)
        XCTAssertEqual(kept(store)?.breakGlassUPNs, ["bg@contoso.com"])
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        let service = StandInAlertService()
        try await register(relay(store, service))
        XCTAssertEqual(service.lists, [["bg@contoso.com"]], "the next registration sends the account as before")
    }

    func testConfirmingRemovesTheAccountAndTheNextRegistrationSendsAnEmptyList() async throws {
        let store = store(["bg@contoso.com"])
        let model = NotificationsSettingsModel(tenants: [contoso], store: store, clearsOrganizationList: { _, _ in true })
        model.removeUPN("bg@contoso.com", for: contoso)
        let clearing = try XCTUnwrap(model.confirmingClear)
        // SwiftUI can reset the question's binding as it closes, before its button runs.
        model.cancelClear()
        model.confirmClear(clearing)
        XCTAssertNil(model.confirmingClear)
        XCTAssertEqual(kept(store)?.breakGlassUPNs, [])
        XCTAssertEqual(kept(store)?.breakGlassClearPending, true)
        let service = StandInAlertService()
        try await register(relay(store, service))
        XCTAssertEqual(service.lists, [[]], "an empty list, sent as one")
    }

    /// Asked again at the answer: Instant alerts turned off while the question was up leave no
    /// registration for a clear to go with, so the account goes and nothing waits.
    func testAConfirmationAfterInstantAlertsWentOffKeepsNoClear() throws {
        let store = store(["bg@contoso.com"])
        var on = true
        let model = NotificationsSettingsModel(tenants: [contoso], store: store, clearsOrganizationList: { _, _ in on })
        model.removeUPN("bg@contoso.com", for: contoso)
        let clearing = try XCTUnwrap(model.confirmingClear)
        on = false
        model.confirmClear(clearing)
        XCTAssertEqual(kept(store)?.breakGlassUPNs, [])
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
    }

    func testOnlyTheLastAccountWhereTheListCanBeChangedIsAsked() async throws {
        // One of two: removed at once, nothing asked, nothing waiting.
        let two = store(["bg1@contoso.com", "bg2@contoso.com"])
        var asked = 0
        let model = NotificationsSettingsModel(tenants: [contoso], store: two, clearsOrganizationList: { _, _ in asked += 1; return true })
        model.removeUPN("bg1@contoso.com", for: contoso)
        XCTAssertNil(model.confirmingClear)
        XCTAssertEqual(asked, 0)
        XCTAssertEqual(kept(two)?.breakGlassUPNs, ["bg2@contoso.com"])

        // The last one where this phone cannot change the list: removed at once, and nothing is
        // sent for it. In demo there is no answer at all, and the same holds.
        for answer in [false, nil] as [Bool?] {
            let one = store(["bg@contoso.com"])
            let decide: (@MainActor (String, [String]) -> Bool)?
            if let answer { decide = { _, _ in answer } } else { decide = nil }
            let quiet = NotificationsSettingsModel(tenants: [contoso], store: one, clearsOrganizationList: decide)
            quiet.removeUPN("bg@contoso.com", for: contoso)
            XCTAssertNil(quiet.confirmingClear)
            XCTAssertEqual(kept(one)?.breakGlassUPNs, [])
            XCTAssertEqual(kept(one)?.breakGlassClearPending, false)
            let service = StandInAlertService()
            try await register(relay(one, service))
            XCTAssertEqual(service.lists, [nil], "no list, so the service keeps the organization's")
        }
    }

    func testAddingAnAccountEndsAWaitingClear() async throws {
        let store = store([], pending: true)
        let model = NotificationsSettingsModel(tenants: [contoso], store: store, clearsOrganizationList: { _, _ in true })
        model.newUPN["t-home"] = "bg2@contoso.com"
        model.addUPN(for: contoso)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        let service = StandInAlertService()
        try await register(relay(store, service))
        XCTAssertEqual(service.lists, [["bg2@contoso.com"]])
    }

    /// The screen reads the item again before each change: once the service has taken the
    /// empty list, a change made on a screen opened before that does not bring the clear back.
    func testAChangeOnTheScreenDoesNotBringBackAClearAlreadySent() async throws {
        let store = store(["bg@contoso.com"])
        let model = NotificationsSettingsModel(tenants: [contoso], store: store, clearsOrganizationList: { _, _ in true })
        model.removeUPN("bg@contoso.com", for: contoso)
        model.confirmClear(try XCTUnwrap(model.confirmingClear))
        let service = StandInAlertService()
        let alerts = relay(store, service)
        try await register(alerts)
        model.setKind(.serviceIncident, on: true, for: contoso)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        XCTAssertEqual(kept(store)?.kinds, [.breakGlassSignIn, .serviceIncident])
        try await register(alerts)
        XCTAssertEqual(service.lists, [[], nil])
    }

    /// R1-2: the question does not promise the list stays empty, since another administrator's
    /// phone that still lists accounts sends them again at its next check-in.
    func testTheQuestionSaysItIsTheWholeOrganizationAndPromisesNoMore() {
        let text = NotificationsSettingsSection.clearMessage(.init(upn: "bg@contoso.com", tenant: contoso))
        XCTAssertTrue(text.contains("bg@contoso.com is the last break-glass account for contoso.com"), text)
        XCTAssertTrue(text.contains("for the whole organization, not only on this phone"), text)
        XCTAssertTrue(text.contains("another such phone that still lists accounts does at its next daily check-in"), text)
        XCTAssertTrue(text.contains("If Instant alerts are turned off before then, signing out included, nothing is cleared."), text)
        XCTAssertFalse(text.contains("until an administrator adds accounts again"), text)
        // D1: asked only for the person's own organization, which every registration from
        // this phone is for, so its next check-in sends the clear wherever the app is working.
        XCTAssertTrue(text.contains("This phone clears the list the next time it checks in: at its daily check-in, or when you tap Update under Instant Alerts."), text)
        XCTAssertFalse(text.contains("while you are working in"), text)
        XCTAssertFalse(text.contains("clears the list at its next check-in, or when you tap Update"), text)
        XCTAssertFalse(text.contains("\u{2014}"), "no em dashes")
        XCTAssertFalse(text.contains("!"))
    }

    // MARK: - what a registration sends, and what the answer does (R1-3)

    /// The empty list reaches the service as one, waits through a registration that was not
    /// taken, and once taken is not sent again.
    func testTheEmptyListIsSentUntilTheServiceTakesItAndThenNoList() async throws {
        let store = store([], pending: true)
        let service = StandInAlertService()
        let alerts = relay(store, service)
        service.answer(status: 503)
        try await register(alerts)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, true, "not taken: it waits")
        service.answer()
        try await register(alerts)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        try await register(alerts)
        XCTAssertEqual(service.lists, [[], [], nil], "check-ins go back to sending no list")
    }

    func testAListNeverFilledSendsNothingAndClearsNothing() async throws {
        let store = store([])
        let service = StandInAlertService()
        let alerts = relay(store, service)
        try await register(alerts)
        try await register(alerts)
        XCTAssertEqual(service.lists, [nil, nil])
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        let fresh = StandInAlertService()
        try await register(relay(InMemoryNotificationPreferencesStore(), fresh))
        XCTAssertEqual(fresh.lists, [nil], "nor a phone with no preferences at all")
    }

    /// The organization's accounts from Intune go in the clear's place, and once the service
    /// takes them the clear ends: removing them from Intune later clears nothing.
    func testTheOrganizationsAccountsFromIntuneAreSentAndTheirRegistrationEndsTheClear() async throws {
        let store = store([], pending: true)
        let service = StandInAlertService()
        try await register(relay(store, service, managed: ["bg-intune@contoso.com"]))
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        try await register(relay(store, service))
        XCTAssertEqual(service.lists, [["bg-intune@contoso.com"], nil])
    }

    /// R1-5, the half this change holds: an answer for another organization than the
    /// session's is not that organization's clear sent.
    func testAnAnswerForAnotherOrganizationEndsNothing() async throws {
        let store = store([], pending: true)
        let service = StandInAlertService()
        service.answer(for: "t-customer")
        try await register(relay(store, service))
        XCTAssertEqual(kept(store)?.breakGlassClearPending, true)
    }

    /// R4-1: the service clears the list of the organization the token names. While the app
    /// switches organization, or as a tapped alert about another one switches it at launch, a
    /// registration made with the session's setup can carry a token for another organization.
    /// Then no request carries the empty list, and the clear waits for a token from its own.
    func testAWaitingClearGoesOnlyWithATokenIssuedInItsOrganization() async throws {
        let store = store([], pending: true)
        let service = StandInAlertService()
        // The service answers for the organization the token names, as the real one does.
        service.answer(for: "t-customer")
        try await register(relay(store, service, tokenIssuedIn: "t-customer"))
        XCTAssertEqual(kept(store)?.breakGlassClearPending, true)
        // Nor with a token whose organization cannot be read.
        service.answer()
        try await register(relay(store, service, tokenIssuedIn: nil))
        XCTAssertEqual(service.lists, [nil, nil], "no request carried the empty list")
        XCTAssertEqual(kept(store)?.breakGlassClearPending, true, "the clear still waits")

        try await register(relay(store, service, tokenIssuedIn: "T-HOME"))
        XCTAssertEqual(service.lists, [nil, nil, []], "sent with a token from its own organization")
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
    }

    /// The organization is the token's `tid` claim, and nothing else stands in for it.
    func testTheTokensOrganizationIsItsTidClaim() {
        XCTAssertEqual(RelayCoordinator.organization(ofToken: Self.token(["tid": "T-Home", "oid": "o-1"])), "t-home")
        XCTAssertNil(RelayCoordinator.organization(ofToken: Self.token(["oid": "o-1"])), "no tid")
        XCTAssertNil(RelayCoordinator.organization(ofToken: Self.token(["tid": ""])))
        XCTAssertNil(RelayCoordinator.organization(ofToken: Self.token(["tid": 7])))
        XCTAssertNil(RelayCoordinator.organization(ofToken: "stand-in"))
        XCTAssertNil(RelayCoordinator.organization(ofToken: "a.b"))
        XCTAssertNil(RelayCoordinator.organization(ofToken: "a.!!!.c"))
        XCTAssertNil(RelayCoordinator.organization(ofToken: ""))
    }

    /// A registration on its way when the clear is confirmed did not carry it: its answer
    /// leaves the clear waiting for the next one.
    func testAClearConfirmedWhileARegistrationIsOnItsWayWaitsForTheNext() async throws {
        let store = store(["bg@contoso.com"])
        let service = StandInAlertService()
        let alerts = relay(store, service)
        service.answer(meanwhile: {
            var all = (try? store.load()) ?? NotificationPreferences()
            all.upsert(TenantAlertPreferences(tenantId: "t-home", label: "contoso.com", enabled: true, kinds: [.breakGlassSignIn],
                                              breakGlassUPNs: [], breakGlassClearPending: true))
            try? store.save(all)
        })
        try await register(alerts)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, true)
        service.answer()
        try await register(alerts)
        XCTAssertEqual(service.lists, [["bg@contoso.com"], []])
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
    }

    // MARK: - only with the registration it was confirmed under (R1-1)

    /// Every route to Off goes through `turnOff`: the switch, the organization's settings and
    /// an Intune wipe call it, and sign-out and another person's session are below.
    func testTurningInstantAlertsOffEndsEveryWaitingClear() async {
        let store = store([], pending: true, otherPending: true)
        let service = StandInAlertService()
        let alerts = relay(store, service)
        await alerts.turnOff()
        XCTAssertEqual(service.removals, 1, "the stand-in was told")
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        XCTAssertEqual(kept(store, "t-other")?.breakGlassClearPending, false)
        XCTAssertEqual(service.lists, [], "nothing was registered on the way out")
    }

    /// R4-6: turning off waits on Microsoft and the service, and Instant alerts still read as
    /// on meanwhile. A clear that reaches what is stored then, after the first end, ends too.
    /// Since R5-4 confirming a removal then sets none (the test below), so this one is
    /// written straight into what is stored.
    func testAClearConfirmedWhileInstantAlertsAreTurningOffEndsWithThem() async {
        let store = store(["bg@contoso.com"])
        let service = StandInAlertService()
        let alerts = relay(store, service)
        service.answer(meanwhile: {
            // What confirming the removal writes, while the service is told.
            var all = (try? store.load()) ?? NotificationPreferences()
            all.upsert(TenantAlertPreferences(tenantId: "t-home", label: "contoso.com", enabled: true, kinds: [.breakGlassSignIn],
                                              breakGlassUPNs: [], breakGlassClearPending: true))
            try? store.save(all)
        })
        await alerts.turnOff()
        XCTAssertEqual(service.removals, 1)
        XCTAssertEqual(kept(store)?.breakGlassUPNs, [])
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
    }

    /// R5-1: a clear waiting when turning off begins is ended in what is stored before
    /// anything is waited on, so a check-in made while the service is told carries none, and
    /// an app closed then keeps none.
    func testAWaitingClearEndsBeforeTurningOffWaitsOnAnything() async throws {
        let store = store([], pending: true, otherPending: true)
        let service = StandInAlertService()
        let alerts = relay(store, service)
        try await whileTurningOff(alerts) {
            XCTAssertEqual(service.removals, 0, "the service is not told yet")
            XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
            XCTAssertEqual(kept(store, "t-other")?.breakGlassClearPending, false)
            try await register(alerts)
        }
        XCTAssertEqual(service.lists, [nil], "the check-in made meanwhile carried no clear")
        XCTAssertEqual(service.removals, 1)
        XCTAssertFalse(alerts.phone.isOn)
    }

    /// R5-4: while Instant alerts are turning off, they change no organization's list. A
    /// removal confirmed then takes the account and leaves no clear, nothing more would be
    /// asked, and a check-in made then carries no clear, however one got into what is stored.
    func testWhileInstantAlertsAreTurningOffNothingClearsTheList() async throws {
        let store = store(["bg@contoso.com"])
        let service = StandInAlertService()
        let alerts = relay(store, service)
        let model = NotificationsSettingsModel(tenants: [contoso], store: store, clearsOrganizationList: { tenant, own in
            alerts.clearsBreakGlassList(of: tenant, leaving: own)
        })
        model.removeUPN("bg@contoso.com", for: contoso)
        let clearing = try XCTUnwrap(model.confirmingClear, "asked before turning off")
        try await whileTurningOff(alerts) {
            XCTAssertFalse(alerts.clearsBreakGlassList(of: "t-home", leaving: []), "not asked while turning off")
            model.confirmClear(clearing)
            XCTAssertEqual(kept(store)?.breakGlassUPNs, [])
            XCTAssertEqual(kept(store)?.breakGlassClearPending, false, "confirmed while turning off: no clear")
            // As a failed save of the first end would leave it.
            waitingClear(in: store)
            try await register(alerts)
            XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        }
        XCTAssertEqual(service.lists, [nil], "the check-in made meanwhile carried no clear")
        XCTAssertEqual(service.removals, 1)
    }

    /// Turning off is over once it is done: Instant alerts turned on again in the same launch
    /// ask about the last account as before.
    func testTurnedOffAndOnAgainTheQuestionIsAskedAsBefore() async throws {
        let store = store(["bg@contoso.com"])
        let service = StandInAlertService()
        let alerts = relay(store, service)
        await alerts.turnOff()
        XCTAssertFalse(alerts.clearsBreakGlassList(of: "t-home", leaving: []), "off")
        try alerts.phone.turnOn(environment: "sandbox")
        try alerts.phone.setDeviceToken(Data(repeating: 0xab, count: 32), environment: "sandbox")
        try await register(alerts)
        XCTAssertTrue(alerts.clearsBreakGlassList(of: "t-home", leaving: []), "on again")
    }

    func testSigningOutEndsAWaitingClear() async {
        let store = store([], pending: true)
        let alerts = relay(store, StandInAlertService())
        await alerts.turnOffForSignOut()
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
    }

    func testAnotherPersonsSessionEndsAWaitingClear() async {
        let store = store([], pending: true)
        let alerts = relay(store, StandInAlertService())
        await alerts.sessionStarted(for: "person-1")
        XCTAssertEqual(kept(store)?.breakGlassClearPending, true, "the same person's session keeps it")
        await alerts.sessionStarted(for: "person-2")
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
    }

    // MARK: - another person's session, with the earlier person's token (third review, W3; Q12)

    /// The service removes a phone by the caller's organization, so the removal goes with the
    /// token of the person who turned Instant alerts on, which their sign-in gave before it
    /// was removed, and not with the new person's.
    func testAnotherPersonsSessionTellsTheServiceWithTheEarlierPersonsToken() async {
        let service = StandInAlertService()
        let alerts = relay(store([]), service)
        await alerts.sessionStarted(for: "person-2", earlierToken: "token-of-person-1")
        XCTAssertEqual(service.tokens.map(\.method), ["DELETE"])
        XCTAssertEqual(service.tokens.map(\.token), ["token-of-person-1"])
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertNil(alerts.registrant, "nobody is recorded once it is off")
    }

    /// No token from the earlier person, as when their sign-in had gone already: the service is
    /// told with the session's, as before Q12.
    func testWithoutTheEarlierPersonsTokenTheSessionsIsUsedAsBefore() async {
        let service = StandInAlertService()
        let alerts = relay(store([]), service)
        await alerts.sessionStarted(for: "person-2", earlierToken: nil)
        XCTAssertEqual(service.tokens.map(\.method), ["DELETE"])
        // The session's stand-in token, issued in t-home: not one a test handed in.
        XCTAssertEqual(service.tokens.map { RelayCoordinator.organization(ofToken: $0.token) }, ["t-home"])
        XCTAssertFalse(alerts.phone.isOn)
    }

    /// R2-9: never off for the person who turned them on, whatever token comes with the session.
    func testTheSamePersonsSessionNeverTurnsOffWithAToken() async {
        let service = StandInAlertService()
        let alerts = relay(store([]), service)
        await alerts.sessionStarted(for: "person-1", earlierToken: "token-of-person-1")
        XCTAssertTrue(service.tokens.isEmpty)
        XCTAssertTrue(alerts.phone.isOn)
    }

    /// What the sign-in asks the earlier token for: only the person recorded with the
    /// registration, by the sign-in library's identifier in any case, and nobody when none is.
    func testTheRegistrantIsThePersonRecordedWithTheRegistration() throws {
        let named = try XCTUnwrap(relay(store([]), StandInAlertService()).registrant)
        XCTAssertTrue(named("person-1"))
        XCTAssertTrue(named("PERSON-1"))
        XCTAssertFalse(named("person-2"))
        XCTAssertNil(relay(store([]), StandInAlertService(), registeredAs: nil).registrant)
        XCTAssertNil(relay(store([]), StandInAlertService(), registered: false).registrant)
    }

    /// No answer kept, as after a turn-off or a reinstall: the registration that turns Instant
    /// alerts on sends no clear, and ends every one waiting, so the next check-in sends none.
    func testARegistrationThatTurnsInstantAlertsOnNeverSendsAWaitingClear() async throws {
        let store = store([], pending: true, otherPending: true)
        let service = StandInAlertService()
        let alerts = relay(store, service, registered: false)
        try await register(alerts)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        XCTAssertEqual(kept(store, "t-other")?.breakGlassClearPending, false)
        try await register(alerts)
        XCTAssertEqual(service.lists, [nil, nil])
    }

    /// The registration in force is someone else's, or the person signed in is not known:
    /// nothing is cleared, and no clear is left waiting for them.
    func testARegistrationUnderSomeoneElsesSessionNeverSendsAWaitingClear() async throws {
        for signedIn in ["person-2", nil] as [String?] {
            let store = store([], pending: true, otherPending: true)
            let service = StandInAlertService()
            try await register(relay(store, service, signedIn: signedIn))
            XCTAssertEqual(service.lists, [nil], signedIn ?? "nobody known")
            XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
            XCTAssertEqual(kept(store, "t-other")?.breakGlassClearPending, false)
        }
    }

    /// A key kept with nobody recorded, as a reinstall leaves it, is taken over by the person
    /// who signs in, but a clear waiting with it is not theirs to send.
    func testAKeyTakenOverAtSignInEndsAWaitingClear() async throws {
        let store = store([], pending: true)
        let service = StandInAlertService()
        let alerts = relay(store, service, registeredAs: nil)
        await alerts.sessionStarted(for: "person-1")
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
        try await register(alerts)
        XCTAssertEqual(service.lists, [nil])
    }

    /// R5-3: after a reinstall the person who signs in is recorded with the key, and no answer
    /// is kept. A clear still waiting there, as a failed save of its end would leave it, is not
    /// in force: the registration carries none, and ends it.
    func testAClearWithNoAnswerKeptIsNotSentThoughThePersonIsRecorded() async throws {
        let store = store([], pending: true)
        let service = StandInAlertService()
        let alerts = relay(store, service, registered: false)
        await alerts.sessionStarted(for: "person-1")
        XCTAssertNil(alerts.savedAnswer())
        waitingClear(in: store)
        try await register(alerts)
        XCTAssertEqual(service.lists, [nil])
        XCTAssertEqual(kept(store)?.breakGlassClearPending, false)
    }

    // MARK: - whether this phone can change the organization's list

    /// R1-3 (c): asked only where nothing would be left to watch, the organization's accounts
    /// from Intune included, Instant alerts are on, and the service said this administrator
    /// may change the list.
    func testTheQuestionIsAskedOnlyWhereTheListWouldBeCleared() {
        let service = StandInAlertService()
        XCTAssertTrue(relay(store(["bg@contoso.com"]), service).clearsBreakGlassList(of: "t-home", leaving: []))
        XCTAssertFalse(relay(store(["bg@contoso.com"]), service, managed: ["bg-intune@contoso.com"])
            .clearsBreakGlassList(of: "t-home", leaving: []), "the organization's accounts from Intune are still sent")
        XCTAssertFalse(relay(store(["bg1@contoso.com", "bg2@contoso.com"]), service)
            .clearsBreakGlassList(of: "t-home", leaving: ["bg2@contoso.com"]))
        XCTAssertFalse(relay(store(["bg@contoso.com"]), service, canConfigure: false).clearsBreakGlassList(of: "t-home", leaving: []))
        XCTAssertFalse(relay(store(["bg@contoso.com"]), service, registered: false).clearsBreakGlassList(of: "t-home", leaving: []),
                       "Instant alerts not on")
        let signedOut = relay(store(["bg@contoso.com"]), service)
        signedOut.setup = nil
        XCTAssertFalse(signedOut.clearsBreakGlassList(of: "t-home", leaving: []), "no session, as in demo")
    }

    func testOnlyAnOrganizationTheServiceSaidThisAdministratorMayChangeIsAsked() {
        let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: "t-home")
        XCTAssertTrue(RelayCoordinator.changesBreakGlassList(of: "T-HOME", saved: answer, pinned: ["t-home"], isOn: true))
        XCTAssertFalse(RelayCoordinator.changesBreakGlassList(of: "t-home", saved: answer, pinned: ["t-home"], isOn: false), "Instant alerts off")
        XCTAssertFalse(RelayCoordinator.changesBreakGlassList(of: "t-home", saved: nil, pinned: [], isOn: true), "never registered")
        XCTAssertFalse(RelayCoordinator.changesBreakGlassList(of: "t-home", saved: answer, pinned: [], isOn: true), "no organization pinned")
        var reader = answer
        reader.canConfigure = false
        XCTAssertFalse(RelayCoordinator.changesBreakGlassList(of: "t-home", saved: reader, pinned: ["t-home"], isOn: true),
                       "a Security Reader or Global Reader cannot change the list")
        XCTAssertFalse(RelayCoordinator.changesBreakGlassList(of: "t-customer", saved: answer, pinned: ["t-customer", "t-home"], isOn: true),
                       "the answer was for another organization")

        // An answer kept before 2.1 names no organization: the one pinned, when there is one.
        let older = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: nil)
        XCTAssertTrue(RelayCoordinator.changesBreakGlassList(of: "t-home", saved: older, pinned: ["t-home"], isOn: true))
        XCTAssertFalse(RelayCoordinator.changesBreakGlassList(of: "t-home", saved: older, pinned: ["t-customer", "t-home"], isOn: true))
    }

    /// R5-2: a registration keeps the service's answer with the organization it was for, and
    /// that is the one organization whose list this phone is asked about. On a provider's phone
    /// with two organizations pinned, nothing else says which. The stand-in answers for the
    /// organization it is told to, as the real service answers for the one its token names.
    func testARegistrationKeepsItsAnswerWithTheOrganizationItWasFor() async throws {
        let service = StandInAlertService()
        let alerts = relay(store(["bg@contoso.com"]), service, registered: false)
        service.answer(for: "t-other")
        try await register(alerts)
        XCTAssertEqual(alerts.savedAnswer()?.tenantId, "t-other")
        service.answer(for: "t-home")
        try await register(alerts)
        XCTAssertEqual(alerts.phone.pinnedTenants(), ["t-home", "t-other"])
        XCTAssertEqual(alerts.savedAnswer()?.tenantId, "t-home")
        XCTAssertTrue(alerts.clearsBreakGlassList(of: "t-home", leaving: []))
        XCTAssertFalse(alerts.clearsBreakGlassList(of: "t-other", leaving: []))
    }

    /// An answer kept by a build before 2.1 still reads, with no organization.
    func testAnAnswerKeptBeforeTheOrganizationWasRecordedStillReads() throws {
        let old = Data(#"{"label":"Contoso","accounts":2,"canConfigure":true}"#.utf8)
        let saved = try JSONDecoder().decode(RelayCoordinator.Saved.self, from: old)
        XCTAssertTrue(saved.canConfigure)
        XCTAssertNil(saved.tenantId)
    }
}

/// The background run pauses an organization in the preferences as they are stored now, not
/// in its own copy from the start of the run (item 6's first review, R1-6).
@MainActor
final class AlertsRunnerPauseTests: XCTestCase {
    func testAPauseChangesOnlyThePauseInWhatIsStoredNow() throws {
        let store = InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: "t-home", label: "contoso.com", enabled: true, kinds: [.breakGlassSignIn],
                                   breakGlassUPNs: ["bg@contoso.com"]),
        ]))
        AlertsRunner.markPaused("t-home", in: store)
        let kept = try XCTUnwrap(try store.load().tenant("t-home"))
        XCTAssertTrue(kept.paused)
        XCTAssertEqual(kept.breakGlassUPNs, ["bg@contoso.com"])
        XCTAssertFalse(kept.breakGlassClearPending)
        AlertsRunner.markPaused("t-gone", in: store)
        XCTAssertEqual(try store.load().tenants.map(\.tenantId), ["t-home"], "an organization removed meanwhile is not added back")
    }
}

// MARK: - the check-in after the session ended (fix 4's implementer; fix 5b)

/// After Microsoft ends a session, the person's sign-in on TenantKeep Alerts is removed with
/// every other, and signing in again signs in to the read registration only. The daily
/// check-in asks silently, so it failed without a word until the person tapped Update, and
/// the reminder before the service forgets the phone said "sign in", which signing in again
/// does not fix. The screen and the reminder say what to do.
extension BreakGlassListClearingTests {

    /// The setup `alerts` has, with every token refused with `error`, as the check-in finds
    /// it after the session ended.
    private func refusingTokens(_ alerts: RelayCoordinator, with error: Error) throws {
        let setup = try XCTUnwrap(alerts.setup)
        alerts.setup = InstantAlertsSetup(token: { _ in throw error }, tenantId: setup.tenantId,
                                          watching: setup.watching, person: setup.person)
    }

    func testACheckInThatNeedsASignInSaysToTapUpdate() async throws {
        for needsSignIn in [AuthError.interactionRequired, .sessionEnded(.home), .consentRequired] {
            let service = StandInAlertService()
            let alerts = relay(store(["bg@contoso.com"]), service)
            let setup = try XCTUnwrap(alerts.setup)
            try refusingTokens(alerts, with: needsSignIn)
            try await register(alerts)
            XCTAssertTrue(alerts.checkInNeedsSignIn, "\(needsSignIn)")
            XCTAssertTrue(alerts.isRegistered, "still on with the service: it is the check-in that cannot")

            // Update signs in, and the line goes once a registration goes through.
            alerts.setup = setup
            await alerts.register(try alerts.phone.pairingCode(), setup: setup, interactive: true)
            XCTAssertFalse(alerts.checkInNeedsSignIn)
        }
    }

    /// A lost connection is still quiet: the next check-in gets past it, and Update is no fix.
    func testACheckInThatCouldNotReachMicrosoftSaysNothing() async throws {
        let alerts = relay(store(["bg@contoso.com"]), StandInAlertService())
        try refusingTokens(alerts, with: AuthError.underlying("MSAL error -50000"))
        try await register(alerts)
        XCTAssertFalse(alerts.checkInNeedsSignIn)
        XCTAssertTrue(alerts.isRegistered)
    }

    /// The words say what to do, which signing in to TenantKeep again does not.
    func testTheScreenAndTheReminderSayWhatToDo() {
        for line in [RelayCoordinator.checkInNeedsSignInMessage, RelayCoordinator.reminderBody] {
            XCTAssertTrue(line.contains("Update"), line)
            XCTAssertTrue(line.contains("30 days"), line)
            XCTAssertFalse(line.contains("\u{2014}"), "no em dashes: " + line)
            XCTAssertFalse(line.contains("!"), line)
        }
        XCTAssertFalse(RelayCoordinator.reminderBody.contains("Open TenantKeep and sign in to keep"),
                       "not the line that said signing in again would do")
        XCTAssertTrue(RelayCoordinator.reminderBody.contains("Instant Alerts"), "where to tap Update")
        // On a lock screen "Settings" alone reads as the phone's (fix 10).
        XCTAssertTrue(RelayCoordinator.reminderBody.contains("TenantKeep's own Settings"), "the app's Settings")
        XCTAssertFalse(RelayCoordinator.reminderBody.contains("If Settings,"), "not the phone's")
    }

    /// The Turn Off question says what turning off does not do: a registration an earlier
    /// build made while working in a customer is not removed, since no customer token is
    /// used (D1), and ends within 30 days (Q13).
    func testTheTurnOffQuestionSaysACustomerRegistrationEndsWithin30Days() {
        let line = RelaySettingsSection.turnOffQuestion
        XCTAssertTrue(line.hasPrefix("This phone is removed from Kainor's alert service and its alert key is deleted."), line)
        XCTAssertTrue(line.contains("earlier version of TenantKeep"), line)
        XCTAssertTrue(line.contains("customer's organization"), line)
        XCTAssertTrue(line.contains("is not removed now"), line)
        XCTAssertTrue(line.contains("within 30 days"), line)
        XCTAssertFalse(line.contains("\u{2014}"), "no em dashes: " + line)
        XCTAssertFalse(line.contains("!"), line)
    }

    // MARK: - said from the screen's next opening after a revoke (fix 10)

    /// Acting on Microsoft's end removes the person's sign-in on TenantKeep Alerts with every
    /// other, so the screen says Update is needed from then on. It waited for the daily
    /// check-in, up to a day, after a revoke and a sign-in again (fix 5b's last review, R3-5).
    func testActingOnMicrosoftsEndSaysAtOnceThatTheCheckInNeedsUpdate() async throws {
        let alerts = relay(store(["bg@contoso.com"]), StandInAlertService())
        let setup = try XCTUnwrap(alerts.setup)
        XCTAssertFalse(alerts.checkInNeedsSignIn)
        let (root, kept) = window(relay: alerts)
        kept.keep(.ended)
        let acted = await root.actOnRecordedEnd(for: Self.person)
        XCTAssertTrue(acted)
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertTrue(alerts.checkInNeedsSignIn, "said before any check-in")
        XCTAssertTrue(alerts.isRegistered, "still on with the service")

        // Update signs in, and the line goes once a registration goes through.
        await alerts.register(try alerts.phone.pairingCode(), setup: setup, interactive: true)
        XCTAssertFalse(alerts.checkInNeedsSignIn)
    }

    /// After a relaunch the end is not in memory: the screen's opening reads the sign-in
    /// library's cache, and a person it does not hold on TenantKeep Alerts is told before
    /// any check-in (fix 10's review, R1-1). A held sign-in says nothing, and so does a
    /// cache that cannot be read or Instant alerts that are off.
    func testAFreshLaunchSaysAtTheScreensOpeningThatTheCheckInNeedsUpdate() async throws {
        func relaunched(holds: Bool?, on: Bool = true) async throws -> RelayCoordinator {
            let alerts = relay(store(["bg@contoso.com"]), StandInAlertService())
            if !on { await alerts.turnOff() }
            let setup = try XCTUnwrap(alerts.setup)
            var asked = 0
            alerts.setup = InstantAlertsSetup(token: { _ in XCTFail("no token is asked for"); return "" },
                                              tenantId: setup.tenantId, watching: setup.watching,
                                              holdsAlertsSignIn: { asked += 1; return holds }, person: setup.person)
            XCTAssertFalse(alerts.checkInNeedsSignIn)
            await alerts.lookForAlertsSignIn()
            XCTAssertEqual(asked, on ? 1 : 0, "the cache is read only with Instant alerts on")
            return alerts
        }
        let lost = try await relaunched(holds: false)
        XCTAssertTrue(lost.checkInNeedsSignIn, "said at the screen's opening, before any check-in")
        XCTAssertTrue(lost.isRegistered, "still on with the service")
        let held = try await relaunched(holds: true)
        XCTAssertFalse(held.checkInNeedsSignIn, "held: nothing to say")
        let unread = try await relaunched(holds: nil)
        XCTAssertFalse(unread.checkInNeedsSignIn, "nobody signed in to read for")
        let off = try await relaunched(holds: false, on: false)
        XCTAssertFalse(off.checkInNeedsSignIn, "off")
    }

    /// With Instant alerts off there is no check-in to speak of, and an erase turns them off.
    func testNothingIsSaidWithInstantAlertsOffOrForAnErase() async throws {
        let off = relay(store(["bg@contoso.com"]), StandInAlertService())
        await off.turnOff()
        off.sessionEndedByMicrosoft()
        XCTAssertFalse(off.checkInNeedsSignIn, "off")

        let alerts = relay(store(["bg@contoso.com"]), StandInAlertService())
        let (root, kept) = window(relay: alerts)
        kept.keep(.disabled)
        let acted = await root.actOnRecordedEnd(for: Self.person)
        XCTAssertTrue(acted)
        XCTAssertFalse(alerts.checkInNeedsSignIn, "an erase, which turns Instant alerts off itself")
    }

    private static let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001.t-home", tenantId: "t-home",
                                             username: "admin@contoso.com")

    /// A window signed in as `person`, keeping answers in settings of its own, telling
    /// `relay`, with the erase and "in front" stood in for.
    private func window(relay: RelayCoordinator) -> (AppRootModel, SessionEndRecord) {
        let name = "TenantKeepOnCallTests.sessionEnd." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let kept = SessionEndRecord(defaults: defaults)
        let root = AppRootModel(sessionEnds: kept, ledger: SharedSessionLedger(), relay: relay)
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.beginShowing(Self.person)
        return (root, kept)
    }
}

/// The sign-in, stood in for: it gives a token issued in the person's own organization, as
/// `MSALAuthManager.ownOrganizationToken` asks for one, and counts what it was asked.
private actor StandInOwnSignIn: InstantAlertsSignIn {
    let home: AdminAccount
    private(set) var tokenScopes: [[String]] = []
    /// Whether each of those asks allowed a prompt.
    private(set) var tokenInteractive: [Bool] = []
    private(set) var holdsAsked = 0
    init(home: AdminAccount) { self.home = home }

    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) -> String {
        tokenScopes.append(scopes)
        tokenInteractive.append(allowInteractive)
        return InstantAlertsOwnOrganizationTests.token(issuedIn: home.tenantId)
    }

    func holdsOwnOrganizationSignIn(for scopes: [String]) -> Bool? {
        holdsAsked += 1
        return true
    }

    var currentAccount: AdminAccount? { home }
}

/// The names customers are saved under, as the root's `savedTenants` holds them, changed by
/// a test while the setup is in place.
@MainActor
private final class SavedNames {
    var names: [String: String] = [:]
}

/// V2.1-PLAN.md, item 5, D1, decided by Connor on 2026-11-24: a provider's Instant Alerts
/// controls act on their own organization only, whichever customer the app is working in.
/// Each test builds the setup the app builds (`InstantAlertsSetup.ownOrganization`) for a
/// session in a customer, `t-customer`, or in the person's own, `t-home`, and runs Instant
/// alerts' own code over stand-ins for the sign-in, the alert key, the service and the
/// settings.
@MainActor
final class InstantAlertsOwnOrganizationTests: XCTestCase {
    private static let home = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001.t-home", tenantId: "T-Home",
                                           username: "admin@contoso.com")
    private let contoso = NotificationTenant(id: "t-home", label: "contoso.com")
    private let fabrikam = NotificationTenant(id: "t-customer", label: "fabrikam.com")

    /// A stand-in for a Microsoft token issued in `tenant`: a header, the claims and a
    /// signature, each base64url. Nothing here checks its signature.
    nonisolated static func token(issuedIn tenant: String) -> String {
        func part(_ object: [String: Any]) -> String {
            ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        return part(["alg": "RS256", "typ": "JWT"]) + "." + part(["tid": tenant]) + "." + part(["stand-in": true])
    }

    /// Both organizations' break-glass accounts on this phone: the person's own and the
    /// customer's.
    private func store(home: [String] = ["bg@contoso.com"]) -> InMemoryNotificationPreferencesStore {
        InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: "t-home", label: "contoso.com", enabled: true, kinds: [.breakGlassSignIn],
                                   breakGlassUPNs: home),
            TenantAlertPreferences(tenantId: "t-customer", label: "fabrikam.com", enabled: true, kinds: [.breakGlassSignIn],
                                   breakGlassUPNs: ["bg@fabrikam.com"]),
        ]))
    }

    /// Instant alerts for the person signed in, with the session in `session`. When
    /// `registered`, they were turned on by this person and the service answered for
    /// `answeredFor`, where this administrator may change the list; otherwise none is kept.
    private func relay(_ store: InMemoryNotificationPreferencesStore, _ service: StandInAlertService,
                       session: String, registered: Bool = true,
                       answeredFor: String = "t-home",
                       saved: (@MainActor (String) -> String?)? = nil) -> (RelayCoordinator, StandInOwnSignIn) {
        let suite = "TenantKeepOnCallTests.ownOrganization." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let defaults = UserDefaults(suiteName: suite)!
        let state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                               deviceToken: String(repeating: "ab", count: 32), environment: "sandbox",
                               pins: registered ? [answeredFor: "pinned"] : [:])
        if registered {
            let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: answeredFor)
            defaults.set(try? JSONEncoder().encode(answer), forKey: RelayCoordinator.stateKey)
            defaults.set(RelayCoordinator.digest(Self.home.id), forKey: RelayCoordinator.personKey)
        }
        let coordinator = RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: defaults, preferences: store,
            send: { service.send($0) }, push: { _ in }, reminder: { _ in }))
        let signIn = StandInOwnSignIn(home: Self.home)
        coordinator.setup = InstantAlertsSetup.ownOrganization(
            signIn: signIn, home: Self.home, sessionTenantId: session,
            customerName: saved ?? { $0 == "t-customer" ? "fabrikam.com" : nil },
            watching: { _, own in TenantAlertPreferences.cleanUPNs(own) })
        return (coordinator, signIn)
    }

    /// The organization each request to the service was for, by its token, with its method.
    private func organizations(_ service: StandInAlertService) -> [String] {
        service.tokens.map { $0.method + " " + (RelayCoordinator.organization(ofToken: $0.token) ?? "unreadable") }
    }

    /// Apple has given the phone its push address in this launch, as Update needs.
    private func addressGiven(_ alerts: RelayCoordinator) {
        alerts.registered(token: Data(repeating: 0xab, count: 32))
    }

    // MARK: - with a customer active

    func testTheSetupIsTheOwnOrganizationWhileACustomerIsWorkedIn() async throws {
        let (alerts, signIn) = relay(store(), StandInAlertService(), session: "t-customer")
        let setup = try XCTUnwrap(alerts.setup)
        XCTAssertEqual(setup.tenantId, "t-home", "the person's own, lowercased, not the session's")
        XCTAssertEqual(alerts.workingIn, "fabrikam.com")
        _ = try await setup.token(false)
        let scopes = await signIn.tokenScopes
        XCTAssertEqual(scopes, [[AppRootModel.InstantAlertsScope.register]], "asked for at the own organization")
    }

    /// Turning on ends in this registration, made interactively from a phone with no answer kept.
    func testTurningOnWithACustomerActiveRegistersTheOwnOrganization() async throws {
        let service = StandInAlertService()
        let (alerts, _) = relay(store(), service, session: "t-customer", registered: false)
        let setup = try XCTUnwrap(alerts.setup)
        await alerts.register(try alerts.phone.pairingCode(), setup: setup, interactive: true)
        XCTAssertEqual(organizations(service), ["POST t-home"])
        XCTAssertEqual(service.lists, [["bg@contoso.com"]], "the own organization's accounts, not the customer's")
        XCTAssertEqual(alerts.savedAnswer()?.tenantId, "t-home")
        XCTAssertEqual(alerts.phone.pinnedTenants(), ["t-home"])
        XCTAssertTrue(alerts.isRegistered)
    }

    func testUpdateWithACustomerActiveRegistersTheOwnOrganization() async throws {
        let service = StandInAlertService()
        let (alerts, _) = relay(store(), service, session: "t-customer")
        addressGiven(alerts)
        await alerts.update()
        XCTAssertEqual(organizations(service), ["POST t-home"])
        XCTAssertEqual(service.lists, [["bg@contoso.com"]])
    }

    func testTheCheckInWithACustomerActiveRegistersTheOwnOrganization() async throws {
        let service = StandInAlertService()
        let (alerts, _) = relay(store(), service, session: "t-customer")
        addressGiven(alerts)
        alerts.planChanged(allows: true)
        for _ in 0..<200 where service.lists.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(organizations(service), ["POST t-home"], "the check-in")
        XCTAssertEqual(service.lists, [["bg@contoso.com"]])
    }

    func testABreakGlassChangeWithACustomerActiveGoesToTheOwnOrganization() async throws {
        let store = store()
        let service = StandInAlertService()
        let (alerts, _) = relay(store, service, session: "t-customer")
        let model = NotificationsSettingsModel(tenants: [contoso, fabrikam], store: store, clearsOrganizationList: { tenant, own in
            alerts.clearsBreakGlassList(of: tenant, leaving: own)
        })
        model.newUPN["t-home"] = "bg2@contoso.com"
        model.addUPN(for: contoso)
        // The customer's last account goes at once: this phone never registers as the customer.
        model.removeUPN("bg@fabrikam.com", for: fabrikam)
        XCTAssertNil(model.confirmingClear, "no question for the customer's list")
        addressGiven(alerts)
        await alerts.update()
        XCTAssertEqual(organizations(service), ["POST t-home"])
        XCTAssertEqual(service.lists, [["bg@contoso.com", "bg2@contoso.com"]])
    }

    func testTheClearWithACustomerActiveIsAskedAndSentForTheOwnOrganization() async throws {
        let store = store()
        let service = StandInAlertService()
        let (alerts, _) = relay(store, service, session: "t-customer")
        XCTAssertFalse(alerts.clearsBreakGlassList(of: "t-customer", leaving: []), "never the customer's")
        let model = NotificationsSettingsModel(tenants: [contoso, fabrikam], store: store, clearsOrganizationList: { tenant, own in
            alerts.clearsBreakGlassList(of: tenant, leaving: own)
        })
        model.removeUPN("bg@contoso.com", for: contoso)
        let clearing = try XCTUnwrap(model.confirmingClear, "asked for the own organization while in a customer")
        model.confirmClear(clearing)
        XCTAssertEqual((try? store.load())?.tenant("t-home")?.breakGlassClearPending, true)
        addressGiven(alerts)
        await alerts.update()
        XCTAssertEqual(organizations(service), ["POST t-home"])
        XCTAssertEqual(service.lists, [[]], "the empty list, carried with the own organization's token")
        XCTAssertEqual((try? store.load())?.tenant("t-home")?.breakGlassClearPending, false, "taken, so not sent again")
    }

    /// A build before this one registered a phone working in a customer as the customer. Its
    /// answer is kept until the next registration, which is the own organization's, and until
    /// then removing the customer's last account asks nothing: no registration would send it.
    func testAnAnswerKeptForTheCustomerFromBeforeAsksNoClearThere() {
        let (alerts, _) = relay(store(), StandInAlertService(), session: "t-customer", answeredFor: "t-customer")
        XCTAssertTrue(RelayCoordinator.changesBreakGlassList(of: "t-customer", saved: alerts.savedAnswer(),
                                                             pinned: alerts.phone.pinnedTenants(), isOn: true),
                      "the kept answer alone would allow it")
        XCTAssertFalse(alerts.clearsBreakGlassList(of: "t-customer", leaving: []))
    }

    func testTurningOffWithACustomerActiveRemovesThePhoneFromTheOwnOrganization() async throws {
        let service = StandInAlertService()
        let (alerts, signIn) = relay(store(), service, session: "t-customer")
        await alerts.turnOff()
        XCTAssertEqual(organizations(service), ["DELETE t-home"])
        // The service deletes by the token's organization, so what decides this is that the
        // one token turning off asks for is the own organization's, quietly (R1-2).
        let scopes = await signIn.tokenScopes
        let interactive = await signIn.tokenInteractive
        XCTAssertEqual(scopes, [[AppRootModel.InstantAlertsScope.register]])
        XCTAssertEqual(interactive, [false], "no prompt while turning off")
        XCTAssertFalse(alerts.isOn)
    }

    func testTheScreenSaysItsSettingsAreForTheOwnOrganizationAndNamesIt() async throws {
        let (alerts, signIn) = relay(store(), StandInAlertService(), session: "t-customer")
        let notice = try XCTUnwrap(alerts.ownOrganizationNotice)
        XCTAssertTrue(notice.contains("You're working in fabrikam.com."), notice)
        XCTAssertTrue(notice.contains("for your own organization, Contoso"), "as the service named it: " + notice)
        XCTAssertFalse(notice.contains("\u{2014}"), "no em dashes")
        XCTAssertFalse(notice.contains("!"))
        // Before the service has named it, by the sign-in address's domain.
        let (fresh, _) = relay(store(), StandInAlertService(), session: "t-customer", registered: false)
        XCTAssertTrue(try XCTUnwrap(fresh.ownOrganizationNotice).contains("for your own organization, contoso.com"))
        // The screen's look for the sign-in to TenantKeep Alerts is the own organization's too.
        await alerts.lookForAlertsSignIn()
        let held = await signIn.holdsAsked
        XCTAssertEqual(held, 1)
    }

    /// R1-1: a customer added and switched into is saved only after its session is built,
    /// and a saved name can change while it is worked in. The notice names the customer as
    /// it is saved when the screen asks, not as it was when the session began.
    func testTheNoticeNamesTheCustomerAsItIsSavedNow() throws {
        let savedTenants = SavedNames()
        let (alerts, _) = relay(store(), StandInAlertService(), session: "T-Customer",
                                saved: { savedTenants.names[$0] })
        XCTAssertTrue(try XCTUnwrap(alerts.ownOrganizationNotice).contains("You're working in t-customer."),
                      "by tenant ID while nothing is saved")
        savedTenants.names["t-customer"] = "fabrikam.com"
        let named = try XCTUnwrap(alerts.ownOrganizationNotice)
        XCTAssertTrue(named.contains("You're working in fabrikam.com."), named)
        XCTAssertTrue(named.hasSuffix("and not to fabrikam.com."), named)
        savedTenants.names["t-customer"] = "Fabrikam Ltd"
        XCTAssertEqual(alerts.workingIn, "Fabrikam Ltd", "renamed while worked in")
    }

    // MARK: - with no customer active

    func testWithNoCustomerActiveNothingChanges() async throws {
        let store = store()
        let service = StandInAlertService()
        let (alerts, _) = relay(store, service, session: "t-home")
        XCTAssertNil(alerts.workingIn)
        XCTAssertNil(alerts.ownOrganizationNotice, "nothing more on the screen")
        XCTAssertEqual(alerts.setup?.tenantId, "t-home")
        let model = NotificationsSettingsModel(tenants: [contoso], store: store, clearsOrganizationList: { tenant, own in
            alerts.clearsBreakGlassList(of: tenant, leaving: own)
        })
        model.removeUPN("bg@contoso.com", for: contoso)
        model.confirmClear(try XCTUnwrap(model.confirmingClear))
        addressGiven(alerts)
        await alerts.update()
        await alerts.turnOff()
        XCTAssertEqual(organizations(service), ["POST t-home", "DELETE t-home"])
        XCTAssertEqual(service.lists, [[]])
    }
}
