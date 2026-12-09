import XCTest
import CryptoKit
import AuthKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// The Instant Alerts switch shows what is true (Q11; the second review's 6a and 6d, and the
// S5 review's note). A quiet check-in the service refuses with 403 or 400 leaves an On phone
// On, with a line under it that says why, until 30 days and the cleanup have passed; a 409
// does the same for two days after the last accepted check-in, the service's cleanup for an
// organization that removed TenantKeep Watch, and a 429 is never kept quiet; a key left by a
// reinstall, or by a turn-off whose delete failed, asks Apple for no push address at launch,
// and a push failure then leaves the switch Off; while the organization has Notifications
// off, a push address Apple gives leaves the stored one and the check-in date alone, and
// refreshPermission asks for none. These run the coordinator on stand-ins, never the
// simulator's Keychain or Kainor's service.

/// Kainor's alert service, answering every registration with `answer`.
private final class RefusingAlertService: @unchecked Sendable {
    enum Answer {
        case registered, approval, role, account, limit
    }
    private let lock = NSLock()
    private var posts = 0
    private var sent: [String] = []
    private var reply = Answer.registered
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    var answer: Answer {
        get { lock.withLock { reply } }
        set { lock.withLock { reply = newValue } }
    }
    var registrations: Int { lock.withLock { posts } }
    /// The push address each registration carried, in order.
    var addresses: [String] { lock.withLock { sent } }

    func send(_ request: URLRequest) throws -> (Data, URLResponse) {
        let reply = lock.withLock {
            if request.httpMethod == "POST" {
                posts += 1
                if let body = request.httpBody, let carried = try? JSONDecoder().decode(InstantAlertsRegistration.self, from: body) {
                    sent.append(carried.deviceToken)
                }
            }
            return self.reply
        }
        let status: Int
        let body: [String: Any]
        switch reply {
        case .registered:
            status = 200
            body = ["tenantId": "t-home", "label": "Contoso", "senderKey": senderKey, "breakGlassAccounts": 1, "canConfigure": true]
        case .approval:
            status = 409
            body = ["error": "approval", "approvalUrl": "https://login.microsoftonline.com/t-home/adminconsent?client_id=x"]
        case .role:
            status = 403
            body = ["error": "role"]
        case .account:
            status = 400
            body = ["error": "account"]
        case .limit:
            status = 429
            body = ["error": "limit", "limit": 20]
        }
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        return (data, HTTPURLResponse(url: request.url!, statusCode: request.httpMethod == "POST" ? status : 204, httpVersion: nil, headerFields: nil)!)
    }
}

/// Holds the service's answer to a registration until released, so a test can do something
/// while a check-in is out. Open unless held.
private actor HeldAnswer {
    private var holding = false
    private var arrived = 0
    private var waiting: [CheckedContinuation<Void, Never>] = []

    func hold() { holding = true }
    func release() {
        holding = false
        waiting.forEach { $0.resume() }
        waiting = []
    }
    var registrationsOut: Int { arrived }
    func pass(_ request: URLRequest) async {
        guard request.httpMethod == "POST" else { return }
        arrived += 1
        guard holding else { return }
        await withCheckedContinuation { waiting.append($0) }
    }
}

/// An alert key store whose delete fails, as a Keychain delete can.
private final class UndeletableRelayStateStore: RelayStateStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var state: RelayState?
    init(_ state: RelayState) { self.state = state }
    func load() throws -> RelayState? { lock.withLock { state } }
    func save(_ state: RelayState) throws { lock.withLock { self.state = state } }
    func delete() throws { throw CocoaError(.fileWriteNoPermission) }
}

@MainActor
final class InstantAlertsScreenStatesTests: XCTestCase {

    private final class Recorder {
        var asked: [Bool] = []
        var off = false
    }

    private let service = RefusingAlertService()
    private let held = HeldAnswer()
    private let recorder = Recorder()
    private static let on = RelayCoordinator.Status.on(label: "Contoso", accounts: 1, canConfigure: true)
    /// The push address the key holds, as Apple gives it again in a launch where it has not changed.
    private static let sameAddress = Data(repeating: 0xab, count: 32)

    private static func state() -> RelayState {
        RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                   deviceToken: String(repeating: "ab", count: 32), environment: RelayCoordinator.environment,
                   pins: ["t-home": "pinned"])
    }

    private func defaults() -> UserDefaults {
        let suite = "TenantKeepOnCallTests.screenStates." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return UserDefaults(suiteName: suite)!
    }

    /// Instant alerts registered for `t-home` and last checked in at `lastCheckIn`, unless
    /// `answerKept` is false, a phone with no answer from the service kept, as after a
    /// reinstall, which keeps the key.
    private func relay(lastCheckIn: Date? = Date().addingTimeInterval(-2 * 86_400), answerKept: Bool = true,
                       store: (any RelayStateStoring)? = nil, defaults given: UserDefaults? = nil) -> RelayCoordinator {
        let defaults = given ?? defaults()
        if answerKept {
            let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: "t-home")
            defaults.set(try? JSONEncoder().encode(answer), forKey: RelayCoordinator.stateKey)
            defaults.set(RelayCoordinator.digest("person-1"), forKey: RelayCoordinator.personKey)
        }
        if let lastCheckIn { defaults.set(lastCheckIn, forKey: RelayCoordinator.checkInKey) }
        let service = service, recorder = recorder, held = held
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: store ?? MemoryRelayStateStore(Self.state())), defaults: defaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { await held.pass($0); return try service.send($0) }, push: { recorder.asked.append($0) }, reminder: { _ in },
            turnedOffByOrganization: { recorder.off },
            withholdAlertContent: { _ in },
            notificationSettings: { .authorized }))
    }

    private func session() -> InstantAlertsSetup {
        InstantAlertsSetup(token: { _ in "stand-in" }, tenantId: "t-home", watching: { _, own in own }, person: { "person-1" })
    }

    /// Waits until the service has taken `count` registrations, failing at the line that
    /// waited after two seconds, then 50 milliseconds more for what follows them.
    private func waitForRegistrations(_ count: Int, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(2), every: .milliseconds(20), file: file, line: line) { service.registrations >= count }
        try? await Task.sleep(for: .milliseconds(50))
    }

    /// The same wait where the test expects fewer than `count` registrations: the two
    /// seconds passing is the expected outcome, and the assertions after it say so.
    private func pauseForRegistrations(_ count: Int) async {
        await pauseUntil(within: .seconds(2), every: .milliseconds(20)) { service.registrations >= count }
        try? await Task.sleep(for: .milliseconds(50))
    }

    // MARK: - (a) a quiet check-in refused

    /// 403 and 400 on the daily check-in, with the last accepted one two days ago: the
    /// service still holds the phone, so the switch stays On, with no red status and no
    /// approval page, and a line under On says why and what to do.
    func testAQuietCheckInRefusedLeavesAnOnPhoneOnAndSaysWhy() async throws {
        for refusal in [RefusingAlertService.Answer.role, .account] {
            service.answer = refusal
            let alerts = relay()
            let setup = session()
            XCTAssertEqual(alerts.status, Self.on)
            await alerts.register(try alerts.phone.pairingCode(), setup: setup, interactive: false, quiet: true)
            XCTAssertEqual(alerts.status, Self.on, "\(refusal): the switch stays On")
            XCTAssertNil(alerts.problem, "\(refusal): no red status")
            let line = try XCTUnwrap(alerts.checkInRefusal, "\(refusal): a line under On says why")
            XCTAssertTrue(line.contains("Update"), line)
        }
        service.answer = .role
        let role = relay()
        await role.register(try role.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        XCTAssertTrue(role.checkInRefusal?.contains("PIM") == true, "the role line says to activate one")
        service.answer = .account
        let account = relay()
        await account.register(try account.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        XCTAssertTrue(account.checkInRefusal?.contains("break-glass account") == true, "the account line names the account")
    }

    /// A 409 within two days of the last accepted check-in: a passing error reading the
    /// organization can give one, so the switch stays On and the line says the approval could
    /// not be confirmed.
    func testAQuiet409WithinTwoDaysLeavesAnOnPhoneOnAndSaysWhy() async throws {
        service.answer = .approval
        let alerts = relay(lastCheckIn: Date().addingTimeInterval(-36 * 3_600))
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        XCTAssertEqual(alerts.status, Self.on)
        XCTAssertTrue(alerts.checkInRefusal?.contains("approves TenantKeep Watch") == true)
    }

    /// A 409 more than two days after the last accepted check-in: the service deletes an
    /// organization that removed TenantKeep Watch within two days, so the registration is gone,
    /// and the approval page shows as before Q11.
    func testAQuiet409AfterTwoDaysShowsTheApprovalPage() async throws {
        service.answer = .approval
        let alerts = relay(lastCheckIn: Date().addingTimeInterval(-50 * 3_600))
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        guard case .needsApproval = alerts.status else { return XCTFail("the approval page shows, not \(alerts.status)") }
        XCTAssertNil(alerts.checkInRefusal)
    }

    /// A 429 goes only to a phone the service does not hold (a registered phone can always
    /// check in), so a quiet one is shown as before Q11.
    func testAQuiet429IsShown() async throws {
        service.answer = .limit
        let alerts = relay()
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        XCTAssertNotNil(alerts.problem)
        XCTAssertNil(alerts.checkInRefusal)
    }

    /// The line goes when the service next takes a registration.
    func testTheRefusalLineClearsWhenARegistrationIsTaken() async throws {
        service.answer = .role
        let alerts = relay()
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        XCTAssertNotNil(alerts.checkInRefusal)
        service.answer = .registered
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: true)
        XCTAssertNil(alerts.checkInRefusal)
        XCTAssertEqual(alerts.status, Self.on)
    }

    /// The lines follow the app's rules for words.
    func testTheRefusalLinesFollowTheRules() {
        for answer in [InstantAlertsAnswer.notPermitted, .accountNotFound, .needsApproval(URL(string: "https://login.microsoftonline.com/x")!)] {
            let line = RelayCoordinator.checkInRefusalLine(answer) ?? ""
            XCTAssertFalse(line.isEmpty, "\(answer)")
            XCTAssertFalse(line.contains("\u{2014}"), "no em dashes: " + line)
            XCTAssertFalse(line.contains("!"), line)
        }
    }

    /// The check-in at launch, refused: one request, and no other check-in in that launch
    /// however often the plan is told again, as before.
    func testARefusedCheckInIsNotMadeAgainInThatLaunch() async {
        service.answer = .role
        let alerts = relay()
        alerts.setup = session()
        alerts.registered(token: Self.sameAddress)
        alerts.planChanged(allows: true)
        await waitForRegistrations(1)
        XCTAssertEqual(service.registrations, 1)
        XCTAssertEqual(alerts.status, Self.on)

        alerts.planChanged(allows: true)
        alerts.planChanged(allows: true)
        await pauseForRegistrations(2)
        XCTAssertEqual(service.registrations, 1, "no second check-in in this launch")
    }

    /// A launch where Apple gave a new push address has no check-in date, and the service
    /// holds only the old address, so a quiet refusal there is shown as Update shows it, not
    /// as a line under On (Q11 review R2-2).
    func testAQuietRefusalWithNoCheckInDateIsShownAsUpdateShowsIt() async throws {
        service.answer = .role
        let alerts = relay(lastCheckIn: nil)
        XCTAssertEqual(alerts.status, Self.on, "the kept answer shows On")
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        XCTAssertNotNil(alerts.problem, "the refusal is shown")
        XCTAssertNil(alerts.checkInRefusal)
    }

    /// A check-in refused at launch, then a new push address later in the same launch: the
    /// new address is registered then, without waiting for Update (Q11 review R2-4).
    func testANewAddressAfterARefusedCheckInIsRegisteredInThatLaunch() async {
        service.answer = .role
        let alerts = relay()
        alerts.setup = session()
        alerts.registered(token: Self.sameAddress)
        alerts.planChanged(allows: true)
        await waitForRegistrations(1)
        XCTAssertNotNil(alerts.checkInRefusal, "the first check-in was refused quietly")

        service.answer = .registered
        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        await waitForRegistrations(2)
        XCTAssertEqual(service.registrations, 2, "the new address is registered in this launch")
        XCTAssertNil(alerts.checkInRefusal)
        XCTAssertEqual(alerts.status, Self.on)
        XCTAssertNotNil(alerts.serviceRemovesThePhoneBy, "the check-in was taken")
    }

    /// The same, refused again: the service holds only the old address, so the refusal is
    /// shown as Update shows it.
    func testANewAddressRefusedAfterARefusedCheckInIsShown() async {
        service.answer = .role
        let alerts = relay()
        alerts.setup = session()
        alerts.registered(token: Self.sameAddress)
        alerts.planChanged(allows: true)
        await waitForRegistrations(1)
        XCTAssertNotNil(alerts.checkInRefusal)

        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        await waitForRegistrations(2)
        XCTAssertEqual(service.registrations, 2)
        XCTAssertNotNil(alerts.problem, "the refusal of the new address is shown")
        XCTAssertNil(alerts.checkInRefusal)
    }

    /// A new push address while a check-in with the old one is out: once the service takes
    /// that check-in, which writes today's date, the new address is registered in the same
    /// launch rather than a day later (Q23d review R1-3).
    func testANewAddressWhileACheckInIsOutIsRegisteredWhenItEnds() async {
        let alerts = relay()
        alerts.setup = session()
        await held.hold()
        alerts.registered(token: Self.sameAddress)
        alerts.planChanged(allows: true)
        await waitFor(within: .seconds(2), every: .milliseconds(20)) { await held.registrationsOut >= 1 }
        let out = await held.registrationsOut
        XCTAssertEqual(out, 1, "the check-in with the old address is out")

        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        await held.release()
        await waitForRegistrations(2)
        XCTAssertEqual(service.registrations, 2, "the new address is registered once the first check-in ends")
        XCTAssertEqual(service.addresses, [String(repeating: "ab", count: 32), String(repeating: "cd", count: 32)])
        XCTAssertEqual(alerts.status, Self.on)
        XCTAssertNotNil(alerts.serviceRemovesThePhoneBy, "the second check-in was taken")
    }

    /// A new push address while a check-in with the old one is out, and the service refuses
    /// that check-in: the new address was never registered, so the refusal is shown as
    /// Update shows it, no second check-in is made, and Update registers the new address
    /// (Q23d review R2-1).
    func testANewAddressWhileARefusedCheckInIsOutIsShownAndUpdateRegistersIt() async throws {
        service.answer = .role
        let alerts = relay()
        alerts.setup = session()
        await held.hold()
        alerts.registered(token: Self.sameAddress)
        alerts.planChanged(allows: true)
        await waitFor(within: .seconds(2), every: .milliseconds(20)) { await held.registrationsOut >= 1 }
        let out = await held.registrationsOut
        XCTAssertEqual(out, 1, "the check-in with the old address is out")

        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        await held.release()
        await pauseForRegistrations(2)
        XCTAssertEqual(service.registrations, 1, "no second check-in after the refusal")
        XCTAssertEqual(service.addresses, [String(repeating: "ab", count: 32)])
        XCTAssertNotNil(alerts.problem, "the refusal is shown as Update shows it")
        XCTAssertNil(alerts.checkInRefusal, "not as a line under On")

        service.answer = .registered
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: true)
        XCTAssertEqual(service.addresses.last, String(repeating: "cd", count: 32), "Update registers the new address")
        XCTAssertEqual(alerts.status, Self.on)
    }

    /// A new push address while a check-in with the old one is out, and the organization
    /// turns Notifications off before the service takes it: the date that check-in wrote is
    /// left alone, since the waiting turn-off reads it, and no second check-in is made
    /// (Q23d review R2-2).
    func testANewAddressWhileACheckInIsOutLeavesTheDateWhenTheOrganizationTurnsOff() async {
        let alerts = relay()
        alerts.setup = session()
        await held.hold()
        alerts.registered(token: Self.sameAddress)
        alerts.planChanged(allows: true)
        await waitFor(within: .seconds(2), every: .milliseconds(20)) { await held.registrationsOut >= 1 }
        let out = await held.registrationsOut
        XCTAssertEqual(out, 1, "the check-in with the old address is out")

        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        recorder.off = true
        await held.release()
        await pauseForRegistrations(2)
        XCTAssertEqual(service.registrations, 1, "no second check-in while the organization is off")
        XCTAssertNotNil(alerts.serviceRemovesThePhoneBy, "the date the accepted check-in wrote is left alone")
    }

    /// Once the service has removed the phone by its own rule, the registration is gone: a
    /// refusal says why, as it did before.
    func testAQuietCheckInRefusedOnceTheRegistrationIsGoneSaysSo() async throws {
        service.answer = .role
        let alerts = relay(lastCheckIn: Date().addingTimeInterval(-32 * 86_400))
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        XCTAssertNotNil(alerts.problem, "the phone is gone from the service, so the screen says so")

        service.answer = .approval
        let other = relay(lastCheckIn: Date().addingTimeInterval(-32 * 86_400))
        await other.register(try other.phone.pairingCode(), setup: session(), interactive: false, quiet: true)
        guard case .needsApproval = other.status else { return XCTFail("the approval link is shown") }
    }

    /// Update is not quiet: a refusal says why, as before.
    func testUpdateRefusedStillSaysWhy() async throws {
        service.answer = .role
        let alerts = relay()
        await alerts.register(try alerts.phone.pairingCode(), setup: session(), interactive: true)
        XCTAssertNotNil(alerts.problem)
    }

    // MARK: - (b) a key left by a reinstall

    /// The Keychain keeps the alert key over a reinstall; the app's settings do not. The
    /// launch asks Apple for no push address, and a push failure does not show the switch On.
    func testAKeyLeftByAReinstallStaysOffThroughAPushFailure() {
        let alerts = relay(lastCheckIn: nil, answerKept: false)
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertEqual(alerts.status, .off)
        alerts.registerIfOn()
        XCTAssertTrue(recorder.asked.isEmpty, "no push address is asked for")
        alerts.registrationFailed("BadDeviceToken")
        XCTAssertEqual(alerts.status, .off, "the switch stays Off")
        XCTAssertFalse(alerts.isOn)
    }

    /// A registered phone still asks for its address at every launch.
    func testARegisteredPhoneStillAsksForItsAddress() {
        let alerts = relay()
        alerts.registerIfOn()
        XCTAssertEqual(recorder.asked, [true])
    }

    // MARK: - (c) a turn-off whose delete failed

    /// The alert key's delete fails at turn-off. The next launch finds the key, and asks
    /// Apple for no push address: nothing registers the phone again.
    func testATurnOffWhoseDeleteFailedLeavesTheNextLaunchUnregistered() async {
        let store = UndeletableRelayStateStore(Self.state())
        let settings = defaults()
        let first = relay(store: store, defaults: settings)
        first.setup = session()
        let keyGone = await first.turnOff()
        XCTAssertFalse(keyGone, "the delete failed")
        XCTAssertTrue(first.phone.isOn, "the key is still there")
        recorder.asked.removeAll()

        // The next launch, on what this one left.
        let next = RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: store), defaults: settings, preferences: InMemoryNotificationPreferencesStore(),
            send: { [service] in try service.send($0) }, push: { [recorder] in recorder.asked.append($0) }, reminder: { _ in },
            turnedOffByOrganization: { false }, withholdAlertContent: { _ in }))
        XCTAssertEqual(next.status, .off)
        next.registerIfOn()
        XCTAssertFalse(recorder.asked.contains(true), "no push address is asked for")
        next.registrationFailed("BadDeviceToken")
        XCTAssertEqual(next.status, .off)
    }

    // MARK: - (d) while the organization's switch is off

    /// Apple gives a new push address while the organization has Notifications off: the
    /// stored address and the check-in date the waiting turn-off reads are left alone.
    func testANewAddressWhileTheOrganizationIsOffChangesNothing() throws {
        recorder.off = true
        let checkedIn = Date().addingTimeInterval(-3 * 86_400)
        let alerts = relay(lastCheckIn: checkedIn)
        let before = try alerts.phone.pairingCode().deviceToken
        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        XCTAssertEqual(try alerts.phone.pairingCode().deviceToken, before, "the stored address is left alone")
        XCTAssertEqual(alerts.serviceRemovesThePhoneBy, checkedIn.addingTimeInterval(RelayCoordinator.serviceKeepsAPhone),
                       "the check-in date is left alone")
        XCTAssertEqual(service.registrations, 0)
    }

    /// With the switch on, a new address is stored and makes a check-in due, as before.
    func testANewAddressWithTheSwitchOnIsStored() throws {
        let alerts = relay()
        let before = try alerts.phone.pairingCode().deviceToken
        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        XCTAssertNotEqual(try alerts.phone.pairingCode().deviceToken, before)
        XCTAssertNil(alerts.serviceRemovesThePhoneBy, "a check-in is due")
    }

    /// Notifications allowed since the last look, on a registered phone whose address Apple
    /// has not given in this launch, while the organization has Notifications off: no push
    /// address is asked for.
    func testRefreshPermissionAsksForNoAddressWhileTheOrganizationIsOff() async {
        recorder.off = true
        let alerts = relay()
        await alerts.refreshPermission()
        XCTAssertFalse(recorder.asked.contains(true), "no push address is asked for")
    }

    /// The same with the organization's switch on: the address is asked for, as before.
    func testRefreshPermissionAsksForTheAddressWithTheSwitchOn() async {
        let alerts = relay()
        await alerts.refreshPermission()
        XCTAssertEqual(recorder.asked, [true])
    }
}
