import XCTest
import CryptoKit
import AuthKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// The organization's Notifications switch (`modules.disabled: notifications`) reaches Instant
// alerts (Q10, the second review's Can Wait). With it off they cannot be turned on, and they
// are off from the next time the app runs: the notification extension is told to show nothing
// of what an alert says. A phone that has them on deletes its alert key only once Kainor's
// alert service has been told, with the session's token, or has removed the phone by its own
// rule, 30 days after the last check-in; until then, without a session, without a token had
// with no prompt, or without a success answer, it keeps the key, registers nothing, and tries
// again at the next session or launch. These run the coordinator on stand-ins: an alert key in memory,
// settings of their own and a stand-in for the service, never the simulator's Keychain or
// Kainor's service.

/// Kainor's alert service, recording what it is sent and taking every registration. It can
/// be unreachable (`unreachable`), or answer a removal with another status (`removalStatus`).
private final class RecordingAlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var received: [URLRequest] = []
    private var down = false
    private var removalAnswer = 204
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    var unreachable: Bool {
        get { lock.withLock { down } }
        set { lock.withLock { down = newValue } }
    }
    var removalStatus: Int {
        get { lock.withLock { removalAnswer } }
        set { lock.withLock { removalAnswer = newValue } }
    }

    func send(_ request: URLRequest) throws -> (Data, URLResponse) {
        let (isDown, removal) = lock.withLock {
            received.append(request)
            return (down, removalAnswer)
        }
        if isDown { throw URLError(.notConnectedToInternet) }
        let isPost = request.httpMethod == "POST"
        let body: [String: Any] = isPost
            ? ["tenantId": "t-home", "label": "Contoso", "senderKey": senderKey, "breakGlassAccounts": 0, "canConfigure": true]
            : [:]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        return (data, HTTPURLResponse(url: request.url!, statusCode: isPost ? 200 : removal, httpVersion: nil, headerFields: nil)!)
    }

    var registrations: Int { lock.withLock { received }.filter { $0.httpMethod == "POST" }.count }
    /// Removals sent, answered or not.
    var removals: Int { lock.withLock { received }.filter { $0.httpMethod == "DELETE" }.count }
}

@MainActor
final class InstantAlertsOrganizationOffTests: XCTestCase {

    /// The organization's switch, as a test sets it.
    private final class Switch {
        var off = false
    }

    /// What the coordinator asked of Apple's push service, and told the extension, in order.
    private final class Pushes {
        var asked: [Bool] = []
        var withheld: [Bool] = []
        /// The check-in reminder: set (true) or removed (false).
        var reminders: [Bool] = []
    }

    private let service = RecordingAlertService()
    private let organization = Switch()
    private let pushes = Pushes()
    private static let on = RelayCoordinator.Status.on(label: "Contoso", accounts: 1, canConfigure: true)

    /// Instant alerts that were turned on and registered for `t-home`, last checked in at
    /// `lastCheckIn` (none recorded when nil), with the organization's switch read from
    /// `organization`. `answerKept` false is a phone with no answer from the service kept, as
    /// after a reinstall. The session is given by `session`.
    private func relay(lastCheckIn: Date? = Date(), answerKept: Bool = true) -> RelayCoordinator {
        let suite = "TenantKeepOnCallTests.organizationOff." + UUID().uuidString
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let defaults = UserDefaults(suiteName: suite)!
        let state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                               deviceToken: String(repeating: "ab", count: 32), environment: "sandbox",
                               pins: ["t-home": "pinned"])
        let answer = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: "t-home")
        if answerKept {
            defaults.set(try? JSONEncoder().encode(answer), forKey: RelayCoordinator.stateKey)
            defaults.set(RelayCoordinator.digest("person-1"), forKey: RelayCoordinator.personKey)
        }
        if let lastCheckIn { defaults.set(lastCheckIn, forKey: RelayCoordinator.checkInKey) }
        let service = service, organization = organization, pushes = pushes
        return RelayCoordinator(RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: defaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { try service.send($0) }, push: { pushes.asked.append($0) }, reminder: { pushes.reminders.append($0) },
            turnedOffByOrganization: { organization.off },
            withholdAlertContent: { pushes.withheld.append($0) }))
    }

    /// A session in `t-home`. With `tokenFails`, Microsoft gives no token without a prompt,
    /// as after it ended the session and only the read registration was signed in again.
    private func session(tokenFails: Bool = false) -> InstantAlertsSetup {
        InstantAlertsSetup(token: { _ in
                               if tokenFails { throw AuthError.interactionRequired }
                               return "stand-in"
                           }, tenantId: "t-home",
                           watching: { _, own in own }, person: { "person-1" })
    }

    /// Lets a turn-off the coordinator started run to its end: up to two seconds, while the
    /// key or the switch is still on. Where nothing should happen it waits the two seconds, on
    /// purpose, so it is a pause and never fails: the assertions after it say what is kept.
    private func settle(_ alerts: RelayCoordinator) async {
        await pauseUntil(within: .seconds(2), every: .milliseconds(20)) { !(alerts.phone.isOn || alerts.isOn) }
    }

    /// The same for a turn-off that should run to its end: fails at the line that waited when
    /// the key or the switch is still on after two seconds.
    private func settleOff(_ alerts: RelayCoordinator, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(2), every: .milliseconds(20), file: file, line: line) {
            !(alerts.phone.isOn || alerts.isOn)
        }
    }

    // MARK: - at launch

    func testALaunchWithASessionTurnsThemOffAndTellsTheService() async {
        organization.off = true
        let alerts = relay()
        alerts.setup = session()
        alerts.registerIfOn()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn, "the alert key is deleted")
        XCTAssertEqual(alerts.status, .off)
        XCTAssertEqual(service.removals, 1, "the service is told with the session's token")
        XCTAssertFalse(alerts.offWaitsForSignIn)
        XCTAssertFalse(pushes.asked.contains(true), "no push address is asked for")
    }

    /// A launch comes before any session. Turning off there deleted the key and the service
    /// was never told; now the key waits for the session, which tells it.
    func testALaunchBeforeTheSessionKeepsTheKeyUntilTheSessionTellsTheService() async {
        organization.off = true
        let alerts = relay()
        alerts.registerIfOn()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn, "the key is kept until the service can be told")
        XCTAssertTrue(alerts.offWaitsForSignIn, "Settings says it waits for a sign-in")
        XCTAssertEqual(service.removals, 0)
        XCTAssertTrue(pushes.asked.isEmpty, "no push address is asked for meanwhile")

        alerts.setup = session()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertFalse(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 1, "the session tells the service")
        XCTAssertEqual(service.registrations, 0)
    }

    /// No session ever comes. Off is off from this run all the same: the extension is told to show
    /// nothing of an alert, and nothing registers, checks in or asks for a push address.
    func testNoSessionEverComingKeepsTheKeyAndWithholdsWhatAlertsSay() async {
        organization.off = true
        let alerts = relay()
        alerts.registerIfOn()
        alerts.watchOrganizationSettings()
        alerts.planChanged(allows: true)
        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        await settle(alerts)
        XCTAssertEqual(pushes.withheld, [true], "the extension shows nothing of an alert while the switch is off")
        XCTAssertTrue(alerts.phone.isOn, "the key is kept: the service has not been told")
        XCTAssertTrue(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 0)
        XCTAssertEqual(service.registrations, 0, "no check-in")
        XCTAssertTrue(pushes.asked.isEmpty, "no push address is asked for")
    }

    func testALaunchWithTheSwitchOnRegistersAsBefore() async {
        let alerts = relay()
        alerts.setup = session()
        alerts.registerIfOn()
        alerts.watchOrganizationSettings()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertEqual(pushes.asked, [true])
        XCTAssertEqual(pushes.withheld, [false], "alerts show as the Intune policy allows")
        XCTAssertEqual(service.removals, 0)
        XCTAssertFalse(alerts.offWaitsForSignIn)
    }

    // MARK: - a session that cannot tell the service

    /// Microsoft gives no token without a prompt, as after it ended the session and only the
    /// read registration was signed in again (R1-1): the key is kept and the next session
    /// tries again.
    func testASessionWithNoTokenKeepsTheKeyUntilOneCanTellTheService() async {
        organization.off = true
        let alerts = relay()
        alerts.setup = session(tokenFails: true)
        alerts.registerIfOn()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn, "the key is kept: the service has not been told")
        XCTAssertTrue(alerts.offWaitsForSignIn, "Settings says the phone is removed once the service can be reached")
        XCTAssertEqual(service.removals, 0)
        XCTAssertEqual(service.registrations, 0)

        alerts.setup = session()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertFalse(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 1)
    }

    /// The service cannot be reached, then answers with an error: the key is kept both times.
    /// It answers at the next session, and only then is the key deleted.
    func testNoAnswerOrAnErrorKeepsTheKeyUntilTheServiceAnswers() async {
        organization.off = true
        service.unreachable = true
        let alerts = relay()
        alerts.setup = session()
        alerts.registerIfOn()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn, "no answer: the key is kept")
        XCTAssertTrue(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 1)

        service.unreachable = false
        service.removalStatus = 500
        alerts.setup = session()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn, "an error answer: the key is kept")
        XCTAssertTrue(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 2)

        service.removalStatus = 204
        alerts.setup = session()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn, "told: the key is deleted")
        XCTAssertFalse(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 3)
        XCTAssertEqual(service.registrations, 0)
    }

    /// A 404 is not the service's answer (R2-1): it answers 204 for a phone it does not know,
    /// and a 404 comes from the host while the service is being published. Not told, so the
    /// key is kept.
    func testA404IsNotTheServiceSoTheKeyIsKept() async {
        organization.off = true
        service.removalStatus = 404
        let alerts = relay()
        alerts.setup = session()
        alerts.registerIfOn()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn, "the key is kept")
        XCTAssertTrue(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 1)
    }

    // MARK: - while it waits

    /// The reminder the last check-in set for 25 days on is removed, and none is set (R2-2).
    func testWhileItWaitsTheCheckInReminderIsRemoved() async {
        organization.off = true
        let alerts = relay()
        alerts.registerIfOn()
        alerts.planChanged(allows: true)
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertTrue(pushes.reminders.contains(false), "the reminder is removed")
        XCTAssertFalse(pushes.reminders.contains(true), "and none is set")
    }

    /// Before the service's own 30 days are out, the key is kept, and Settings names the date
    /// by which the service has removed the phone: 30 days and its once-a-day cleanup (R2-3).
    func testBeforeTheServiceDropsThePhoneTheKeyIsKeptAndSettingsSaysBy() async {
        organization.off = true
        let checkedIn = Date().addingTimeInterval(-29 * 86_400)
        let alerts = relay(lastCheckIn: checkedIn)
        alerts.setup = session(tokenFails: true)
        alerts.registerIfOn()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn, "the key is kept")
        XCTAssertTrue(alerts.offWaitsForSignIn)
        let by = checkedIn.addingTimeInterval(31 * 86_400)
        XCTAssertEqual(alerts.serviceRemovesThePhoneBy, by)
        let words = RelaySettingsSection.removalWaits(by: by)
        XCTAssertTrue(words.contains("or by the service itself 30 days after this phone last checked in"))
        XCTAssertTrue(words.contains(by.formatted(date: .long, time: .omitted)))
    }

    /// The service has removed the phone by its own rule: with no session, the wait ends at
    /// launch and the key goes, with nothing sent (R2-3).
    func testOnceTheServiceHasDroppedThePhoneTheWaitEndsWithoutASession() async {
        organization.off = true
        let alerts = relay(lastCheckIn: Date().addingTimeInterval(-32 * 86_400))
        alerts.registerIfOn()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn, "the key is deleted")
        XCTAssertFalse(alerts.offWaitsForSignIn)
        XCTAssertEqual(alerts.status, .off)
        XCTAssertEqual(service.removals, 0)
    }

    /// The state R2-3 led with: a session whose token never comes. Once the service has
    /// dropped the phone, the wait ends there too.
    func testOnceTheServiceHasDroppedThePhoneASessionWithNoTokenEndsTheWait() async {
        organization.off = true
        let alerts = relay(lastCheckIn: Date().addingTimeInterval(-32 * 86_400))
        alerts.setup = session(tokenFails: true)
        alerts.registerIfOn()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn, "the key is deleted")
        XCTAssertFalse(alerts.offWaitsForSignIn)
        XCTAssertEqual(service.removals, 0, "no token, so nothing was sent")
    }

    /// No check-in recorded and no answer kept, as after a reinstall: this install never
    /// registered, so there is nothing to wait for.
    func testAPhoneThatNeverRegisteredInThisInstallDoesNotWait() async {
        organization.off = true
        let alerts = relay(lastCheckIn: nil, answerKept: false)
        alerts.registerIfOn()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertFalse(alerts.offWaitsForSignIn)
    }

    /// An answer kept and no check-in recorded: Apple gave a new push address not yet
    /// registered, and when the service last heard from the phone is not known. It waits.
    func testAnUnknownLastCheckInKeepsWaiting() async {
        organization.off = true
        let alerts = relay(lastCheckIn: nil)
        alerts.registerIfOn()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertTrue(alerts.offWaitsForSignIn)
        XCTAssertNil(alerts.serviceRemovesThePhoneBy)
    }

    // MARK: - while the app runs

    /// Intune sends the policy while the app is open, or the app channel's arrives after
    /// launch: acted on now, not at the next launch.
    func testTheSwitchTurningOffWhileTheAppRunsTurnsThemOff() async {
        let alerts = relay()
        alerts.setup = session()
        alerts.registerIfOn()
        alerts.watchOrganizationSettings()
        alerts.organizationSettingsChanged()
        XCTAssertTrue(alerts.phone.isOn, "nothing changes while the switch is on")

        organization.off = true
        alerts.organizationSettingsChanged()
        alerts.organizationSettingsChanged()
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn)
        XCTAssertEqual(service.removals, 1, "told once, however many settings changes arrive")
        XCTAssertEqual(pushes.withheld, [false, true])
    }

    /// The watch a launch starts (R1-3): a change to the app's settings, which is how a new
    /// policy arrives, reaches the coordinator with nothing else calling it.
    func testTheLaunchsWatchActsOnASettingsChange() async {
        let alerts = relay()
        alerts.setup = session()
        alerts.watchOrganizationSettings()
        organization.off = true
        NotificationCenter.default.post(name: UserDefaults.didChangeNotification, object: nil)
        await settleOff(alerts)
        XCTAssertFalse(alerts.phone.isOn, "the policy took effect while the app ran")
        XCTAssertEqual(service.removals, 1)
        XCTAssertEqual(pushes.withheld, [false, true])
    }

    /// The switch goes back on while the phone kept its key (R1-4): alerts show again, and
    /// the phone asks for its push address so it checks in as before.
    func testTheSwitchBackOnShowsAlertsAgainAndAsksForTheAddress() async {
        organization.off = true
        let alerts = relay()
        alerts.setup = session(tokenFails: true)
        alerts.watchOrganizationSettings()
        alerts.registerIfOn()
        await settle(alerts)
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertTrue(pushes.asked.isEmpty)

        organization.off = false
        alerts.organizationSettingsChanged()
        XCTAssertEqual(pushes.withheld, [true, false], "the extension shows alerts again")
        XCTAssertFalse(alerts.offWaitsForSignIn)
        XCTAssertEqual(pushes.asked, [true], "the push address is asked for, so the phone checks in")
        XCTAssertEqual(alerts.status, Self.on)
    }

    // MARK: - nothing turns them on

    func testTurningOnIsRefused() async {
        organization.off = true
        let alerts = relay()
        try? alerts.phone.turnOff()
        alerts.setup = session()
        await alerts.turnOn()
        XCTAssertEqual(alerts.status, .problem("Your organization has turned off notifications in TenantKeep, so Instant alerts stay off."))
        XCTAssertFalse(alerts.phone.isOn, "no alert key is made")
        XCTAssertEqual(service.registrations, 0)
    }

    /// A phone still On when the policy arrived, its push address given in this launch: Update
    /// and the check-in register nothing, and the phone is turned off instead.
    func testUpdateAndTheCheckInRegisterNothing() async throws {
        let alerts = relay()
        alerts.setup = session()
        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        organization.off = true
        alerts.planChanged(allows: true)
        await alerts.update()
        await settleOff(alerts)
        XCTAssertEqual(service.registrations, 0, "nothing is registered")
        XCTAssertFalse(alerts.phone.isOn, "and the phone is turned off the usual way")
        XCTAssertEqual(service.removals, 1)
    }

    /// Update while the service cannot yet be told (R1-5): nothing is left saying "Updating".
    func testUpdateThatCannotTellTheServiceLeavesNoWorkingStatus() async {
        let alerts = relay()
        alerts.setup = session(tokenFails: true)
        alerts.registered(token: Data(repeating: 0xcd, count: 32))
        organization.off = true
        await alerts.update()
        await settle(alerts)
        XCTAssertEqual(alerts.status, Self.on, "the status is left as it was, not Updating")
        XCTAssertTrue(alerts.phone.isOn)
        XCTAssertEqual(service.registrations, 0)
    }
}
