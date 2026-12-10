import XCTest
import SwiftUI
import UserNotifications
@testable import TenantKeepOnCall

// Notify me of replies, the leftovers of loop F7b (loop F7d), run through `FeedbackPush` against
// a stand-in for the feedback service, by value: the organization turning feedback off sends one
// off for each switch on and nothing after, with a failed off tried once at each later launch
// while the Keychain item says it is owed, then given up (R1-7); a launch whose address the
// service already took sends nothing (R2-5); turning on sends nothing once the switch went off
// before the send (R2-1); a tapped reply waits for a window that can show it (R2-2); the thread
// from a notification is drawn in the app's accent (R2-3). The line under a switch left on after
// a lost answer (R2-4) is in FeedbackPushTests. The F4 stand-ins are in FeedbackThreadsTests.swift.

/// The Keychain item, as told, with a hook run after each save, for a writer that changes it
/// between two of `FeedbackPush`'s calls.
private final class HookedStore: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord
    var afterSave: ((FeedbackKeychainRecord) -> FeedbackKeychainRecord?)?

    init(_ value: FeedbackKeychainRecord) { self.value = value }
    var record: FeedbackKeychainRecord { lock.lock(); defer { lock.unlock() }; return value }
    func load() throws -> FeedbackKeychainRecord { record }
    func save(_ record: FeedbackKeychainRecord) throws {
        lock.lock(); value = record; lock.unlock()
        if let changed = afterSave?(record) {
            lock.lock(); value = changed; lock.unlock()
        }
    }
}

/// One launch of the app on a Keychain item that outlives it: a new `FeedbackPush` each time,
/// as at each launch, on the same store and stand-in service.
@MainActor
private final class Launch {
    private(set) var push: FeedbackPush!
    var route: FeedbackRoute
    var registers = 0
    /// How often `FeedbackPush` read the route: once for each settling of the organization's switch.
    var routeReads = 0
    /// What Apple gives when asked for the address, or nil for nothing yet.
    let apple: Data?

    init(store: any FeedbackRecordStoring, service: any FeedbackTransport, route: FeedbackRoute = .inApp(F4.base),
         environment: String = "sandbox", apple: Data? = Launch.address) {
        self.route = route
        self.apple = apple
        let attest = F4Attest()
        let gate = FeedbackCallGate()
        let log = FeedbackFailureLog()
        push = FeedbackPush(store: store, route: { [unowned self] in self.routeReads += 1; return self.route }, serviceBase: { F4.base }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: attest, store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: environment,
        notificationStatus: { .authorized }, askToNotify: { true },
        register: { [unowned self] in
            self.registers += 1
            if let apple = self.apple { self.push.registered(token: apple) }
        }, addressWait: .seconds(2))
        push.reload()
    }

    func turnOff() { route = .emailOnly(.organizationTurnedOff) }
    func turnBackOn() { route = .inApp(F4.base) }

    /// The organization's switch, read at launch and at each change of configuration.
    func follow() async {
        push.followOrganization()
        await push.settling?.value
    }

    /// Apple's address asked for at launch, and what it sends.
    func registerAndSend() async {
        push.registerIfOn()
        await push.resending?.value
    }

    static let address = Data((0..<32).map { UInt8($0 * 11 % 256) })
    static var addressHex: String { address.map { String(format: "%02x", $0) }.joined() }
}

@MainActor
final class FeedbackPushLeftoversTests: XCTestCase {

    private func on(_ number: Int) -> FeedbackKeychainRecord.Request {
        var request = F4.request(number)
        request.push = true
        return request
    }

    private func pushService(status: @escaping ([String: Any]) -> Int = { _ in 200 }) -> F4Service {
        let service = F4Service()
        service.answer = { request, _ in
            let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]) ?? [:]
            let code = status(body)
            if code == 200 { return (200, ["reference": "TK-1", "push": body["on"] as? Bool ?? false]) }
            return (code, ["error": code == 404 ? "not_found" : "internal"])
        }
        return service
    }

    private func bodies(_ service: F4Service) -> [[String: Any]] {
        service.requests(to: "/feedback/push").map {
            (try? JSONSerialization.jsonObject(with: $0.httpBody ?? Data()) as? [String: Any]) ?? [:]
        }
    }

    private func sent(_ service: F4Service) -> [String] {
        bodies(service).map { ($0["token"] as? String ?? "?") + (($0["on"] as? Bool) == true ? " on" : " off") }
    }

    private func flags(_ store: F4Store) -> [String: Bool] {
        Dictionary(uniqueKeysWithValues: store.record.requests.map { ($0.reference, $0.push) })
    }

    private func owed(_ store: F4Store) -> [String: Int] {
        Dictionary(uniqueKeysWithValues: store.record.requests.compactMap { request in request.pushOffOwed.map { (request.reference, $0) } })
    }

    override func tearDown() async throws {
        for window in threadWindows {
            window.rootViewController?.dismiss(animated: false)
            window.isHidden = true
        }
        threadWindows = []
        FeedbackReplyRoute.pending = nil
        try await super.tearDown()
    }

    // MARK: - the organization turns feedback off (R1-7)

    func testTurningFeedbackOffSendsOneOffForEachSwitchOnClearsThemAndSendsNothingAfter() async {
        let store = F4.store([on(1), on(2), F4.request(3)])
        let service = pushService()
        let launch = Launch(store: store, service: service)
        launch.turnOff()

        await launch.follow()

        XCTAssertEqual(sent(service).sorted(), ["token-1 off", "token-2 off"], "one off for each switch on, none for one off")
        XCTAssertTrue(bodies(service).allSatisfy { $0["deviceToken"] == nil && $0["environment"] == nil }, "an off carries no address")
        XCTAssertEqual(flags(store), ["TK-1": false, "TK-2": false, "TK-3": false], "the switches are cleared")
        XCTAssertEqual(owed(store), [:], "and nothing is owed once each off was taken")
        XCTAssertFalse(launch.push.isOn("TK-1"))

        // Nothing more goes to the service: the next change of configuration, Apple's address,
        // and the person at a switch.
        await launch.follow()
        await launch.registerAndSend()
        launch.push.registered(token: Launch.address)
        await launch.push.resending?.value
        await launch.push.set("TK-3", on: true)
        await launch.push.set("TK-1", on: false)
        XCTAssertEqual(launch.registers, 0)
        XCTAssertEqual(service.requests.count, 2, "nothing after the offs")

        // Nor at the next launch.
        let next = Launch(store: store, service: service, route: .emailOnly(.organizationTurnedOff))
        await next.follow()
        await next.registerAndSend()
        XCTAssertEqual(service.requests.count, 2)
    }

    func testAFailedOffIsTriedOnceAtEachLaunchWhileOwedThenGivenUp() async {
        XCTAssertEqual(FeedbackPush.offTries, 3)
        let store = F4.store([on(1), on(2)])
        let service = pushService { $0["token"] as? String == "token-1" ? 500 : 200 }
        let first = Launch(store: store, service: service)
        first.turnOff()
        await first.follow()
        XCTAssertEqual(sent(service).sorted(), ["token-1 off", "token-2 off"])
        XCTAssertEqual(flags(store), ["TK-1": false, "TK-2": false], "cleared whether or not the off was taken")
        XCTAssertEqual(owed(store), ["TK-1": 2], "TK-1 still owes its off, with two tries left; TK-2's was taken")

        // Not again in the same launch, however often the configuration changes.
        await first.follow()
        await first.follow()
        XCTAssertEqual(service.requests.count, 2)

        // Each later launch tries it once: the second and third, then it is given up.
        for (number, left) in [(2, [String: Int]()), (3, [:])] as [(Int, [String: Int])] {
            let launch = Launch(store: store, service: service, route: .emailOnly(.organizationTurnedOff))
            await launch.follow()
            await launch.follow()
            XCTAssertEqual(sent(service).filter { $0 == "token-1 off" }.count, number, "launch \(number)")
            if number == 2 { XCTAssertEqual(owed(store), ["TK-1": 1]) } else { XCTAssertEqual(owed(store), left) }
        }
        let fourth = Launch(store: store, service: service, route: .emailOnly(.organizationTurnedOff))
        await fourth.follow()
        XCTAssertEqual(sent(service).filter { $0 == "token-1 off" }.count, 3, "given up after three tries")
        XCTAssertEqual(service.requests.count, 4)
    }

    func testAnOwedOffTakenAtTheNextLaunchIsNotSentAgainAndIsSentWithFeedbackBackOn() async {
        let store = F4.store([on(1)])
        var failing = true
        let service = pushService { _ in failing ? 503 : 200 }
        let first = Launch(store: store, service: service)
        first.turnOff()
        await first.follow()
        XCTAssertEqual(owed(store), ["TK-1": 2])

        // The organization turns feedback back on; the owed off still goes, since the switch is
        // off on this phone and the service may hold the address.
        failing = false
        let second = Launch(store: store, service: service)
        await second.follow()
        XCTAssertEqual(sent(service), ["token-1 off", "token-1 off"])
        XCTAssertEqual(owed(store), [:])
        let third = Launch(store: store, service: service)
        await third.follow()
        XCTAssertEqual(service.requests.count, 2)
    }

    func testAnOwedOffIsNotSentOnceTheSwitchIsTurnedOnAgain() async {
        let store = F4.store([on(1)])
        let service = pushService { $0["on"] as? Bool == false ? 500 : 200 }
        let first = Launch(store: store, service: service)
        first.turnOff()
        await first.follow()
        XCTAssertEqual(owed(store), ["TK-1": 2])

        let second = Launch(store: store, service: service)
        second.turnBackOn()
        await second.push.set("TK-1", on: true)
        XCTAssertEqual(owed(store), [:], "turning on again owes no off")
        await second.follow()
        let third = Launch(store: store, service: service)
        await third.follow()
        XCTAssertEqual(sent(service), ["token-1 off", "token-1 on"], "the on, and no owed off after it")
    }

    func testASwitchTurnedOnAgainAndCaughtByASecondTurnOffInTheSameLaunchSendsItsOff() async {
        let store = F4.store([on(1)])
        let service = pushService()
        let launch = Launch(store: store, service: service)
        launch.turnOff()
        await launch.follow()
        launch.turnBackOn()
        await launch.push.set("TK-1", on: true)
        XCTAssertTrue(launch.push.isOn("TK-1"))
        launch.turnOff()
        await launch.follow()

        XCTAssertEqual(sent(service), ["token-1 off", "token-1 on", "token-1 off"], "once a launch is once for each owing (R1-1)")
        XCTAssertEqual(flags(store), ["TK-1": false])
        XCTAssertEqual(owed(store), [:], "nothing left owed for a later launch")
        XCTAssertFalse(launch.push.isOn("TK-1"))
    }

    func testTheSameLaunchSendsTheOffAgainWhenTheFirstOwedOffFailed() async {
        let store = F4.store([on(1)])
        var failing = true
        let service = pushService { $0["on"] as? Bool == false && failing ? 500 : 200 }
        let launch = Launch(store: store, service: service)
        launch.turnOff()
        await launch.follow()
        XCTAssertEqual(owed(store), ["TK-1": 2])
        failing = false
        launch.turnBackOn()
        await launch.push.set("TK-1", on: true)
        launch.turnOff()
        await launch.follow()

        XCTAssertEqual(sent(service), ["token-1 off", "token-1 on", "token-1 off"])
        XCTAssertEqual(owed(store), [:])
    }

    func testWatchingTheOrganizationSendsTheOffWhenTheConfigurationChanges() async {
        let store = F4.store([on(1), F4.request(2)])
        let service = pushService()
        let launch = Launch(store: store, service: service)
        launch.push.watchOrganization()
        launch.push.watchOrganization()
        await launch.push.settling?.value
        XCTAssertTrue(service.requests.isEmpty, "nothing while feedback goes from the app")

        // The organization turns feedback off, and iOS says the defaults changed.
        launch.turnOff()
        let before = launch.routeReads
        NotificationCenter.default.post(name: UserDefaults.didChangeNotification, object: nil)
        await waitFor { launch.routeReads > before }
        await launch.push.settling?.value
        // Each change of configuration is followed once, not once for each call to watch.
        await pauseUntil(within: .milliseconds(300)) { launch.routeReads > before + 1 }
        await launch.push.settling?.value

        XCTAssertEqual(launch.routeReads, before + 1, "one observer, whatever the number of calls")
        XCTAssertEqual(sent(service), ["token-1 off"])
        XCTAssertEqual(flags(store), ["TK-1": false, "TK-2": false])
        XCTAssertEqual(owed(store), [:])
        XCTAssertFalse(launch.push.isOn("TK-1"))
    }

    func testATurnOnUnderWayWhenFeedbackIsTurnedOffSendsNoAddress() async {
        let store = F4.store([F4.request(1)])
        let service = pushService()
        let launch = Launch(store: store, service: service, apple: nil)
        // Feedback is turned off while Apple is asked for the address.
        let turning = Task { await launch.push.set("TK-1", on: true) }
        await waitFor { launch.registers == 1 }
        launch.turnOff()
        await launch.follow()
        launch.push.registered(token: Launch.address)
        await turning.value
        XCTAssertTrue(service.requests.isEmpty, "no address goes once feedback is turned off")
        XCTAssertEqual(flags(store), ["TK-1": false])
        XCTAssertNil(launch.push.line("TK-1"))
    }

    // MARK: - a launch with the same address sends nothing (R2-5)

    func testALaunchWhoseAddressTheServiceAlreadyTookSendsNothing() async throws {
        let store = F4.store([on(1), on(2), F4.request(3)])
        let service = pushService()
        let first = Launch(store: store, service: service)
        await first.registerAndSend()
        XCTAssertEqual(sent(service).sorted(), ["token-1 on", "token-2 on"])

        let text = String(decoding: try JSONEncoder().encode(store.record), as: UTF8.self)
        XCTAssertFalse(text.contains(Launch.addressHex), "the item keeps a hash of the address, never the address")
        XCTAssertEqual(store.record.requests.map(\.pushSent), [first.push.sentHash(Launch.addressHex), first.push.sentHash(Launch.addressHex), nil])

        // Ten launches with the same address: Apple is asked each time, nothing is sent.
        for _ in 0..<10 {
            let launch = Launch(store: store, service: service)
            await launch.registerAndSend()
            XCTAssertEqual(launch.registers, 1)
        }
        XCTAssertEqual(service.requests.count, 2, "launches send nothing for an address already taken")

        // A new address, or the same one under another environment, is sent.
        let moved = Launch(store: store, service: service, apple: Data(repeating: 0xAB, count: 32))
        await moved.registerAndSend()
        XCTAssertEqual(service.requests.count, 4)
        let production = Launch(store: store, service: service, environment: "production", apple: Data(repeating: 0xAB, count: 32))
        await production.registerAndSend()
        XCTAssertEqual(service.requests.count, 6)
        XCTAssertEqual(bodies(service).suffix(2).compactMap { $0["environment"] as? String }, ["production", "production"])
    }

    func testAnAddressTakenAtTurningOnIsNotSentAgainAtTheNextLaunch() async {
        let store = F4.store([F4.request(1)])
        let service = pushService()
        let first = Launch(store: store, service: service)
        await first.push.set("TK-1", on: true)
        XCTAssertEqual(service.requests.count, 1)
        let next = Launch(store: store, service: service)
        await next.registerAndSend()
        XCTAssertEqual(service.requests.count, 1)
    }

    func testAnAddressNotTakenIsSentAgainAtTheNextLaunch() async {
        let store = F4.store([on(1)])
        var status = 429
        let service = pushService { _ in status }
        let first = Launch(store: store, service: service)
        await first.registerAndSend()
        XCTAssertNil(store.record.requests[0].pushSent)
        status = 200
        let second = Launch(store: store, service: service)
        await second.registerAndSend()
        XCTAssertEqual(service.requests.count, 2, "sent again, as the service did not take it")
        let third = Launch(store: store, service: service)
        await third.registerAndSend()
        XCTAssertEqual(service.requests.count, 2)
    }

    func testTurningOffForgetsTheAddressSoTurningOnAgainNextLaunchSendsIt() async {
        let store = F4.store([F4.request(1)])
        let service = pushService()
        let first = Launch(store: store, service: service)
        await first.push.set("TK-1", on: true)
        await first.push.set("TK-1", on: false)
        XCTAssertNil(store.record.requests[0].pushSent)
        var record = store.record
        record.setPush("TK-1", on: true)
        try? store.save(record)
        let next = Launch(store: store, service: service)
        await next.registerAndSend()
        XCTAssertEqual(sent(service), ["token-1 on", "token-1 off", "token-1 on"])
    }

    // MARK: - turning on checks the switch just before the send (R2-1)

    func testTurningOnSendsNoAddressWhenTheSwitchWentOffBeforeTheSend() async {
        // Another writer turns the switch off just after turning on kept it, before the call
        // takes the gate: a recovery's merge, say.
        let store = HookedStore(FeedbackKeychainRecord(requests: [F4.request(1)], attestKeyId: "kept-key", attestKeyAttested: true))
        store.afterSave = { record in
            guard record.requests.first?.push == true else { return nil }
            var changed = record
            changed.setPush("TK-1", on: false)
            return changed
        }
        let service = pushService()
        let launch = Launch(store: store, service: service)
        await launch.push.set("TK-1", on: true)
        XCTAssertTrue(service.requests.isEmpty, "the address does not leave once the switch is off")
        XCTAssertFalse(launch.push.isOn("TK-1"))
        XCTAssertNil(launch.push.line("TK-1"), "nothing went wrong to report")
    }

    // MARK: - a tap before the window is ready (R2-2)

    private var threadWindows: [UIWindow] = []

    private func threadWindow() throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = scene.screen.bounds
        window.overrideUserInterfaceStyle = .light
        window.rootViewController = UIViewController()
        window.isHidden = false
        threadWindows.append(window)
        return window
    }

    private func thread(over controller: UIViewController) async -> UIHostingController<FeedbackThreadFromNotification>? {
        await waitFor(within: .seconds(5), every: .milliseconds(100)) {
            controller.presentedViewController is UIHostingController<FeedbackThreadFromNotification>
        }
        return controller.presentedViewController as? UIHostingController<FeedbackThreadFromNotification>
    }

    func testATapBeforeTheWindowIsReadyWaitsAndOpensWhenItIs() async throws {
        let presenter = FeedbackThreadPresenter()
        FeedbackReplyRoute.pending = "TK-142"
        presenter.openPending(inDemo: false, held: { $0 }, animated: false)
        XCTAssertEqual(FeedbackReplyRoute.pending, "TK-142", "kept while the window cannot show it")

        let window = try threadWindow()
        let root = try XCTUnwrap(window.rootViewController)
        presenter.window = window
        presenter.openPending(inDemo: false, held: { $0 }, animated: false)
        let host = await thread(over: root)
        XCTAssertEqual(host?.rootView.reference, "TK-142")
        XCTAssertNil(FeedbackReplyRoute.pending, "taken once shown")
    }

    // MARK: - the app's accent (R2-3)

    /// The thread is drawn, and its pixels read: the app's accent (the icon's steel, #4A6E96 in
    /// light appearance) shows, where UIKit's own blue would without it.
    func testTheThreadFromANotificationUsesTheAppsAccent() async throws {
        let window = try threadWindow()
        let root = try XCTUnwrap(window.rootViewController)
        FeedbackThreadPresenter(window: window).show("TK-142", animated: false)
        let shown = await thread(over: root)
        let host = try XCTUnwrap(shown)
        await pauseUntil(within: .seconds(1)) { false }

        let accent = (r: 0x4A, g: 0x6E, b: 0x96)
        func accentPixels() -> Int {
            let bounds = host.view.bounds
            let format = UIGraphicsImageRendererFormat()
            format.scale = 2
            format.preferredRange = .standard
            let image = UIGraphicsImageRenderer(bounds: bounds, format: format).image { _ in
                host.view.drawHierarchy(in: bounds, afterScreenUpdates: true)
            }
            guard let cg = image.cgImage, let data = cg.dataProvider?.data, let bytes = CFDataGetBytePtr(data) else { return 0 }
            let perPixel = cg.bitsPerPixel / 8, perRow = cg.bytesPerRow
            let bgr = cg.bitmapInfo.contains(.byteOrder32Little)
            var count = 0
            for y in 0..<cg.height {
                for x in 0..<cg.width {
                    let at = y * perRow + x * perPixel
                    let (r, g, b) = bgr ? (Int(bytes[at + 2]), Int(bytes[at + 1]), Int(bytes[at])) : (Int(bytes[at]), Int(bytes[at + 1]), Int(bytes[at + 2]))
                    if abs(r - accent.r) <= 16, abs(g - accent.g) <= 16, abs(b - accent.b) <= 16 { count += 1 }
                }
            }
            return count
        }
        var found = 0
        await waitFor(within: .seconds(5), every: .milliseconds(200)) {
            found = accentPixels()
            return found >= 20
        }
        XCTAssertGreaterThanOrEqual(found, 20, "the thread's controls are drawn in the app's accent")
    }
}
