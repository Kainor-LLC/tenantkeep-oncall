import XCTest
import SwiftUI
import UserNotifications
@testable import TenantKeepOnCall

// Notify me of replies (release 2.2, loop F7b): `POST /feedback/push` run against a stand-in
// for the feedback service through `FeedbackPush`, as a request's thread and the app delegate
// use it. Off by default; turning on asks iOS first and sends only this launch's address with
// the build's environment; nothing leaves the phone while the switch is off; a new address is
// sent for each request with the switch on; each failure's words and its record by kind; a
// recovery shows the switch off; a reply's notification told apart from Instant alerts'. The
// F4 stand-ins are in FeedbackThreadsTests.swift.

@MainActor
private final class PushHarness {
    let service = F4Service()
    let store: F4Store
    let attest = F4Attest()
    let log = FeedbackFailureLog()
    let gate = FeedbackCallGate()
    var status: UNAuthorizationStatus = .authorized
    var askAnswer = true
    var asked = 0
    var registers = 0
    var route: FeedbackRoute = .inApp(F4.base)
    /// What Apple does when asked for the address: by default, gives `address`.
    var apple: (FeedbackPush) -> Void
    private(set) var push: FeedbackPush!

    static let address = Data((0..<32).map { UInt8($0 * 7 % 256) })
    static var addressHex: String { address.map { String(format: "%02x", $0) }.joined() }

    init(_ requests: [FeedbackKeychainRecord.Request], wait: Duration = .seconds(2)) {
        store = F4.store(requests)
        apple = { $0.registered(token: PushHarness.address) }
        service.answer = { request, _ in
            guard request.url!.path == "/feedback/push" else { return (500, [String: Any]()) }
            let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]) ?? [:]
            return (200, ["reference": "TK-142", "push": body["on"] as? Bool ?? false])
        }
        let service = service, attest = attest, store = store, log = log, gate = gate
        push = FeedbackPush(store: store, route: { [unowned self] in self.route }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: attest, store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: "sandbox",
        notificationStatus: { [unowned self] in self.status },
        askToNotify: { [unowned self] in
            self.asked += 1
            return self.askAnswer
        },
        register: { [unowned self] in
            self.registers += 1
            self.apple(self.push)
        },
        addressWait: wait)
        push.reload()
    }

    var pushCalls: [URLRequest] { service.requests(to: "/feedback/push") }

    func body(_ request: URLRequest) -> NSDictionary {
        (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? NSDictionary) ?? [:]
    }

    func field(_ request: URLRequest, _ name: String) -> String? { body(request)[name] as? String }

    func flag(_ number: Int) -> Bool? {
        store.record.requests.first { $0.reference == "TK-" + String(number) }?.push
    }
}

@MainActor
final class FeedbackPushTests: XCTestCase {

    private func on(_ number: Int) -> FeedbackKeychainRecord.Request {
        var request = F4.request(number)
        request.push = true
        return request
    }

    // MARK: - off by default

    func testTheSwitchIsOffByDefaultAndNothingIsAskedOrSent() async {
        let harness = PushHarness([F4.request(142), F4.request(9)])
        XCTAssertFalse(harness.push.isOn("TK-142"))
        XCTAssertFalse(harness.push.isOn("TK-9"))
        harness.push.registerIfOn()
        XCTAssertEqual(harness.registers, 0, "no address is asked of Apple while no request has the switch on")
        harness.push.registered(token: PushHarness.address)
        await harness.push.resending?.value
        XCTAssertTrue(harness.service.requests.isEmpty, "an address Apple gives for Instant alerts goes nowhere")
    }

    // MARK: - turning on

    func testTurningOnAsksIOSWhenNeverAskedThenSendsThisLaunchsAddressAndTheBuildsEnvironment() async throws {
        let harness = PushHarness([F4.request(142), F4.request(9)])
        harness.status = .notDetermined

        await harness.push.set("TK-142", on: true)

        XCTAssertEqual(harness.asked, 1, "iOS is asked before anything else")
        XCTAssertEqual(harness.registers, 1, "and then Apple, for this launch's address")
        let call = try XCTUnwrap(harness.pushCalls.first)
        XCTAssertEqual(harness.pushCalls.count, 1)
        XCTAssertEqual(call.httpMethod, "POST")
        XCTAssertEqual(harness.body(call), ["token": "token-142", "on": true, "deviceToken": PushHarness.addressHex,
                                            "environment": "sandbox"] as NSDictionary, "the reply token, the address in lowercase hex, the environment, nothing else")
        XCTAssertEqual(harness.attest.asserted.last, F4.sha(Data("POST /feedback/push\n".utf8) + call.httpBody!),
                       "signed over its route, a line feed and its body")
        XCTAssertEqual(harness.flag(142), true, "kept on in the Keychain item")
        XCTAssertEqual(harness.flag(9), false)
        XCTAssertTrue(harness.push.isOn("tk-142"))
        XCTAssertNil(harness.push.line("TK-142"))
        let entries = await harness.log.entries
        XCTAssertTrue(entries.isEmpty)
    }

    func testAPhoneAlreadyAllowedIsNotAskedAndAnAddressFromThisLaunchIsUsedAsItIs() async throws {
        let harness = PushHarness([F4.request(142)])
        harness.push.registered(token: PushHarness.address)
        await harness.push.resending?.value
        await harness.push.set("TK-142", on: true)
        XCTAssertEqual(harness.asked, 0)
        XCTAssertEqual(harness.registers, 0, "Apple already gave this launch's address")
        XCTAssertEqual(harness.pushCalls.count, 1)
        XCTAssertEqual(harness.flag(142), true)
    }

    func testTheKeychainItemKeepsOnlyTheSwitchNeverTheAddress() async throws {
        let harness = PushHarness([F4.request(142)])
        await harness.push.set("TK-142", on: true)
        let data = try JSONEncoder().encode(harness.store.record)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains(PushHarness.addressHex), "the address is never kept")
        XCTAssertFalse(text.contains("sandbox"), "nor the environment")

        // The next launch: a new switch on the same item asks Apple again rather than using
        // anything kept.
        let next = PushHarness([on(142), F4.request(9)])
        next.push.registerIfOn()
        XCTAssertEqual(next.registers, 1)
    }

    func testNotificationsRefusedSendsNothingAndSaysSo() async {
        for (status, answer) in [(UNAuthorizationStatus.denied, true), (.notDetermined, false)] {
            let harness = PushHarness([F4.request(142)])
            harness.status = status
            harness.askAnswer = answer
            await harness.push.set("TK-142", on: true)
            XCTAssertEqual(harness.registers, 0, "\(status.rawValue)")
            XCTAssertTrue(harness.service.requests.isEmpty)
            XCTAssertEqual(harness.flag(142), false)
            XCTAssertFalse(harness.push.isOn("TK-142"))
            XCTAssertEqual(harness.push.line("TK-142"), "Notifications from TenantKeep are off. Turn them on in Settings, then try again.")
            let entries = await harness.log.entries
            XCTAssertEqual(entries.map(\.push), [.notificationsOff])
            XCTAssertEqual(entries.map(\.operation), [.push])
        }
    }

    func testNoAddressFromAppleSendsNothingAndSaysSo() async {
        let silent = PushHarness([F4.request(142)], wait: .milliseconds(200))
        silent.apple = { _ in }
        let refused = PushHarness([F4.request(142)])
        refused.apple = { $0.registrationFailed("no valid aps-environment") }
        for harness in [silent, refused] {
            await harness.push.set("TK-142", on: true)
            XCTAssertEqual(harness.registers, 1)
            XCTAssertTrue(harness.service.requests.isEmpty)
            XCTAssertEqual(harness.flag(142), false)
            XCTAssertEqual(harness.push.line("TK-142"), "Apple's push service didn't give this phone an address. Check the connection and try again.")
            let entries = await harness.log.entries
            XCTAssertEqual(entries.map(\.push), [.noAddress])
        }
    }

    func testEachRefusalOfTurningOnSaysItsLinePutsTheSwitchBackAndIsRecordedByKind() async {
        let cases: [(status: Int, body: [String: Any], failure: FeedbackPushFailure, line: String)] = [
            (503, ["error": "unavailable"], .notAvailable, "Notifications for replies aren't available yet."),
            (404, ["error": "not_found"], .notOnRecord, "This request is no longer on record, so replies can't be announced."),
            (429, ["error": "rate_limited"], .rateLimited, "Too many changes for now. Wait a few minutes and try again."),
            (401, ["error": "not_genuine"], .attestRefused, "The feedback service couldn't confirm this is the genuine app."),
        ]
        for item in cases {
            let harness = PushHarness([F4.request(142)])
            harness.service.answer = { _, _ in (item.status, item.body) }
            await harness.push.set("TK-142", on: true)
            XCTAssertFalse(harness.pushCalls.isEmpty, "\(item.failure)")
            // 401 not_genuine is tried once more with a new key, as every call is.
            XCTAssertTrue(harness.pushCalls.allSatisfy { harness.body($0)["on"] as? Bool == true },
                          "an answer that says nothing was kept sends no off: \(item.failure)")
            XCTAssertEqual(harness.flag(142), false, "put back off: \(item.failure)")
            XCTAssertFalse(harness.push.isOn("TK-142"))
            XCTAssertEqual(harness.push.line("TK-142"), item.line)
            let entries = await harness.log.entries
            XCTAssertEqual(entries.map(\.push), [item.failure])
            XCTAssertEqual(entries.map(\.httpStatus), [item.status])
            let lines = await harness.log.reportLines().joined(separator: "\n")
            XCTAssertTrue(lines.contains("  push  " + item.failure.rawValue + "  http=" + String(item.status)), lines)
            XCTAssertFalse(lines.contains("token-142"), "never the token")
            XCTAssertFalse(lines.contains(PushHarness.addressHex), "never the address")
        }
    }

    // MARK: - an answer that does not say whether the address was kept (R1-2)

    /// The service kept the address and the answer was lost: off is sent before the switch
    /// shows off, so the phone and the service agree.
    func testALostAnswerSendsOffBeforeTheSwitchShowsOff() async {
        let harness = PushHarness([F4.request(142)])
        let held = Held()
        harness.service.answer = { request, count in
            let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]) ?? [:]
            let on = body["on"] as? Bool ?? false
            held.on = on   // what the stand-in service now holds
            if count == 1 { throw URLError(.timedOut) }
            return (200, ["reference": "TK-142", "push": on])
        }
        await harness.push.set("TK-142", on: true)
        XCTAssertEqual(harness.pushCalls.map { harness.body($0)["on"] as? Bool }, [true, false])
        XCTAssertNil(harness.field(harness.pushCalls[1], "deviceToken"), "off carries no address")
        XCTAssertEqual(held.on, false, "the service holds no address")
        XCTAssertEqual(harness.flag(142), false, "and the phone shows off")
        XCTAssertFalse(harness.push.isOn("TK-142"))
        XCTAssertEqual(harness.push.line("TK-142"), "The feedback service couldn't be reached. Check the connection and try again.")
        let entries = await harness.log.entries
        XCTAssertEqual(entries.map(\.push), [.network])
    }

    /// When off is not taken either, the service may still hold the address, so the switch
    /// stays on: the next launch's send or a turn-off settles it.
    func testALostAnswerWhereOffIsNotTakenEitherLeavesTheSwitchOn() async {
        let cases: [(answer: (URLRequest, Int) throws -> (Int, Any), failure: FeedbackPushFailure, line: String)] = [
            ({ _, _ in throw URLError(.notConnectedToInternet) }, .network,
             "The feedback service couldn't be reached. Check the connection and try again."),
            ({ _, _ in (500, ["error": "internal"]) }, .service,
             "The feedback service couldn't make the change just now. Try again shortly."),
            ({ _, _ in (200, ["unexpected": true]) }, .service,
             "The feedback service couldn't make the change just now. Try again shortly."),
        ]
        for item in cases {
            let harness = PushHarness([F4.request(142)])
            harness.service.answer = item.answer
            await harness.push.set("TK-142", on: true)
            XCTAssertEqual(harness.pushCalls.map { harness.body($0)["on"] as? Bool }, [true, false], "\(item.failure)")
            XCTAssertEqual(harness.flag(142), true, "the service may hold the address: \(item.failure)")
            XCTAssertTrue(harness.push.isOn("TK-142"))
            // Not the failure's own "try again" under a switch that stays on (F7d, R2-4).
            XCTAssertEqual(harness.push.line("TK-142"),
                           "The feedback service didn't confirm the change, so this stays on. The app will try again the next time it starts.")
            XCTAssertNotEqual(harness.push.line("TK-142"), item.line)
            let entries = await harness.log.entries
            XCTAssertEqual(entries.count, 2, "the turn-on and the off, each recorded")
            XCTAssertEqual(entries.first?.push, item.failure)
        }
    }

    /// The service answered that push is off: recorded by kind, and the switch put back
    /// (R1-5).
    func testAnAnswerOfOffToTurningOnIsRecorded() async {
        let harness = PushHarness([F4.request(142)])
        harness.service.answer = { _, _ in (200, ["reference": "TK-142", "push": false]) }
        await harness.push.set("TK-142", on: true)
        XCTAssertEqual(harness.pushCalls.count, 1)
        XCTAssertEqual(harness.flag(142), false)
        XCTAssertEqual(harness.push.line("TK-142"), "The feedback service couldn't make the change just now. Try again shortly.")
        let entries = await harness.log.entries
        XCTAssertEqual(entries.map(\.push), [.service])
    }

    /// The token is read as the call goes, so a recovery while iOS was asked sends the token
    /// the phone holds then (R1-9).
    func testTheTokenSentIsTheOneHeldWhenTheCallGoes() async throws {
        let harness = PushHarness([F4.request(142)])
        harness.status = .notDetermined
        let store = harness.store
        harness.apple = { push in
            var record = store.record
            record.requests[0].token = "token-recovered"
            try? store.save(record)
            push.registered(token: PushHarness.address)
        }
        await harness.push.set("TK-142", on: true)
        XCTAssertEqual(harness.pushCalls.compactMap { harness.field($0, "token") }, ["token-recovered"])
    }

    /// The switch is kept on before the address leaves: when the Keychain item will not take
    /// it, nothing is sent.
    func testAKeychainThatWillNotKeepTheSwitchSendsNoAddress() async {
        let harness = PushHarness([F4.request(142)])
        harness.store.failSave = true
        await harness.push.set("TK-142", on: true)
        XCTAssertTrue(harness.pushCalls.isEmpty)
        XCTAssertEqual(harness.push.line("TK-142"), "This phone couldn't read or keep where it keeps your requests, so nothing was changed.")
        let entries = await harness.log.entries
        XCTAssertEqual(entries.map(\.push), [.keychain])
    }

    // MARK: - turning off

    func testTurningOffSendsOffWithoutAnAddressAndClearsTheSwitch() async throws {
        let harness = PushHarness([on(142)])
        XCTAssertTrue(harness.push.isOn("TK-142"))
        await harness.push.set("TK-142", on: false)
        let call = try XCTUnwrap(harness.pushCalls.first)
        XCTAssertEqual(harness.body(call), ["token": "token-142", "on": false] as NSDictionary)
        XCTAssertEqual(harness.registers, 0, "no address is asked for to turn off")
        XCTAssertEqual(harness.flag(142), false)
        XCTAssertFalse(harness.push.isOn("TK-142"))
    }

    func testTurningOffARequestTheServiceNoLongerHasClearsTheSwitch() async {
        let harness = PushHarness([on(142)])
        harness.service.answer = { _, _ in (404, ["error": "not_found"]) }
        await harness.push.set("TK-142", on: false)
        XCTAssertEqual(harness.flag(142), false)
        XCTAssertNil(harness.push.line("TK-142"))
    }

    func testATurnOffTheServiceDidNotTakeLeavesTheSwitchOnAndSaysSo() async {
        let harness = PushHarness([on(142)])
        harness.service.answer = { _, _ in (503, ["error": "unavailable"]) }
        await harness.push.set("TK-142", on: false)
        XCTAssertEqual(harness.flag(142), true, "the service still holds the address")
        XCTAssertTrue(harness.push.isOn("TK-142"))
        XCTAssertEqual(harness.push.line("TK-142"), "The feedback service couldn't make the change just now. Try again shortly.",
                       "not the turn-on's not available yet: turning off is always taken")
        let entries = await harness.log.entries
        XCTAssertEqual(entries.map(\.push), [.service])
    }

    // MARK: - a new address

    func testEachNewAddressIsSentForEachRequestWithTheSwitchOnAndNoOther() async throws {
        let harness = PushHarness([on(142), on(7), F4.request(9)])
        harness.push.registerIfOn()
        XCTAssertEqual(harness.registers, 1, "asked for at launch while any request has the switch on")
        await harness.push.resending?.value
        XCTAssertEqual(Set(harness.pushCalls.compactMap { harness.field($0, "token") }), ["token-142", "token-7"])
        XCTAssertTrue(harness.pushCalls.allSatisfy { harness.field($0, "deviceToken") == PushHarness.addressHex })
        XCTAssertTrue(harness.pushCalls.allSatisfy { harness.field($0, "environment") == "sandbox" })

        harness.push.registered(token: PushHarness.address)
        await harness.push.resending?.value
        XCTAssertEqual(harness.pushCalls.count, 2, "the same address again in this launch is not sent again")

        let changed = Data(repeating: 0xEE, count: 32)
        harness.push.registered(token: changed)
        await harness.push.resending?.value
        XCTAssertEqual(harness.pushCalls.count, 4)
        XCTAssertTrue(harness.pushCalls.suffix(2).allSatisfy { harness.field($0, "deviceToken") == String(repeating: "ee", count: 32) })
        XCTAssertFalse(harness.pushCalls.contains { harness.field($0, "token") == "token-9" }, "never for a request with the switch off")
    }

    func testANewAddressForARequestTheServiceNoLongerHasTurnsItsSwitchOff() async {
        let harness = PushHarness([on(142), on(7)])
        harness.service.answer = { request, _ -> (Int, Any) in
            let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]) ?? [:]
            if body["token"] as? String == "token-7" { return (404, ["error": "not_found"]) }
            return (200, ["reference": "TK-142", "push": true])
        }
        harness.push.registered(token: PushHarness.address)
        await harness.push.resending?.value
        XCTAssertEqual(harness.flag(142), true)
        XCTAssertEqual(harness.flag(7), false)
        XCTAssertFalse(harness.push.isOn("TK-7"))
    }

    /// A new address that is not taken is shown under that request's switch (R1-6).
    func testANewAddressNotTakenIsShownUnderItsSwitch() async {
        let harness = PushHarness([on(142)])
        harness.service.answer = { _, _ in (429, ["error": "rate_limited"]) }
        harness.push.registered(token: PushHarness.address)
        await harness.push.resending?.value
        XCTAssertTrue(harness.push.isOn("TK-142"))
        XCTAssertEqual(harness.push.line("TK-142"), "Too many changes for now. Wait a few minutes and try again.")

        harness.service.answer = { _, _ in (200, ["reference": "TK-142", "push": true]) }
        harness.push.registered(token: Data(repeating: 0xEE, count: 32))
        await harness.push.resending?.value
        XCTAssertNil(harness.push.line("TK-142"), "and cleared once one is")
    }

    /// The reviewer's sequence (R1-1): three requests on, TK-3 turned off while a new address
    /// is sent to the others. Its off is answered and kept before the loop reaches it, so the
    /// address must not go out for it.
    func testANewAddressIsNotSentForARequestTurnedOffWhileTheOthersWereSent() async throws {
        let store = F4.store([on(1), on(2), on(3)])
        let transport = HoldingTransport()
        let attest = F4Attest()
        let log = FeedbackFailureLog()
        let gate = FeedbackCallGate()
        let push = FeedbackPush(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: transport, attest: attest, store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: "sandbox",
        notificationStatus: { .authorized }, askToNotify: { true }, register: {})
        push.reload()

        let off = Task { await push.set("TK-3", on: false) }
        await waitFor { transport.count == 1 }
        push.registered(token: PushHarness.address)
        // The resend has read the record with TK-3 on and is waiting at the gate.
        await pauseUntil(within: .milliseconds(100)) { false }

        transport.releaseNext()                                   // TK-3's off
        await waitFor { transport.count == 2 }
        transport.releaseNext()                                   // TK-1's address
        await waitFor { transport.count == 3 }
        transport.releaseNext()                                   // TK-2's address
        await off.value
        XCTAssertEqual(store.record.requests.first { $0.reference == "TK-3" }?.push, false)

        // Anything more would be the address going out for TK-3.
        await pauseUntil(within: .milliseconds(300)) { transport.count > 3 }
        transport.releaseAll()
        await push.resending?.value
        let sent = transport.bodies.map { ($0["token"] as? String ?? "?") + " on=" + String(describing: $0["on"] as? Bool) }
        XCTAssertEqual(sent, ["token-3 on=Optional(false)", "token-1 on=Optional(true)", "token-2 on=Optional(true)"])
        XCTAssertFalse(push.isOn("TK-3"))
    }

    /// The same with two requests, where the first's address answers 404 and the loop's own
    /// keep of off waits behind the turn-off's.
    func testANewAddressIsNotSentForARequestTurnedOffBehindANotFound() async throws {
        let store = F4.store([on(1), on(2)])
        let transport = HoldingTransport()
        transport.status = { body in body["token"] as? String == "token-1" && body["on"] as? Bool == true ? 404 : 200 }
        let attest = F4Attest()
        let log = FeedbackFailureLog()
        let gate = FeedbackCallGate()
        let push = FeedbackPush(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: transport, attest: attest, store: store, failures: log, gate: gate)
        }, gate: gate, failures: log, environment: "sandbox",
        notificationStatus: { .authorized }, askToNotify: { true }, register: {})
        push.reload()

        push.registered(token: PushHarness.address)
        await waitFor { transport.count == 1 }                    // TK-1's address, held
        let off = Task { await push.set("TK-2", on: false) }
        await waitFor { transport.count == 1 && push.isChanging("TK-2") }
        await pauseUntil(within: .milliseconds(100)) { false }
        transport.releaseNext()                                   // TK-1: 404
        await waitFor { transport.count == 2 }
        transport.releaseNext()                                   // TK-2's off
        await off.value
        await pauseUntil(within: .milliseconds(300)) { transport.count > 2 }
        transport.releaseAll()
        await push.resending?.value
        XCTAssertEqual(transport.bodies.compactMap { $0["token"] as? String }, ["token-1", "token-2"])
        XCTAssertEqual(transport.bodies.last?["on"] as? Bool, false, "TK-2 was sent off, never the address after")
        XCTAssertEqual(store.record.requests.map(\.push), [false, false])
    }

    func testNothingIsAskedOrSentWhereFeedbackDoesNotGoFromTheApp() async {
        let harness = PushHarness([on(142), F4.request(9)])
        harness.route = .emailOnly(.organizationTurnedOff)
        XCTAssertFalse(harness.push.isOffered)
        harness.push.registerIfOn()
        XCTAssertEqual(harness.registers, 0)
        harness.push.registered(token: PushHarness.address)
        await harness.push.resending?.value
        await harness.push.set("TK-9", on: true)
        await harness.push.set("TK-142", on: false)
        XCTAssertTrue(harness.service.requests.isEmpty)
        XCTAssertEqual(harness.flag(9), false)
    }

    // MARK: - recovery by email (F7a review note R2-3)

    func testARecoveryShowsTheSwitchOffOnTheRequestsItFoundAndLeavesTheOthers() async {
        let harness = PushHarness([on(142), on(9)])
        harness.service.answer = { request, _ in
            switch request.url!.path {
            case "/feedback/recover/finish":
                return (200, ["requests": [["reference": "TK-142", "sent": "2026-11-01T09:00:00+00:00", "token": String(repeating: "n", count: 43)]]])
            case "/feedback/threads": return (200, ["threads": []])
            default: return (500, [String: Any]())
            }
        }
        let service = harness.service, attest = harness.attest, store = harness.store, gate = harness.gate
        let inbox = FeedbackInbox(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: attest, store: store, gate: gate)
        }, gate: gate, push: harness.push)
        inbox.reload()
        XCTAssertTrue(harness.push.isOn("TK-142"))

        let outcome = await inbox.finishRecovery(email: "person@example.invalid", code: "123456")
        XCTAssertEqual(outcome, .recovered(1))
        XCTAssertEqual(harness.flag(142), false, "the service cleared its address")
        XCTAssertFalse(harness.push.isOn("TK-142"), "and the switch shows it at once")
        XCTAssertEqual(harness.flag(9), true)
        XCTAssertTrue(harness.push.isOn("TK-9"))
    }

    // MARK: - the Keychain item

    func testTheSwitchIsWrittenOnlyWhenOnAndAnEarlierRequestReadsAsOff() throws {
        let earlier = Data(#"{"requests":[{"reference":"TK-1","token":"t","sent":0}]}"#.utf8)
        let record = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: earlier)
        XCTAssertEqual(record.requests.first?.push, false)

        let off = try JSONSerialization.jsonObject(with: JSONEncoder().encode(F4.request(1))) as? [String: Any]
        XCTAssertNil(off?["push"])
        let onRequest = try JSONSerialization.jsonObject(with: JSONEncoder().encode(on(1))) as? [String: Any]
        XCTAssertEqual(onRequest?["push"] as? Bool, true)
        XCTAssertEqual(try JSONDecoder().decode(FeedbackKeychainRecord.Request.self, from: JSONEncoder().encode(on(1))), on(1))
    }

    func testTheSameRequestAddedAgainKeepsItsSwitch() {
        var record = FeedbackKeychainRecord(requests: [on(142)])
        record.add(F4.request(142))
        XCTAssertEqual(record.requests.map(\.push), [true], "the 409 lookup does not turn it off")
    }

    // MARK: - the notification

    func testAReplysNotificationIsToldApartFromInstantAlerts() {
        XCTAssertEqual(FeedbackReplyNotification.reference(in: ["aps": ["alert": ["body": "Kainor replied to your request."]], "reference": "TK-142"]),
                       "TK-142")
        XCTAssertNil(FeedbackReplyNotification.reference(in: ["e": ["enc": "x", "ct": "y"], "reference": "TK-142"]), "the relay's envelope")
        XCTAssertNil(FeedbackReplyNotification.reference(in: ["module": "signInTriage", "reference": "TK-142"]))
        XCTAssertNil(FeedbackReplyNotification.reference(in: ["link": "tenantkeep://signInTriage", "reference": "TK-142"]))
        XCTAssertNil(FeedbackReplyNotification.reference(in: ["module": "signInTriage", "tenantId": "t"]), "an Instant alert")
        XCTAssertNil(FeedbackReplyNotification.reference(in: ["reference": "TK-142/../x"]))
        XCTAssertNil(FeedbackReplyNotification.reference(in: ["reference": 142]))
    }

    /// Which thread a window opens for a tapped reply (R1-4): none in the demo, where the tap
    /// waits; only a request this phone holds, as it holds it; and once.
    func testATappedReplyOpensOnlyAHeldRequestOutsideTheDemo() {
        let held: (String) -> String? = { FeedbackReference.same($0, "TK-142") ? "TK-142" : nil }
        FeedbackReplyRoute.pending = "tk-142"
        XCTAssertNil(FeedbackReplyRoute.takeToOpen(inDemo: true, held: held))
        XCTAssertEqual(FeedbackReplyRoute.pending, "tk-142", "kept until the demo ends")
        XCTAssertEqual(FeedbackReplyRoute.takeToOpen(inDemo: false, held: held), "TK-142", "as this phone holds it")
        XCTAssertNil(FeedbackReplyRoute.takeToOpen(inDemo: false, held: held), "once")

        FeedbackReplyRoute.pending = "TK-9"
        XCTAssertNil(FeedbackReplyRoute.takeToOpen(inDemo: false, held: held), "a request not on this phone opens nothing")
        XCTAssertNil(FeedbackReplyRoute.pending, "and is not kept")
    }

    // MARK: - the thread over whatever is open (R1-3)

    private var threadWindows: [UIWindow] = []

    override func tearDown() async throws {
        for window in threadWindows {
            window.rootViewController?.dismiss(animated: false)
            window.isHidden = true
        }
        threadWindows = []
        FeedbackReplyRoute.pending = nil
        try await super.tearDown()
    }

    private func threadWindow() throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = scene.screen.bounds
        window.rootViewController = UIViewController()
        window.isHidden = false
        threadWindows.append(window)
        return window
    }

    private func shown(_ controller: UIViewController, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line) {
            controller.view.window != nil && controller.transitionCoordinator == nil && !controller.isBeingPresented
        }
    }

    private func thread(over controller: UIViewController, file: StaticString = #filePath, line: UInt = #line) async
        -> UIHostingController<FeedbackThreadFromNotification>? {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line) {
            controller.presentedViewController is UIHostingController<FeedbackThreadFromNotification>
        }
        return controller.presentedViewController as? UIHostingController<FeedbackThreadFromNotification>
    }

    func testTheThreadShowsOverTheWindowWithNothingOpen() async throws {
        let window = try threadWindow()
        let root = try XCTUnwrap(window.rootViewController)
        FeedbackThreadPresenter(window: window).show("TK-142", animated: false)
        let host = await thread(over: root)
        XCTAssertEqual(host?.rootView.reference, "TK-142")
    }

    /// With Settings open as a sheet, and a sheet on that, the thread is presented by the one
    /// on top, which a sheet on the root view could not be.
    func testTheThreadShowsOverTheSheetOnTop() async throws {
        let window = try threadWindow()
        let root = try XCTUnwrap(window.rootViewController)
        let settings = UIViewController()
        let sheetOnSheet = UIViewController()
        root.present(settings, animated: false)
        await shown(settings)
        settings.present(sheetOnSheet, animated: false)
        await shown(sheetOnSheet)

        let presenter = FeedbackThreadPresenter(window: window)
        presenter.show("TK-142", animated: false)

        let host = await thread(over: sheetOnSheet)
        XCTAssertEqual(host?.rootView.reference, "TK-142")
        XCTAssertTrue(settings.presentedViewController === sheetOnSheet, "nothing open was closed")

        // Done closes the thread only.
        host?.rootView.close()
        await waitFor(within: .seconds(5), every: .milliseconds(100)) { sheetOnSheet.presentedViewController == nil }
        XCTAssertTrue(settings.presentedViewController === sheetOnSheet)
    }

    func testATappedReplyIsKeptForTheFirstWindowAndPosted() {
        // The test host's own window hears the post too and may take the reference first (this
        // phone holds no TK-142, so it opens nothing), so the post is read by what it carries.
        let posted = expectation(forNotification: FeedbackReplyNotification.open, object: nil) { $0.object as? String == "TK-142" }
        XCTAssertTrue(FeedbackReplyRoute.tapped(["aps": [:], "reference": "TK-142"]))
        wait(for: [posted], timeout: 1)

        FeedbackReplyRoute.pending = "TK-142"
        XCTAssertEqual(FeedbackReplyRoute.take(), "TK-142")
        XCTAssertNil(FeedbackReplyRoute.take(), "the first window takes it, once")

        XCTAssertFalse(FeedbackReplyRoute.tapped(["module": "signInTriage"]), "an Instant alert goes on to its own delegate")
        XCTAssertNil(FeedbackReplyRoute.pending)
    }
}

/// What the stand-in service holds for one request, written from its transport.
private final class Held: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Bool?
    var on: Bool? {
        get { lock.lock(); defer { lock.unlock() }; return value }
        set { lock.lock(); value = newValue; lock.unlock() }
    }
}

/// Holds every call until released, in order of arrival, then answers 200 with what was asked
/// (or the status `status` gives).
private final class HoldingTransport: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var held: [CheckedContinuation<Void, Never>] = []
    private var released = 0
    private var releasingAll = false
    private var all: [URLRequest] = []
    var status: @Sendable ([String: Any]) -> Int = { _ in 200 }

    var count: Int { lock.lock(); defer { lock.unlock() }; return all.count }
    var bodies: [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        return all.map { (try? JSONSerialization.jsonObject(with: $0.httpBody ?? Data()) as? [String: Any]) ?? [:] }
    }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            lock.lock()
            all.append(request)
            if releasingAll {
                lock.unlock()
                continuation.resume()
            } else {
                held.append(continuation)
                lock.unlock()
            }
        }
        let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]) ?? [:]
        let code = status(body)
        let answer: [String: Any] = code == 200 ? ["reference": "TK-1", "push": body["on"] as? Bool ?? false] : ["error": "not_found"]
        return (try JSONSerialization.data(withJSONObject: answer), code)
    }

    func releaseNext() {
        lock.lock()
        let next = held.isEmpty ? nil : held.removeFirst()
        lock.unlock()
        next?.resume()
    }

    func releaseAll() {
        lock.lock()
        releasingAll = true
        let waiting = held
        held = []
        lock.unlock()
        waiting.forEach { $0.resume() }
    }
}
