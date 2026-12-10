import XCTest
import AuthKit
import PrivilegedAccessKit
import DeviceActionsKit
import UserActionsKit
@testable import TenantKeepOnCall

// W2: the second batch of TenantKeepOnCallApp.swift edits (2026-12-09), the parts that need
// no window's root. The ones that do are in AppFileBatchTests.swift, beside its stand-ins.
//
// F3d item 7: a failed daily ask for replies is made again a quarter of an hour later, not a
// day; asks on opening Help or Send Feedback are at least a minute apart in the app; a
// recovery reads whenever it finds requests. F3d item 8: replies held in memory go at every
// session end, and a read or an answer that comes back after one keeps nothing. Item 7: the
// feedback service's gate gives up after a limit and leaves the line. The demo's Activate
// sheet names the device, and the demo's actions check the demo customer's roles.
//
// Everything runs against stand-ins for the feedback service (FeedbackThreadsTests.swift's),
// on a ledger of the test's own. Nothing reaches Kainor's feedback service.

@MainActor
final class FeedbackAskTimingTests: XCTestCase {

    private func inbox(_ service: any FeedbackTransport, clock: F4Clock, openedGap: TimeInterval = 0,
                       ledger: SharedSessionLedger? = nil) -> FeedbackInbox {
        let store = F4.store([F4.request(1)])
        let gate = FeedbackCallGate()
        return FeedbackInbox(store: store, route: { .inApp(F4.base) }, makeSender: { base in
            FeedbackSender(base: base, transport: service, attest: F4Attest(), store: store, failures: FeedbackFailureLog(),
                           now: { clock.now }, gate: gate)
        }, gate: gate, now: { clock.now }, ledger: ledger, openedGap: openedGap)
    }

    private let oneThread: (URLRequest, Int) throws -> (Int, Any) = { request, _ in
        F4Service.threadsAnswer(["token-1": F4.thread("TK-1", status: "planned", replies: [
            F4.kainor("Thanks, it's planned.", at: "2026-12-08T10:00:00+00:00")])])(request)
    }

    /// Item 7: a daily ask whose read failed does not hold the next one off for a day: it is
    /// made a quarter of an hour later, and not before. Once a read goes through, a day again.
    func testAFailedDailyAskIsMadeAgainAfterAQuarterOfAnHour() async {
        let service = F4Service() // answers 500 until told otherwise
        let clock = F4Clock()
        let inbox = inbox(service, clock: clock)

        let first = await inbox.refresh(.daily)
        XCTAssertTrue(first)
        XCTAssertNotNil(inbox.listLine, "the read failed")
        clock.now += FeedbackInbox.retryAfterFailure - 1
        let tooSoon = await inbox.refresh(.daily)
        XCTAssertFalse(tooSoon, "not before the floor")
        clock.now += 1
        service.answer = oneThread
        let retried = await inbox.refresh(.daily)
        XCTAssertTrue(retried, "a quarter of an hour after the failure, not a day")
        XCTAssertNil(inbox.listLine)

        clock.now += FeedbackInbox.retryAfterFailure
        let afterSuccess = await inbox.refresh(.daily)
        XCTAssertFalse(afterSuccess, "a read that went through holds the next daily ask for a day")
        clock.now += FeedbackInbox.day
        let nextDay = await inbox.refresh(.daily)
        XCTAssertTrue(nextDay)
        XCTAssertEqual(service.requests(to: "/feedback/threads").count, 3)
        XCTAssertEqual(FeedbackInbox.retryAfterFailure, 15 * 60)
    }

    /// Item 7: asks on opening are at least the gap apart; a recovery that found requests reads
    /// at once all the same, since its tokens are new.
    func testAsksOnOpeningAreAMinuteApartAndARecoveryReadsAtOnce() async {
        let service = F4Service()
        service.answer = oneThread
        let clock = F4Clock()
        let inbox = inbox(service, clock: clock, openedGap: FeedbackInbox.openedGap)

        let first = await inbox.refresh(.opened)
        XCTAssertTrue(first)
        clock.now += FeedbackInbox.openedGap - 1
        let scrolledBack = await inbox.refresh(.opened)
        XCTAssertFalse(scrolledBack, "the Help row drawn again within the minute")
        let recovered = await inbox.refresh(.recovered)
        XCTAssertTrue(recovered, "a recovery's new tokens are read whenever the last ask was")
        clock.now += FeedbackInbox.openedGap
        let later = await inbox.refresh(.opened)
        XCTAssertTrue(later)
        XCTAssertEqual(service.requests(to: "/feedback/threads").count, 3)
        XCTAssertEqual(FeedbackInbox.openedGap, 60)
    }

    /// W2's first review, R1-2: a thread opened from a notification of Kainor's reply reads the
    /// replies again inside the gap on opening, since the reply it announced is why it opened.
    func testAReplyNotificationReadsInsideTheGapOnOpening() async {
        let service = F4Service()
        service.answer = oneThread
        let clock = F4Clock()
        let inbox = inbox(service, clock: clock, openedGap: FeedbackInbox.openedGap)

        let opened = await inbox.refresh(.opened)
        XCTAssertTrue(opened)
        clock.now += 20
        let notified = await inbox.refresh(.notified)
        XCTAssertTrue(notified, "the notification's thread is read twenty seconds after Help opened")
        XCTAssertEqual(service.requests(to: "/feedback/threads").count, 2)
    }

    /// Item 8: a session end drops the replies, statuses and the failure line held in memory;
    /// the requests, which are the Keychain item's, stay listed.
    func testASessionEndDropsTheRepliesHeldInMemory() async {
        let service = F4Service()
        service.answer = oneThread
        let clock = F4Clock()
        let ledger = SharedSessionLedger()
        let inbox = inbox(service, clock: clock, ledger: ledger)
        await inbox.refresh(.daily)
        XCTAssertEqual(inbox.replies("TK-1").map(\.text), ["Thanks, it's planned."])
        XCTAssertEqual(inbox.statusWords("TK-1"), "Planned")

        ledger.endSession()

        XCTAssertEqual(inbox.replies("TK-1"), [], "no reply text kept past the session")
        XCTAssertNil(inbox.thread("TK-1"))
        XCTAssertEqual(inbox.statusWords("TK-1"), "Not Checked Yet")
        XCTAssertEqual(inbox.requests.map(\.reference), ["TK-1"], "the request stays listed")
        let askedAgain = await inbox.refresh(.daily)
        XCTAssertTrue(askedAgain, "the next daily ask is due at once, to read them back")
    }

    /// Item 8: a read out when the session ends puts nothing it read back in memory.
    func testAReadThatComesBackAfterASessionEndKeepsNothing() async throws {
        let service = F4HeldService(threads: ["token-1": F4.thread("TK-1", status: "planned", replies: [
            F4.kainor("Thanks, it's planned.", at: "2026-12-08T10:00:00+00:00")])])
        let ledger = SharedSessionLedger()
        let inbox = inbox(service, clock: F4Clock(), ledger: ledger)
        let read = Task { await inbox.refresh(.opened) }
        await waitFor(within: .seconds(2), every: .milliseconds(1)) { service.calls != 0 }

        ledger.endSession()
        service.release()
        _ = await read.value

        XCTAssertEqual(inbox.replies("TK-1"), [])
        XCTAssertNil(inbox.thread("TK-1"))
        XCTAssertFalse(inbox.reading)
    }

    /// An inbox given no ledger hears no session end: the demo's, and the tests' own.
    func testAnInboxWithNoLedgerKeepsItsReplies() async {
        let service = F4Service()
        service.answer = oneThread
        let inbox = inbox(service, clock: F4Clock())
        await inbox.refresh(.opened)
        SharedSessionLedger().endSession()
        XCTAssertEqual(inbox.replies("TK-1").count, 1)
    }
}

// MARK: - item 7: the gate's bounded wait

@MainActor
final class FeedbackCallGateLimitTests: XCTestCase {

    /// A call is out and does not finish: the bounded wait gives up after its limit, holding
    /// nothing, and is out of the line, so the call's `leave()` opens the gate rather than
    /// handing it to the one that gave up.
    func testAWaitThatGivesUpLeavesTheLine() async throws {
        let gate = FeedbackCallGate()
        await gate.enter() // a call is out
        let began = Date()
        let entered = await gate.enter(within: .milliseconds(150))
        XCTAssertFalse(entered)
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(began), 0.14)
        XCTAssertLessThan(Date().timeIntervalSince(began), 2, "not much past the limit")

        gate.leave()
        // Open now: an enter goes straight in, and a bounded one too, at once.
        let again = await gate.enter(within: .milliseconds(1))
        XCTAssertTrue(again, "the gate was opened, not handed to the wait that gave up")
        gate.leave()
    }

    /// The call is done within the limit: the bounded wait enters, in its turn.
    func testAWaitWithinTheLimitEnters() async throws {
        let gate = FeedbackCallGate()
        await gate.enter()
        let waiting = Task { await gate.enter(within: .seconds(5)) }
        try await Task.sleep(for: .milliseconds(50))
        gate.leave()
        let entered = await waiting.value
        XCTAssertTrue(entered)
        gate.leave()
    }
}

// MARK: - item 9 and C11-c item 2: the demo's Activate sheet and actions

@MainActor
final class DemoShellWiringTests: XCTestCase {

    /// The demo device's sheet names the device, as the live one does.
    func testTheDemoDeviceSheetNamesTheDevice() throws {
        let make = try XCTUnwrap(AppRootView.demoActivateSheet(DemoPrivilegedAccessProvider(), deviceName: "DESKTOP-7Q2", moduleOn: true))
        let sheet = make()
        XCTAssertEqual(sheet.deviceName, "DESKTOP-7Q2")
        XCTAssertFalse(sheet.isEmbedded, "a sheet, with its own Cancel and Done")
        XCTAssertTrue(sheet.isDemo)
        let personSheet = try XCTUnwrap(AppRootView.demoActivateSheet(DemoPrivilegedAccessProvider(), moduleOn: true))()
        XCTAssertNil(personSheet.deviceName, "a person's sheet names no device")
    }

    /// The demo's device and person actions are the role-checked wrappers, over the roles of
    /// the sample customer on screen: the one the demo's Privileged Access column shows.
    func testTheDemoActionsCheckTheRolesOfTheCustomerOnScreen() {
        for quiet in [false, true] {
            let roles = AppRootView.demoRoles(quiet: quiet)
            XCTAssertIdentical(AppRootView.demoCheckedDeviceActions(quiet: quiet).roles, roles, String(quiet))
            XCTAssertIdentical(AppRootView.demoCheckedUserActions(quiet: quiet).roles, roles, String(quiet))
        }
        XCTAssertNotIdentical(AppRootView.demoRoles(quiet: false), AppRootView.demoRoles(quiet: true),
                              "each sample customer has its own roles")
    }
}
