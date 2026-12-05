import XCTest
@testable import AuthKit

// Fix 6 of the session-ended fixes: the Mac menu bar app checks its own session, when its
// menu opens, at most once every two minutes, and immediately before an activation, and
// acts on the answer as the phone does (CAE-PLAN.md, section 6). These run `MenuBarSession`
// with the Mac app's steps stood in for; the sign-in manager's part, keeping the answer
// where it was heard, is done by the stand-in check as `SilentRequest` does it.

@MainActor
final class MenuBarSessionTests: XCTestCase {

    /// The Mac app's steps, and what each was asked.
    final class Mac {
        var answers: [SessionStanding] = []
        var asked = 0
        var ended = 0
        var erased = 0
        var said: [String] = []
        /// How long each check takes.
        var delay: Duration?
    }

    private var clock = Date(timeIntervalSince1970: 1_800_000_000)

    private func record() -> SessionEndRecord {
        let name = "MenuBarSessionTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        return SessionEndRecord(defaults: defaults)
    }

    /// A session check over `mac`, on `record` and `ledger`. The check keeps an answer that
    /// ends the session in the record, as the sign-in manager does where it heard it.
    private func check(_ mac: Mac, record: SessionEndRecord? = nil, ledger: SharedSessionLedger = SharedSessionLedger(),
                       limit: Duration = .seconds(5)) -> MenuBarSession {
        let record = record ?? self.record()
        let box = UncheckedBox(mac)
        return MenuBarSession(
            record: record, ledger: ledger, limit: limit, now: { [unowned self] in self.clock },
            steps: MenuBarSession.Steps(
                check: {
                    let (answer, delay) = await MainActor.run { () -> (SessionStanding, Duration?) in
                        box.value.asked += 1
                        let answer = box.value.answers.isEmpty ? .current : box.value.answers.removeFirst()
                        return (answer, box.value.delay)
                    }
                    if let delay {
                        do { try await Task.sleep(for: delay) } catch { return .unknown }
                    }
                    if answer.endsTheSession { record.keep(answer, endingSession: ledger.ended) }
                    return answer
                },
                endSession: { box.value.ended += 1 },
                erase: { box.value.erased += 1 },
                say: { box.value.said.append($0) }))
    }

    // MARK: - when it asks

    func testTheMenuOpeningAsksAndNotAgainWithinTwoMinutes() async {
        let mac = Mac()
        let session = check(mac)
        let first = await session.menuOpened()
        XCTAssertEqual(first, .current)
        XCTAssertEqual(mac.asked, 1, "the menu opening asks Microsoft")
        clock += 60
        let soon = await session.menuOpened()
        XCTAssertNil(soon, "not asked again a minute later")
        clock += 59
        _ = await session.menuOpened()
        XCTAssertEqual(mac.asked, 1, "nor at 1 minute 59")
        clock += 2
        _ = await session.menuOpened()
        XCTAssertEqual(mac.asked, 2, "asked again once two minutes have passed")
    }

    func testASessionThatBeganJustNowIsNotAskedAboutWhenTheMenuOpens() async {
        let mac = Mac()
        let session = check(mac)
        session.sessionBegan()
        _ = await session.menuOpened()
        XCTAssertEqual(mac.asked, 0, "a sign-in or a restore asked Microsoft just now")
        clock += 121
        _ = await session.menuOpened()
        XCTAssertEqual(mac.asked, 1)
    }

    func testAnOpenSignInHoldsTheMenusCheckOff() async {
        let mac = Mac()
        let ledger = SharedSessionLedger()
        let session = check(mac, ledger: ledger)
        _ = ledger.ask(through: .read, interactive: true, at: clock)
        _ = await session.menuOpened()
        XCTAssertEqual(mac.asked, 0, "the forced refresh would send the refresh token the sign-in is replacing")
    }

    func testTheCheckRunsBeforeAWriteEvenRightAfterTheMenusCheck() async {
        let mac = Mac()
        let session = check(mac)
        _ = await session.menuOpened()
        clock += 5
        let write = await session.beforeWrite()
        XCTAssertEqual(write, .go)
        XCTAssertEqual(mac.asked, 2, "once more, immediately before the write, whatever the menu's check said")
        clock += 5
        _ = await session.menuOpened()
        XCTAssertEqual(mac.asked, 2, "and it counts as the menu's check")
    }

    func testAWriteIsNotSentUncheckedWhileASignInIsOpen() async {
        let mac = Mac()
        let ledger = SharedSessionLedger()
        let session = check(mac, ledger: ledger)
        _ = ledger.ask(through: .read, interactive: true, at: clock)
        let write = await session.beforeWrite()
        XCTAssertEqual(write, .signInOpen)
        XCTAssertEqual(mac.asked, 0)
    }

    // MARK: - what it does with the answer

    func testAnEndedAnswerEndsTheSessionAndSaysWhyAndStopsTheWrite() async {
        let mac = Mac()
        let record = record()
        mac.answers = [.ended]
        let session = check(mac, record: record)
        let write = await session.beforeWrite()
        XCTAssertEqual(write, .sessionEnded, "the write is not sent")
        XCTAssertEqual(mac.ended, 1)
        XCTAssertEqual(mac.erased, 0, "an ended session keeps what the person set up")
        XCTAssertEqual(mac.said, [SessionStanding.endedSentence])
        XCTAssertNil(record.pending, "acted on, so no later launch acts on it again")
        XCTAssertEqual(record.promptAtSignIn, .credentials, "the next sign-in asks for credentials")
    }

    func testADisabledAccountIsErasedThenSaysWhy() async {
        let mac = Mac()
        mac.answers = [.disabled]
        let session = check(mac)
        let write = await session.beforeWrite()
        XCTAssertEqual(write, .sessionEnded)
        XCTAssertEqual(mac.erased, 1)
        XCTAssertEqual(mac.ended, 0)
        XCTAssertEqual(mac.said, [SessionStanding.disabled.sentence!])
    }

    func testARemovedAccountIsErasedThenSaysWhy() async {
        let mac = Mac()
        mac.answers = [.removed]
        let session = check(mac)
        _ = await session.menuOpened()
        XCTAssertEqual(mac.erased, 1)
        XCTAssertEqual(mac.said, [SessionStanding.removed.sentence!])
    }

    func testAnAnswerThatMeansNothingChangesNothingAndLetsTheWriteGo() async {
        let mac = Mac()
        mac.answers = [.unknown]
        let session = check(mac)
        let write = await session.beforeWrite()
        XCTAssertEqual(write, .go)
        XCTAssertEqual(mac.ended + mac.erased, 0)
        XCTAssertTrue(mac.said.isEmpty)
    }

    func testNoAnswerWithinTheTimeLimitLetsTheWriteGo() async {
        let mac = Mac()
        mac.answers = [.ended]
        mac.delay = .seconds(30)
        let session = check(mac, limit: .milliseconds(100))
        let started = ContinuousClock.now
        let write = await session.beforeWrite()
        XCTAssertEqual(write, .go, "no answer in time means nothing")
        XCTAssertLessThan(ContinuousClock.now - started, .seconds(5), "held by the limit, not the request")
        XCTAssertEqual(mac.ended + mac.erased, 0)
    }

    func testTheLimitsAreTheOnesTheReportGives() {
        XCTAssertEqual(MenuBarCheck.limit, .seconds(10))
        XCTAssertEqual(MenuBarCheck.restoreLimit, .seconds(20))
        XCTAssertEqual(MenuBarCheck.gap, 120)
    }

    func testAStrongerAnswerKeptMeanwhileIsTheOneActedOn() async {
        let mac = Mac()
        let record = record()
        mac.answers = [.ended]
        // A read heard the account disabled; the check's own request then heard it ended.
        record.keep(.disabled)
        let session = check(mac, record: record)
        _ = await session.beforeWrite()
        XCTAssertEqual(mac.erased, 1, "an erase waiting is never lowered to an ended session")
        XCTAssertEqual(mac.ended, 0)
    }

    func testOneEndHeardTwiceIsActedOnOnce() async {
        let mac = Mac()
        let record = record()
        let ledger = SharedSessionLedger()
        mac.answers = [.disabled]
        let session = check(mac, record: record, ledger: ledger)
        let showing = ledger.ended
        _ = await session.menuOpened()
        // The sign-in manager's end, announced in the process, reaches the menu after.
        _ = await session.sessionEnded(showing: showing)
        XCTAssertEqual(mac.erased, 1, "erased once")
    }

    // MARK: - the launch, and an end heard elsewhere

    func testARestoreThatHeardTheSessionEndedSaysWhy() async {
        // The restore's own answer, whatever the record holds.
        let mac = Mac()
        let session = check(mac)
        let acted = await session.restored(heard: .ended)
        XCTAssertTrue(acted)
        XCTAssertEqual(mac.said, [SessionStanding.endedSentence], "not only by starting signed out")
        XCTAssertEqual(mac.ended, 1)
        XCTAssertEqual(mac.erased, 0)
    }

    func testARestoreThatHeardTheEndTheRecordKeptActsOnce() async {
        let mac = Mac()
        let record = record()
        record.keep(.ended)
        let session = check(mac, record: record)
        await session.restored(heard: .ended)
        XCTAssertEqual(mac.ended, 1)
        XCTAssertNil(record.pending, "acted on")
        let again = await session.actOnRecordedEnd()
        XCTAssertFalse(again)
    }

    func testARestoreThatHeardTheAccountDisabledErases() async {
        let mac = Mac()
        let record = record()
        record.keep(.disabled)
        let session = check(mac, record: record)
        await session.restored(heard: .disabled)
        XCTAssertEqual(mac.erased, 1)
    }

    func testAnEndKeptByAnEarlierLaunchIsActedOnAtThisOne() async {
        let mac = Mac()
        let record = record()
        record.keep(.removed)
        let session = check(mac, record: record)
        let acted = await session.restored(heard: nil)
        XCTAssertTrue(acted)
        XCTAssertEqual(mac.erased, 1)
        let again = await session.actOnRecordedEnd()
        XCTAssertFalse(again, "once")
    }

    func testARestoreWithNothingToSayDoesNothing() async {
        let mac = Mac()
        let session = check(mac)
        let acted = await session.restored(heard: .unknown)
        XCTAssertFalse(acted)
        XCTAssertEqual(mac.ended + mac.erased, 0)
        XCTAssertTrue(mac.said.isEmpty)
    }

    func testMicrosoftsEndHeardByARequestIsActedOnAndASignOutIsNot() async {
        let mac = Mac()
        let record = record()
        let ledger = SharedSessionLedger()
        let session = check(mac, record: record, ledger: ledger)
        // A read's refused refresh ends the session shown.
        let first = ledger.ended
        record.keep(.ended, endingSession: first)
        ledger.endSession()
        let microsofts = await session.sessionEnded(showing: first)
        XCTAssertTrue(microsofts)
        XCTAssertEqual(mac.said, [SessionStanding.endedSentence])
        // The next session ends by a sign-out, with Microsoft's earlier answer still kept.
        let second = ledger.ended
        ledger.endSession()
        let signOut = await session.sessionEnded(showing: second)
        XCTAssertFalse(signOut, "an earlier session's answer is not why this one ended")
        XCTAssertEqual(mac.said.count, 1)
        XCTAssertEqual(mac.ended, 1)
    }

    // MARK: - the time limit

    func testARequestCutShortIsCancelledAndSaysSo() async {
        let (value, cutShort) = await MenuBarCheck.cancelling(after: .milliseconds(50)) { () -> Bool in
            do { try await Task.sleep(for: .seconds(30)); return false } catch { return true }
        }
        XCTAssertTrue(cutShort)
        XCTAssertTrue(value, "the request was cancelled, and returned")
    }

    func testARequestThatAnswersInTimeIsNotCutShort() async {
        let (value, cutShort) = await MenuBarCheck.cancelling(after: .seconds(5)) { 7 }
        XCTAssertEqual(value, 7)
        XCTAssertFalse(cutShort)
    }
}

/// Carries the main-actor stand-in into the check's `@Sendable` closure, which touches it
/// only on the main actor.
private final class UncheckedBox<Value>: @unchecked Sendable {
    let value: Value
    init(_ value: Value) { self.value = value }
}
