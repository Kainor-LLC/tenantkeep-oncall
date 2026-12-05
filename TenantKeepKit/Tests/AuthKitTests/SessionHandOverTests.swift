import XCTest
import Foundation
@testable import AuthKit

/// Q12: who a sign-in by someone new asks one last token for, before it removes everyone
/// else's sign-in from the phone. These run `SessionHandOver`, which the sign-in manager asks
/// with the people the TenantKeep Alerts registration's cache holds. The manager's MSAL lines
/// around it are not run here: MSAL cannot be driven from a test.
final class SessionHandOverTests: XCTestCase {

    private let first = "person-1.home-1"
    private let second = "person-2.home-2"

    func testTheEarlierPersonNamedIsChosen() {
        XCTAssertEqual(SessionHandOver.earlier(among: [second, first], incoming: second, named: { $0 == self.first }), first)
    }

    /// R2-9: never off for the person who turned Instant alerts on, so no token is asked for
    /// them when they are the one signing in.
    func testThePersonSigningInIsNeverChosen() {
        XCTAssertNil(SessionHandOver.earlier(among: [first], incoming: first, named: { $0 == self.first }))
        XCTAssertEqual(SessionHandOver.earlier(among: [first, second], incoming: first, named: { _ in true }), second,
                       "the incoming person is passed over even when named")
    }

    func testNobodyIsChosenWhenTheEarlierPersonIsNotCached() {
        XCTAssertNil(SessionHandOver.earlier(among: [second], incoming: second, named: { $0 == self.first }))
        XCTAssertNil(SessionHandOver.earlier(among: [], incoming: second, named: { $0 == self.first }))
        XCTAssertNil(SessionHandOver.earlier(among: ["", second], incoming: second, named: { _ in true }), "an account with no identifier")
    }

    /// No Instant alerts registration recorded: nothing to hand over, nobody is chosen.
    func testNobodyIsChosenWithoutAnEarlierPerson() {
        XCTAssertNil(SessionHandOver.earlier(among: [first, second], incoming: second, named: nil))
    }
    // MARK: - a hand-over token that lands after the sweep (Q12, first review, R1-1)

    /// The sign-in stops waiting for the earlier person's token after eight seconds and
    /// sweeps them from every registration. A token that comes back after that, in the same
    /// session, is removed again: MSAL saved it before it answered, and left alone the
    /// earlier person would be cached on TenantKeep Alerts for the whole of the new session.
    func testASilentAnswerForSomeoneRemovedWhileItWasOutIsRemovedAgain() {
        var ledger = SessionLedger()
        let ask = ledger.ask(through: .alerts, interactive: false)
        ledger.removed(first, from: .alerts)
        let (answer, removals) = ledger.answered(ask, by: first)
        XCTAssertEqual(answer, .remove)
        XCTAssertEqual(removals, [SessionLedger.Removal(person: first, registration: .alerts)])
    }

    /// Only a removal after the ask, of the person it answers for, from its registration.
    func testASilentAnswerIsUsedWhenNothingOfItsWasRemovedWhileItWasOut() {
        var ledger = SessionLedger()
        ledger.removed(first, from: .alerts)
        let after = ledger.ask(through: .alerts, interactive: false)
        XCTAssertEqual(ledger.answered(after, by: first).0, .use, "removed before it was asked")

        let otherPerson = ledger.ask(through: .alerts, interactive: false)
        ledger.removed(second, from: .alerts)
        XCTAssertEqual(ledger.answered(otherPerson, by: first).0, .use, "someone else removed")

        let otherRegistration = ledger.ask(through: .alerts, interactive: false)
        ledger.removed(first, from: .read)
        XCTAssertEqual(ledger.answered(otherRegistration, by: first).0, .use, "removed from another registration")
    }

    /// The whole of it, through the sequence the sign-in manager sends every silent request
    /// through, with a stand-in for the manager whose `use` settles with the ledger as the
    /// manager's `settle` does: asked for the earlier person, the caller cancelled at the
    /// wait's end, the sweep, then the late token. The token is not used and its removal
    /// is asked for.
    func testALateHandOverTokenAfterTheSweepIsRemovedAgain() async throws {
        let name = "SessionHandOverTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: SessionEndRecord(defaults: defaults),
                                     keys: SessionStanding.AnswerKeys(domain: "D", codes: "C", description: "E",
                                                                      oauthError: "O", subError: "S"))
        let manager = Manager()
        let asked = SilentRequest.Asked(ask: ledger.ask(through: .alerts, interactive: false),
                                        tenant: "home-1", home: "home-2", person: first)
        let held = Held()
        let sent = expectation(description: "sent")
        let earlier = first
        let caller = Task {
            try await requests.send(
                asked, on: manager,
                request: { (done: @escaping @Sendable (String?, Error?) -> Void) in
                    held.done = done
                    sent.fulfill()
                },
                use: { (me: isolated Manager, token: String, ask: SessionLedger.Ask) in
                    let (answer, removals) = ledger.answered(ask, by: earlier)
                    me.removals.append(contentsOf: removals)
                    if answer == .use { me.used.append(token) }
                    me.settled = true
                    return answer == .use
                },
                endSession: { (_: isolated Manager, _: String?) in },
                removePerson: { (_: isolated Manager, _: String) in })
        }
        await fulfillment(of: [sent], timeout: 2)
        caller.cancel()
        _ = try? await caller.value
        // The sign-in sweeps everyone but the person signing in.
        ledger.removed(first, from: .alerts)
        held.done?("late", nil)
        for _ in 0 ..< 200 {
            if await manager.settled { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let settled = await manager.settled
        XCTAssertTrue(settled, "the late answer is read")
        let used = await manager.used
        let removals = await manager.removals
        XCTAssertEqual(used, [])
        XCTAssertEqual(removals, [SessionLedger.Removal(person: first, registration: .alerts)])
    }

    private actor Manager {
        var used: [String] = []
        var removals: [SessionLedger.Removal] = []
        var settled = false
    }

    private final class Held: @unchecked Sendable {
        var done: (@Sendable (String?, Error?) -> Void)?
    }
}
