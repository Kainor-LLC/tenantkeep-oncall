import XCTest
@testable import AuthKit

/// The order of a tenant switch (second review, Can Wait): a tenant becomes current only
/// after it validates, "already there" holds only for a tenant that validated, and a failed
/// validation leaves the previous tenant current. Switches that overlap end where the last
/// one asked for goes (review R1-1).
///
/// `MSALAuthManager.setActiveTenant` runs `TenantSwitch` with its own state; a package test
/// cannot construct the manager. `Session` here stands in for it: an actor whose
/// validation waits until the test lets it answer, so a second switch can arrive meanwhile.
final class TenantSwitchTests: XCTestCase {

    private let home = TenantPin(expected: "4470dc21-a4b7-4729-a232-56d4c0eedf73")!
    private let customer = TenantPin(expected: "11111111-2222-3333-4444-555555555555")!
    private let other = TenantPin(expected: "99999999-8888-7777-6666-555555555555")!

    private struct Refused: Error {}

    private actor Session {
        let home: TenantPin
        var active: TenantPin?
        var signedIn = true
        var validated: [TenantPin] = []
        /// What `current` was each time a validation started.
        var currentDuringValidation: [TenantPin?] = []
        private var waiting: [CheckedContinuation<Void, Error>] = []
        var holdsValidation = false
        private let rule = TenantSwitch()

        init(home: TenantPin) { self.home = home }

        var operating: TenantPin? { active ?? home }

        func hold() { holdsValidation = true }
        /// As the manager's sign-out, end of session and erase do.
        func signOut() { signedIn = false; rule.startOver { active = nil } }
        /// As the manager's sign-in and restore do, for the same person.
        func signIn() { signedIn = true; rule.startOver { active = nil } }

        /// Answers the oldest validation still out.
        func answer(_ result: Result<Void, Error>) {
            guard !waiting.isEmpty else { return }
            waiting.removeFirst().resume(with: result)
        }

        /// Answers the newest validation still out.
        func answerNewest(_ result: Result<Void, Error>) {
            guard !waiting.isEmpty else { return }
            waiting.removeLast().resume(with: result)
        }

        /// As `setActiveTenant(nil)` does.
        func goHome() { rule.goHome { active = nil } }
        var pending: Int { waiting.count }

        func switchTo(_ target: TenantPin, refuse: Bool = false) async throws {
            try await rule.move(
                to: target,
                current: operating,
                validate: { pin in
                    validated.append(pin)
                    currentDuringValidation.append(operating)
                    if holdsValidation {
                        try await withCheckedThrowingContinuation { waiting.append($0) }
                    } else if refuse {
                        throw Refused()
                    }
                },
                sessionStands: { signedIn },
                commit: { active = $0 })
        }
    }

    private func untilPending(_ session: Session, _ count: Int) async {
        for _ in 0..<1000 {
            if await session.pending >= count { return }
            await Task.yield()
        }
        XCTFail("the validation never started")
    }

    func testATenantBecomesCurrentOnlyAfterItValidates() async throws {
        let session = Session(home: home)
        await session.hold()
        let switching = Task { try await session.switchTo(customer) }
        await untilPending(session, 1)

        let during = await session.operating
        XCTAssertEqual(during, home, "nothing has answered for the customer yet")
        let seen = await session.currentDuringValidation
        XCTAssertEqual(seen, [home], "requests during the validation still go to the previous tenant")

        await session.answer(.success(()))
        try await switching.value
        let after = await session.operating
        XCTAssertEqual(after, customer)
    }

    /// The defect itself: a second switch while the first was out found the tenant
    /// "already there" and returned without anything having answered for it.
    func testASecondSwitchWhileTheFirstIsOutIsValidatedToo() async throws {
        let session = Session(home: home)
        await session.hold()
        let first = Task { try await session.switchTo(customer) }
        await untilPending(session, 1)
        let second = Task { try await session.switchTo(customer) }
        await untilPending(session, 2)

        let validated = await session.validated
        XCTAssertEqual(validated, [customer, customer], "the second switch does not skip the validation")

        await session.answer(.failure(Refused()))
        await session.answer(.failure(Refused()))
        do { try await first.value; XCTFail("the first switch was refused") } catch {}
        do { try await second.value; XCTFail("the second switch was refused") } catch {}
        let after = await session.operating
        XCTAssertEqual(after, home, "neither switch validated, so the previous tenant is current")
    }

    /// R1-1: operating in a customer, a switch to another is out, and the person goes home.
    /// The switch answers afterwards and must not take them back out.
    func testGoingHomeWhileASwitchIsOutStaysHome() async throws {
        let session = Session(home: home)
        try await session.switchTo(customer)
        await session.hold()
        let switching = Task { try await session.switchTo(other) }
        await untilPending(session, 1)
        await session.goHome()

        await session.answer(.success(()))
        do {
            try await switching.value
            XCTFail("going home replaced the switch")
        } catch is TenantSwitch.Replaced {}
        let after = await session.operating
        XCTAssertEqual(after, home, "home was asked for last")
    }

    /// R1-1: two switches out, the later one answers first. The earlier one, answering
    /// second, does not take its place.
    func testTheLastSwitchAskedForWins() async throws {
        let session = Session(home: home)
        await session.hold()
        let earlier = Task { try await session.switchTo(customer) }
        await untilPending(session, 1)
        let later = Task { try await session.switchTo(other) }
        await untilPending(session, 2)

        await session.answerNewest(.success(()))
        try await later.value
        await session.answer(.success(()))
        do {
            try await earlier.value
            XCTFail("the later switch replaced it")
        } catch is TenantSwitch.Replaced {}
        let after = await session.operating
        XCTAssertEqual(after, other)
    }

    /// Asking to stay where the session is, while a switch elsewhere is out, is the latest
    /// request too.
    func testStayingPutWhileASwitchIsOutStaysPut() async throws {
        let session = Session(home: home)
        await session.hold()
        let switching = Task { try await session.switchTo(customer) }
        await untilPending(session, 1)
        try await session.switchTo(home)

        await session.answer(.success(()))
        do {
            try await switching.value
            XCTFail("staying put replaced the switch")
        } catch is TenantSwitch.Replaced {}
        let after = await session.operating
        XCTAssertEqual(after, home)
    }

    func testAFailedValidationLeavesThePreviousTenantCurrent() async throws {
        let session = Session(home: home)
        try await session.switchTo(customer)
        do {
            try await session.switchTo(other, refuse: true)
            XCTFail("the switch was refused")
        } catch is Refused {}
        let after = await session.operating
        XCTAssertEqual(after, customer)
    }

    /// A failure that arrives after another switch has committed does not put back the
    /// tenant from before that switch.
    func testALateFailureDoesNotUndoASwitchThatValidated() async throws {
        let session = Session(home: home)
        await session.hold()
        let refused = Task { try await session.switchTo(customer) }
        await untilPending(session, 1)
        let accepted = Task { try await session.switchTo(other) }
        await untilPending(session, 2)

        await session.answer(.failure(Refused()))
        do { try await refused.value; XCTFail("the switch was refused") } catch {}
        await session.answer(.success(()))
        try await accepted.value
        let after = await session.operating
        XCTAssertEqual(after, other)
    }

    func testAlreadyThereAsksNothingOnlyForATenantThatValidated() async throws {
        let session = Session(home: home)
        try await session.switchTo(customer)
        try await session.switchTo(customer)
        try await session.switchTo(home)
        let validated = await session.validated
        // The customer once, when it was entered. Staying asks nothing; going home asks once,
        // since home was not the tenant operated in at that moment.
        XCTAssertEqual(validated, [customer, home])

        let fresh = Session(home: home)
        try await fresh.switchTo(home)
        let none = await fresh.validated
        XCTAssertEqual(none, [], "the person's own organization, already operated in, asks nothing")
    }

    func testASignOutDuringTheValidationCommitsNothing() async throws {
        let session = Session(home: home)
        await session.hold()
        let switching = Task { try await session.switchTo(customer) }
        await untilPending(session, 1)
        await session.signOut()
        await session.answer(.success(()))
        do {
            try await switching.value
            XCTFail("nobody is signed in to switch")
        } catch let error as AuthError {
            XCTAssertEqual(error, .noAccount)
        }
        let active = await session.active
        XCTAssertNil(active, "a switch for a session that ended does not set a tenant")
    }

    /// Q1b: a sign-out and a sign-in as the same person while a switch is out. The person
    /// stands signed in when it answers, and it still commits nothing: the sign-in started
    /// the session again in their own organization, and that was asked for last.
    func testASwitchOutAcrossASignOutAndSignInCommitsNothing() async throws {
        let session = Session(home: home)
        await session.hold()
        let switching = Task { try await session.switchTo(customer) }
        await untilPending(session, 1)
        await session.signOut()
        await session.signIn()

        await session.answer(.success(()))
        do {
            try await switching.value
            XCTFail("the sign-out and sign-in replaced the switch")
        } catch is TenantSwitch.Replaced {}
        let after = await session.operating
        XCTAssertEqual(after, home, "the session started again in the person's own organization")
    }

    /// Q1b: a restore, or a sign-in with no sign-out before it, replaces a switch the same way.
    func testASwitchOutAcrossARestoreCommitsNothing() async throws {
        let session = Session(home: home)
        try await session.switchTo(customer)
        await session.hold()
        let switching = Task { try await session.switchTo(other) }
        await untilPending(session, 1)
        await session.signIn()

        await session.answer(.success(()))
        do {
            try await switching.value
            XCTFail("the restore replaced the switch")
        } catch is TenantSwitch.Replaced {}
        let after = await session.operating
        XCTAssertEqual(after, home)
    }

    /// A tripwire, not proof: the manager resets the tenant through the rule wherever a
    /// session starts or ends, so each of those is a request. The tests above are what
    /// prove the rule.
    func testTheManagerStartsOverThroughTheRule() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let source = try String(contentsOf: root.appendingPathComponent("Sources/AuthKitMSAL/MSALAuthManager.swift"), encoding: .utf8)
        XCTAssertEqual(source.components(separatedBy: "activeTenant = nil").count - 1,
                       source.components(separatedBy: "{ activeTenant = nil }").count - 1,
                       "every reset of the tenant goes through the rule")
        XCTAssertEqual(source.components(separatedBy: "tenantSwitch.startOver { activeTenant = nil }").count - 1, 5,
                       "sign-in, restore (twice), the session's end, and sign-out with the erase")
    }

    /// A tripwire, not proof: the manager runs the rule above and sets the tenant nowhere
    /// else in a switch. The tests above are what prove the order.
    func testTheManagerSwitchesThroughTheRule() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let source = try String(contentsOf: root.appendingPathComponent("Sources/AuthKitMSAL/MSALAuthManager.swift"), encoding: .utf8)
        let signature = "public func setActiveTenant(_ tenantId: String?) async throws {"
        let start = try XCTUnwrap(source.range(of: signature))
        let rest = source[start.upperBound...]
        let body = rest[..<(rest.range(of: "\n    }\n")?.upperBound ?? rest.endIndex)]
        XCTAssertTrue(body.contains("try await tenantSwitch.move("))
        XCTAssertTrue(body.contains("tenantSwitch.goHome { activeTenant = nil }"))
        XCTAssertTrue(body.contains("current: operatingPin,"))
        XCTAssertTrue(body.contains("sessionStands: { pinnedAccount?.id == account.id },"))
        XCTAssertEqual(body.components(separatedBy: "activeTenant = ").count - 1, 2,
                       "the tenant is set when going home and in the commit, nowhere else")
        XCTAssertFalse(body.contains("activeTenant = pin"))
        XCTAssertFalse(body.contains("previous"))
    }
}
