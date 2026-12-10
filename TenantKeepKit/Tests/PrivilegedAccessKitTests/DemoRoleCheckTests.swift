import XCTest
@testable import PrivilegedAccessKit

// The demo's answer to the write gate's role check (`DemoPrivilegedAccessProvider.roleCheck`),
// which the demo device and person actions use to refuse a write as the live gate would:
// nil when a required role is active or none is eligible, otherwise the eligible roles that
// would allow it (C11-b, R2-4).

private final class RoleCheckClock: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Date
    init(_ value: Date) { self.value = value }
    var now: Date { lock.withLock { value } }
    func advance(_ seconds: TimeInterval) { lock.withLock { value = value.addingTimeInterval(seconds) } }
}

final class DemoRoleCheckTests: XCTestCase {

    private let intune = "3a2c62db-5318-420d-8d74-23affee5d9d5"
    private let global = "62e90394-69f5-4237-9190-012177145e10"
    private let cloudDevice = "7698a772-787b-4ac8-901f-60d6b08affd2"
    private let helpdesk = "729827e3-9c14-49f7-bb1b-9608f156bbb8"

    private let userAdministrator = "fe930be7-5e62-47db-91af-98c3a49a38b1"
    private let authenticationAdministrator = "c4e39bd9-1100-46d3-8c65-fb160da0071f"
    private let privilegedAuthenticationAdministrator = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13"
    private let securityAdministrator = "194ae4cb-b126-40b2-bd5b-6091b380977d"

    /// `sessionRoles: false` is the demo customer without the roles held for the session,
    /// so the refusal can be reached.
    private func provider(quiet: Bool = false, sessionRoles: Bool = false) -> (DemoPrivilegedAccessProvider, RoleCheckClock) {
        let clock = RoleCheckClock(Date(timeIntervalSince1970: 1_800_000_000))
        return (DemoPrivilegedAccessProvider(latency: .zero, quiet: quiet, sessionRoles: sessionRoles, now: { clock.now }), clock)
    }

    /// Each role list the device and person actions carry, as `DeviceActionRoles.known` and
    /// `UserActionKind.requiredRoles` give them (this bundle cannot import those Kits; the app
    /// tests run the same through the real demo wrappers).
    private var everyActionsRoles: [[String]] {
        [[intune, global],
         [global, userAdministrator, privilegedAuthenticationAdministrator],
         [global, authenticationAdministrator, privilegedAuthenticationAdministrator],
         [global, securityAdministrator]]
    }

    // MARK: - the demo as it ships (C11-c, decided by Connor 2026-12-09)

    func testEveryActionPassesAtLaunchAndHoursLater() async {
        let (demo, clock) = provider(sessionRoles: true)
        for hours in [0.0, 2.5, 10, 48] {
            clock.advance(hours * 3600 - (clock.now.timeIntervalSince1970 - 1_800_000_000))
            for roles in everyActionsRoles {
                let answer = await demo.roleCheck(roles)
                XCTAssertNil(answer, "\(roles) at \(hours) hours")
            }
        }
    }

    func testTheDefaultIsTheDemoAsItShips() async {
        let demo = DemoPrivilegedAccessProvider(latency: .zero, now: { Date().addingTimeInterval(30 * 3600) })
        for roles in everyActionsRoles {
            let answer = await demo.roleCheck(roles)
            XCTAssertNil(answer, "\(roles)")
        }
    }

    func testIntuneAdministratorIsActiveForTheWholeSession() async throws {
        let (demo, clock) = provider(sessionRoles: true)
        let start = clock.now
        let period: TimeInterval = 2 * 3600 + 14 * 60
        clock.advance(12 * 3600)
        let active = await demo.activeAccess()
        XCTAssertEqual(active.map(\.name), ["Intune Administrator", "Privileged Authentication Administrator", "Security Administrator"])
        // Twelve hours in, the sixth whole period from the start: an end still to come.
        XCTAssertEqual(active.first?.endsAt, start.addingTimeInterval(6 * period))
        XCTAssertGreaterThan(try XCTUnwrap(active.first?.endsAt), clock.now)
        let intune = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Intune Administrator" })
        do {
            _ = try await demo.activate(intune, justification: "Why", ticketNumber: "CHG-1", duration: "PT1H", policy: nil)
            XCTFail("expected already active")
        } catch let error as PrivilegedAccessError {
            XCTAssertEqual(error, .alreadyActive)
        }
    }

    /// The held roles are never listed as eligible, so Activate never offers them, and are
    /// shown as active with the session's end, beside Intune Administrator, so App Review
    /// sees why every person action passes (C11-d item 1; until then they showed nowhere).
    func testTheHeldRolesAreShownActiveWithTheSessionsEndAndNotListed() async throws {
        let (demo, clock) = provider(sessionRoles: true)
        let eligible = try await demo.eligibleAccess()
        XCTAssertEqual(eligible.map(\.label),
                       ["Cloud Device Administrator", "Global Administrator", "Intune Administrator", "Ops On-Call (PIM)"])
        let active = await demo.activeAccess()
        XCTAssertEqual(active.map(\.name), ["Intune Administrator", "Privileged Authentication Administrator", "Security Administrator"])
        let end = clock.now.addingTimeInterval(2 * 3600 + 14 * 60)
        XCTAssertEqual(active.map(\.endsAt), [end, end, end])
        XCTAssertFalse(active.map(\.name).contains("Global Administrator"), "Global Administrator stays eligible, not active")
    }

    /// The end shown for the session is fixed when the demo starts: reads minutes apart show
    /// the same end, where it moved forward at every read (C11-c's review, R1-3). Once it has
    /// passed, the next whole period is shown, never an end in the past.
    func testTheSessionsEndIsFixedAtTheStartAndNeverShownPast() async throws {
        let (demo, clock) = provider(sessionRoles: true)
        let start = clock.now
        let period: TimeInterval = 2 * 3600 + 14 * 60
        let first = await demo.activeAccess().map(\.endsAt)
        clock.advance(5 * 60)
        let later = await demo.activeAccess().map(\.endsAt)
        clock.advance(period - 5 * 60 - 1)
        let lastSecond = await demo.activeAccess().map(\.endsAt)
        XCTAssertEqual(first, Array(repeating: start.addingTimeInterval(period), count: 3))
        XCTAssertEqual(later, first, "a refresh five minutes on shows the same end")
        XCTAssertEqual(lastSecond, first)
        clock.advance(2)
        let next = await demo.activeAccess().map(\.endsAt)
        XCTAssertEqual(next, Array(repeating: start.addingTimeInterval(2 * period), count: 3))
        XCTAssertTrue(next.allSatisfy { $0 > clock.now })
    }

    /// Without the session roles nothing is held, so nothing extra is shown.
    func testWithoutTheSessionRolesNothingHeldIsShown() async {
        let (demo, _) = provider(sessionRoles: false)
        let active = await demo.activeAccess()
        XCTAssertEqual(active.map(\.name), ["Intune Administrator"])
    }

    /// Global Administrator stays eligible and not active, so Activate offers it and it
    /// activates.
    func testActivateIsOfferedForGlobalAdministrator() async throws {
        let (demo, _) = provider(sessionRoles: true)
        let offered = await demo.roleCheck([global])
        XCTAssertEqual(offered?.map(\.label), ["Global Administrator"])
        let activeNames = await demo.activeAccess().map(\.name)
        XCTAssertFalse(activeNames.contains("Global Administrator"))
        let role = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Global Administrator" })
        let outcome = try await demo.activate(role, justification: "Demo", ticketNumber: "1", duration: "PT1H", policy: nil)
        guard case .activated = outcome else { return XCTFail("\(outcome)") }
        let after = await demo.roleCheck([global])
        XCTAssertNil(after)
    }

    func testTheSecondCustomerRefusesNoActionAsItShips() async {
        let (demo, clock) = provider(quiet: true, sessionRoles: true)
        clock.advance(10 * 3600)
        for roles in everyActionsRoles {
            let answer = await demo.roleCheck(roles)
            XCTAssertNil(answer, "\(roles)")
        }
    }

    // MARK: - the refusal, with no role held for the session

    func testARequiredRoleThatIsActiveAllowsTheWrite() async {
        let (demo, _) = provider()
        let answer = await demo.roleCheck([global, intune])
        XCTAssertNil(answer, "Intune Administrator is active from launch in the first customer")
    }

    func testEligibleRolesNotActiveAreReturnedForActivation() async throws {
        let (demo, _) = provider()
        let answerCheck = await demo.roleCheck([global, cloudDevice])
        let answer = try XCTUnwrap(answerCheck)
        XCTAssertEqual(Set(answer.map(\.label)), ["Global Administrator", "Cloud Device Administrator"])
    }

    func testTheComparisonIgnoresCase() async throws {
        let (demo, _) = provider()
        let answerCheck = await demo.roleCheck([global.uppercased()])
        let answer = try XCTUnwrap(answerCheck)
        XCTAssertEqual(answer.map(\.label), ["Global Administrator"])
    }

    func testNoEligibleRoleLeavesTheDecisionToMicrosoft() async {
        let (demo, _) = provider()
        let none = await demo.roleCheck([helpdesk])
        XCTAssertNil(none, "Helpdesk Administrator is not eligible in the first customer")
        let empty = await demo.roleCheck([])
        XCTAssertNil(empty)
    }

    func testAGroupIsNeverCountedAsARole() async {
        let (demo, _) = provider()
        let answer = await demo.roleCheck(["demo-group-ops-on-call"])
        XCTAssertNil(answer)
    }

    func testAnActivationThatHasEndedNoLongerAllowsTheWrite() async throws {
        let (demo, clock) = provider()
        let before = await demo.roleCheck([intune])
        XCTAssertNil(before)
        clock.advance(2 * 3600 + 14 * 60 + 1)
        let afterCheck = await demo.roleCheck([intune])
        let after = try XCTUnwrap(afterCheck)
        XCTAssertEqual(after.map(\.label), ["Intune Administrator"])
    }

    func testAnActivationMadeInTheDemoAllowsTheWrite() async throws {
        let (demo, _) = provider()
        let role = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Global Administrator" })
        _ = try await demo.activate(role, justification: "Demo", ticketNumber: "1", duration: "PT1H", policy: nil)
        let answer = await demo.roleCheck([global])
        XCTAssertNil(answer)
    }

    func testTheSecondCustomerHasOnlyHelpdeskAdministrator() async throws {
        let (demo, _) = provider(quiet: true)
        let answerCheck = await demo.roleCheck([helpdesk, global])
        let answer = try XCTUnwrap(answerCheck)
        XCTAssertEqual(answer.map(\.label), ["Helpdesk Administrator"])
        let other = await demo.roleCheck([intune])
        XCTAssertNil(other)
    }
}
