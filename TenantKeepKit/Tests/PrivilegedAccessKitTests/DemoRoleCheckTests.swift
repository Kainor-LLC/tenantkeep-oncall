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

    private func provider(quiet: Bool = false) -> (DemoPrivilegedAccessProvider, RoleCheckClock) {
        let clock = RoleCheckClock(Date(timeIntervalSince1970: 1_800_000_000))
        return (DemoPrivilegedAccessProvider(latency: .zero, quiet: quiet, now: { clock.now }), clock)
    }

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
