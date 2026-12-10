import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import DeviceActionsKit

// C11-d item 4, from C11-c's review (R1-4): the demo device actions under a demo customer's
// roles check a resume in the live runner's order. `ActionRunner.resume` refuses a resume
// whose confirmation has run out before anything else, so the demo wrapper does too: a
// resume after the window, with the role also ended, says the confirmation ran out, not
// that a role needs activating.

private final class DemoNow: @unchecked Sendable {
    private let lock = NSLock()
    private var value = Date()
    var now: Date { lock.withLock { value } }
    func advance(_ seconds: TimeInterval) { lock.withLock { value += seconds } }
}

final class DemoResumeOrderTests: XCTestCase {
    private let target = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                            ownerType: "company", hasEntraIdentity: true)

    private func challenge() throws -> ClaimsChallenge {
        try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))
    }

    func testAResumeAfterTheWindowSaysTheConfirmationRanOutBeforeTheRole() async throws {
        let clock = DemoNow()
        let roles = DemoPrivilegedAccessProvider(latency: .zero, sessionRoles: false, now: { clock.now })
        let demo = DemoDeviceActionsProvider(latency: .zero)
        let device = demo.checkingRoles(in: roles)
        clock.advance(3 * 3600)
        let late = Date().addingTimeInterval(-(ResumeWindow.seconds + 60))
        let outcome = await device.resume(.sync, on: target, satisfying: try challenge(), confirmedAt: late)
        XCTAssertEqual(outcome, .failed(.confirmationExpired), "the window first, as ActionRunner.resume")
        let logged = await demo.lastLogEntry(managedDeviceId: target.managedDeviceId)
        XCTAssertNil(logged, "nothing sent")

        // Inside the window the role is checked, as before.
        guard case .needsActivation = await device.resume(.sync, on: target, satisfying: try challenge(), confirmedAt: Date()) else {
            return XCTFail("the role is still checked inside the window")
        }
    }
}
