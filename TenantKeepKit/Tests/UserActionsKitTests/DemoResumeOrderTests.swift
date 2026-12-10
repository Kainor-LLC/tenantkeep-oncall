import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import UserActionsKit

// C11-d item 4, from C11-c's review (R1-4): the demo person actions under a demo customer's
// roles check a resume, and a resumed sign-in method wipe, in the live order: the
// confirmation's window first, then the role.

final class DemoUserResumeOrderTests: XCTestCase {
    private let person = UserActionTarget(userId: "u1", userPrincipalName: "jane@contoso.example", displayName: "Jane")

    private func challenge() throws -> ClaimsChallenge {
        try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))
    }

    func testAResumeAfterTheWindowSaysTheConfirmationRanOutBeforeTheRole() async throws {
        // No role held and Global Administrator eligible, not active: the role check refuses.
        let roles = DemoPrivilegedAccessProvider(latency: .zero, sessionRoles: false)
        let demo = DemoUserActionsProvider(latency: .zero)
        let users = demo.checkingRoles(in: roles)
        let late = Date().addingTimeInterval(-(ResumeWindow.seconds + 60))

        let resumed = await users.resume(.revokeSessions, on: person, satisfying: try challenge(), confirmedAt: late)
        XCTAssertEqual(resumed, .failed(.confirmationExpired))
        let wipe = await users.authenticationWipe(person, satisfying: try challenge(), confirmedAt: late)
        XCTAssertEqual(wipe.outcome, .failed(.confirmationExpired))
        XCTAssertTrue(wipe.removed.isEmpty)
        let logged = await demo.lastLogEntry(userId: person.userId)
        XCTAssertNil(logged, "nothing sent")

        // Inside the window, and for a wipe that is not a resume, the role is checked as before.
        guard case .needsActivation = await users.resume(.revokeSessions, on: person, satisfying: try challenge(), confirmedAt: Date()) else {
            return XCTFail("the role is still checked inside the window")
        }
        let first = await users.authenticationWipe(person, satisfying: nil, confirmedAt: late)
        guard case .needsActivation? = first.outcome else { return XCTFail("\(first)") }
    }
}
