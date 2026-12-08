import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// L1 (Connor, 2026-12-07: "make everything match the iphone app since that's the main
// product"). The Mac's Roles view says what the iPhone's Activate form says for a check that
// found nothing and for an activation cut off before Microsoft answered. Both read the words
// from `ActivationLines`; these run the iPhone's own failure for each state and compare it
// with what the Mac's code returns for the same state.

final class PrivilegedAccessMatchIPhoneTests: XCTestCase {

    /// A check that found nothing: the iPhone's title and explanation, which the Mac's Roles
    /// view shows when `MenuBarRoles.saysNothingToActivate`. The Mac said "Nothing eligible to
    /// activate." until L1.
    func testTheMacSaysTheIPhonesWordsWhenNothingIsEligible() {
        let iPhone = PrivilegedFailure(.noEligibleAccess)
        XCTAssertEqual(iPhone.title, "Nothing to activate")
        XCTAssertEqual(iPhone.title, ActivationLines.nothingToActivateTitle)
        XCTAssertEqual(iPhone.explanation, ActivationLines.nothingToActivateExplanation)

        var mac = MenuBarRoles()
        mac.failed(PrivilegedAccessError.noEligibleAccess) { nil }
        XCTAssertTrue(mac.saysNothingToActivate, "the Mac shows those words in this state")
    }

    /// An activation cut off before Microsoft answered: the Mac's line is the iPhone's
    /// explanation, word for word.
    func testTheMacSaysTheIPhonesWordsForACutOffActivation() async {
        let iPhone = PrivilegedFailure(.cancelled)
        let mac = await MenuBarActivation.activate(
            EligibleAccess(id: "s1", kind: .directoryRole(roleDefinitionId: "r", directoryScopeId: "/"),
                           displayName: "Reports Reader", eligibilityEndsAt: nil),
            justification: "INC-1", duration: "PT1H", through: CutOffActivation(),
            signIn: {}, check: { .go })
        XCTAssertEqual(mac, iPhone.explanation)
        XCTAssertEqual(iPhone.header, "Activation Not Confirmed", "the iPhone's header is unchanged")
    }

    /// An activation not sent, and a first check cut off: already the same, and still so.
    func testTheOtherSharedLinesStillMatch() {
        XCTAssertEqual(PrivilegedFailure(.notSent).explanation, ActivationLines.activationNotSent)
        XCTAssertEqual(PrivilegedFailure.readInterrupted.explanation, MenuBarActivation.interruptedReadLine)
    }
}

/// Every activation is cut off before Microsoft answers.
private struct CutOffActivation: PrivilegedAccessProviding {
    func eligibleAccess() async throws -> [EligibleAccess] { [] }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?, duration: String,
                  policy: ActivationPolicy?) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
}
