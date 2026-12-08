import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// C3b (Connor, 2026-12-07: the Mac matches the iPhone). The Mac's Roles view keeps what it
// said when a read of what can be activated is cut off, as the iPhone's Activate form does:
// after a check that found nothing it still says nothing is eligible, after a failure it
// keeps that failure's line, over a list it keeps the list, and a claims challenge's Sign in
// again offer is left alone. Only a cut-off read with nothing before it says the check was
// interrupted. The cut-off errors come from the real service over a real URLSession.

final class MenuBarRolesTests: XCTestCase {

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    override func setUp() {
        super.setUp()
        CutOffProtocol.reset()
    }

    override func tearDown() {
        CutOffProtocol.reset()
        super.tearDown()
    }

    /// What the service throws when its read of what can be activated is cut off.
    private func cutOffRead() async -> Error {
        CutOffProtocol.failures = ["filterByCurrentUser": .cancelled]
        let service = PrivilegedAccessService(auth: CutOffAuth(), session: CutOffProtocol.session())
        do {
            _ = try await service.eligibleAccess()
            XCTFail("cut off")
            return PrivilegedAccessError.transport
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .cancelled)
            return error
        }
    }

    private let noSignInLine: () -> String? = { nil }

    func testAFirstReadCutOffSaysTheCheckWasInterrupted() async {
        var roles = MenuBarRoles()
        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertEqual(roles.line, "Checking what you can activate was cut off before Microsoft answered, so TenantKeep doesn't know yet. Try again.")
        XCTAssertEqual(roles.line, MenuBarActivation.interruptedReadLine, "the view offers Try again under this line")
        XCTAssertEqual(roles.eligible, [])
        XCTAssertFalse(roles.hasSpoken)

        // Cut off again: still interrupted.
        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertEqual(roles.line, MenuBarActivation.interruptedReadLine)

        // Try again, answered: the list, and the line gone.
        roles.answered([role])
        XCTAssertNil(roles.line)
        XCTAssertEqual(roles.eligible, [role])
    }

    /// Connor's note on C3: the iPhone keeps "Nothing to activate" after an earlier empty
    /// check, and the Mac said it was interrupted.
    func testACutOffReadAfterACheckThatFoundNothingStillSaysNothingIsEligible() async {
        var roles = MenuBarRoles()
        roles.failed(PrivilegedAccessError.noEligibleAccess, signInLine: noSignInLine)
        XCTAssertNil(roles.line, "nothing eligible is an empty list, which the view says")
        XCTAssertEqual(roles.eligible, [])

        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertNil(roles.line, "not interrupted: the view still says nothing is eligible")
        XCTAssertEqual(roles.eligible, [])
        XCTAssertTrue(roles.hasSpoken)
    }

    func testACutOffReadKeepsAnEarlierFailuresLine() async {
        var roles = MenuBarRoles()
        roles.failed(PrivilegedAccessError.transport, signInLine: noSignInLine)
        let dropped = "Couldn't reach Microsoft to read eligible roles. Check your connection."
        XCTAssertEqual(roles.line, dropped)

        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertEqual(roles.line, dropped, "kept, as the iPhone keeps its failure")
    }

    func testACutOffReadKeepsAListAlreadyRead() async {
        var roles = MenuBarRoles()
        roles.answered([role])
        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertEqual(roles.eligible, [role])
        XCTAssertNil(roles.line)

        // A list, then a failure over it, then a cut-off read: the list and the failure stay.
        roles.failed(PrivilegedAccessError.transport, signInLine: noSignInLine)
        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertEqual(roles.eligible, [role])
        XCTAssertEqual(roles.line, "Couldn't reach Microsoft to read eligible roles. Check your connection.")
    }

    /// A claims challenge's line and its Sign in again offer are not touched by a cut-off
    /// read: the offer is not asked, so the Mac's `SignInRenewalOffer` keeps its state.
    func testACutOffReadLeavesTheSignInAgainOfferAlone() async {
        var roles = MenuBarRoles()
        roles.failed(PrivilegedAccessError.transport, signInLine: { "Your sign-in needs renewing." })
        XCTAssertEqual(roles.line, "Your sign-in needs renewing.")

        var asked = false
        roles.failed(await cutOffRead(), signInLine: { asked = true; return nil })
        XCTAssertFalse(asked, "the offer is not asked, so it is not withdrawn")
        XCTAssertEqual(roles.line, "Your sign-in needs renewing.")
    }

    func testAReadNotMadeSaysWhyAndAFirstCutOffReadAfterItSaysInterrupted() async {
        var roles = MenuBarRoles()
        roles.answered([role])
        roles.notRead(line: "Your organization has turned off Privileged Access.")
        XCTAssertEqual(roles.eligible, [])
        XCTAssertEqual(roles.line, "Your organization has turned off Privileged Access.")
        XCTAssertFalse(roles.hasSpoken)

        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertEqual(roles.line, MenuBarActivation.interruptedReadLine)
    }

    /// L1: the view says there is nothing to activate, in the iPhone's words, exactly when a
    /// check found nothing and nothing else is said: after the empty check, and after a
    /// cut-off read over it; never before a read has spoken, under a failure's line, or over
    /// a list.
    func testTheViewSaysNothingToActivateOnlyAfterACheckThatFoundNothing() async {
        var roles = MenuBarRoles()
        XCTAssertFalse(roles.saysNothingToActivate, "nothing read yet")

        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertFalse(roles.saysNothingToActivate, "a first check cut off says it was interrupted")

        roles.failed(PrivilegedAccessError.noEligibleAccess, signInLine: noSignInLine)
        XCTAssertTrue(roles.saysNothingToActivate)
        roles.failed(await cutOffRead(), signInLine: noSignInLine)
        XCTAssertTrue(roles.saysNothingToActivate, "kept over a cut-off read, as the iPhone keeps it")

        roles.failed(PrivilegedAccessError.transport, signInLine: noSignInLine)
        XCTAssertFalse(roles.saysNothingToActivate, "a failure says its own line")

        roles.answered([role])
        XCTAssertFalse(roles.saysNothingToActivate)

        roles.notRead(line: nil)
        XCTAssertFalse(roles.saysNothingToActivate, "a read not made says nothing is eligible")
    }

    /// L1: the Mac's words for a check that found nothing are the iPhone's.
    func testTheNothingToActivateWordsAreTheIPhones() {
        XCTAssertEqual(ActivationLines.nothingToActivateTitle, "Nothing to activate")
        XCTAssertEqual(ActivationLines.nothingToActivateExplanation, "Your organization has not made any roles or groups eligible for you to activate. If you should be able to read local administrator passwords, ask an Entra administrator to assign the Cloud Device Administrator role, either permanently, or as eligible so you can activate it here.")
        for line in [ActivationLines.nothingToActivateTitle, ActivationLines.nothingToActivateExplanation,
                     ActivationLines.activationCutOff, ActivationLines.activationNotSent, ActivationLines.readInterrupted] {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
        }
    }

    /// L1: with the cut-off case gone, a cut-off error handed to `eligibleReadLine` directly
    /// gets the plain failure line; the Roles view never hands it one.
    func testEligibleReadLineHasNoCutOffCase() async {
        let error = await cutOffRead()
        XCTAssertEqual(MenuBarActivation.eligibleReadLine(for: error), "Couldn't read eligible roles.")
    }

    func testTheInterruptedLineFollowsTheRules() {
        let line = MenuBarActivation.interruptedReadLine
        XCTAssertFalse(line.contains("\u{2014}"), "no em dash")
        XCTAssertFalse(line.contains("!"), "no exclamation mark")
    }
}

/// Gives a token for anything.
private struct CutOffAuth: AuthManaging {
    let account = AdminAccount(id: "oid-1.tenant", tenantId: "tenant", username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}
