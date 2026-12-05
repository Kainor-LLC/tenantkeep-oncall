import XCTest
import AuthKit
@testable import TenantKeepOnCall

// The app's side of a tenant switch (Q1b, after Q1's reviews).
//
// (a) A switch's tail reads the manager's tenant and then awaits before it builds the app's
// session. A switch that commits during those awaits must not be undone by the older tail
// finishing after it. `AppRootModel.switchTenant` runs each tail through `OneAtATime`; the
// tail below has the same shape (read the manager's tenant, await, build), with the manager
// stood in for, since an app test cannot sign in to make a real `MSALAuthManager` switch.
//
// (b) A switch replaced by a later request shows no failure and no approval hint.

@MainActor
final class SwitchTailTests: XCTestCase {

    /// Stands in for the manager: the tenant it is in, behind an actor as the real one is.
    private actor Manager {
        var tenant = "home"
        func set(_ value: String) { tenant = value }
    }

    /// What the app's tails did, in order.
    private final class Built {
        var tenants: [String] = []
        var held: CheckedContinuation<Void, Never>?
        var holdNext = false
    }

    /// One switch's tail, as `switchTenant` runs it.
    private func tail(_ tails: OneAtATime, manager: Manager, built: Built) async {
        await tails.run {
            let tenant = await manager.tenant
            // The awaits between the read and the build (what is waiting, the write
            // routes). The first tail is held there while the test commits another switch.
            if built.holdNext {
                built.holdNext = false
                await withCheckedContinuation { built.held = $0 }
            }
            built.tenants.append(tenant)
        }
    }

    private func yieldALot() async {
        for _ in 0 ..< 100 { await Task.yield() }
    }

    func testATailStillWaitingWhenALaterSwitchCommitsDoesNotUndoIt() async throws {
        let manager = Manager()
        let tails = OneAtATime()
        let built = Built()

        // A switch to customer A commits, and its tail reads A and waits.
        await manager.set("customer-a")
        built.holdNext = true
        let first = Task { await tail(tails, manager: manager, built: built) }
        for _ in 0 ..< 1000 where built.held == nil { await Task.yield() }
        XCTAssertNotNil(built.held, "the first tail started")

        // Meanwhile a tapped alert's switch to customer B commits, and its tail starts.
        await manager.set("customer-b")
        let second = Task { await tail(tails, manager: manager, built: built) }
        await yieldALot()

        built.held?.resume()
        await first.value
        await second.value

        let now = await manager.tenant
        XCTAssertEqual(built.tenants.last, now, "the app's session is in the tenant the manager is in")
        XCTAssertEqual(built.tenants, ["customer-a", "customer-b"], "the later tail ran after the earlier one")
    }

    func testAReturnHomeWhileATailWaitsLeavesTheSessionHome() async throws {
        let manager = Manager()
        let tails = OneAtATime()
        let built = Built()

        await manager.set("customer-a")
        built.holdNext = true
        let first = Task { await tail(tails, manager: manager, built: built) }
        for _ in 0 ..< 1000 where built.held == nil { await Task.yield() }

        await manager.set("home")
        let home = Task { await tail(tails, manager: manager, built: built) }
        await yieldALot()

        built.held?.resume()
        await first.value
        await home.value
        XCTAssertEqual(built.tenants.last, "home")
    }
}

@MainActor
final class ReplacedSwitchTests: XCTestCase {

    private let customer = TenantPin(expected: "11111111-2222-3333-4444-555555555555")!

    /// A switch that a return home replaced, run through the rule the manager runs, and
    /// answered as `switchTenant` answers it.
    func testAReplacedSwitchShowsNoFailureAndNoApprovalHint() async throws {
        let rule = TenantSwitch()
        var thrown: (any Error)?
        do {
            try await rule.move(
                to: customer,
                current: nil,
                validate: { _ in rule.goHome {} },
                sessionStands: { true },
                commit: { _ in XCTFail("a replaced switch commits nothing") })
        } catch {
            thrown = error
        }
        let answer = SwitchAnswer(error: try XCTUnwrap(thrown))
        XCTAssertEqual(answer, .replaced)
        XCTAssertNil(answer.failure(typed: "contoso.com"), "no \"Sign-in was cancelled\", no approval hint")
    }

    /// A tail whose turn came after a later switch committed answers as replaced, so a
    /// tapped alert or a saved search is not opened in the organization the later switch
    /// went to.
    func testATailThatBuiltAnotherTenantAnswersReplaced() {
        XCTAssertEqual(SwitchAnswer.afterTail(asked: "customer-a", builtIn: "customer-b"), .replaced)
        XCTAssertEqual(SwitchAnswer.afterTail(asked: "Customer-A", builtIn: "customer-a"), .switched)
    }

    func testACancelledSignInStillSaysSo() {
        let answer = SwitchAnswer(error: AuthError.userCancelled)
        XCTAssertEqual(answer, .failed(.userCancelled))
        let failure = answer.failure(typed: "contoso.com")
        XCTAssertEqual(failure?.title, "Sign-in was cancelled")
        XCTAssertEqual(failure?.mayBeApproval, true, "closing Microsoft's approval page comes back this way")
    }

    /// L5: a switch that heard Microsoft end the session says where: at home, the home
    /// sentence as before; in the customer being switched to, that customer's.
    func testAnEndedSessionSaysWhereItWasHeard() {
        let still = " You are still in the organization you started in."
        let home = SwitchAnswer(error: AuthError.sessionEnded(.home)).failure(typed: "contoso.com")
        XCTAssertEqual(home?.title, "Microsoft ended your sign-in")
        XCTAssertEqual(home?.explanation, SessionStanding.endedSentence + still)
        let customer = SwitchAnswer(error: AuthError.sessionEnded(.customer("contoso.com"))).failure(typed: "contoso.com")
        XCTAssertEqual(customer?.title, "Microsoft ended your sign-in")
        XCTAssertEqual(customer?.explanation, SessionStanding.endedSentence(heard: .customer("contoso.com")) + still)
        XCTAssertEqual(customer?.isConsent, false)
    }

    func testAnythingElseIsAFailedSwitch() {
        struct Other: Error {}
        XCTAssertEqual(SwitchAnswer(error: Other()), .failed(.underlying("tenant switch failed")))
        XCTAssertEqual(SwitchAnswer(error: AuthError.consentRequired).failure(typed: "x")?.isConsent, true)
        XCTAssertNil(SwitchAnswer.switched.failure(typed: "x"))
    }
}
