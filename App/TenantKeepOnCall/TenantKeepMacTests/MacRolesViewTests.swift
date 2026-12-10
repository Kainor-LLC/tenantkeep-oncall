import XCTest
import AuthKit
import InventoryKit
import PrivilegedAccessKit
@testable import TenantKeep_Menu_Bar

// L8 item 5 (from L1's first review): what the Mac's Privileged Access view, `MacRolesView`,
// shows above its list, read through `MacRolesView.notice(for:)`, which the view's body
// switches on. The state behind it is tested in MacModelWiringTests (C3b); these see what the
// view makes of it, after real reads through `MacModel.loadRoles()`: the iPhone's
// nothing-to-activate words after a read that found nothing and never before a read, the
// interrupted line with Try again after a first read cut off, and neither after a read that
// found something.
//
// What no test here reaches: the SwiftUI drawing itself. Hosted in a window on this Mac, the
// view's accessibility tree is empty until an assistive client asks for it, so the words on
// screen cannot be read back as the iPhone's tests read theirs.

/// Eligible access read from a script: each read takes the next answer.
private actor Script: PrivilegedAccessProviding {
    private var answers: [Result<[EligibleAccess], PrivilegedAccessError>]
    init(_ answers: [Result<[EligibleAccess], PrivilegedAccessError>]) { self.answers = answers }
    func eligibleAccess() async throws -> [EligibleAccess] {
        guard !answers.isEmpty else { return [] }
        return try answers.removeFirst().get()
    }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?,
                  duration: String, policy: ActivationPolicy?) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
}

private let reader = EligibleAccess(
    id: "schedule-2",
    kind: .directoryRole(roleDefinitionId: "4a5d8f65-41da-4de4-8968-e035b65339cf", directoryScopeId: "/"),
    displayName: "Reports Reader", eligibilityEndsAt: nil)

@MainActor
final class MacRolesViewTests: XCTestCase {

    private func model(_ answers: [Result<[EligibleAccess], PrivilegedAccessError>]) -> MacModel {
        MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: Script(answers))
    }

    func testAReadThatFoundNothingShowsTheIPhonesNothingToActivateWords() async {
        let model = model([.failure(.noEligibleAccess)])
        await model.loadRoles()

        XCTAssertEqual(MacRolesView.notice(for: model), .nothingToActivate)
    }

    func testAnEmptyAnswerShowsTheNothingToActivateWordsToo() async {
        let model = model([.success([])])
        await model.loadRoles()

        XCTAssertEqual(MacRolesView.notice(for: model), .nothingToActivate)
    }

    func testNothingReadYetClaimsNothingIsEligible() {
        let model = model([])

        XCTAssertEqual(MacRolesView.notice(for: model), MacRolesView.Notice.none)
    }

    func testAFirstReadCutOffShowsTheInterruptedLineAndTryAgain() async {
        let model = model([.failure(.cancelled)])
        await model.loadRoles()

        XCTAssertEqual(MacRolesView.notice(for: model), .failed(MenuBarActivation.interruptedReadLine, tryAgain: true))
    }

    func testAReadCutOffAfterNothingEligibleStillShowsNothingToActivate() async {
        let model = model([.failure(.noEligibleAccess), .failure(.cancelled)])
        await model.loadRoles()
        await model.loadRoles()

        XCTAssertEqual(MacRolesView.notice(for: model), .nothingToActivate)
    }

    func testAReadThatFoundSomethingShowsNeitherLine() async {
        let model = model([.success([reader])])
        await model.loadRoles()

        XCTAssertEqual(MacRolesView.notice(for: model), MacRolesView.Notice.none)
        XCTAssertEqual(model.eligible, [reader])
    }
}
