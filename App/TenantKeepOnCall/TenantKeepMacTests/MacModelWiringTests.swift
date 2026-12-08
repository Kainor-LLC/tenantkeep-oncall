import XCTest
import AuthKit
import InventoryKit
import PrivilegedAccessKit
@testable import TenantKeep_Menu_Bar

// M1, the first tests of the Mac menu bar app's own code. Reviews of C1, C3b and C9 each
// found that the wiring in `MacModel` had no test: the decisions are in the package and
// tested there, but deleting the one line in the Mac model that calls each of them passed
// every gate. These run `MacModel` itself, hosted in TenantKeep Menu Bar.
//
// The model here is built in demo mode with a test's own device source and eligible access
// reader (`MacModel.init(demoInventory:privileged:)`), so nothing reaches Microsoft. The
// host's own model restores nothing under XCTest (`MacModel.hostsTests`).
//
// What no test here reaches: `MSALAuthManager` itself, whose interactive sign-in cannot run
// in a test. The C9 tests run `signIn()` with a stand-in for what it asks of the sign-in
// manager (`MacSignInSource`): the sign-in, which throws, and the detail it kept. The live
// path's choice of the sign-in manager as that source is the one line they do not reach.

/// A sign-in that fails with `error`, having kept `kept`, as `MSALAuthManager` does.
private actor FailingSignIn: MacSignInSource {
    let error: Error
    let kept: AuthFailureDetail?

    init(_ error: Error, kept: AuthFailureDetail?) {
        self.error = error
        self.kept = kept
    }

    func signIn() async throws -> AdminAccount { throw error }
    var lastAuthFailure: AuthFailureDetail? { kept }
}

/// Eligible access read from a script: each read takes the next answer.
private actor ScriptedEligibleAccess: PrivilegedAccessProviding {
    private var answers: [Result<[EligibleAccess], PrivilegedAccessError>]

    init(_ answers: [Result<[EligibleAccess], PrivilegedAccessError>]) {
        self.answers = answers
    }

    func eligibleAccess() async throws -> [EligibleAccess] {
        guard !answers.isEmpty else { throw PrivilegedAccessError.cancelled }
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

private let helpdesk = EligibleAccess(
    id: "schedule-1",
    kind: .directoryRole(roleDefinitionId: "729827e3-9c14-49f7-bb1b-9608f156bbb8", directoryScopeId: "/"),
    displayName: "Helpdesk Administrator", eligibilityEndsAt: nil)

@MainActor
final class MacModelWiringTests: XCTestCase {

    func testTheHostRestoresNothingUnderTests() {
        // The host app's own model would otherwise restore this Mac's sign-in and read the
        // tenant while the tests run. A model made as the host makes it starts signed out
        // and is not restoring: `restoring` is set before the restore task starts.
        XCTAssertTrue(MacModel.hostsTests)
        let model = MacModel()
        XCTAssertFalse(model.restoring)
        XCTAssertEqual(model.mode, .signedOut)
    }

    // MARK: C1, the device list's session ends with the Mac's

    func testSignOutEmptiesTheInventoryTheDeviceListReadFrom() async throws {
        let inventory = DemoInventoryProvider(latency: .zero, pageSize: 5)
        let model = MacModel(demoInventory: inventory, privileged: ScriptedEligibleAccess([]))
        await model.devicesTabOpened()
        let loaded = try await inventory.cachedDevices()
        XCTAssertFalse(loaded.isEmpty, "the demo fleet should have loaded")
        XCTAssertEqual(model.devices.count, loaded.count)

        await model.signOut()

        XCTAssertEqual(model.mode, .signedOut)
        XCTAssertTrue(model.devices.isEmpty)
        // `forgetSession()` ends the list's session in a task of its own: give it a moment.
        var cached = try await inventory.cachedDevices()
        for _ in 0..<100 where !cached.isEmpty {
            try await Task.sleep(for: .milliseconds(20))
            cached = try await inventory.cachedDevices()
        }
        XCTAssertTrue(cached.isEmpty, "the sign-out left the inventory's cache of the tenant's devices in memory")
    }

    // MARK: C9, the sign-in failure line reads the kept detail

    func testADeclineKeptBySignInSaysTheMacsApprovalLineWithTheLink() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        let declined = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")
        model.signInStandIn = FailingSignIn(AuthError.userCancelled, kept: declined)

        await model.signIn()

        XCTAssertEqual(model.message, SignInFailureLine.mac(for: AuthError.userCancelled, kept: declined))
        XCTAssertEqual(model.message, SignInFailureLine.macConsent(.declined))
        XCTAssertEqual(model.approvalLink, AdminConsentLink.url(registration: .read))
        XCTAssertFalse(model.busy)
    }

    func testACancelWithNoDeclineSaysNothing() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        model.message = "an earlier line"
        model.signInStandIn = FailingSignIn(AuthError.userCancelled, kept: nil)

        await model.signIn()

        XCTAssertNil(model.message)
        XCTAssertNil(model.approvalLink)
    }

    func testAnErrorThatIsNotTheSignInManagersSaysTheMacsLine() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        model.signInStandIn = FailingSignIn(URLError(.notConnectedToInternet), kept: nil)

        await model.signIn()

        XCTAssertEqual(model.message, SignInFailureLine.didNotComplete)
        XCTAssertNil(model.approvalLink)
    }

    // MARK: C3b, the Roles view is kept as the iPhone keeps it

    func testAFirstReadCutOffSaysItWasInterrupted() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero),
                             privileged: ScriptedEligibleAccess([.failure(.cancelled)]))

        await model.loadRoles()

        XCTAssertEqual(model.rolesError, MenuBarActivation.interruptedReadLine)
        XCTAssertTrue(model.eligible.isEmpty)
    }

    func testAReadCutOffAfterAnAnswerLeavesTheListAndSaysNothing() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero),
                             privileged: ScriptedEligibleAccess([.success([helpdesk]), .failure(.cancelled)]))

        await model.loadRoles()
        XCTAssertEqual(model.eligible, [helpdesk])
        XCTAssertNil(model.rolesError)

        await model.loadRoles()

        XCTAssertEqual(model.eligible, [helpdesk])
        XCTAssertNil(model.rolesError)
    }

    func testAReadCutOffAfterNothingEligibleStillSaysNothingIsEligible() async {
        // Nothing eligible is an empty list with no line, which the view shows as nothing
        // eligible. A later read cut off leaves that, not the interrupted line (C3b).
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero),
                             privileged: ScriptedEligibleAccess([.failure(.noEligibleAccess), .failure(.cancelled)]))

        await model.loadRoles()
        XCTAssertNil(model.rolesError)
        XCTAssertTrue(model.eligible.isEmpty)

        await model.loadRoles()

        XCTAssertNil(model.rolesError)
        XCTAssertTrue(model.eligible.isEmpty)
    }
}
