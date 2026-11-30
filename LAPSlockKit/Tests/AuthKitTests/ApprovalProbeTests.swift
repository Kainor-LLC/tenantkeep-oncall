import XCTest
@testable import AuthKit

/// Which app registration a kind of write goes through, from what an organization approved.
/// The rule is small and it decides which sign-in a person is sent to, so every branch is
/// pinned.
final class ApprovalProbeTests: XCTestCase {

    private func lowered(_ registration: AppRegistration) -> Set<String> {
        Set(registration.scopes.map { $0.lowercased() })
    }

    func testTheSeparateRegistrationWinsWhenBothAreApproved() {
        let approved: [AppRegistration: Set<String>] = [.deviceActions: lowered(.deviceActions), .actions: lowered(.actions)]
        XCTAssertEqual(ApprovalProbe.choose(for: .deviceActions, approved: approved), .deviceActions)
    }

    func testTheCombinedRegistrationIsUsedWhenOnlyItIsApproved() {
        let approved: [AppRegistration: Set<String>] = [.deviceActions: [], .actions: lowered(.actions)]
        XCTAssertEqual(ApprovalProbe.choose(for: .deviceActions, approved: approved), .actions)
    }

    func testNeitherApprovedIsNotAnAnswer() {
        let approved: [AppRegistration: Set<String>] = [.deviceActions: [], .actions: []]
        XCTAssertNil(ApprovalProbe.choose(for: .deviceActions, approved: approved))
    }

    func testUnreadableApprovalsAreNotAnAnswer() {
        XCTAssertNil(ApprovalProbe.choose(for: .deviceActions, approved: nil))
    }

    /// Half a registration's permissions is not that registration approved: sending a
    /// person through it would leave half its actions failing.
    func testAPartlyApprovedRegistrationDoesNotCount() {
        let half: Set<String> = ["devicemanagementmanageddevices.privilegedoperations.all"]
        XCTAssertNil(ApprovalProbe.choose(for: .deviceActions, approved: [.deviceActions: half, .actions: []]))
        XCTAssertEqual(ApprovalProbe.choose(for: .deviceActions, approved: [.deviceActions: half, .actions: lowered(.actions)]), .actions)
        // The combined registration counts for the kinds of action it was approved for.
        XCTAssertEqual(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: [], .actions: lowered(.groupMembership)]), .actions)
        XCTAssertNil(ApprovalProbe.choose(for: .accountRecovery, approved: [.accountRecovery: [], .actions: lowered(.groupMembership)]))
    }

    /// R1b: Device.Read.All is skipped only when it can only be refused: read as not
    /// approved on the registration asked, by a person with no role that can approve it.
    func testTheDeviceReadIsSkippedOnlyWhenItCanOnlyBeRefused() {
        let device = ApprovalProbe.onlyToAddDevices
        let preG3: [AppRegistration: Set<String>] = [.groupMembership: ["groupmember.readwrite.all"], .actions: []]
        let helpdesk: Set<String> = ["729827e3-9c14-49f7-bb1b-9608f156bbb8"]  // Helpdesk Administrator
        XCTAssertFalse(ApprovalProbe.worthAsking(for: device, through: .groupMembership, approved: preG3, activeRoles: helpdesk))
        // No active role read at all: unknown, so asked. A role carried by a group may not
        // be listed for its member (R1-1).
        XCTAssertTrue(ApprovalProbe.worthAsking(for: device, through: .groupMembership, approved: preG3, activeRoles: []))
        // An administrator who can approve it is asked, so one tap approves it.
        for role in ApprovalProbe.rolesThatCanApprove {
            XCTAssertTrue(ApprovalProbe.worthAsking(for: device, through: .groupMembership, approved: preG3, activeRoles: helpdesk.union([role.uppercased()])), role)
        }
        XCTAssertEqual(ApprovalProbe.rolesThatCanApprove.count, 4)
        // Approvals or roles that cannot be read: asked.
        XCTAssertTrue(ApprovalProbe.worthAsking(for: device, through: .groupMembership, approved: nil, activeRoles: helpdesk))
        XCTAssertTrue(ApprovalProbe.worthAsking(for: device, through: .groupMembership, approved: preG3, activeRoles: nil))
        // Approved on the registration asked: asked, and Microsoft answers without a prompt.
        let full: [AppRegistration: Set<String>] = [.groupMembership: lowered(.groupMembership), .actions: []]
        XCTAssertTrue(ApprovalProbe.worthAsking(for: device, through: .groupMembership, approved: full, activeRoles: helpdesk))
        // The registration asked is the one that counts: approved on Actions alone helps
        // only a request that goes through Actions.
        let onActions: [AppRegistration: Set<String>] = [.groupMembership: ["groupmember.readwrite.all"], .actions: lowered(.actions)]
        XCTAssertTrue(ApprovalProbe.worthAsking(for: device, through: .actions, approved: onActions, activeRoles: helpdesk))
        XCTAssertFalse(ApprovalProbe.worthAsking(for: device, through: .groupMembership, approved: onActions, activeRoles: helpdesk))
    }

    func testOnlyAKindOfWriteHasARoute() {
        let everything: [AppRegistration: Set<String>] = [.read: lowered(.read), .actions: lowered(.actions), .alerts: []]
        XCTAssertNil(ApprovalProbe.choose(for: .read, approved: everything))
        XCTAssertNil(ApprovalProbe.choose(for: .alerts, approved: everything))
        XCTAssertNil(ApprovalProbe.choose(for: .actions, approved: everything))
    }

    /// A grant one person made for themselves says nothing about a colleague's sign-in.
    /// App protection is signed into unasked only where the organization approved it for
    /// everyone. Its one permission is on a service other than Graph, and a grant records
    /// it by name alone.
    func testAppProtectionCountsAsApprovedOnlyWhenItsPermissionIsGrantedForEveryone() {
        XCTAssertTrue(ApprovalProbe.approvedInFull(.appProtection, approved: [.appProtection: ["devicemanagementmanagedapps.readwrite"]]))
        XCTAssertFalse(ApprovalProbe.approvedInFull(.appProtection, approved: [.appProtection: []]))
        XCTAssertFalse(ApprovalProbe.approvedInFull(.appProtection, approved: [.appProtection: ["user.read"]]))
        XCTAssertFalse(ApprovalProbe.approvedInFull(.appProtection, approved: [.read: ["devicemanagementmanagedapps.readwrite"]]))
        XCTAssertFalse(ApprovalProbe.approvedInFull(.appProtection, approved: nil))
        // A registration that holds nothing to approve is never "approved in full".
        XCTAssertFalse(ApprovalProbe.approvedInFull(.alerts, approved: [.alerts: []]))
        XCTAssertTrue(ApprovalProbe.approvedInFull(.groupMembership, approved: [.groupMembership: ["groupmember.readwrite.all", "device.read.all"]]))
        // G3: an approval from before Device.Read.All was added is not this registration
        // approved in full. Which route it gives is S3's, below.
        XCTAssertFalse(ApprovalProbe.approvedInFull(.groupMembership, approved: [.groupMembership: ["groupmember.readwrite.all"]]))
    }

    /// S3 (Connor, "People work without it"): TenantKeep Group Membership approved before
    /// Device.Read.All was added to it (G3, 2026-11-29) still counts as approved, so changes
    /// to people keep going through it. Only adding a device needs the new permission.
    private let beforeG3: Set<String> = ["groupmember.readwrite.all"]

    func testGroupMembershipApprovedBeforeTheDeviceReadIsChosenWithActionsNotApproved() {
        XCTAssertEqual(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: beforeG3, .actions: []]), .groupMembership)
        XCTAssertEqual(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: beforeG3]), .groupMembership)
    }

    func testGroupMembershipApprovedBeforeTheDeviceReadIsChosenOverActionsApproved() {
        XCTAssertEqual(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: beforeG3, .actions: lowered(.actions)]), .groupMembership,
                       "the narrower token, as for any separate registration approved")
        // Actions approved before G3 counts for group changes the same way.
        let actionsBeforeG3 = lowered(.actions).subtracting(["device.read.all"])
        XCTAssertEqual(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: [], .actions: actionsBeforeG3]), .actions)
    }

    /// The membership write itself is still needed: Device.Read.All alone is not approval.
    func testTheDeviceReadAloneIsNotGroupMembershipApproved() {
        XCTAssertNil(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: ["device.read.all"], .actions: []]))
        XCTAssertNil(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: ["device.read.all"], .actions: ["device.read.all"]]))
        XCTAssertEqual(ApprovalProbe.choose(for: .groupMembership, approved: [.groupMembership: ["device.read.all"], .actions: lowered(.actions)]), .actions)
    }

    /// Only Group Membership's device read is set aside; every other kind of write still
    /// needs all its registration holds.
    func testOnlyGroupMembershipsDeviceReadIsSetAside() {
        XCTAssertEqual(ApprovalProbe.approvalNeeds(.groupMembership), ["groupmember.readwrite.all"])
        for registration in AppRegistration.separateWrites where registration != .groupMembership {
            XCTAssertEqual(ApprovalProbe.approvalNeeds(registration), lowered(registration), registration.displayName)
        }
        XCTAssertTrue(AppRegistration.groupMembership.scopes.contains(ApprovalProbe.onlyToAddDevices))
    }

    func testOnlyOrganizationWideGrantsCount() {
        let grants = [
            ApprovalProbe.Grant(consentType: "Principal", scope: "GroupMember.ReadWrite.All"),
            ApprovalProbe.Grant(consentType: "AllPrincipals", scope: "User.RevokeSessions.All  User.Read.All"),
            ApprovalProbe.Grant(consentType: "allprincipals", scope: "IdentityRiskyUser.ReadWrite.All"),
            ApprovalProbe.Grant(consentType: nil, scope: nil)
        ]
        XCTAssertEqual(ApprovalProbe.organizationWide(grants),
                       ["user.revokesessions.all", "user.read.all", "identityriskyuser.readwrite.all"])
    }
}
