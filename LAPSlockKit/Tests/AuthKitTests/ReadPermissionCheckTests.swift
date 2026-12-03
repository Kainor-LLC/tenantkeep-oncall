import XCTest
@testable import AuthKit

// V2.1-ITEM9-PLANS.md, part 9b: the read registration's granted permissions, read as the
// areas a person would recognize, and a decline on Microsoft's page told apart.

final class ReadPermissionCheckTests: XCTestCase {

    private let readList = AppRegistration.read.scopes

    private func granted(except removed: [String]) -> [String] {
        readList.filter { !removed.contains($0) }
    }

    // MARK: - areas

    /// Fails when `AppRegistration.read` grows a permission with no area, or one sits in two.
    func testEveryReadPermissionBelongsToExactlyOneArea() {
        for permission in readList {
            let owners = ReadPermissionArea.allCases.filter { area in
                area.permissions.contains { $0.lowercased() == permission.lowercased() }
            }
            XCTAssertEqual(owners.count, 1, permission + " belongs to " + owners.map(\.rawValue).joined(separator: ", "))
        }
    }

    /// An area naming a permission the read list does not hold would never show as missing.
    func testEveryAreaPermissionIsInTheReadList() {
        let read = Set(readList.map { $0.lowercased() })
        for area in ReadPermissionArea.allCases {
            XCTAssertFalse(area.permissions.isEmpty, area.rawValue)
            for permission in area.permissions {
                XCTAssertTrue(read.contains(permission.lowercased()), permission + " is not in AppRegistration.read")
            }
        }
    }

    func testAreaNamesArePlain() {
        for area in ReadPermissionArea.allCases {
            XCTAssertFalse(area.name.isEmpty)
            XCTAssertFalse(area.name.contains("\u{2014}"))
            XCTAssertFalse(area.name.contains(" and "), "an area name with 'and' reads badly in a list: " + area.name)
        }
    }

    // MARK: - the check

    func testEverythingGrantedIsAllGranted() {
        XCTAssertEqual(ReadPermissionCheck.check(granted: readList), .allGranted)
    }

    func testMissingBitLockerNamesBitLocker() {
        let check = ReadPermissionCheck.check(granted: granted(except: ["BitLockerKey.ReadBasic.All", "BitLockerKey.Read.All"]))
        XCTAssertEqual(check, .missing([.bitLockerKeys]))
        XCTAssertEqual(check.sentence, "Your organization hasn't approved BitLocker recovery keys for TenantKeep.")
    }

    func testOnePermissionOfAnAreaMissingNamesTheArea() {
        XCTAssertEqual(ReadPermissionCheck.check(granted: granted(except: ["BitLockerKey.Read.All"])), .missing([.bitLockerKeys]))
    }

    func testAreasComeInOrderAndOnce() {
        let check = ReadPermissionCheck.check(granted: granted(except: [
            "RoleManagementPolicy.Read.AzureADGroup", "AuditLog.Read.All", "User.Read.All", "IdentityRiskyUser.Read.All"]))
        XCTAssertEqual(check, .missing([.people, .signInLogs, .pimRoles]))
    }

    /// Microsoft writes `BitlockerKey` with a lowercase L, and may return Graph's address.
    func testCasingAndTheResourcePrefixDoNotMatter() {
        let spelled = readList.map { permission -> String in
            let microsoft = permission.replacingOccurrences(of: "BitLockerKey", with: "BitlockerKey")
            return "https://graph.microsoft.com/" + microsoft
        }
        XCTAssertEqual(ReadPermissionCheck.check(granted: spelled), .allGranted)
        XCTAssertEqual(ReadPermissionCheck.check(granted: readList.map { $0.uppercased() }), .allGranted)
        XCTAssertEqual(ReadPermissionCheck.check(granted: readList.map { "HTTPS://GRAPH.MICROSOFT.COM/" + $0.lowercased() }), .allGranted)
        XCTAssertEqual(ReadPermissionArea.area(of: "https://graph.microsoft.com/BitlockerKey.Read.All"), .bitLockerKeys)
    }

    /// A token's `scp` claim is one string with spaces between the permissions.
    func testASpaceSeparatedListIsRead() {
        XCTAssertEqual(ReadPermissionCheck.check(granted: [readList.joined(separator: " ")]), .allGranted)
    }

    /// Posture's permissions and the sign-in protocol's scopes share the token, and say
    /// nothing about On-Call's share.
    func testExtrasAreIgnored() {
        let extras = ["openid", "profile", "offline_access", "email", "Reports.Read.All",
                      "https://graph.microsoft.com/Organization.Read.All", "Group.Read.All"]
        XCTAssertEqual(ReadPermissionCheck.check(granted: readList + extras), .allGranted)
        XCTAssertEqual(ReadPermissionCheck.check(granted: granted(except: ["AuditLog.Read.All"]) + extras), .missing([.signInLogs]))
        XCTAssertNil(ReadPermissionArea.area(of: "Reports.Read.All"))
    }

    // MARK: - unknown, never missing

    func testAnEmptyListIsUnknown() {
        XCTAssertEqual(ReadPermissionCheck.check(granted: []), .unknown)
        XCTAssertEqual(ReadPermissionCheck.check(granted: ["", "  "]), .unknown)
        XCTAssertNil(ReadPermissionCheck.unknown.sentence)
    }

    /// A list without what the sign-in asked for cannot be what the token holds, for
    /// example one that echoes only the protocol scopes.
    func testAListWithoutTheSignInPermissionsIsUnknown() {
        for permission in SignInScopes.all {
            XCTAssertEqual(ReadPermissionCheck.check(granted: granted(except: [permission])), .unknown, permission)
        }
        XCTAssertEqual(ReadPermissionCheck.check(granted: ["openid", "profile", "offline_access"]), .unknown)
        XCTAssertEqual(ReadPermissionCheck.check(granted: ["BitLockerKey.Read.All", "AuditLog.Read.All"]), .unknown)
    }

    func testOnlyTheSignInPermissionsIsMissingEverythingElse() {
        let check = ReadPermissionCheck.check(granted: SignInScopes.all)
        XCTAssertEqual(check, .missing([.lapsPasswords, .bitLockerKeys, .people, .signInLogs, .policies,
                                        .tenantPulse, .security, .pimRoles]))
    }

    func testAllGrantedHasNoSentence() {
        XCTAssertNil(ReadPermissionCheck.allGranted.sentence)
    }

    // MARK: - the sentence

    func testOneAreaSentence() {
        XCTAssertEqual(ReadPermissionCheck.sentence(for: [.signInLogs]),
                       "Your organization hasn't approved sign-in logs for TenantKeep.")
    }

    func testTwoAreaSentence() {
        XCTAssertEqual(ReadPermissionCheck.missing([.bitLockerKeys, .signInLogs]).sentence,
                       "Your organization hasn't approved BitLocker recovery keys and sign-in logs for TenantKeep.")
    }

    func testThreeOrMoreAreaSentence() {
        XCTAssertEqual(ReadPermissionCheck.sentence(for: [.bitLockerKeys, .signInLogs, .pimRoles]),
                       "Your organization hasn't approved BitLocker recovery keys, sign-in logs and PIM roles for TenantKeep.")
        XCTAssertEqual(ReadPermissionCheck.sentence(for: [.lapsPasswords, .people, .tenantPulse, .security]),
                       "Your organization hasn't approved LAPS passwords, user accounts, Tenant Pulse and security incidents for TenantKeep.")
    }

    /// The static sentence has nothing to say about no areas, as the instance one does not.
    func testNoAreasHasNoSentence() {
        XCTAssertNil(ReadPermissionCheck.sentence(for: []))
        XCTAssertNil(ReadPermissionCheck.missing([]).sentence)
    }

    /// The names read as things an organization approves, and Conditional Access is named.
    func testAreaNamesReadInTheSentence() {
        XCTAssertEqual(ReadPermissionCheck.sentence(for: [.people]),
                       "Your organization hasn't approved user accounts for TenantKeep.")
        XCTAssertEqual(ReadPermissionCheck.sentence(for: [.policies]),
                       "Your organization hasn't approved Conditional Access policies for TenantKeep.")
        XCTAssertEqual(ReadPermissionCheck.sentence(for: [.security]),
                       "Your organization hasn't approved security incidents for TenantKeep.")
    }
}

// MARK: - declined

final class ConsentDeclinedTests: XCTestCase {

    func testAADSTS65004IsDeclined() {
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "AADSTS65004: User declined to consent to access the app."), .declined)
        XCTAssertEqual(ConsentDiagnostics.state(from: .underlying("AADSTS65004 declined")), .declined)
    }

    func testAccessDeniedIsDeclined() {
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "error=access_denied&error_subcode=cancel"), .declined)
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "ACCESS_DENIED"), .declined)
    }

    /// Graph's own words for a refusal are a role problem or nothing, never a decline.
    func testNearMissesAreNotDeclined() {
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: "AADSTS650041 something else"))
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: "code: accessDenied"))
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: "access denied"))
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: "no_access_denied_here"))
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "Authorization_RequestDenied"), .roleMissing)
    }

    /// A description that carries a consent code as well keeps the classification it had.
    func testConsentCodesStillWin() {
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "access_denied AADSTS65001"), .organizationApprovalRequired)
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "AADSTS90094 access_denied"), .organizationApprovalRequired)
    }

    /// `access_denied` is a general OAuth error. Beside another AADSTS code, for example
    /// AADSTS50105 (not assigned to the app), it is not a decline.
    func testAccessDeniedWithAnotherCodeIsNotDeclined() {
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: "access_denied: AADSTS50105: The signed in user is not assigned to a role for the application."))
        XCTAssertNil(ConsentDiagnostics.state(from: AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS50105", oauthError: "access_denied")))
        XCTAssertNil(ConsentDiagnostics.state(from: AuthFailureDetail(step: .tokenInteractive, aadErrorCode: "AADSTS50105", oauthError: "access_denied")))
        // AADSTS65004 beside it is still a decline.
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "access_denied: AADSTS65004: User declined to consent."), .declined)
        XCTAssertEqual(ConsentDiagnostics.state(from: AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")), .declined)
    }

    func testTheFailureDetailIsRead() {
        XCTAssertEqual(ConsentDiagnostics.state(from: AuthFailureDetail(step: .signIn, msalErrorCode: -50005, aadErrorCode: "AADSTS65004")), .declined)
        XCTAssertEqual(ConsentDiagnostics.state(from: AuthFailureDetail(step: .tokenInteractive, oauthError: "access_denied")), .declined)
        XCTAssertEqual(ConsentDiagnostics.state(from: AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65001", oauthError: "access_denied")),
                       .organizationApprovalRequired)
        XCTAssertNil(ConsentDiagnostics.state(from: AuthFailureDetail(step: .signIn, msalErrorCode: -50005)))
        XCTAssertNil(ConsentDiagnostics.state(from: AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS50076", oauthError: "invalid_grant")))
    }

    /// `AuthError` cases other than an underlying message carry no decline.
    func testOtherAuthErrorsAreUnchanged() {
        XCTAssertNil(ConsentDiagnostics.state(from: .userCancelled))
        XCTAssertNil(ConsentDiagnostics.state(from: .underlying("MSAL error -50005")))
        XCTAssertEqual(ConsentDiagnostics.state(from: .consentRequired), .organizationApprovalRequired)
    }

    func testDeclinedWords() {
        XCTAssertEqual(ConsentState.declined.title, "Approval declined")
        XCTAssertEqual(ConsentState.declined.explanation,
                       "An administrator declined TenantKeep on Microsoft's page, so nothing was approved.")
        XCTAssertEqual(ConsentState.declined.actionLabel, ConsentState.organizationApprovalRequired.actionLabel)
    }
}
