import XCTest
@testable import AuthKit

/// C9: the Mac menu bar app's sign-in failure line reads as the iPhone's for each error, by
/// value, and never carries the error's own description, which it used to in brackets.
final class SignInFailureLineTests: XCTestCase {

    private let connection = "Sign-in didn't complete. Check your connection and try again."
    private let otherOrganization = "The sign-in came back for a different organization than expected. Sign in again."
    private let macOvertaken = "TenantKeep Menu Bar was signed out while Microsoft's sign-in was open, so this sign-in was not kept. Sign in again."
    private let macApproval = "Your organization hasn't approved TenantKeep Menu Bar yet. It reads devices, LAPS passwords and BitLocker keys, sign-ins, policies, service health and security, and an Entra administrator approves it once for everyone."
    private let declined = "An administrator declined TenantKeep on Microsoft's page, so nothing was approved."
    private let roleMissing = "You're signed in, but your account doesn't hold a directory role that can read local administrator passwords. Cloud Device Administrator is the least-privileged role that can, and it can be activated just-in-time through Privileged Identity Management."

    // MARK: - every AuthError case, by value

    func testTheMacLineForEveryAuthErrorCase() {
        let expected: [(AuthError, String?)] = [
            (.noAccount, macOvertaken),
            (.interactionRequired, connection),
            (.consentRequired, macApproval),
            (.sessionEnded(.home), connection),
            (.sessionEnded(.customer("contoso.com")), connection),
            (.sessionEnded(.customer(nil)), connection),
            (.userCancelled, nil),
            (.tenantMismatch, otherOrganization),
            (.differentAccount, connection),
            (.underlying("MSAL error -50000"), connection),
            (.underlying("missing tenant id in token"), connection),
            (.underlying("no presenting view controller"), connection),
            (.underlying("AADSTS65001: the user or administrator has not consented"), macApproval),
            (.underlying("AADSTS65004: declined"), declined),
            (.underlying("Authorization_RequestDenied"), roleMissing),
        ]
        for (error, line) in expected {
            XCTAssertEqual(SignInFailureLine.mac(for: error), line, "\(error)")
        }
    }

    // MARK: - a decline, read from the kept failure detail as the iPhone reads it (R1-1)

    func testADeclineTheSignInKeptGivesTheDeclinedLine() {
        let cancelWith65004 = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")
        let msalWithAccessDenied = AuthFailureDetail(step: .signIn, msalErrorCode: -50005, oauthError: "access_denied")
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.userCancelled, kept: cancelWith65004), declined)
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.underlying("MSAL error -50005"), kept: msalWithAccessDenied), declined)
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.underlying("MSAL error -50000"), kept: cancelWith65004), declined)
        XCTAssertTrue(SignInFailureLine.wasDeclined(.userCancelled, kept: cancelWith65004))
        XCTAssertTrue(SignInFailureLine.wasDeclined(.underlying("MSAL error -50005"), kept: msalWithAccessDenied))
    }

    func testWhatIsNotADeclineKeepsItsOwnLine() {
        let bareAccessDenied = AuthFailureDetail(step: .signIn, msalErrorCode: -50005, oauthError: "access_denied")
        let fromAnotherStep = AuthFailureDetail(step: .tokenSilent, aadErrorCode: "AADSTS65004")
        let otherCode = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS50105", oauthError: "access_denied")
        // A cancel: silent with no detail, with a bare access_denied (Cancel on any page),
        // or with a detail from another request.
        XCTAssertNil(SignInFailureLine.mac(for: AuthError.userCancelled, kept: nil))
        XCTAssertNil(SignInFailureLine.mac(for: AuthError.userCancelled, kept: bareAccessDenied))
        XCTAssertNil(SignInFailureLine.mac(for: AuthError.userCancelled, kept: fromAnotherStep))
        // An MSAL failure whose detail names another code, or comes from another step.
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.underlying("MSAL error -50005"), kept: otherCode), connection)
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.underlying("MSAL error -50005"), kept: fromAnotherStep), connection)
        // The app's own errors never read a detail, which can be an earlier request's.
        let decline = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004")
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.tenantMismatch, kept: decline), otherOrganization)
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.noAccount, kept: decline), macOvertaken)
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.differentAccount, kept: decline), connection)
        XCTAssertFalse(SignInFailureLine.wasDeclined(.interactionRequired, kept: decline))
        // An approval the error names comes first, as on the iPhone.
        XCTAssertEqual(SignInFailureLine.mac(for: AuthError.consentRequired, kept: decline), macApproval)
    }

    func testNoApprovalLineOnTheMacNamesThePhone() {
        for state in [ConsentState.organizationApprovalRequired, .declined, .roleMissing] {
            XCTAssertFalse(SignInFailureLine.macConsent(state).contains("On-Call"), "\(state)")
        }
    }

    func testAnErrorThatIsNotTheSignInManagersSaysTheConnectionLine() {
        XCTAssertEqual(SignInFailureLine.mac(for: URLError(.notConnectedToInternet)), connection)
        XCTAssertEqual(SignInFailureLine.mac(for: CancellationError()), connection)
    }

    // MARK: - never the error's own words

    func testNoMacLineCarriesTheErrorsDescription() {
        let errors: [AuthError] = [
            .noAccount, .interactionRequired, .consentRequired, .sessionEnded(.home),
            .sessionEnded(.customer("contoso.com")), .tenantMismatch, .differentAccount,
            .underlying("MSAL error -50000"), .underlying("missing tenant id in token"),
        ]
        for error in errors {
            let line = SignInFailureLine.mac(for: error) ?? ""
            XCTAssertFalse(line.contains("("), "\(error): \(line)")
            XCTAssertFalse(line.contains("MSAL"), "\(error): \(line)")
            XCTAssertFalse(line.contains("underlying"), "\(error): \(line)")
            XCTAssertFalse(line.contains("contoso.com"), "\(error): \(line)")
            XCTAssertFalse(line.contains("tenant id"), "\(error): \(line)")
            XCTAssertFalse(line.contains("\u{2014}"), "\(error): \(line)")
            XCTAssertFalse(line.contains("!"), "\(error): \(line)")
            XCTAssertFalse(line.contains("On-Call"), "\(error): the Mac's line names the phone: \(line)")
        }
    }

    // MARK: - the iPhone's words, which it takes from here

    func testThePhoneWordsAreUnchanged() {
        XCTAssertEqual(SignInFailureLine.didNotComplete, connection)
        XCTAssertEqual(SignInFailureLine.differentOrganization, otherOrganization)
        XCTAssertEqual(SignInFailureLine.overtaken(on: .phone),
                       "TenantKeep was signed out in another window while Microsoft's sign-in was open here, so this sign-in was not kept. Sign in again.")
    }
}
