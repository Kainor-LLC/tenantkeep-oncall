import XCTest
import AuthKit
@testable import AuthKitMSAL
@testable import TenantKeepOnCall

// MASTER-TODO "After 2.1" items 20 and 21's first half (C2). The sign-in manager's kept failure
// detail (`lastAuthFailure`) was never forgotten, so a sign-in, a switch or a prompted token
// request that failed before asking Microsoft anything was read with an earlier request's
// detail: its URL system code, its Entra code read as a decline, or its MSAL and correlation
// fields copied onto the new failure. `KeptAuthFailure` is the rule the manager now keeps it by;
// these run it, through the app's own readers. That the manager calls `begin` where a sign-in,
// a switch, a prompted token request and a claims renewal start is in `MSALAuthManager`, which
// no test can run without MSAL and a window.

@MainActor
final class MSALLastFailureTests: XCTestCase {

    private let droppedSignIn = AuthFailureDetail(step: .signIn, urlErrorCode: -1005)
    private let declined = AuthFailureDetail(step: .signIn, msalErrorCode: -50005, aadErrorCode: "AADSTS65004",
                                             oauthError: "access_denied")
    private let droppedSilent = AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009)
    private let refusedSilent = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS50173",
                                                  oauthError: "invalid_grant")
    private let refusedPrompt = AuthFailureDetail(step: .tokenInteractive, msalErrorCode: -50000)

    /// A new sign-in forgets the last one's failure, so one that fails before any request
    /// carries no code and is not read as a decline.
    func testANewSignInForgetsTheLastSignInsFailure() {
        var kept = KeptAuthFailure()
        kept.keep(droppedSignIn)
        kept.begin()
        XCTAssertNil(kept.detail)
        XCTAssertNil(AppRootModel.urlErrorCode(for: .underlying("no presenting view controller"), kept: kept.detail, from: [.signIn]))

        kept.keep(declined)
        XCTAssertTrue(SignInFailureLine.wasDeclined(.userCancelled, kept: kept.detail), "the decline is read while it is this sign-in's")
        kept.begin()
        XCTAssertFalse(SignInFailureLine.wasDeclined(.userCancelled, kept: kept.detail), "and not by the next sign-in")
    }

    /// A silent renewal dropped while browsing; then an activation's prompted renewal fails
    /// before asking (no window, or claims that would not parse). Its attempt began, so the
    /// activation is not recorded with the renewal's -1009 (C2's first review, R1-1, case 1).
    func testAPromptedRequestThatAsksNothingCarriesNoEarlierCode() {
        var kept = KeptAuthFailure()
        kept.keep(droppedSilent)
        XCTAssertEqual(AppRootModel.urlErrorCode(for: .underlying("x"), kept: kept.detail, from: [.tokenSilent, .tokenInteractive]),
                       -1009, "read while it is this attempt's")
        kept.begin()
        XCTAssertNil(AppRootModel.urlErrorCode(for: .underlying("no presenting view controller"), kept: kept.detail,
                                               from: [.tokenSilent, .tokenInteractive]))

        kept.keep(refusedPrompt)
        kept.begin()
        XCTAssertNil(kept.detail)
    }

    /// A silent request was refused with an Entra code; the person then signs in and it fails
    /// before asking. The sign-in records no MSAL, Entra or correlation field from the silent
    /// request: a sign-in or a switch forgets every step's detail, as the app copies those
    /// fields with no step check (C2's first review, R1-1, case 2).
    func testASignInOrSwitchForgetsAnotherStepsDetail() {
        var kept = KeptAuthFailure()
        kept.keep(refusedSilent)
        kept.begin()
        XCTAssertNil(kept.detail, "a sign-in that asked nothing has no MSAL or AADSTS field to copy")

        kept.keep(droppedSignIn)
        kept.begin()
        XCTAssertNil(kept.detail, "nor a switch a sign-in's")
    }

    /// What a failure keeps replaces what was kept, and nothing is kept until one is. A silent
    /// failure stays kept for the support report until another replaces it or an attempt
    /// begins.
    func testKeepingReplacesWhatWasKept() {
        var kept = KeptAuthFailure()
        XCTAssertNil(kept.detail)
        kept.keep(droppedSignIn)
        kept.keep(droppedSilent)
        XCTAssertEqual(kept.detail, droppedSilent)
        XCTAssertEqual(AppRootModel.urlErrorCode(for: .underlying("x"), kept: kept.detail, from: [.tokenSilent]), -1009)
        kept.keep(nil)
        XCTAssertNil(kept.detail)
    }
}
