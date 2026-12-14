import XCTest
import MSAL
import AuthKit
@testable import AuthKitMSAL

// MASTER-TODO "After 2.1" item 20, the tests part: `MSALAuthManager.detail(from:step:)` keeps
// the URL system's code on the support report's sign-in detail, on two lines, one for an
// error that is not MSAL's and one for an error that is. Neither had a test, because no
// package test target links AuthKitMSAL; this app test target does, so these run the real
// function on errors built by hand. No MSAL object and no request is involved.

final class MSALFailureDetailTests: XCTestCase {

    /// A plain network failure MSAL passes up as the URL system's own error: the first line.
    func testAURLSystemErrorPassedUpKeepsItsCode() {
        let error = NSError(domain: NSURLErrorDomain, code: -1009, userInfo: nil)

        let detail = MSALAuthManager.detail(from: error, step: .signIn)

        XCTAssertEqual(detail, AuthFailureDetail(step: .signIn, urlErrorCode: -1009))
        XCTAssertEqual(detail.urlErrorCode, -1009)
        XCTAssertNil(detail.msalErrorCode)
    }

    /// An error that is neither MSAL's nor the URL system's, nor carries one, has no code.
    func testAnErrorWithNoURLCodeHasNone() {
        let error = NSError(domain: "SomeOtherDomain", code: -1009, userInfo: nil)

        XCTAssertNil(MSALAuthManager.detail(from: error, step: .tokenSilent).urlErrorCode)
        XCTAssertNil(MSALAuthManager.detail(from: nil, step: .tokenSilent).urlErrorCode)
    }

    /// An error MSAL wrapped carries the network failure as an underlying error: the second
    /// line, beside MSAL's own fields.
    func testAnMSALErrorKeepsTheURLCodeItWraps() {
        let underlying = NSError(domain: NSURLErrorDomain, code: -1005, userInfo: nil)
        let error = NSError(domain: MSALErrorDomain, code: MSALError.internal.rawValue, userInfo: [
            NSUnderlyingErrorKey: underlying,
            MSALHTTPResponseCodeKey: NSNumber(value: 503),
        ])

        let detail = MSALAuthManager.detail(from: error, step: .tokenInteractive)

        XCTAssertEqual(detail.step, .tokenInteractive)
        XCTAssertEqual(detail.msalErrorCode, MSALError.internal.rawValue)
        XCTAssertEqual(detail.httpStatus, 503)
        XCTAssertEqual(detail.urlErrorCode, -1005)
    }

    /// An MSAL error with no network failure under it keeps MSAL's code and no URL code.
    func testAnMSALErrorWithNoURLCodeUnderItHasNone() {
        let error = NSError(domain: MSALErrorDomain, code: MSALError.internal.rawValue, userInfo: nil)

        let detail = MSALAuthManager.detail(from: error, step: .tokenSilent)

        XCTAssertEqual(detail.msalErrorCode, MSALError.internal.rawValue)
        XCTAssertNil(detail.urlErrorCode)
    }

    // MARK: - a sign-in page MSAL could not present (I1c item 2)

    private func internalError(_ code: MSALInternalError) -> NSError {
        NSError(domain: MSALErrorDomain, code: MSALError.internal.rawValue,
                userInfo: [MSALInternalErrorCodeKey: NSNumber(value: code.rawValue)])
    }

    /// MSAL could not present its page: no view controller, or a request where no page can be
    /// shown. Mapped to the page that was not shown, which the reveal words as such.
    func testAPageMSALCouldNotPresentIsThePageNotShown() {
        for code in [MSALInternalError.internalErrorNoViewController,
                     .internalErrorAttemptToOpenURLFromExtension,
                     .internalErrorUINotSupportedInExtension] {
            XCTAssertEqual(MSALAuthManager.map(internalError(code)), AuthError.signInPageNotShown, "\(code.rawValue)")
        }
    }

    /// Every other MSAL failure maps as before: another internal code, a plain internal error,
    /// interaction required and a cancelled prompt.
    func testOtherMSALFailuresMapAsBefore() {
        XCTAssertEqual(MSALAuthManager.map(internalError(.internalErrorInteractiveSessionAlreadyRunning)),
                       .underlying("MSAL error \(MSALError.internal.rawValue)"))
        XCTAssertEqual(MSALAuthManager.map(NSError(domain: MSALErrorDomain, code: MSALError.internal.rawValue, userInfo: nil)),
                       .underlying("MSAL error \(MSALError.internal.rawValue)"))
        XCTAssertEqual(MSALAuthManager.map(NSError(domain: MSALErrorDomain, code: MSALError.interactionRequired.rawValue, userInfo: nil)),
                       .interactionRequired)
        XCTAssertEqual(MSALAuthManager.map(NSError(domain: MSALErrorDomain, code: MSALError.userCanceled.rawValue, userInfo: nil)),
                       .userCancelled)
        XCTAssertNotEqual(MSALAuthManager.map(NSError(domain: "Other", code: MSALInternalError.internalErrorNoViewController.rawValue, userInfo: nil)),
                          AuthError.signInPageNotShown)
    }
}
