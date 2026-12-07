import XCTest
@testable import AuthKit

/// The support-report auth detail is an ALLOWLIST. These tests exist to keep it one: every
/// case here is a way an error description could smuggle something into the report, and
/// every one must come out as nil or as a bare code.
final class AuthFailureDetailTests: XCTestCase {

    func test_aadCodeIsExtractedFromTextAndTheTextIsDropped() {
        // The real shape of an MSAL description, including a redirect URL with a code in
        // the query, which is exactly what must never be stored.
        let description = "AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication. Trace ID: 1f2e3d4c-0000-0000-0000-000000000000 redirect_uri=msauth.com.kainor.tenantkeep.oncall://auth?code=SECRET_AUTH_CODE_VALUE"
        let code = AuthFailureDetail.extractAADCode(from: description)
        XCTAssertEqual(code, "AADSTS50076")
        XCTAssertFalse(code!.contains("SECRET"))
        XCTAssertFalse(code!.contains("redirect"))
    }

    func test_aadCodeFieldRejectsAnythingButABareCode() {
        XCTAssertEqual(AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS50076").aadErrorCode, "AADSTS50076")
        XCTAssertEqual(AuthFailureDetail(step: .signIn, aadErrorCode: " AADSTS65001 ").aadErrorCode, "AADSTS65001")
        // A code with text around it is a description, not a code. Dropped.
        XCTAssertNil(AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS50076: you must use MFA").aadErrorCode)
        XCTAssertNil(AuthFailureDetail(step: .signIn, aadErrorCode: "code=abc AADSTS50076").aadErrorCode)
        XCTAssertNil(AuthFailureDetail(step: .signIn, aadErrorCode: "50076").aadErrorCode)
        XCTAssertNil(AuthFailureDetail(step: .signIn, aadErrorCode: "").aadErrorCode)
    }

    func test_oauthErrorMustLookLikeAnOAuthError() {
        XCTAssertEqual(AuthFailureDetail(step: .tokenSilent, oauthError: "invalid_grant").oauthError, "invalid_grant")
        XCTAssertEqual(AuthFailureDetail(step: .tokenSilent, oauthError: "interaction_required").oauthError, "interaction_required")
        XCTAssertNil(AuthFailureDetail(step: .tokenSilent, oauthError: "invalid_grant: the refresh token has expired").oauthError)
        XCTAssertNil(AuthFailureDetail(step: .tokenSilent, oauthError: "Invalid_Grant").oauthError)
        XCTAssertNil(AuthFailureDetail(step: .tokenSilent, oauthError: "code=abcdef").oauthError)
        XCTAssertNil(AuthFailureDetail(step: .tokenSilent, oauthError: "ab").oauthError)
    }

    func test_correlationIdMustBeAGUID() {
        let guid = "1F2E3D4C-1111-2222-3333-444455556666"
        XCTAssertEqual(AuthFailureDetail(step: .signIn, correlationId: guid).correlationId, guid.lowercased())
        XCTAssertNil(AuthFailureDetail(step: .signIn, correlationId: "not-a-guid").correlationId)
        XCTAssertNil(AuthFailureDetail(step: .signIn, correlationId: "\(guid)?code=abc").correlationId)
        XCTAssertNil(AuthFailureDetail(step: .signIn, correlationId: "").correlationId)
    }

    func test_numbersAndBoolsPassThrough() {
        let d = AuthFailureDetail(step: .tokenInteractive, msalErrorCode: -50005, httpStatus: 400, brokerInvolved: true)
        XCTAssertEqual(d.msalErrorCode, -50005)
        XCTAssertEqual(d.httpStatus, 400)
        XCTAssertEqual(d.brokerInvolved, true)
    }

    func test_reportFragmentHasFixedKeysOnly() {
        let d = AuthFailureDetail(
            step: .signIn, msalErrorCode: -50005, aadErrorCode: "AADSTS50076",
            oauthError: "interaction_required", correlationId: "1f2e3d4c-1111-2222-3333-444455556666",
            httpStatus: 400, brokerInvolved: true)
        XCTAssertEqual(
            d.reportFragment,
            "auth=signIn  msal=-50005  aad=AADSTS50076  oauth=interaction_required  http=400  broker-responded=yes  correlation-id=1f2e3d4c-1111-2222-3333-444455556666")
    }

    func test_thereIsNoWayToPutFreeTextInTheFragment() {
        // Belt and braces: build the worst-case detail from hostile inputs and confirm the
        // fragment contains none of them.
        let hostile = "code=SECRET redirect=msauth://x?code=SECRET AADSTS50076 invalid_grant"
        let d = AuthFailureDetail(step: .signIn, aadErrorCode: hostile, oauthError: hostile, correlationId: hostile)
        XCTAssertEqual(d.reportFragment, "auth=signIn")
    }
    // MARK: - the URL system's code (loop task 44)

    /// MSAL's own error domain, by its value: AuthKit cannot see MSAL.
    private let msalDomain = "MSALErrorDomain"

    func test_aNetworkFailureMSALPassesUpAsItIsKeepsItsCode() {
        // MSAL hands a plain network failure up as the NSURLErrorDomain error itself.
        let dropped = NSError(domain: NSURLErrorDomain, code: NSURLErrorNetworkConnectionLost, userInfo: [
            NSURLErrorFailingURLStringErrorKey: "https://login.microsoftonline.com/x?code=SECRET",
            NSLocalizedDescriptionKey: "The network connection was lost. code=SECRET",
        ])
        XCTAssertEqual(AuthFailureDetail.urlErrorCode(of: dropped), -1005)
        let detail = AuthFailureDetail(step: .signIn, urlErrorCode: AuthFailureDetail.urlErrorCode(of: dropped))
        XCTAssertEqual(detail.urlErrorCode, -1005)
        XCTAssertEqual(detail.reportFragment, "auth=signIn  urlError=-1005")
    }

    func test_aNestedNetworkFailureKeepsItsCode() {
        let offline = NSError(domain: NSURLErrorDomain, code: NSURLErrorNotConnectedToInternet)
        let oneDown = NSError(domain: msalDomain, code: -50000, userInfo: [NSUnderlyingErrorKey: offline])
        XCTAssertEqual(AuthFailureDetail.urlErrorCode(of: oneDown), -1009)
        // MSAL converts each underlying error in turn, so the code can sit further down.
        let middle = NSError(domain: msalDomain, code: -50000, userInfo: [NSUnderlyingErrorKey: offline])
        let twoDown = NSError(domain: msalDomain, code: -50000, userInfo: [NSUnderlyingErrorKey: middle])
        XCTAssertEqual(AuthFailureDetail.urlErrorCode(of: twoDown), -1009)
        // By its parts, as the sign-in manager hands it over.
        XCTAssertEqual(AuthFailureDetail.urlErrorCode(domain: msalDomain, code: -50000,
                                                       userInfo: [NSUnderlyingErrorKey: middle]), -1009)
        // The URL system's cancel keeps its code too.
        let cancelled = NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled)
        XCTAssertEqual(AuthFailureDetail.urlErrorCode(of: NSError(domain: msalDomain, code: -50005,
                                                                    userInfo: [NSUnderlyingErrorKey: cancelled])), -999)
    }

    func test_anMSALErrorWithoutANetworkFailureKeepsNone() {
        XCTAssertNil(AuthFailureDetail.urlErrorCode(of: NSError(domain: msalDomain, code: -50000)))
        let keychain = NSError(domain: NSOSStatusErrorDomain, code: -25300)
        XCTAssertNil(AuthFailureDetail.urlErrorCode(of: NSError(domain: msalDomain, code: -50000,
                                                                  userInfo: [NSUnderlyingErrorKey: keychain])))
        XCTAssertNil(AuthFailureDetail.urlErrorCode(of: nil))
        // Something under the key that is not an error is not read.
        XCTAssertNil(AuthFailureDetail.urlErrorCode(domain: msalDomain, code: -50000,
                                                    userInfo: [NSUnderlyingErrorKey: "-1005"]))
        XCTAssertNil(AuthFailureDetail(step: .tokenSilent).urlErrorCode)
    }

    func test_aCodeOutsideTheURLSystemsRangeIsDropped() {
        XCTAssertNil(AuthFailureDetail.urlErrorCode(of: NSError(domain: NSURLErrorDomain, code: 5)))
        XCTAssertNil(AuthFailureDetail.urlErrorCode(of: NSError(domain: NSURLErrorDomain, code: -4000)))
        XCTAssertNil(AuthFailureDetail(step: .signIn, urlErrorCode: 0).urlErrorCode)
        XCTAssertNil(AuthFailureDetail(step: .signIn, urlErrorCode: 401).urlErrorCode)
        XCTAssertEqual(AuthFailureDetail(step: .signIn, urlErrorCode: -1).urlErrorCode, -1)
        XCTAssertEqual(AuthFailureDetail(step: .signIn, urlErrorCode: -3999).urlErrorCode, -3999)
    }

    func test_theChainIsReadOnlyAFewLevelsDown() {
        var error = NSError(domain: NSURLErrorDomain, code: NSURLErrorTimedOut)
        for _ in 0..<AuthFailureDetail.underlyingDepth {
            error = NSError(domain: msalDomain, code: -50000, userInfo: [NSUnderlyingErrorKey: error])
        }
        XCTAssertEqual(AuthFailureDetail.urlErrorCode(of: error), -1001)
        error = NSError(domain: msalDomain, code: -50000, userInfo: [NSUnderlyingErrorKey: error])
        XCTAssertNil(AuthFailureDetail.urlErrorCode(of: error))
    }
}
