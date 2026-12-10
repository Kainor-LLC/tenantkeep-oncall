import XCTest
@testable import AuthKit

/// A4: the link an organization's configuration arrives as,
/// `tenantkeep-oncall://registration?tenant=...&read=...&write=...`. A good link gives the
/// configuration, entered in the app, never saved by parsing; a malformed one, one with a
/// part this does not know, or one whose values fail the A1 rules is refused by kind. The
/// app's side (routing a URL to the sign-in library or to the confirmation screen) is in the
/// app's RegistrationLinkTests.
final class RegistrationLinkTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

    private func url(_ text: String) throws -> URL {
        try XCTUnwrap(URL(string: text))
    }

    private func parsed(_ text: String) throws -> Result<OrganizationRegistration, RegistrationLink.Problem> {
        RegistrationLink.parse(try url(text))
    }

    func testAGoodLinkGivesAllThreeEnteredInApp() throws {
        let result = try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + "&write=" + writeApp)
        let expected = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: writeApp,
                                                    origin: .enteredInApp)
        XCTAssertEqual(result, .success(expected))
    }

    func testTheWriteAppMayBeLeftOutOrLeftEmpty() throws {
        let expected = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil,
                                                    origin: .enteredInApp)
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp),
                       .success(expected))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + "&write="),
                       .success(expected))
    }

    func testADomainTenantAndCapitalsAndAnyOrderAreAccepted() throws {
        let result = try parsed("TenantKeep-OnCall://Registration?READ=" + readApp.uppercased() + "&tenant=Contoso.com")
        let expected = try OrganizationRegistration(tenant: "contoso.com", readClientId: readApp, writeClientId: nil,
                                                    origin: .enteredInApp)
        XCTAssertEqual(result, .success(expected))
    }

    func testPercentEncodedValuesAreDecoded() throws {
        let result = try parsed("tenantkeep-oncall://registration?tenant=contoso%2Ecom&read=" + readApp)
        XCTAssertEqual(try result.get().tenant, "contoso.com")
    }

    /// A part this does not know is refused when the known ones cannot be used on their own
    /// (A6b; beside ones that can, it is ignored: AppProtectionRegistrationTests).
    func testAnUnknownParameterBesideUnusableKnownOnesIsRefused() throws {
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&authority=common"),
                       .failure(.unknownParameter))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=nope&redirect=x"),
                       .failure(.unknownParameter))
    }

    func testAParameterGivenTwiceIsMalformed() throws {
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + "&read=" + writeApp),
                       .failure(.malformed))
    }

    func testAnotherHostAPathAFragmentOrCredentialsAreMalformed() throws {
        let query = "?tenant=" + tenant + "&read=" + readApp
        XCTAssertEqual(try parsed("tenantkeep-oncall://other" + query), .failure(.malformed))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration/more" + query), .failure(.malformed))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration" + query + "#x"), .failure(.malformed))
        XCTAssertEqual(try parsed("tenantkeep-oncall://someone@registration" + query), .failure(.malformed))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration:8080" + query), .failure(.malformed))
        XCTAssertEqual(try parsed("tenantkeep-oncall:registration" + query), .failure(.malformed))
    }

    func testValuesThatFailTheTypedRulesAreRefusedByTheFirstField() throws {
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration"), .failure(.invalid(.tenantMissing)))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=common&read=" + readApp),
                       .failure(.invalid(.tenantNotRecognized)))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant),
                       .failure(.invalid(.readClientIdMissing)))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=abc"),
                       .failure(.invalid(.readClientIdNotGUID)))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + "&write=abc"),
                       .failure(.invalid(.writeClientIdNotGUID)))
        XCTAssertEqual(try parsed("tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + "&write=" + readApp),
                       .failure(.invalid(.writeClientIdSameAsRead)))
    }

    /// MSAL's redirect is not this scheme, so it is never parsed as a link, and the
    /// registration scheme is not MSAL's.
    func testTheSignInRedirectIsNotARegistrationLink() throws {
        let redirect = try url("msauth.com.kainor.tenantkeep.oncall://auth?code=x&state=y")
        XCTAssertFalse(RegistrationLink.isRegistrationScheme(redirect))
        XCTAssertEqual(RegistrationLink.parse(redirect), .failure(.malformed))
        XCTAssertTrue(RegistrationLink.isRegistrationScheme(try url("tenantkeep-oncall://registration")))
        XCTAssertFalse(RegistrationLink.scheme.hasPrefix("msauth"))
    }
}
