import XCTest
@testable import AuthKit

/// A5c item 5 (from A5b R1-7): a token refused through the organization's write app before
/// the checks found it set up is said in the write switches' plain words wherever a screen
/// meets it, never as an unknown sign-in error. The screens that use this line (role
/// activation, the Temporary Access Pass) are run by the app's
/// RegistrationChecksLeftoversTests.
final class WriteAppRefusalLineTests: XCTestCase {

    func testTheWriteAppRefusalIsSaidInTheSwitchesWords() {
        XCTAssertEqual(RegistrationChecksPassed.refusalLine(for: RegistrationChecksPassed.writeAppNotChecked),
                       RegistrationCheckResult.writeAppNotSetUpLine)
    }

    func testEveryOtherErrorHasNoLineOfItsOwn() {
        let others: [Error] = [
            AuthError.underlying("something else"),
            AuthError.consentRequired,
            AuthError.interactionRequired,
            AuthError.noAccount,
            AuthError.userCancelled,
            AuthError.tenantMismatch,
            AuthError.differentAccount,
            RegistrationSource.customersUnavailable,
            GraphError.transport(status: -1),
            GraphError.consentRequired,
            CancellationError(),
        ]
        for error in others {
            XCTAssertNil(RegistrationChecksPassed.refusalLine(for: error), String(describing: error))
        }
    }

    /// The refusal the sign-in manager throws is the one the line is for: under an
    /// organization's configuration whose write app was not found set up, a token through
    /// it is not allowed, and that is the error a screen meets.
    func testTheRefusalThrownForAnUncheckedWriteAppHasTheLine() throws {
        let organization = try OrganizationRegistration(
            tenant: "11111111-2222-4333-8444-555555555555",
            readClientId: "22222222-3333-4444-8555-666666666666",
            writeClientId: "33333333-4444-4555-8666-777777777777",
            origin: .enteredInApp)
        let source = RegistrationSource(organization: organization)
        let checked = RegistrationChecksPassed(defaults: nil)
        checked.record(organization, writeAppSetUp: false)
        let write = try XCTUnwrap(AppRegistration.allCases.first { $0 != .read && source.resolve($0)?.clientId == organization.writeClientId })
        XCTAssertFalse(RegistrationChecksPassed.allowsTokens(checked, through: write, under: source))
        XCTAssertNotNil(RegistrationChecksPassed.refusalLine(for: RegistrationChecksPassed.writeAppNotChecked))
    }
}
