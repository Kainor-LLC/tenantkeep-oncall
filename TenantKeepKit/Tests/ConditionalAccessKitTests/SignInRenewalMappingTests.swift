import XCTest
import AuthKit
@testable import ConditionalAccessKit

// Fix 2 of the session-ended fixes: the shared client's claims challenge on a read reaches
// this module's screen as its own error, carrying the claims, not as consent required.

private struct MappingAuth: AuthManaging {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

final class ConditionalAccessErrorRenewalTests: XCTestCase {
    func testTheClientsClaimsChallengeIsThisModulesRenewalNotConsentRequired() throws {
        let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
        let renewal = SignInRenewal(challenge: try XCTUnwrap(ClaimsChallenge(json: claims)), scopes: ["Scope.Read.All"], auth: MappingAuth())
        let mapped = ConditionalAccessError(GraphError.signInRenewal(renewal))
        XCTAssertEqual(mapped, .signInRenewal(renewal))
        XCTAssertNotEqual(mapped, .consentRequired)
        XCTAssertEqual(SignInRenewal.carried(by: mapped)?.challenge.json, claims)
        XCTAssertEqual(ConditionalAccessError(GraphError.consentRequired), .consentRequired, "consent required is unchanged")
    }
}
