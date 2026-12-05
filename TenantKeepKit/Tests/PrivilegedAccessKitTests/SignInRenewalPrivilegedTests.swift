import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// Fix 2 of the session-ended fixes: reading what can be activated, refused with a claims
// challenge after the account was disabled, said "Identity verification didn't satisfy your
// organization" (CAE-PLAN.md, section 6, findings 8 and 9). A read's challenge is the
// renewal now; the activation, a write, answers its own challenge once, as before.

final class SignInRenewalPrivilegedTests: XCTestCase {

    private var auth: RecordingAuth!
    private var service: PrivilegedAccessService!
    private let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
    private var challenged: StubProtocol.Reply {
        .init(status: 401, body: "{}", headers: ["WWW-Authenticate": "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""])
    }
    private var role: EligibleAccess {
        EligibleAccess(id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
                       displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)
    }

    override func setUp() {
        super.setUp()
        StubProtocol.reset()
        auth = RecordingAuth()
        service = PrivilegedAccessService(auth: auth, session: StubProtocol.session())
    }

    override func tearDown() { StubProtocol.reset(); super.tearDown() }

    func testReadingWhatCanBeActivatedMeetsTheRenewalNotTheActivationsChallenge() async throws {
        StubProtocol.replies = [
            "roleEligibilitySchedules": [challenged],
            "privilegedAccess/group/eligibilitySchedules": [challenged],
        ]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("expected the read to be refused")
        } catch {
            guard case .signInRenewal(let renewal)? = error as? PrivilegedAccessError else {
                return XCTFail("expected signInRenewal, got \(error)")
            }
            XCTAssertEqual(renewal.challenge.json, claims)
            XCTAssertEqual(renewal.scopes, [PrivilegedAccessGraph.roleReadScope])

            // Sign in again goes to the auth the read used, with the read's scope.
            try await renewal.signInAgain()
            XCTAssertEqual(auth.calls.last?.scopes, [PrivilegedAccessGraph.roleReadScope])
            XCTAssertEqual(auth.calls.last?.claims, claims)
            XCTAssertEqual(auth.calls.last?.interactive, true)
        }
        XCTAssertEqual(auth.calls.filter { $0.claims != nil }.count, 1, "the read itself asked nothing with the claims")
    }

    func testARequestsStatusReadMeetsTheRenewalForTheScopeItReadWith() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [challenged]]
        do {
            _ = try await service.status(ofRequest: "r1", for: role)
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(SignInRenewal.carried(by: error)?.scopes, [role.activateScope])
        }
        XCTAssertTrue(auth.calls.allSatisfy { $0.claims == nil && !$0.interactive }, "a status read never prompts")
    }

    /// The activation is a write: its challenge is still `claimsChallenge`, answered once by
    /// the service with the claims, and a second one is handed back and not sent again.
    func testTheActivationsChallengeIsUnchangedAndSentAgainOnlyOnce() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [challenged, challenged]]
        do {
            _ = try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: .unknown)
            XCTFail("expected the second challenge")
        } catch {
            guard case .claimsChallenge? = error as? PrivilegedAccessError else {
                return XCTFail("expected claimsChallenge, got \(error)")
            }
            XCTAssertNil(SignInRenewal.carried(by: error))
        }
        XCTAssertEqual(StubProtocol.requests.filter { $0.method == "POST" }.count, 2)
    }
}
