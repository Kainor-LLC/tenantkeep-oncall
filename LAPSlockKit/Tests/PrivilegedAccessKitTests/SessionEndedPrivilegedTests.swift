import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// Fix 3 of the session-ended fixes: messages say what happened (CAE-PLAN.md, section 6,
// findings 8 and 9). Privileged Access read a refused refresh as a missing permission, a
// sign-in that did not finish as "Couldn't reach Microsoft", and every claims challenge that
// survived its one retry as a Conditional Access refusal. These run the service's own
// requests against a stand-in for Graph (`StubProtocol`, in PrivilegedAccessServiceTests).

/// Answers every token request, except as told: `refusedRefresh` for the silent requests
/// whose first scope is listed, as the sign-in manager reports a refused refresh, and
/// `signInRefusal` for a request carrying claims, the one retry's sign-in.
private final class EndedAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")
    var refusedRefresh: [String: AuthError] = [:]
    var signInRefusal: AuthError?
    private let lock = NSLock()
    private var recorded: [(scopes: [String], claims: String?, interactive: Bool)] = []
    var calls: [(scopes: [String], claims: String?, interactive: Bool)] { lock.withLock { recorded } }

    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append((scopes, claims, allowInteractive)) }
        if claims != nil, let signInRefusal { throw signInRefusal }
        if !allowInteractive, let first = scopes.first, let error = refusedRefresh[first] { throw error }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

final class SessionEndedPrivilegedTests: XCTestCase {

    private var auth: EndedAuth!
    private var service: PrivilegedAccessService!

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    private let policyClaims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#
    private let revokeClaims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#

    private func challenge(_ claims: String) -> StubProtocol.Reply {
        .init(status: 401, body: "{}", headers: ["WWW-Authenticate": "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""])
    }

    private var posts: Int { StubProtocol.lock.withLock { StubProtocol.requests.filter { $0.method == "POST" }.count } }

    override func setUp() {
        super.setUp()
        StubProtocol.reset()
        auth = EndedAuth()
        service = PrivilegedAccessService(auth: auth, session: StubProtocol.session())
    }

    override func tearDown() { StubProtocol.reset(); super.tearDown() }

    // MARK: - a refused refresh on a read

    /// What can be activated, read after Microsoft refused the refresh: the session ended,
    /// with the read's scopes for Sign in again. It was `consentRequired`, "Permission not
    /// granted yet".
    func testAReadThatMetARefusedRefreshIsTheSessionEnded() async {
        auth.refusedRefresh = [PrivilegedAccessGraph.roleReadScope: .sessionEnded(.home),
                               PrivilegedAccessGraph.groupReadScope: .sessionEnded(.home)]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .sessionEnded(scopes: [PrivilegedAccessGraph.roleReadScope], heard: .home))
        }
        XCTAssertTrue(auth.calls.allSatisfy { !$0.interactive }, "the read never prompts")
        XCTAssertTrue(StubProtocol.requests.isEmpty, "nothing reached Graph")
    }

    /// The two surfaces read at once, and only the first to send the refused refresh token
    /// hears Microsoft refuse it. Whichever surface heard it, the session ended is said.
    func testTheEndedSessionIsSaidWhicheverSurfaceHeardIt() async {
        auth.refusedRefresh = [PrivilegedAccessGraph.roleReadScope: .interactionRequired,
                               PrivilegedAccessGraph.groupReadScope: .sessionEnded(.home)]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .sessionEnded(scopes: [PrivilegedAccessGraph.groupReadScope], heard: .home))
        }
    }

    /// L5: where the read's token request heard the end is carried to the screen, a status
    /// read's included, for its words.
    func testWhereTheEndWasHeardIsCarried() async {
        let heard = SessionEndHeard.customer("contoso.com")
        auth.refusedRefresh = [PrivilegedAccessGraph.roleReadScope: .sessionEnded(heard),
                               PrivilegedAccessGraph.groupReadScope: .interactionRequired]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .sessionEnded(scopes: [PrivilegedAccessGraph.roleReadScope], heard: heard))
        }
        auth.refusedRefresh = [role.activateScope: .sessionEnded(heard)]
        do {
            _ = try await service.status(ofRequest: "r1", for: role)
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .sessionEnded(scopes: [role.activateScope], heard: heard))
        }
    }

    /// A missing permission is still a missing permission.
    func testAnUnconsentedReadIsStillConsentRequired() async {
        auth.refusedRefresh = [PrivilegedAccessGraph.roleReadScope: .interactionRequired,
                               PrivilegedAccessGraph.groupReadScope: .interactionRequired]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .consentRequired)
        }
    }

    /// Check again, after Microsoft refused the refresh: the session ended, with the status
    /// read's scope. It reached the screen as "Couldn't reach Microsoft to check".
    func testARequestsStatusReadThatMetARefusedRefreshIsTheSessionEnded() async {
        auth.refusedRefresh = [role.activateScope: .sessionEnded(.home)]
        do {
            _ = try await service.status(ofRequest: "r1", for: role)
            XCTFail("expected the read to be refused")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .sessionEnded(scopes: [role.activateScope], heard: .home))
        }
        XCTAssertTrue(StubProtocol.requests.isEmpty)
    }

    // MARK: - a claims challenge on Activate, the write

    /// The one retry's sign-in did not finish: the activation was sent once, not again, and
    /// the error says why. It escaped as the sign-in library's own error, which the screen
    /// called "Couldn't reach Microsoft".
    func testTheRetrysSignInNotFinishingSendsNothingMoreAndSaysWhy() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [challenge(policyClaims)]]
        auth.signInRefusal = .userCancelled
        do {
            _ = try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: .unknown)
            XCTFail("expected the activation to stop")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .signInDidNotFinish(.userCancelled))
        }
        XCTAssertEqual(posts, 1, "the write was sent once")
        XCTAssertEqual(auth.calls.filter { $0.claims != nil }.count, 1)
    }

    /// The retry's sign-in finished and the policy still refused: the challenge that comes
    /// back asks for the authentication context, which the screen calls a Conditional Access
    /// refusal. Two sends, never three.
    func testASignInThatFinishedAndStillDidNotSatisfyThePolicyAsksForTheContext() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [challenge(policyClaims), challenge(policyClaims)]]
        do {
            _ = try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: .unknown)
            XCTFail("expected the second challenge to surface")
        } catch {
            guard case .claimsChallenge(let left)? = error as? PrivilegedAccessError else {
                return XCTFail("expected claimsChallenge, got \(error)")
            }
            XCTAssertTrue(left.asksForAuthenticationContext)
        }
        XCTAssertEqual(posts, 2)
        XCTAssertEqual(auth.calls.filter { $0.claims != nil }.count, 1)
    }

    /// The retry's sign-in finished and Microsoft asked again for a newer sign-in, not for a
    /// policy: what step 0's finding 9 most likely met. Two sends, never three.
    func testASignInThatFinishedAndWasStillTooOldDoesNotAskForTheContext() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [challenge(revokeClaims), challenge(revokeClaims)]]
        do {
            _ = try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: .unknown)
            XCTFail("expected the second challenge to surface")
        } catch {
            guard case .claimsChallenge(let left)? = error as? PrivilegedAccessError else {
                return XCTFail("expected claimsChallenge, got \(error)")
            }
            XCTAssertFalse(left.asksForAuthenticationContext)
        }
        XCTAssertEqual(posts, 2)
    }
}

/// What a challenge asks for, which only chooses the words.
final class ClaimsChallengeContextTests: XCTestCase {
    func testAnAuthenticationContextOrLevelIsWhatAPolicyAsksFor() throws {
        XCTAssertTrue(try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#)).asksForAuthenticationContext)
        XCTAssertTrue(try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acr":{"essential":true,"value":"c1"}}}"#)).asksForAuthenticationContext)
    }

    func testANewerSignInIsNot() throws {
        XCTAssertFalse(try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#)).asksForAuthenticationContext)
        XCTAssertFalse(try XCTUnwrap(ClaimsChallenge(json: #"{"id_token":{"acrs":{"essential":true,"value":"c1"}}}"#)).asksForAuthenticationContext,
                       "only what the access token must carry")
        XCTAssertFalse(try XCTUnwrap(ClaimsChallenge(json: "{}")).asksForAuthenticationContext)
    }
}
