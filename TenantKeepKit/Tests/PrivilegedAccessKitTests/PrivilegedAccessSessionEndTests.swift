import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// Loop task 35: PIM sends through the session's connection, as the app builds it. Once the
// session has ended (a sign-out or a switch), nothing is asked of the sign-in, so no prompt
// opens for a session that has gone, and nothing is created on the invalidated URLSession,
// which would stop the app. Runs against a real URLSession, really invalidated, answered by
// `StubProtocol` (in PrivilegedAccessServiceTests).

/// Gives a token for anything, and counts what was asked for.
private final class CountingAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")
    private let lock = NSLock()
    private var asked = 0
    var tokens: Int { lock.withLock { asked } }
    var currentAccount: AdminAccount? { get async { account } }
    var operatingTenantId: String? { get async { account.tenantId } }
    func objectId(inTenant tenantId: String) async -> String? { account.objectId }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        lock.withLock { asked += 1 }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

final class PrivilegedAccessSessionEndTests: XCTestCase {

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    private var sent: Int { StubProtocol.lock.withLock { StubProtocol.requests.count } }

    override func setUp() { super.setUp(); StubProtocol.reset() }
    override func tearDown() { StubProtocol.reset(); super.tearDown() }

    func testAfterTheSessionEndsNothingIsAskedOrSent() async {
        let auth = CountingAuth()
        let connection = SessionConnection(StubProtocol.session())
        let service = PrivilegedAccessService(auth: auth, connection: connection)
        connection.end()

        do {
            _ = try await service.eligibleAccess()
            XCTFail("an ended session reads nothing")
        } catch {
            // A cancellation, not a network failure: the screen that asked belongs to the
            // session that ended, and says nothing (loop task 37, from loop 35's R1-1).
            XCTAssertEqual(error as? PrivilegedAccessError, .cancelled)
        }
        let policy = await service.policy(for: role)
        XCTAssertEqual(policy, .unknown)
        do {
            _ = try await service.activate(role, justification: "Ticket 42", policy: .unknown)
            XCTFail("an ended session activates nothing")
        } catch {
            // Not sent, and said so: not the cut-off line, which says it may have arrived (C3).
            XCTAssertEqual(error as? PrivilegedAccessError, .notSent, "\(error)")
        }
        do {
            _ = try await service.status(ofRequest: "r1", for: role)
            XCTFail("an ended session reads no status")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .cancelled, "\(error)")
        }
        XCTAssertEqual(auth.tokens, 0, "no token asked for, so no prompt")
        XCTAssertEqual(sent, 0, "nothing created on the invalidated session")
    }
}
