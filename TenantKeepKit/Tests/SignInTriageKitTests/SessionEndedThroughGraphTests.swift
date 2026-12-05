import XCTest
import AuthKit
@testable import SignInTriageKit

// M4: Microsoft's end of the session, met by a sign-in log, directory or search token
// request, reaches this module as its own `sessionEnded` with where it was heard, not as
// consent required. A real consent refusal stays consent required. The lookup by a second
// address hands the end on too, with where it was heard, and keeps not approved for a
// consent refusal (M4's third review, R3-1).

private final class EndingAuth: AuthManaging, @unchecked Sendable {
    let refusal: AuthError
    init(_ refusal: AuthError) { self.refusal = refusal }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw refusal }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class NothingSent: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

final class SignInTriageSessionEndedTests: XCTestCase {
    private func service(_ refusal: AuthError) -> SignInTriageService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return SignInTriageService(graph: GraphClient(auth: EndingAuth(refusal), session: URLSession(configuration: cfg), retryPolicy: .none))
    }

    private func failure(_ read: () async throws -> Void) async -> SignInTriageError? {
        do {
            try await read()
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? SignInTriageError
        }
    }

    func testAnEndIsThisModulesEndWithWhereItWasHeard() async {
        NothingSent.count = 0
        for heard in [SessionEndHeard.home, .customer("Contoso"), .customer(nil)] {
            let s = service(.sessionEnded(heard))
            let signIns = await failure { _ = try await s.signIns(SignInQuery(userPrincipalName: "someone@example.com")) }
            XCTAssertEqual(signIns, .sessionEnded(heard), "the sign-in log")
            let page = await failure { _ = try await s.directoryPage(after: nil) }
            XCTAssertEqual(page, .sessionEnded(heard), "the directory")
            let search = await failure { _ = try await s.searchUsers(prefix: "ad") }
            XCTAssertEqual(search, .sessionEnded(heard), "the search")
        }
        XCTAssertEqual(NothingSent.count, 0)
    }

    func testARealConsentRefusalIsStillConsentRequired() async {
        let s = service(.consentRequired)
        let signIns = await failure { _ = try await s.signIns(SignInQuery(userPrincipalName: "someone@example.com")) }
        XCTAssertEqual(signIns, .consentRequired)
        XCTAssertNil(signIns?.sessionEndHeard)
    }

    func testTheSecondAddressLookupCarriesAnEndWithWhereItWasHeard() async {
        for heard in [SessionEndHeard.home, .customer("Contoso"), .customer(nil)] {
            let ended = await service(.sessionEnded(heard)).searchUsers(bySecondAddress: "ad")
            XCTAssertEqual(ended, .sessionEnded(heard))
        }
        let refused = await service(.consentRequired).searchUsers(bySecondAddress: "ad")
        XCTAssertEqual(refused, .notApproved, "a real consent refusal keeps the quiet offer")
    }

    /// The two People lookups at once, and only the second-address lookup's token request
    /// hears the end: it hands the end on, and the name lookup, which finds nobody signed
    /// in, reads as consent required, carrying nothing (M4's third review, R3-1).
    func testTheSecondAddressLookupKeepsTheEndWhenOnlyItHeardIt() async throws {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [NothingSent.self]
            let auth = EndsFirstAt(SignInTriageScopes.secondAddresses, heard: heard)
            let s = SignInTriageService(graph: GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none))
            let second = await s.searchUsers(bySecondAddress: "ad")
            XCTAssertEqual(second, .sessionEnded(heard))
            let name = await failure { _ = try await s.searchUsers(prefix: "ad") }
            XCTAssertEqual(name, .consentRequired)
            XCTAssertNil(name?.sessionEndHeard)
        }
    }
}

/// The first token request for `scope` hears Microsoft's end; every other finds nobody
/// signed in, as the sign-in is left after it.
private final class EndsFirstAt: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let scope: String
    let heard: SessionEndHeard
    init(_ scope: String, heard: SessionEndHeard) { self.scope = scope; self.heard = heard }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let hears = lock.withLock {
            guard !told, scopes.contains(scope) else { return false }
            told = true
            return true
        }
        throw hears ? AuthError.sessionEnded(heard) : AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}
