import XCTest
import AuthKit
@testable import ApprovalsKit

// M4: Microsoft's end of the session, met by the approvals lists' token requests, reaches
// this module as its own `sessionEnded` with where it was heard, and its line is the ended
// sentence, not the line about PIM permissions. A real consent refusal keeps that line.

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

final class ApprovalsSessionEndedTests: XCTestCase {
    private func service(_ refusal: AuthError) -> ApprovalsService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return ApprovalsService(readingWith: GraphClient(auth: EndingAuth(refusal), session: URLSession(configuration: cfg), retryPolicy: .none))
    }

    private func pendingError(_ refusal: AuthError) async -> ApprovalsError? {
        do {
            _ = try await service(refusal).pending()
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? ApprovalsError
        }
    }

    private func idsError(_ refusal: AuthError) async -> ApprovalsError? {
        do {
            _ = try await service(refusal).pendingIds()
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? ApprovalsError
        }
    }

    func testAnEndIsThisModulesEndWithWhereItWasHeard() async {
        NothingSent.count = 0
        let atHome = await pendingError(.sessionEnded(.home))
        XCTAssertEqual(atHome, .sessionEnded(.home))
        XCTAssertEqual(atHome?.message, SessionStanding.endedSentence(heard: .home))
        let inContoso = await pendingError(.sessionEnded(.customer("Contoso")))
        XCTAssertEqual(inContoso?.message, SessionStanding.endedSentence(heard: .customer("Contoso")))
        XCTAssertEqual(inContoso?.sessionEndHeard, .customer("Contoso"))
        let ids = await idsError(.sessionEnded(.customer("Contoso")))
        XCTAssertEqual(ids, .sessionEnded(.customer("Contoso")), "the background check's read too")
        XCTAssertEqual(NothingSent.count, 0)
    }

    func testARealConsentRefusalKeepsItsOwnLine() async {
        let refused = await pendingError(.consentRequired)
        XCTAssertEqual(refused, .consentRequired)
        XCTAssertEqual(refused?.message, "This organization hasn't granted TenantKeep the PIM permissions yet. Turn on role activation in Settings, under Actions and Permissions.")
    }
}

/// The first token request for `scope` hears Microsoft's end; every other finds nobody
/// signed in, as the sign-in is left once the end is heard.
private final class EndsOnceAt: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let heard: SessionEndHeard
    let scope: String
    init(_ heard: SessionEndHeard, at scope: String) { self.heard = heard; self.scope = scope }
    var toldTheEnd: Bool { lock.withLock { told } }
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

/// M4, second review R2-2: both lists fail, and the one that heard the end is the one
/// thrown, whichever it is. Before, the role list's "nobody signed in" won as consent.
final class ApprovalsOneListHeardTheEndTests: XCTestCase {
    private func service(_ auth: AuthManaging) -> ApprovalsService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return ApprovalsService(readingWith: GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none))
    }

    func testTheEndHeardByEitherListIsWhatThePendingReadThrows() async {
        for scope in [ApprovalScopes.groups, ApprovalScopes.roles] {
            for heard in [SessionEndHeard.home, .customer("Contoso")] {
                let auth = EndsOnceAt(heard, at: scope)
                do {
                    _ = try await service(auth).pending()
                    XCTFail("expected the read to fail")
                } catch {
                    XCTAssertTrue(auth.toldTheEnd)
                    XCTAssertEqual(error as? ApprovalsError, .sessionEnded(heard), scope)
                    XCTAssertEqual((error as? ApprovalsError)?.message, SessionStanding.endedSentence(heard: heard))
                }
            }
        }
    }

    func testTheBackgroundChecksIdsReadDoesTheSame() async {
        for scope in [ApprovalScopes.groups, ApprovalScopes.roles] {
            let auth = EndsOnceAt(.customer("Contoso"), at: scope)
            do {
                _ = try await service(auth).pendingIds()
                XCTFail("expected the read to fail")
            } catch {
                XCTAssertTrue(auth.toldTheEnd)
                XCTAssertEqual(error as? ApprovalsError, .sessionEnded(.customer("Contoso")), scope)
            }
        }
    }

    func testOtherwiseTheRoleListsErrorIsThrownAsBefore() {
        XCTAssertEqual(ApprovalsService.failure(.consentRequired, .notAuthorized), .consentRequired)
        XCTAssertEqual(ApprovalsService.failure(.sessionEnded(.home), .sessionEnded(.customer(nil))), .sessionEnded(.home))
        XCTAssertEqual(ApprovalsService.failure(.consentRequired, .sessionEnded(.home)), .sessionEnded(.home))
    }
}
