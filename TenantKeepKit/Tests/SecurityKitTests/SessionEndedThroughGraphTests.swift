import XCTest
import AuthKit
@testable import SecurityKit

// M4: Microsoft's end of the session, met by the incidents' or a hunting query's token
// request, reaches this module as its own `sessionEnded` with where it was heard, not as
// consent required. A real consent refusal stays consent required.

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

final class SecuritySessionEndedTests: XCTestCase {
    private func graph(_ refusal: AuthError) -> GraphClient {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return GraphClient(auth: EndingAuth(refusal), session: URLSession(configuration: cfg), retryPolicy: .none)
    }

    private func incidentsError(_ refusal: AuthError) async -> SecurityError? {
        do {
            _ = try await SecurityService(graph: graph(refusal)).incidents(matching: SecurityFilter(openOnly: true, severity: .all))
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? SecurityError
        }
    }

    private func huntError(_ refusal: AuthError) async -> HuntError? {
        do {
            _ = try await EmailHuntingService(graph: graph(refusal)).run(.deliveredThreats, value: nil, window: .day, allowInteractive: false)
            XCTFail("expected the query to fail")
            return nil
        } catch {
            return error as? HuntError
        }
    }

    func testAnEndIsThisModulesEndWithWhereItWasHeard() async {
        NothingSent.count = 0
        let atHome = await incidentsError(.sessionEnded(.home))
        XCTAssertEqual(atHome, .sessionEnded(.home))
        let inContoso = await incidentsError(.sessionEnded(.customer("Contoso")))
        XCTAssertEqual(inContoso, .sessionEnded(.customer("Contoso")))
        XCTAssertEqual(NothingSent.count, 0)
    }

    func testAHuntSaysTheSignInEndedNotThatDefenderIsNotAnswering() async {
        let atHome = await huntError(.sessionEnded(.home))
        XCTAssertEqual(atHome, .sessionEnded(.home))
        XCTAssertEqual(atHome?.message, SessionStanding.endedSentence(heard: .home))
        let inContoso = await huntError(.sessionEnded(.customer("Contoso")))
        XCTAssertEqual(inContoso?.message, SessionStanding.endedSentence(heard: .customer("Contoso")))
        XCTAssertEqual(inContoso?.sessionEndHeard, .customer("Contoso"))
    }

    func testARealConsentRefusalIsStillConsentRequired() async {
        let incidents = await incidentsError(.consentRequired)
        XCTAssertEqual(incidents, .consentRequired)
        let hunt = await huntError(.consentRequired)
        XCTAssertEqual(hunt, .consentRequired)
        XCTAssertEqual(hunt?.message, "This organization hasn't granted TenantKeep permission to run hunting queries yet.")
    }
}
