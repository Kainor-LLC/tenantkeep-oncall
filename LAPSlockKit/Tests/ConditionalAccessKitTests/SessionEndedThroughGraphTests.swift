import XCTest
import AuthKit
@testable import ConditionalAccessKit

// M4: Microsoft's end of the session, met by the policies' token request, reaches this
// module as its own `sessionEnded` with where it was heard, not as consent required. A real
// consent refusal stays consent required.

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

final class ConditionalAccessSessionEndedTests: XCTestCase {
    private func service(_ refusal: AuthError) -> ConditionalAccessService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return ConditionalAccessService(graph: GraphClient(auth: EndingAuth(refusal), session: URLSession(configuration: cfg), retryPolicy: .none))
    }

    private func policiesError(_ refusal: AuthError) async -> ConditionalAccessError? {
        do {
            _ = try await service(refusal).policies()
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? ConditionalAccessError
        }
    }

    private func changesError(_ refusal: AuthError) async -> ConditionalAccessError? {
        do {
            _ = try await service(refusal).changes(forPolicyId: "11111111-1111-4111-8111-111111111111")
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? ConditionalAccessError
        }
    }

    func testAnEndIsThisModulesEndWithWhereItWasHeard() async {
        NothingSent.count = 0
        let atHome = await policiesError(.sessionEnded(.home))
        XCTAssertEqual(atHome, .sessionEnded(.home))
        let inContoso = await policiesError(.sessionEnded(.customer("Contoso")))
        XCTAssertEqual(inContoso, .sessionEnded(.customer("Contoso")))
        let changes = await changesError(.sessionEnded(.customer("Contoso")))
        XCTAssertEqual(changes, .sessionEnded(.customer("Contoso")), "the audit trail too")
        XCTAssertEqual(NothingSent.count, 0)
    }

    func testARealConsentRefusalIsStillConsentRequired() async {
        let refused = await policiesError(.consentRequired)
        XCTAssertEqual(refused, .consentRequired)
        XCTAssertNil(refused?.sessionEndHeard)
    }
}
