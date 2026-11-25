import XCTest
import AuthKit
@testable import SecurityKit

// Fix 2 of the session-ended fixes: a hunting query refused with a claims challenge is the
// renewal, not "Microsoft Defender isn't answering", which it was before (`default`).

private struct HuntAuth: AuthManaging {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class HuntStub: URLProtocol {
    static let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let header = "Bearer error=\"insufficient_claims\", claims=\"" + Data(Self.claims.utf8).base64EncodedString() + "\""
        let response = HTTPURLResponse(url: request.url!, statusCode: 401, httpVersion: nil, headerFields: ["WWW-Authenticate": header])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class HuntRenewalTests: XCTestCase {
    func testAHuntRefusedWithAChallengeIsTheRenewal() async throws {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [HuntStub.self]
        let service = EmailHuntingService(graph: GraphClient(auth: HuntAuth(), session: URLSession(configuration: cfg), retryPolicy: .none))
        do {
            _ = try await service.run(.deliveredThreats, value: nil, window: .day, allowInteractive: false)
            XCTFail("expected the query to be refused")
        } catch {
            guard case .signInRenewal(let renewal)? = error as? HuntError else {
                return XCTFail("expected signInRenewal, got \(error)")
            }
            XCTAssertEqual(renewal.challenge.json, HuntStub.claims)
            XCTAssertEqual(renewal.scopes, [HuntingScopes.hunting])
            XCTAssertEqual((error as? HuntError)?.message, SignInRenewal.needsRenewingLine)
        }
    }
}

// Fix 3 of the session-ended fixes: a 401 without a claims challenge is the account, as a
// 403 is (fix 3's first review, R1-5).

private final class HuntPlain401Stub: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 401, httpVersion: nil,
                                       headerFields: ["WWW-Authenticate": "Bearer error=\"invalid_token\""])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class HuntPlain401Tests: XCTestCase {
    func testAHuntRefusedWithAPlain401IsNotAuthorized() async {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [HuntPlain401Stub.self]
        let service = EmailHuntingService(graph: GraphClient(auth: HuntAuth(), session: URLSession(configuration: cfg), retryPolicy: .none))
        do {
            _ = try await service.run(.deliveredThreats, value: nil, window: .day, allowInteractive: false)
            XCTFail("expected the query to be refused")
        } catch {
            XCTAssertEqual(error as? HuntError, .notAuthorized)
        }
    }
}
