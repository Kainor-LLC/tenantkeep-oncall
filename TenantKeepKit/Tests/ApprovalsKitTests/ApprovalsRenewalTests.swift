import XCTest
import AuthKit
@testable import ApprovalsKit

// Fix 2 of the session-ended fixes: the requests waiting for me, refused with a claims
// challenge, are the renewal, not "Microsoft Entra isn't answering", which they were before.

private struct ApprovalsAuth: AuthManaging {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class ApprovalsChallengeStub: URLProtocol {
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

final class ApprovalsRenewalTests: XCTestCase {
    func testTheWaitingListRefusedWithAChallengeIsTheRenewal() async {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ApprovalsChallengeStub.self]
        let service = ApprovalsService(readingWith: GraphClient(auth: ApprovalsAuth(), session: URLSession(configuration: cfg), retryPolicy: .none))
        do {
            _ = try await service.pending()
            XCTFail("expected the list to be refused")
        } catch {
            guard case .signInRenewal(let renewal)? = error as? ApprovalsError else {
                return XCTFail("expected signInRenewal, got \(error)")
            }
            XCTAssertEqual(renewal.challenge.json, ApprovalsChallengeStub.claims)
            XCTAssertEqual((error as? ApprovalsError)?.message, SignInRenewal.needsRenewingLine)
        }
    }
}

// Fix 3 of the session-ended fixes: a 401 without a claims challenge is the account, as a
// 403 is, not "Microsoft Entra isn't answering" (`default`, which is where it falls without
// the `.unauthorized` case; fix 3's first review, R1-5).

private final class ApprovalsPlain401Stub: URLProtocol {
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

final class ApprovalsPlain401Tests: XCTestCase {
    private func service() -> ApprovalsService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ApprovalsPlain401Stub.self]
        return ApprovalsService(readingWith: GraphClient(auth: ApprovalsAuth(), session: URLSession(configuration: cfg), retryPolicy: .none))
    }

    func testTheWaitingListRefusedWithAPlain401IsNotAuthorized() async {
        do {
            _ = try await service().pending()
            XCTFail("expected the list to be refused")
        } catch {
            XCTAssertEqual(error as? ApprovalsError, .notAuthorized)
        }
    }

    func testTheBackgroundChecksIdsRefusedWithAPlain401AreNotAuthorized() async {
        do {
            _ = try await service().pendingIds()
            XCTFail("expected the ids to be refused")
        } catch {
            XCTAssertEqual(error as? ApprovalsError, .notAuthorized)
        }
    }
}
