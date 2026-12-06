import XCTest
import AuthKit
@testable import InventoryKit

// Fix 2 of the session-ended fixes: the device list's read, refused with a claims challenge
// after a revoke (CAE-PLAN.md, section 6, finding 2), is its own error and not "your session
// expired". These run the inventory's own requests.

/// Records every token request.
private final class InventoryAuth: AuthManaging, @unchecked Sendable {
    struct Ask: Equatable {
        let scopes: [String]
        let claims: String?
        let interactive: Bool
    }
    private let lock = NSLock()
    private var recorded: [Ask] = []
    var asks: [Ask] { lock.withLock { recorded } }

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(Ask(scopes: scopes, claims: claims, interactive: allowInteractive)) }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private final class ChallengeStub: URLProtocol {
    struct Reply {
        var status: Int
        var body: String = #"{"value":[]}"#
        var headers: [String: String] = [:]
    }
    nonisolated(unsafe) static var replies: [Reply] = []
    nonisolated(unsafe) static var sent = 0
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reply: Reply = Self.lock.withLock {
            Self.sent += 1
            return Self.replies.isEmpty ? Reply(status: 200) : Self.replies.removeFirst()
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: nil, headerFields: reply.headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func reset() { lock.withLock { replies = []; sent = 0 } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ChallengeStub.self]
        return URLSession(configuration: cfg)
    }
}

final class SignInRenewalInventoryTests: XCTestCase {

    private let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
    private var challenged: ChallengeStub.Reply {
        .init(status: 401, body: "{}", headers: ["WWW-Authenticate": "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""])
    }
    private let device = #"{"value":[{"id":"m1","deviceName":"LAPTOP-01","operatingSystem":"Windows","azureADDeviceId":"e1"}]}"#

    override func setUp() { super.setUp(); ChallengeStub.reset() }
    override func tearDown() { ChallengeStub.reset(); super.tearDown() }

    func testTheDeviceListsChallengeIsTheRenewalNotConsentRequired() async throws {
        let auth = InventoryAuth()
        let inventory = DeviceInventoryService(auth: auth, session: ChallengeStub.session())
        ChallengeStub.replies = [challenged, .init(status: 200, body: device)]
        var renewal: SignInRenewal?
        do {
            _ = try await inventory.loadFirstPage()
            XCTFail("expected the list to be refused")
        } catch {
            XCTAssertNotEqual(error as? InventoryError, .consentRequired)
            renewal = SignInRenewal.carried(by: error)
        }
        let found = try XCTUnwrap(renewal)
        XCTAssertEqual(found.challenge.json, claims)
        XCTAssertEqual(found.scopes, DeviceInventoryService.requiredScopes)

        // Sign in again, then the list once more.
        try await found.signInAgain()
        XCTAssertEqual(auth.asks.last, .init(scopes: DeviceInventoryService.requiredScopes, claims: claims, interactive: true))
        let page = try await inventory.loadFirstPage()
        XCTAssertEqual(page.devices.map(\.deviceName), ["LAPTOP-01"])
        XCTAssertEqual(ChallengeStub.sent, 2)
    }

    /// The background fill asks again for a passing failure. A challenge is not one: it stops
    /// at once, with what is loaded kept.
    func testTheFillDoesNotAskAgainForAChallenge() async throws {
        let inventory = DeviceInventoryService(auth: InventoryAuth(), pageSize: 1, fillPageSize: 1, session: ChallengeStub.session())
        let first = #"{"value":[{"id":"m1","deviceName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=x"}"#
        ChallengeStub.replies = [.init(status: 200, body: first), challenged, challenged]
        _ = try await inventory.loadFirstPage()
        let outcome = await InventoryFill.run(inventory, sleep: { _ in XCTFail("a challenge is not waited out") }) { _, _ in }
        guard case .failed(let error, _) = outcome else { return XCTFail("expected the fill to stop, got \(outcome)") }
        XCTAssertNotNil(SignInRenewal.carried(by: error))
        XCTAssertEqual(ChallengeStub.sent, 2, "the challenged page was asked for once")
    }

    func testTheNameLookupsChallengeIsTheRenewalForItsOwnScope() async {
        let resolver = UserNameResolver(auth: InventoryAuth(), session: ChallengeStub.session())
        ChallengeStub.replies = [challenged]
        do {
            _ = try await resolver.displayNames(forUserPrincipalNames: ["a@example.com"])
            XCTFail("expected the lookup to be refused")
        } catch {
            XCTAssertEqual(SignInRenewal.carried(by: error)?.scopes, [UserNameResolver.scope])
        }
    }
}

/// Fix 3 (CAE-PLAN.md, section 6, finding 6): with a clean session, Intune refused the device
/// list for an account with no Intune role, and the list said the session had expired. A 401
/// without a claims challenge is the account, as a 403 is: `notAuthorized`, whose words name
/// an Intune role. It was `consentRequired`. These run the inventory's own requests.
final class Plain401InventoryTests: XCTestCase {

    private let plain401 = ChallengeStub.Reply(status: 401, body: "{}", headers: ["WWW-Authenticate": "Bearer error=\"invalid_token\""])

    override func setUp() { super.setUp(); ChallengeStub.reset() }
    override func tearDown() { ChallengeStub.reset(); super.tearDown() }

    func testTheFirstPagesPlain401IsNotAuthorized() async {
        let inventory = DeviceInventoryService(auth: InventoryAuth(), session: ChallengeStub.session())
        ChallengeStub.replies = [plain401]
        do {
            _ = try await inventory.loadFirstPage()
            XCTFail("expected the list to be refused")
        } catch {
            XCTAssertEqual(error as? InventoryError, .notAuthorized)
            XCTAssertNil(SignInRenewal.carried(by: error))
        }
        XCTAssertEqual(ChallengeStub.sent, 1)
    }

    func testANextPagesPlain401IsNotAuthorizedAndTheFillStopsWithoutAskingAgain() async throws {
        let inventory = DeviceInventoryService(auth: InventoryAuth(), pageSize: 1, fillPageSize: 1, session: ChallengeStub.session())
        let first = #"{"value":[{"id":"m1","deviceName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=x"}"#
        ChallengeStub.replies = [.init(status: 200, body: first), plain401]
        _ = try await inventory.loadFirstPage()
        let outcome = await InventoryFill.run(inventory, sleep: { _ in XCTFail("a refusal is not waited out") }) { _, _ in }
        XCTAssertEqual(outcome, .failed(.notAuthorized))
        XCTAssertEqual(ChallengeStub.sent, 2)
    }

    func testA403IsNotAuthorizedAsBefore() async {
        let inventory = DeviceInventoryService(auth: InventoryAuth(), session: ChallengeStub.session())
        ChallengeStub.replies = [.init(status: 403, body: "{}")]
        do {
            _ = try await inventory.loadFirstPage()
            XCTFail("expected the list to be refused")
        } catch {
            XCTAssertEqual(error as? InventoryError, .notAuthorized)
        }
    }
}
