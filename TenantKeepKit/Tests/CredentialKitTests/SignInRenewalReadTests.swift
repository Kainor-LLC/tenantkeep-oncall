import XCTest
import AuthKit
@testable import CredentialKit

// Fix 2 of the session-ended fixes: a claims challenge on a credential read is its own error,
// carrying the claims, so the device screen offers Sign in again. The first class runs the
// answer reading every read calls (`GraphHTTP.validateRead`) and the one a write keeps
// (`validate`). The second runs each of the six reads, through the providers' own requests,
// against a stand-in for Graph that the module's internal initializers hand them.

private struct ReadAuth: AuthManaging {
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

final class SignInRenewalReadTests: XCTestCase {

    private let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
    private let url = URL(string: "https://graph.microsoft.com/v1.0/directory/deviceLocalCredentials/d1")!

    private func answer(_ status: Int, challenged: Bool = true) -> HTTPURLResponse {
        let header = challenged
            ? "Bearer error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""
            : "Bearer error=\"invalid_token\""
        return HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: ["WWW-Authenticate": header])!
    }

    /// The reveal's read refused with a challenge: the renewal carries the claims and the
    /// reveal's scopes, so Sign in again asks for those through the same registration.
    func testAChallengeOnAReadIsTheRenewalWithTheClaimsAndTheReadsScopes() {
        let scopes = [LapsCredentialScopes.reveal]
        XCTAssertThrowsError(try GraphHTTP.validateRead(answer(401), scopes: scopes, auth: ReadAuth())) { error in
            guard case .signInRenewal(let renewal)? = error as? CredentialError else {
                return XCTFail("expected signInRenewal, got \(error)")
            }
            XCTAssertEqual(renewal.challenge.json, claims)
            XCTAssertEqual(renewal.scopes, scopes)
            XCTAssertEqual(SignInRenewal.carried(by: error), renewal)
        }
        XCTAssertThrowsError(try GraphHTTP.validateRead(answer(403), scopes: scopes, auth: ReadAuth())) { error in
            XCTAssertNotNil(SignInRenewal.carried(by: error))
        }
    }

    /// Fix 3: a read's 401 without a challenge is the account, as a 403 is, and no longer
    /// `consentRequired`, which the password section called an expired session.
    func testAReadWithoutAChallengeIsNotAuthorizedFor401And403() {
        let scopes = [LapsCredentialScopes.bitLockerKeysBasic]
        XCTAssertThrowsError(try GraphHTTP.validateRead(answer(401, challenged: false), scopes: scopes, auth: ReadAuth())) { error in
            XCTAssertEqual(error as? CredentialError, .notAuthorized)
            XCTAssertNil(SignInRenewal.carried(by: error))
        }
        XCTAssertThrowsError(try GraphHTTP.validateRead(answer(403, challenged: false), scopes: scopes, auth: ReadAuth())) { error in
            XCTAssertEqual(error as? CredentialError, .notAuthorized)
        }
        XCTAssertNoThrow(try GraphHTTP.validateRead(answer(200), scopes: scopes, auth: ReadAuth()))
    }

    /// The Temporary Access Pass is a write. Its answer is read as before, so a challenge on
    /// it is never a renewal, and nothing here sends it again.
    func testTheWritesReadingKeepsAChallengeAsConsentRequired() {
        XCTAssertThrowsError(try GraphHTTP.validate(answer(401))) { error in
            XCTAssertEqual(error as? CredentialError, .consentRequired)
            XCTAssertNil(SignInRenewal.carried(by: error))
        }
        // And a write's 401 without one, also as before: fix 3 changes reads only.
        XCTAssertThrowsError(try GraphHTTP.validate(answer(401, challenged: false))) { error in
            XCTAssertEqual(error as? CredentialError, .consentRequired)
        }
    }
}

/// Microsoft Graph, stood in for: every request is refused with a claims challenge, and each
/// one sent is counted.
private final class ChallengingGraph: URLProtocol {
    static let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
    nonisolated(unsafe) static var sent: [URLRequest] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.sent.append(request) }
        let header = "Bearer realm=\"\", error=\"insufficient_claims\", claims=\"" + Data(Self.claims.utf8).base64EncodedString() + "\""
        let response = HTTPURLResponse(url: request.url!, statusCode: 401, httpVersion: nil, headerFields: ["WWW-Authenticate": header])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func reset() { lock.withLock { sent = [] } }
    static var sentCount: Int { lock.withLock { sent.count } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ChallengingGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// Each credential read, refused with a claims challenge after a revoke, is the renewal for
/// that read's scopes, carrying Microsoft's claims, and is sent once. A read that went back to
/// `GraphHTTP.validate` would be `consentRequired` here, the "session expired" that could
/// never recover.
final class CredentialReadRenewalTests: XCTestCase {

    private let windows = DeviceCredentialTarget(platform: .windows, entraDeviceId: "e1", managedDeviceId: "m1")
    private let mac = DeviceCredentialTarget(platform: .macOS, entraDeviceId: nil, managedDeviceId: "m2")
    private let key = BitLockerKeyInfo(id: "k1", volumeType: .operatingSystemVolume, createdDateTime: nil, deviceId: "e1")

    override func setUp() { super.setUp(); ChallengingGraph.reset() }
    override func tearDown() { ChallengingGraph.reset(); super.tearDown() }

    private func expectRenewal<T>(for scopes: [String], file: StaticString = #filePath, line: UInt = #line,
                                  _ read: () async throws -> T) async {
        do {
            _ = try await read()
            XCTFail("the read was answered", file: file, line: line)
        } catch {
            guard case .signInRenewal(let renewal)? = error as? CredentialError else {
                return XCTFail("expected signInRenewal, got \(error)", file: file, line: line)
            }
            XCTAssertEqual(renewal.scopes, scopes, file: file, line: line)
            XCTAssertEqual(renewal.challenge.json, ChallengingGraph.claims, file: file, line: line)
            XCTAssertEqual(renewal.status, 401, file: file, line: line)
        }
        XCTAssertEqual(ChallengingGraph.sentCount, 1, "sent once, never again by itself", file: file, line: line)
    }

    func testWindowsRotationDetails() async {
        let provider = WindowsLapsProvider(auth: ReadAuth(), session: ChallengingGraph.session())
        await expectRenewal(for: provider.metadataScopes) { try await provider.metadata(for: windows) }
    }

    func testWindowsPasswordReveal() async {
        let provider = WindowsLapsProvider(auth: ReadAuth(), session: ChallengingGraph.session())
        await expectRenewal(for: provider.revealScopes) { try await provider.reveal(for: windows) }
    }

    func testMacRotationDetails() async {
        let provider = MacOSLapsProvider(auth: ReadAuth(), revealEnabled: { false }, session: ChallengingGraph.session())
        await expectRenewal(for: provider.metadataScopes) { try await provider.metadata(for: mac) }
    }

    func testMacPasswordReveal() async {
        let provider = MacOSLapsProvider(auth: ReadAuth(), revealEnabled: { true }, session: ChallengingGraph.session())
        await expectRenewal(for: provider.revealScopes) { try await provider.reveal(for: mac) }
    }

    func testBitLockerKeyList() async {
        let service = BitLockerService(auth: ReadAuth(), session: ChallengingGraph.session())
        await expectRenewal(for: service.listScopes) { try await service.keys(forEntraDeviceId: "e1") }
    }

    func testBitLockerKeyReveal() async {
        let service = BitLockerService(auth: ReadAuth(), session: ChallengingGraph.session())
        await expectRenewal(for: service.revealScopes) { try await service.reveal(keyId: "k1", info: key) }
    }
}

/// Microsoft Graph, stood in for: every request is refused with a plain 401, no claims
/// challenge, and each one sent is counted.
private final class Plain401Graph: URLProtocol {
    nonisolated(unsafe) static var sent = 0
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.sent += 1 }
        let response = HTTPURLResponse(url: request.url!, statusCode: 401, httpVersion: nil,
                                       headerFields: ["WWW-Authenticate": "Bearer error=\"invalid_token\""])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func reset() { lock.withLock { sent = 0 } }
    static var sentCount: Int { lock.withLock { sent } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [Plain401Graph.self]
        return URLSession(configuration: cfg)
    }
}

/// Fix 3 (CAE-PLAN.md, section 6, finding 6): each credential read that Graph refuses with a
/// 401 and no claims challenge is `notAuthorized`, so the device screen names the roles that
/// can read it. It was `consentRequired`, which the password section called an expired
/// session. Sent once.
final class CredentialReadPlain401Tests: XCTestCase {

    private let windows = DeviceCredentialTarget(platform: .windows, entraDeviceId: "e1", managedDeviceId: "m1")
    private let mac = DeviceCredentialTarget(platform: .macOS, entraDeviceId: nil, managedDeviceId: "m2")
    private let key = BitLockerKeyInfo(id: "k1", volumeType: .operatingSystemVolume, createdDateTime: nil, deviceId: "e1")

    override func setUp() { super.setUp(); Plain401Graph.reset() }
    override func tearDown() { Plain401Graph.reset(); super.tearDown() }

    private func expectNotAuthorized<T>(file: StaticString = #filePath, line: UInt = #line,
                                        _ read: () async throws -> T) async {
        do {
            _ = try await read()
            XCTFail("the read was answered", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? CredentialError, .notAuthorized, file: file, line: line)
        }
        XCTAssertEqual(Plain401Graph.sentCount, 1, file: file, line: line)
    }

    func testWindowsRotationDetails() async {
        let provider = WindowsLapsProvider(auth: ReadAuth(), session: Plain401Graph.session())
        await expectNotAuthorized { try await provider.metadata(for: windows) }
    }

    func testWindowsPasswordReveal() async {
        let provider = WindowsLapsProvider(auth: ReadAuth(), session: Plain401Graph.session())
        await expectNotAuthorized { try await provider.reveal(for: windows) }
    }

    func testMacPasswordReveal() async {
        let provider = MacOSLapsProvider(auth: ReadAuth(), revealEnabled: { true }, session: Plain401Graph.session())
        await expectNotAuthorized { try await provider.reveal(for: mac) }
    }

    func testBitLockerKeyList() async {
        let service = BitLockerService(auth: ReadAuth(), session: Plain401Graph.session())
        await expectNotAuthorized { try await service.keys(forEntraDeviceId: "e1") }
    }

    func testBitLockerKeyReveal() async {
        let service = BitLockerService(auth: ReadAuth(), session: Plain401Graph.session())
        await expectNotAuthorized { try await service.reveal(keyId: "k1", info: key) }
    }
}
