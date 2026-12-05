import XCTest
import AuthKit
@testable import InventoryKit

// Fix 6 of the session-ended fixes: the Mac menu bar app's device list says what happened
// (fix 3's last review, R2-3). Until then every failure said "Couldn't read the device list.",
// a 401 from an account with no Intune role and a refused refresh included. These run the
// inventory's own read over stubbed HTTP and give its error to the line.

private final class LineAuth: AuthManaging, @unchecked Sendable {
    var refusal: AuthError?
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        if let refusal { throw refusal }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private final class LineStub: URLProtocol {
    nonisolated(unsafe) static var status = 200
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: Self.status, httpVersion: nil,
                                       headerFields: ["WWW-Authenticate": "Bearer error=\"invalid_token\""])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [LineStub.self]
        return URLSession(configuration: cfg)
    }
}

final class MenuBarDeviceLineTests: XCTestCase {

    private func lineAfterReading(status: Int, refusal: AuthError? = nil) async -> String {
        LineStub.status = status
        let auth = LineAuth()
        auth.refusal = refusal
        let inventory = DeviceInventoryService(auth: auth, session: LineStub.session())
        do {
            _ = try await inventory.loadFirstPage()
            XCTFail("expected the read to fail")
            return ""
        } catch {
            return MenuBarDeviceLine.describe(error)
        }
    }

    func testA401WithoutAChallengeNamesAnIntuneRole() async {
        let line = await lineAfterReading(status: 401)
        XCTAssertTrue(line.contains("Read Only Operator"), line)
        XCTAssertNotEqual(line, "Couldn't read the device list.")
    }

    func testA403NamesAnIntuneRoleToo() async {
        let line = await lineAfterReading(status: 403)
        XCTAssertTrue(line.contains("Intune role"), line)
    }

    func testARefusedRefreshIsTheEndedSentence() async {
        let line = await lineAfterReading(status: 200, refusal: .sessionEnded(.home))
        XCTAssertEqual(line, SessionStanding.endedSentence)
    }

    /// L5: heard in a customer, the customer's sentence, named.
    func testARefusedRefreshInACustomerSaysSo() async {
        let line = await lineAfterReading(status: 200, refusal: .sessionEnded(.customer("contoso.com")))
        XCTAssertEqual(line, SessionStanding.endedSentence(heard: .customer("contoso.com")))
        XCTAssertTrue(line.contains("working in contoso.com"), line)
    }

    func testNobodySignedInSaysSo() async {
        let line = await lineAfterReading(status: 200, refusal: .noAccount)
        XCTAssertEqual(line, "You're signed out, so the device list can't load.")
    }

    /// Q23 item (31): a token the sign-in could not give without asking says what that
    /// means, as the phone's list does, not "Couldn't read the device list."
    func testASignInThatNeedsAskingSaysWhatItMeans() async {
        for refusal in [AuthError.interactionRequired, .consentRequired] {
            let line = await lineAfterReading(status: 200, refusal: refusal)
            XCTAssertEqual(line, MenuBarDeviceLine.needsSignInLine, "\(refusal)")
        }
        XCTAssertTrue(MenuBarDeviceLine.needsSignInLine.hasPrefix("Microsoft needs you to sign in again"))
    }

    func testAnythingElseKeepsTheGeneralLine() {
        XCTAssertEqual(MenuBarDeviceLine.describe(InventoryError.decodeFailure), "Couldn't read the device list.")
    }
}
