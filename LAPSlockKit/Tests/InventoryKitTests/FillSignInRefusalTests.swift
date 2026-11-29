import XCTest
import AuthKit
@testable import InventoryKit

// Q17b: a fill page whose token the sign-in refuses. `DeviceInventoryService.fetch` throws the
// sign-in's `AuthError` as it is, and the fill turned anything that was not an
// `InventoryError` into a transport failure, so an ended session or a sign-out during the
// fill was asked again three times and the list said the connection had failed. These run
// the real inventory service and the real fill.

/// Answers every token request, except the ones `refusals` names by their place in order
/// (1 is the first), which it refuses with that error.
private final class RefusingAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var refusals: [Int: AuthError]
    private var asked = 0
    var asks: Int { lock.withLock { asked } }

    init(refusals: [Int: AuthError]) { self.refusals = refusals }

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        let refusal: AuthError? = lock.withLock {
            asked += 1
            return refusals[asked]
        }
        if let refusal { throw refusal }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Graph with two devices, one a page: the first page links to the second.
private final class TwoPageGraph: URLProtocol {
    nonisolated(unsafe) static var sent = 0
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.sent += 1 }
        let address = request.url?.absoluteString ?? ""
        let body = address.contains("skiptoken")
            ? #"{"value":[{"id":"m2","deviceName":"LT-FIELD-208","operatingSystem":"Windows","azureADDeviceId":"e2"}]}"#
            : #"{"value":[{"id":"m1","deviceName":"LT-FIELD-207","operatingSystem":"Windows","azureADDeviceId":"e1"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=d2"}"#
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func reset() { lock.withLock { sent = 0 } }
    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [TwoPageGraph.self]
        return URLSession(configuration: configuration)
    }
}

/// Counts the fill's waits before asking again.
private actor Waits {
    private(set) var count = 0
    func record() { count += 1 }
}

final class FillSignInRefusalTests: XCTestCase {

    override func setUp() { super.setUp(); TwoPageGraph.reset() }
    override func tearDown() { TwoPageGraph.reset(); super.tearDown() }

    /// Every refusal that is not the sign-in library's own failure.
    private let refusals: [AuthError] = [.sessionEnded(.home), .noAccount, .interactionRequired, .consentRequired, .tenantMismatch]

    /// The second page's token is refused: the fill stops at once with the sign-in's own
    /// error, asks for no token again and waits for nothing, and keeps the first page.
    func testARefusedTokenOnAFillPageStopsTheFillWithTheSignInsErrorAndIsNotAskedAgain() async throws {
        for refusal in refusals {
            TwoPageGraph.reset()
            let auth = RefusingAuth(refusals: [2: refusal])
            let inventory = DeviceInventoryService(auth: auth, pageSize: 1, fillPageSize: 1, session: TwoPageGraph.session())
            _ = try await inventory.loadFirstPage()
            let waits = Waits()

            let outcome = await InventoryFill.run(inventory, sleep: { _ in await waits.record() }) { _, _ in }

            XCTAssertEqual(outcome, .signInRefused(refusal), String(describing: refusal))
            XCTAssertEqual(outcome.failure as? AuthError, refusal, String(describing: refusal))
            let waited = await waits.count
            XCTAssertEqual(waited, 0, "not waited on: " + String(describing: refusal))
            XCTAssertEqual(auth.asks, 2, "the first page and the refused one, nothing again: " + String(describing: refusal))
            XCTAssertEqual(TwoPageGraph.sent, 1, "the refused page was never sent")
            let kept = try await inventory.cachedDevices().map(\.id)
            XCTAssertEqual(kept, ["m1"], "the first page is kept")
        }
    }

    /// The fill hands on the same error the first page meets when its token is refused, so
    /// the list says the same thing for both.
    func testTheFillStopsOnTheErrorTheFirstPageThrows() async throws {
        for refusal in refusals {
            let first = DeviceInventoryService(auth: RefusingAuth(refusals: [1: refusal]), session: TwoPageGraph.session())
            do {
                _ = try await first.loadFirstPage()
                XCTFail("the first page is refused")
            } catch {
                XCTAssertEqual(error as? AuthError, refusal)
                let inventory = DeviceInventoryService(auth: RefusingAuth(refusals: [2: refusal]), pageSize: 1, fillPageSize: 1, session: TwoPageGraph.session())
                _ = try await inventory.loadFirstPage()
                let outcome = await InventoryFill.run(inventory, sleep: { _ in }) { _, _ in }
                XCTAssertEqual(outcome.failure as? AuthError, error as? AuthError)
            }
        }
    }

    /// The sign-in library's own failure, a dropped connection among them, is still a
    /// passing failure: waited on and asked again, and the fill finishes.
    func testTheSignInLibrarysOwnFailureIsStillAskedAgain() async throws {
        let auth = RefusingAuth(refusals: [2: .underlying("The network connection was lost.")])
        let inventory = DeviceInventoryService(auth: auth, pageSize: 1, fillPageSize: 1, session: TwoPageGraph.session())
        _ = try await inventory.loadFirstPage()
        let waits = Waits()

        let outcome = await InventoryFill.run(inventory, sleep: { _ in await waits.record() }) { _, _ in }

        XCTAssertEqual(outcome, .complete)
        let waited = await waits.count
        XCTAssertEqual(waited, 1)
        XCTAssertEqual(auth.asks, 3)
        let kept = try await inventory.cachedDevices().map(\.id)
        XCTAssertEqual(kept, ["m1", "m2"])
    }
}
