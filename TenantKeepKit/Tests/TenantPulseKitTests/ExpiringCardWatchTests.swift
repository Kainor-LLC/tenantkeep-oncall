import XCTest
import AuthKit
@testable import TenantPulseKit

// L6, from C2's reviews (R2-2 and R3-2). The Expiring card's line is the app registrations'
// read: its extras (SAML certificates, the Apple push certificate, VPP tokens) fail quietly,
// so their calls are kept by no watch around the card. A real TenantPulseService over a real
// GraphClient and a stand-in for Graph.

/// Answers by the request's path: a status, a request id and a body.
private final class ExpiringStub: URLProtocol {
    struct Reply {
        let status: Int
        let requestId: String
        let body: String
    }
    nonisolated(unsafe) static var replies: [String: Reply] = [:]
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let path = request.url?.path ?? ""
        let reply = Self.lock.withLock { Self.replies[path] } ?? Reply(status: 599, requestId: "", body: "{}")
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1",
                                       headerFields: ["request-id": reply.requestId])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ExpiringStub.self]
        return URLSession(configuration: cfg)
    }
}

private struct Token: AuthManaging {
    let account = AdminAccount(id: "a.b", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "admin@example.com", objectId: "a")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

private final class Seen: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [GraphCallRecord] = []
    var all: [GraphCallRecord] { lock.withLock { list } }
    func add(_ record: GraphCallRecord) { lock.withLock { list.append(record) } }
}

final class ExpiringCardWatchTests: XCTestCase {

    private static let registrationsId = "11111111-2222-3333-4444-555555555555"
    private static let samlId = "22222222-3333-4444-5555-666666666666"
    private static let pushId = "33333333-4444-5555-6666-777777777777"
    private static let vppId = "44444444-5555-6666-7777-888888888888"

    override func tearDown() {
        ExpiringStub.lock.withLock { ExpiringStub.replies = [:] }
        super.tearDown()
    }

    private func read(registrations: ExpiringStub.Reply, extras status: Int, body: String) async
        -> (watch: GraphCallWatch, seen: Seen, error: Error?) {
        ExpiringStub.lock.withLock {
            ExpiringStub.replies = [
                "/v1.0" + TenantPulseService.applicationsPath: registrations,
                "/v1.0" + TenantPulseService.servicePrincipalsPath: .init(status: status, requestId: Self.samlId, body: body),
                "/v1.0" + TenantPulseService.applePushCertificatePath: .init(status: status, requestId: Self.pushId, body: body),
                "/v1.0" + TenantPulseService.vppTokensPath: .init(status: status, requestId: Self.vppId, body: body),
            ]
        }
        let seen = Seen()
        let graph = GraphClient(auth: Token(), session: ExpiringStub.session(), retryPolicy: .none,
                                observer: { seen.add($0) }, tracer: GraphResponseTracer(), sleep: { _ in })
        let service = TenantPulseService(graph: graph)
        let watch = GraphCallWatch()
        do {
            _ = try await watch.watching { try await service.expiringItems() }
            return (watch, seen, nil)
        } catch {
            return (watch, seen, error)
        }
    }

    /// A 403 on the registrations and on every extra, which share a permission: the card's
    /// watch holds the registrations' call alone, so the call named is that one with its own
    /// request id, never an extra's. The registrations' call still reaches the client's observer.
    func testAnExtrasRefusalBesideTheRegistrationsIsNotInTheCardsWatch() async {
        let (watch, seen, error) = await read(registrations: .init(status: 403, requestId: Self.registrationsId, body: "{}"),
                                              extras: 403, body: "{}")
        XCTAssertEqual(error as? TenantPulseError, .notAuthorized)
        XCTAssertEqual(watch.calls.map(\.requestId), [Self.registrationsId])
        let named = watch.concurrentCall(behindFailureThatDecoded: false, cancelled: false)
        XCTAssertEqual(named?.requestId, Self.registrationsId)
        XCTAssertEqual(named?.httpStatus, 403)
        XCTAssertTrue(seen.all.contains { $0.requestId == Self.registrationsId })
    }

    /// Answers that will not decode, from the registrations and from every extra: the one
    /// answer the card's watch marks is the registrations', so it is named. Two marked had
    /// named none.
    func testAnExtrasUndecodableAnswerBesideTheRegistrationsIsNotInTheCardsWatch() async {
        let notAList = #"{"value":"not a list"}"#
        let (watch, _, error) = await read(registrations: .init(status: 200, requestId: Self.registrationsId, body: notAList),
                                           extras: 200, body: notAList)
        XCTAssertEqual(error as? TenantPulseError, .decodeFailure)
        XCTAssertEqual(watch.calls.map(\.requestId), [Self.registrationsId])
        let named = watch.concurrentCall(behindFailureThatDecoded: true, cancelled: false)
        XCTAssertEqual(named?.requestId, Self.registrationsId)
    }

    /// Every extra answers and the registrations answer: the card loads, and the watch
    /// holds the registrations' call alone.
    func testALoadedCardsWatchHoldsTheRegistrationsAlone() async {
        let (watch, seen, error) = await read(registrations: .init(status: 200, requestId: Self.registrationsId, body: #"{"value":[]}"#),
                                              extras: 200, body: #"{"value":[]}"#)
        XCTAssertNil(error)
        XCTAssertEqual(watch.calls.map(\.template), [TenantPulseService.applicationsPath])
        XCTAssertEqual(seen.all.count, 4, "every read is still recorded by the client")
    }
}
