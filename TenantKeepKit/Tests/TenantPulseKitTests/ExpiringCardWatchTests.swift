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

/// The first token request for `scope` hears Microsoft's end; every other finds nobody
/// signed in, as the sign-in is left once the end is heard.
private final class EndsAt: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let scope: String
    init(_ scope: String) { self.scope = scope }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let hears = lock.withLock {
            guard !told, scopes.contains(scope) else { return false }
            told = true
            return true
        }
        throw hears ? AuthError.sessionEnded(.home) : AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// A token for the app registrations' read, as from MSAL's cache; the first request for
/// `scope` hears Microsoft's end; every other finds nobody signed in.
private final class CachedThenEndsAt: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let scope: String
    init(_ scope: String) { self.scope = scope }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        if scopes.contains(TenantPulseScopes.applications) { return "token" }
        let hears = lock.withLock {
            guard !told, scopes.contains(scope) else { return false }
            told = true
            return true
        }
        throw hears ? AuthError.sessionEnded(.home) : AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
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

    /// An Intune extra is the read that hears Microsoft's end, and the registrations and the
    /// other extras find nobody signed in: the card says the end, and the one end names every
    /// one of those calls, the extra that heard it carried, none of them a failure of its own.
    /// The extra's call was outside the card's watch, so the end was two failures and the
    /// extras' lines said consent required (L6's review, R1-2; L7).
    func testAnExtraThatHearsTheEndIsTheCardsOneEnd() async {
        let seen = Seen()
        let graph = GraphClient(auth: EndsAt(TenantPulseScopes.deviceConfig), session: ExpiringStub.session(),
                                retryPolicy: .none, observer: { seen.add($0) }, tracer: GraphResponseTracer(),
                                sleep: { _ in })
        let service = TenantPulseService(graph: graph)
        let watch = GraphCallWatch()
        var thrown: Error?
        do {
            _ = try await watch.watching { try await service.expiringItems() }
        } catch {
            thrown = error
        }
        XCTAssertEqual(thrown as? TenantPulseError, .sessionEnded(.home))
        XCTAssertEqual(watch.calls.map(\.template), [TenantPulseService.applicationsPath], "the card's own call")
        XCTAssertEqual(seen.all.count, 4)
        let heard = seen.all.filter { $0.refusal == .signInSessionEnded }
        XCTAssertEqual(heard.count, 1)
        let named = watch.callsBehindAnEndedSession()
        XCTAssertEqual(named?.call.callId, heard.first?.callId, "the extra that heard the end")
        XCTAssertEqual(Set(([named?.call] + (named?.others ?? [])).compactMap { $0?.callId }),
                       Set(seen.all.compactMap(\.callId)), "every call the end refused, under one line")
        XCTAssertTrue(seen.all.allSatisfy { $0.neverSent }, "none was sent")
    }

    /// The package's part, pinned on purpose (L7's review, R1-2). The registrations' token
    /// comes from the cache and their read is answered, and an Intune extra's token request
    /// is the one that hears Microsoft's end. The Expiring card loads, so it carries no end,
    /// and `expiringItems()` throws nothing; an extra's end is turned into the card's only
    /// when the card fails. Service Health, read next, finds nobody signed in and fails as
    /// consent required, not as the end. The iPhone screen (`TenantPulseModel.load`, in
    /// TenantPulseView.swift) turns that into the end since Q1: a failed card that follows an
    /// end, with the window's end heard, says the end in the same load even though the
    /// Expiring card answered; until then the other cards said consent required until the
    /// next load (TenantKeepOnCallTests'
    /// `Q1DemoRolesAndNoWriteAppTests.testAnEndHeardBesideAnAnsweredCardReachesEveryCard`). Whether MSAL
    /// can serve one scope from its cache while another hears the end on a real device is not
    /// known.
    func testAnExtraThatHearsTheEndBesideALoadedCardLeavesTheOtherCardsSayingConsent() async throws {
        ExpiringStub.lock.withLock {
            ExpiringStub.replies = [
                "/v1.0" + TenantPulseService.applicationsPath: .init(status: 200, requestId: Self.registrationsId, body: #"{"value":[]}"#),
            ]
        }
        let seen = Seen()
        let graph = GraphClient(auth: CachedThenEndsAt(TenantPulseScopes.deviceConfig), session: ExpiringStub.session(),
                                retryPolicy: .none, observer: { seen.add($0) }, tracer: GraphResponseTracer(),
                                sleep: { _ in })
        let service = TenantPulseService(graph: graph)

        let items = try await service.expiringItems()
        XCTAssertEqual(items, [], "the card loads with the registrations' answer")
        XCTAssertEqual(seen.all.filter { $0.refusal == .signInSessionEnded }.count, 1, "one extra heard the end")

        do {
            _ = try await service.health()
            XCTFail("Service Health found nobody signed in and still read")
        } catch {
            XCTAssertEqual(error as? TenantPulseError, .consentRequired,
                           "the next card's read fails as consent required; the screen says the end")
        }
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
