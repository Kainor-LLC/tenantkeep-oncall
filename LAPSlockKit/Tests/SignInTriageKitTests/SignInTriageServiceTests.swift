import XCTest
import AuthKit
@testable import SignInTriageKit

private final class RecordingAuth: AuthManaging, @unchecked Sendable {
    var account = AdminAccount(id: "a.b", tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73", username: "admin@example.com", objectId: "a")
    var failures: [String: AuthError] = [:]
    private(set) var calls: [[String]] = []
    private let lock = NSLock()
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.lock(); calls.append(scopes); lock.unlock()
        if let first = scopes.first, let error = failures[first] { throw error }
        return "token"
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

private final class StubProtocol: URLProtocol {
    struct Reply {
        var status: Int
        var body: String
        var headers: [String: String] = [:]
    }
    nonisolated(unsafe) static var replies: [String: [Reply]] = [:]
    nonisolated(unsafe) static var requests: [URLRequest] = []
    /// URLSession calls startLoading on its own threads, and the services under test send
    /// requests concurrently; unguarded, the shared state above corrupts the heap now and then.
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock()
        Self.requests.append(request)
        let url = request.url?.absoluteString ?? ""
        let key = Self.replies.keys.first { url.lowercased().contains($0.lowercased()) }
        let reply = key.flatMap { k -> Reply? in
            guard var queue = Self.replies[k], !queue.isEmpty else { return nil }
            let next = queue.removeFirst()
            Self.replies[k] = queue
            return next
        } ?? Reply(status: 599, body: "{}")
        Self.lock.unlock()
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1", headerFields: reply.headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func reset() { replies = [:]; requests = [] }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubProtocol.self]
        return URLSession(configuration: cfg)
    }
}

final class SignInTriageServiceTests: XCTestCase {

    private var auth: RecordingAuth!
    private var service: SignInTriageService!

    override func setUp() {
        super.setUp()
        StubProtocol.reset()
        auth = RecordingAuth()
        let graph = GraphClient(auth: auth, session: StubProtocol.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        service = SignInTriageService(graph: graph)
    }

    override func tearDown() {
        StubProtocol.reset()
        super.tearDown()
    }

    func test_userSearchFiltersOnNameAndAddressWithTheBasicScope() async throws {
        StubProtocol.replies = ["v1.0/users": [.init(status: 200, body: #"{"value":[{"id":"u2","displayName":"Zed","userPrincipalName":"zed@c.com"},{"id":"u1","displayName":"Al","userPrincipalName":"al@c.com","mail":"al@c.com"}]}"#)]]
        let users = try await service.searchUsers(prefix: "a")
        XCTAssertTrue(users.isEmpty, "one character is too short to search")
        let found = try await service.searchUsers(prefix: "o'b")
        XCTAssertEqual(found.map(\.displayName), ["Al", "Zed"])
        let url = try XCTUnwrap(StubProtocol.requests.last?.url?.absoluteString.removingPercentEncoding)
        XCTAssertTrue(url.contains("$top=25"), url)
        XCTAssertEqual(auth.calls.last, ["User.ReadBasic.All"])
        // A surname finds its person: startswith on displayName matches only its beginning.
        for field in ["displayName", "givenName", "surname", "userPrincipalName", "mail"] {
            XCTAssertTrue(url.contains("startswith(" + field + ",'o''b')"), field + " is not searched: " + url)
        }
    }

    /// If Graph refuses the wider filter, the search falls back to the two fields it has
    /// always accepted instead of finding nobody.
    func test_aRefusedWiderSearchFallsBackToTheNarrowOne() async throws {
        StubProtocol.replies = ["v1.0/users": [
            .init(status: 400, body: #"{"error":{"code":"Request_UnsupportedQuery"}}"#),
            .init(status: 200, body: #"{"value":[{"id":"u1","displayName":"Al","userPrincipalName":"al@c.com"}]}"#)]]
        let found = try await service.searchUsers(prefix: "al")
        XCTAssertEqual(found.map(\.id), ["u1"])
        let url = try XCTUnwrap(StubProtocol.requests.last?.url?.absoluteString.removingPercentEncoding)
        XCTAssertFalse(url.contains("surname"), url)
        XCTAssertTrue(url.contains("startswith(displayName,'al') or startswith(userPrincipalName,'al')"), url)
    }

    /// V2.1-PLAN.md, item 2 (a): the start of a second mail address, which only
    /// `proxyAddresses` holds. Graph takes `startswith` inside `any` only as an advanced
    /// query, so the request carries `ConsistencyLevel: eventual` and `$count=true`, and it
    /// asks for `User.Read.All` alone, silently, since the basic profile has no
    /// `proxyAddresses` (Connor, 2026-11-28).
    func test_aSecondAddressIsLookedUpWithTheAdvancedQueryAndUserReadAll() async throws {
        StubProtocol.replies = ["proxyAddresses": [.init(status: 200, body: #"{"@odata.count":1,"value":[{"id":"u1","displayName":"Al","userPrincipalName":"al@c.com","proxyAddresses":["SMTP:al@c.com","smtp:o'brien@old.example"]}]}"#)]]
        guard case .found(let found) = await service.searchUsers(bySecondAddress: " o'b ") else { return XCTFail("found") }
        XCTAssertEqual(found.map(\.id), ["u1"])
        XCTAssertEqual(found.first?.mailAddresses, ["al@c.com", "o'brien@old.example"])
        XCTAssertEqual(StubProtocol.requests.count, 1)
        let request = try XCTUnwrap(StubProtocol.requests.first)
        let url = try XCTUnwrap(request.url?.absoluteString.removingPercentEncoding)
        XCTAssertTrue(url.contains("$filter=proxyAddresses/any(p:startswith(p,'smtp:o''b'))"), "escaped as the other lookups escape it: " + url)
        XCTAssertTrue(url.contains("$count=true"), url)
        XCTAssertTrue(url.contains("$select=id,displayName,userPrincipalName,mail,proxyAddresses"), url)
        XCTAssertTrue(url.contains("$top=25"), url)
        XCTAssertTrue(url.hasPrefix("https://graph.microsoft.com/v1.0/users?"), url)
        XCTAssertEqual(request.value(forHTTPHeaderField: "ConsistencyLevel"), "eventual")
        XCTAssertEqual(auth.calls, [["User.Read.All"]], "this one request, and only this scope")
        XCTAssertEqual(try ScopeRouter.registration(for: [SignInTriageScopes.secondAddresses]), .read, "through the read-only app")
    }

    /// Not approved: no token for `User.Read.All`, said apart for the screen's quiet offer
    /// (Connor, 2026-11-28, "Quiet offer"), and nothing sent to Graph.
    func test_aSecondAddressLookupWithoutItsPermissionSaysNotApproved() async {
        auth.failures["User.Read.All"] = .consentRequired
        let notGranted = await service.searchUsers(bySecondAddress: "al")
        XCTAssertEqual(notGranted, .notApproved)
        XCTAssertTrue(StubProtocol.requests.isEmpty, "no token, no request")
        auth.failures["User.Read.All"] = .interactionRequired
        let needsAPrompt = await service.searchUsers(bySecondAddress: "al")
        XCTAssertEqual(needsAPrompt, .notApproved, "a silent request that needs a prompt")
    }

    /// Refused or not understood: nobody, and nothing thrown, so the name and address lookup
    /// beside it stands and the screen says nothing alarming.
    func test_aSecondAddressLookupThatCannotAnswerFindsNobodyQuietly() async {
        StubProtocol.replies = ["proxyAddresses": [.init(status: 403, body: "{}"), .init(status: 400, body: #"{"error":{"code":"Request_UnsupportedQuery"}}"#)]]
        let refused = await service.searchUsers(bySecondAddress: "al")
        let notUnderstood = await service.searchUsers(bySecondAddress: "al")
        XCTAssertEqual(refused, .found([]))
        XCTAssertEqual(notUnderstood, .found([]))

        StubProtocol.requests = []
        let tooShort = await service.searchUsers(bySecondAddress: "a")
        let twoWords = await service.searchUsers(bySecondAddress: "al smith")
        XCTAssertEqual(tooShort, .found([]))
        XCTAssertEqual(twoWords, .found([]))
        XCTAssertTrue(StubProtocol.requests.isEmpty, "an address has no spaces, and one character is too short")
    }

    /// The quiet offer asks for `User.Read.All` alone, and the router sends it through the
    /// read-only app, never a registration that can write.
    func test_theSecondAddressApprovalAsksTheReadAppForThatScopeAlone() throws {
        XCTAssertEqual(SignInTriageScopes.secondAddressApproval, ["User.Read.All"])
        let requests = try ScopeRouter.requests(for: SignInTriageScopes.secondAddressApproval)
        XCTAssertEqual(requests.map(\.registration), [.read])
        XCTAssertEqual(requests.map(\.scopes), [["User.Read.All"]])
    }

    /// People's scopes: opening People asks for the three it always did, and the one
    /// lookup's `User.Read.All` is asked for only when that lookup runs.
    func test_peoplesScopes() {
        XCTAssertEqual(SignInTriageScopes.module, ["AuditLog.Read.All", "Policy.Read.All", "User.ReadBasic.All"])
        XCTAssertEqual(SignInTriageScopes.secondAddresses, "User.Read.All")
        XCTAssertEqual(SignInTriageScopes.all, SignInTriageScopes.module + ["User.Read.All"])
    }

    func test_theDirectoryIsReadInGraphsLargestPagesWithTheBasicScope() async throws {
        let next = "https://graph.microsoft.com/v1.0/users?$select=id&$top=999&$skiptoken=X1"
        StubProtocol.replies = ["v1.0/users": [
            .init(status: 200, body: #"{"value":[{"id":"u1","displayName":"Al","userPrincipalName":"al@c.com"}],"@odata.nextLink":""# + next + #""}"#),
            .init(status: 200, body: #"{"value":[{"id":"u2","displayName":"Bo","userPrincipalName":"bo@c.com","mail":"bo@c.com"}]}"#)]]
        let first = try await service.directoryPage(after: nil)
        XCTAssertEqual(first.users.map(\.id), ["u1"])
        XCTAssertEqual(first.next?.absoluteString, next)
        let url = try XCTUnwrap(StubProtocol.requests.first?.url?.absoluteString.removingPercentEncoding)
        XCTAssertTrue(url.contains("$select=id,displayName,userPrincipalName,mail"), url)
        XCTAssertTrue(url.contains("$top=999"), url)
        XCTAssertEqual(auth.calls.first, ["User.ReadBasic.All"])
        let second = try await service.directoryPage(after: first.next)
        XCTAssertEqual(second.users.map(\.mail), ["bo@c.com"])
        XCTAssertNil(second.next)
        XCTAssertEqual(StubProtocol.requests.last?.url?.absoluteString, next, "the link is followed as Graph gave it")

        StubProtocol.replies = ["v1.0/users": [.init(status: 403, body: "{}")]]
        do {
            _ = try await service.directoryPage(after: nil)
            XCTFail("expected notAuthorized")
        } catch {
            XCTAssertEqual(error as? SignInTriageError, .notAuthorized)
        }
    }

    func test_signInsCarryTheFilterTheHeaderAndBothScopes() async throws {
        StubProtocol.replies = ["signIns": [.init(status: 200, body: #"{"value":[{"id":"s1","status":{"errorCode":0}},{"id":"s2","status":{"errorCode":53003}},{"id":"s3","status":{"errorCode":0}}]}"#)]]
        let events = try await service.signIns(SignInQuery(userPrincipalName: "jane@contoso.com", failuresOnly: true, limit: 20))
        XCTAssertEqual(events.map(\.id), ["s2"])
        let request = try XCTUnwrap(StubProtocol.requests.first)
        let url = try XCTUnwrap(request.url?.absoluteString.removingPercentEncoding)
        XCTAssertTrue(url.contains("userPrincipalName eq 'jane@contoso.com' and status/errorCode ne 0"), url)
        XCTAssertTrue(url.contains("$top=20"), "Graph filters, so the fetch is what the screen shows: " + url)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Prefer"), "include-unknown-enum-members")
        XCTAssertEqual(auth.calls.first, ["AuditLog.Read.All", "Policy.Read.All"])
    }

    func test_aRefusedFailureClauseFiltersOnThePhoneForTheSession() async throws {
        let body = #"{"value":[{"id":"s1","status":{"errorCode":0}},{"id":"s2","status":{"errorCode":53003}}]}"#
        StubProtocol.replies = ["signIns": [
            .init(status: 400, body: #"{"error":{"code":"Request_UnsupportedQuery"}}"#),
            .init(status: 200, body: body),
            .init(status: 200, body: body)]]
        let query = SignInQuery(userPrincipalName: "jane@contoso.com", failuresOnly: true, limit: 20)
        let first = try await service.signIns(query)
        let second = try await service.signIns(query)
        XCTAssertEqual(first.map(\.id), ["s2"])
        XCTAssertEqual(second.map(\.id), ["s2"])
        let urls = StubProtocol.requests.compactMap { $0.url?.absoluteString.removingPercentEncoding }
        XCTAssertEqual(urls.count, 3, "one refusal, then the phone's filter both times")
        XCTAssertTrue(urls[1].contains("$top=100") && !urls[1].contains("errorCode"), urls[1])
        XCTAssertFalse(urls[2].contains("errorCode"), urls[2])
    }

    func test_everySignInIsNotFilteredByGraph() async throws {
        StubProtocol.replies = ["signIns": [.init(status: 200, body: #"{"value":[]}"#)]]
        _ = try await service.signIns(SignInQuery(userPrincipalName: "jane@contoso.com", limit: 20))
        let url = try XCTUnwrap(StubProtocol.requests.first?.url?.absoluteString.removingPercentEncoding)
        XCTAssertFalse(url.contains("errorCode"), url)
        XCTAssertTrue(url.contains("$top=20"), url)
    }

    func test_errorsMap() async {
        StubProtocol.replies = ["signIns": [.init(status: 403, body: "{}")]]
        do {
            _ = try await service.signIns(SignInQuery(userPrincipalName: "x@y.com"))
            XCTFail("expected notAuthorized")
        } catch {
            XCTAssertEqual(error as? SignInTriageError, .notAuthorized)
        }
        XCTAssertEqual(SignInTriageError(.consentRequired), .consentRequired)
        XCTAssertEqual(SignInTriageError(.throttled(retryAfter: 1)), .throttled(retryAfter: 1))
        XCTAssertEqual(SignInTriageError(.badRequest(code: nil)), .transport(status: 400))
    }
}
