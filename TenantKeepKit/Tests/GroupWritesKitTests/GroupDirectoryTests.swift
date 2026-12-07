import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import GroupWritesKit

// The Groups module's package half (GROUPS-MODULE-PLAN.md, loop G1): the directory, a
// group's page, member changes from the group's side, and the demo. Each test runs the code
// against a stub of Graph, never the source text.

// MARK: - stubs

/// Signs in as one admin. A token for any scope in `endFor` meets Microsoft's end of the
/// session; a token for any in `consentFor` finds nobody signed in, as the reads after the
/// one that heard the end do. Records every scope asked for.
private final class ScopedAuth: AuthManaging, @unchecked Sendable {
    let endFor: Set<String>
    let consentFor: Set<String>
    private let lock = NSLock()
    private var asked: [[String]] = []
    var scopesAsked: [[String]] { lock.withLock { asked } }

    init(endFor: Set<String> = [], consentFor: Set<String> = []) {
        self.endFor = endFor
        self.consentFor = consentFor
    }

    var currentAccount: AdminAccount? { get async { AdminAccount(id: "a.b", tenantId: "t", username: "admin@example.com", objectId: "a") } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { asked.append(scopes) }
        if !endFor.isDisjoint(with: scopes) { throw AuthError.sessionEnded(.customer("Contoso")) }
        if !consentFor.isDisjoint(with: scopes) { throw AuthError.noAccount }
        return "token"
    }
    func signIn() async throws -> AdminAccount { AdminAccount(id: "a.b", tenantId: "t", username: "admin@example.com", objectId: "a") }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers by the first route whose fragment the URL holds, and records every request with
/// its headers. Unmatched requests get an empty list.
private final class GroupsStub: URLProtocol {
    /// `plainTextOnly` answers as Graph answers a `$count` read: 415 unless the request
    /// accepts text/plain, and the number as text/plain when it does.
    struct Route { let fragment: String; let status: Int; let body: String; var plainTextOnly = false }
    struct Sent { let url: String; let method: String; let headers: [String: String] }
    nonisolated(unsafe) static var routes: [Route] = []
    nonisolated(unsafe) static var sentRequests: [Sent] = []
    /// How long a POST waits for its answer, so a test can act while a write is out.
    nonisolated(unsafe) static var postDelay: TimeInterval = 0
    /// How long a GET whose address holds this text waits for its answer, so a test can
    /// cancel a read while it is out.
    nonisolated(unsafe) static var heldGet: (fragment: String, delay: TimeInterval)?
    static let lock = NSLock()

    static func reset(_ routes: [Route] = []) { lock.withLock { self.routes = routes; sentRequests = []; postDelay = 0; heldGet = nil } }
    static var sent: [Sent] { lock.withLock { sentRequests } }
    static func sent(_ fragment: String) -> [Sent] { sent.filter { $0.url.contains(fragment) } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let raw = request.url?.absoluteString ?? ""
        let url = raw.removingPercentEncoding ?? raw
        let route: Route? = Self.lock.withLock {
            Self.sentRequests.append(Sent(url: url, method: request.httpMethod ?? "GET", headers: request.allHTTPHeaderFields ?? [:]))
            return Self.routes.first { url.contains($0.fragment) }
        }
        var status = route?.status ?? 200
        var body = route?.body ?? #"{"value":[]}"#
        var contentType = "application/json"
        if route?.plainTextOnly == true {
            let accept = request.value(forHTTPHeaderField: "Accept") ?? ""
            if accept.contains("text/plain") || accept.contains("*/*") {
                contentType = "text/plain"
            } else {
                status = 415
                body = #"{"error":{"code":"Request_UnsupportedMediaType","message":"The supported type(s) 'text/plain' do not match any of the acceptable MIME types"}}"#
            }
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": contentType, "request-id": "rid"])!
        let answer = { [client] in
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(body.utf8))
            client?.urlProtocolDidFinishLoading(self)
        }
        let delay = Self.lock.withLock {
            if request.httpMethod == "POST" { return Self.postDelay }
            if let held = Self.heldGet, url.contains(held.fragment) { return held.delay }
            return 0
        }
        if delay > 0 {
            DispatchQueue.global().asyncAfter(deadline: .now() + delay, execute: answer)
        } else {
            answer()
        }
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [GroupsStub.self]
        return URLSession(configuration: cfg)
    }
}

/// One token request meets Microsoft's end and every other is answered, whichever read
/// sent it. The first `held` requests wait until all of them have come in, so the reads
/// run together are all asking at once; then the `endAt`th to arrive (counting from 1)
/// hears the end. Which read that was is found afterwards: it is the one whose request
/// never reached Graph. A request past `held` is not held, so `endAt` past it names a
/// read that only goes out after another has been answered.
private final class OneEndAuth: AuthManaging, @unchecked Sendable {
    let held: Int
    let endAt: Int
    private let lock = NSLock()
    private var arrived = 0
    private var waiting: [CheckedContinuation<Void, Never>] = []
    private var timedOut = false
    /// True when the held requests were let go because not all of them came in.
    var barrierTimedOut: Bool { lock.withLock { timedOut } }

    init(held: Int, endAt: Int) {
        self.held = held
        self.endAt = endAt
    }

    var currentAccount: AdminAccount? { get async { AdminAccount(id: "a.b", tenantId: "t", username: "admin@example.com", objectId: "a") } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let number: Int = lock.withLock { arrived += 1; return arrived }
        if number <= held {
            if number == 1 { scheduleTimeout() }
            await withCheckedContinuation { (waiter: CheckedContinuation<Void, Never>) in
                let release: [CheckedContinuation<Void, Never>] = lock.withLock {
                    waiting.append(waiter)
                    guard timedOut || waiting.count == held else { return [] }
                    defer { waiting = [] }
                    return waiting
                }
                release.forEach { $0.resume() }
            }
        }
        if number == endAt { throw AuthError.sessionEnded(.customer("Contoso")) }
        return "token"
    }

    /// Lets the held requests go after two seconds if fewer than `held` came in, so a
    /// change in how many reads run together fails the test rather than hanging it.
    private func scheduleTimeout() {
        Task {
            try? await Task.sleep(for: .seconds(2))
            let release: [CheckedContinuation<Void, Never>] = lock.withLock {
                guard !waiting.isEmpty else { return [] }
                timedOut = true
                defer { waiting = [] }
                return waiting
            }
            release.forEach { $0.resume() }
        }
    }

    func signIn() async throws -> AdminAccount { AdminAccount(id: "a.b", tenantId: "t", username: "admin@example.com", objectId: "a") }
    func signOut(account: AdminAccount) async throws {}
}

private final class GateStub: RoleGateChecking, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    let eligible: [EligibleAccess]
    init(eligible: [EligibleAccess] = []) { self.eligible = eligible }
    var calls: Int { lock.withLock { count } }
    func activeRoleTemplateIds() async throws -> Set<String> {
        lock.withLock { count += 1 }
        return []
    }
    func eligibleAccess() async -> [EligibleAccess] { eligible }
}

private struct Harness {
    let service: GroupWritesService
    let log: InMemoryShiftLog
    let auth: ScopedAuth
    let gate: GateStub

    init(auth: ScopedAuth = ScopedAuth(), gate: GateStub = GateStub()) {
        self.init(auth: auth, graphAuth: auth, gate: gate)
    }

    /// Graph's token requests go to `graphAuth`; `auth` only records, for the tests that
    /// read it.
    init(auth: ScopedAuth, graphAuth: any AuthManaging, gate: GateStub) {
        let graph = GraphClient(auth: graphAuth, session: GroupsStub.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: gate, log: log, tenantId: { "t" }, now: { Date() })
        self.service = GroupWritesService(graph: graph, runner: runner, log: log, tenantId: { "t" })
        self.log = log
        self.auth = auth
        self.gate = gate
    }
}

private func groupJSON(_ id: String, _ name: String, extra: String = "") -> String {
    #"{"id":""# + id + #"","displayName":""# + name + #"""# + (extra.isEmpty ? "" : "," + extra) + "}"
}

// MARK: - 1. the directory

final class GroupKindTests: XCTestCase {

    func testEachKindIsReadFromTheGroupsProperties() {
        XCTAssertEqual(DirectoryGroup(id: "s", displayName: "S").kind, .security)
        XCTAssertEqual(DirectoryGroup(id: "u", displayName: "U", groupTypes: ["Unified"], mailEnabled: true).kind, .microsoft365)
        XCTAssertEqual(DirectoryGroup(id: "u2", displayName: "U2", groupTypes: ["Unified", "DynamicMembership"], securityEnabled: true, mailEnabled: true).kind,
                       .microsoft365, "Unified wins over mail and security")
        XCTAssertEqual(DirectoryGroup(id: "d", displayName: "D", securityEnabled: false, mailEnabled: true).kind, .distribution)
        XCTAssertEqual(DirectoryGroup(id: "m", displayName: "M", securityEnabled: true, mailEnabled: true).kind, .mailEnabledSecurity)
        XCTAssertEqual(GroupKind.allCases.map(\.label), ["Security", "Microsoft 365", "Distribution", "Mail-enabled security"])
    }

    func testARowsBadgesAreDynamicSyncedRoleAssignableAndTeams() {
        let all = DirectoryGroup(id: "x", displayName: "X", groupTypes: ["Unified", "DynamicMembership"], isAssignableToRole: true,
                                 onPremisesSyncEnabled: true, resourceProvisioningOptions: ["Team"])
        XCTAssertEqual(all.listBadges, [.dynamic, .synced, .roleAssignable, .teams])
        XCTAssertEqual(DirectoryGroup(id: "y", displayName: "Y").listBadges, [])
        XCTAssertTrue(DirectoryGroup(id: "p", displayName: "P", membershipRuleProcessingState: "Paused").ruleIsPaused)
        XCTAssertFalse(DirectoryGroup(id: "o", displayName: "O", membershipRuleProcessingState: "On").ruleIsPaused)
        XCTAssertNotNil(DirectoryGroup(id: "c", displayName: "C", createdDateTime: "2024-03-04T15:20:00Z").created)
        XCTAssertNil(DirectoryGroup(id: "c", displayName: "C", createdDateTime: "not a date").created)
    }

    func testAMemberIsAPersonOnlyWhenGraphSaysUser() {
        XCTAssertNotNil(DirectoryMember(id: "u", displayName: "Jane").asGroupMember)
        XCTAssertEqual(DirectoryMember(id: "u", displayName: "Jane").asGroupMember, GroupMember(userId: "u", label: "Jane"))
        XCTAssertNil(DirectoryMember(id: "g", odataType: "#microsoft.graph.group", displayName: "Nested").asGroupMember)
        XCTAssertEqual(DirectoryMember(id: "d", odataType: "#microsoft.graph.device", displayName: "PC").kind, .device)
        XCTAssertEqual(DirectoryMember(id: "s", odataType: "#microsoft.graph.servicePrincipal", displayName: "App").kind, .servicePrincipal)
    }
}

final class GroupListSearchTests: XCTestCase {

    private let entries = GroupListSearch.groups([
        DirectoryGroup(id: "1", displayName: "Sales Team", groupTypes: ["Unified"], mailEnabled: true, mail: "sales@x.example"),
        DirectoryGroup(id: "2", displayName: "HD-VPN Users", description: "Remote access"),
        DirectoryGroup(id: "3", displayName: "Announcements", securityEnabled: false, mailEnabled: true),
        DirectoryGroup(id: "4", displayName: "Café Staff")
    ])

    func testTheListIsInNameOrderAndSearchMatchesNameMailAndDescription() {
        XCTAssertEqual(entries.map(\.id), ["3", "4", "2", "1"])
        XCTAssertEqual(GroupListSearch.filter(entries, query: "remote").map(\.id), ["2"])
        XCTAssertEqual(GroupListSearch.filter(entries, query: "sales@").map(\.id), ["1"])
        XCTAssertEqual(GroupListSearch.filter(entries, query: "cafe").map(\.id), ["4"], "accents fold")
        XCTAssertEqual(GroupListSearch.filter(entries, query: "").count, 4)
    }

    func testTheKindFilterKeepsOneKind() {
        XCTAssertEqual(GroupListSearch.filter(entries, query: "", kind: .distribution).map(\.id), ["3"])
        XCTAssertEqual(GroupListSearch.filter(entries, query: "", kind: .microsoft365).map(\.id), ["1"])
        XCTAssertEqual(GroupListSearch.filter(entries, query: "s", kind: .security).map(\.id), ["4", "2"])
        XCTAssertEqual(GroupListSearch.filter(entries, query: "", kind: nil).count, 4)
    }

    func testASearchAnswerMergedInIsNotListedTwice() {
        let more = GroupListSearch.groups([DirectoryGroup(id: "2", displayName: "HD-VPN Users"), DirectoryGroup(id: "5", displayName: "Board")])
        XCTAssertEqual(GroupListSearch.merged(entries, adding: more).map(\.id), ["3", "5", "4", "2", "1"])
    }
}

final class GroupDirectoryServiceTests: XCTestCase {

    override func setUp() {
        super.setUp()
        GroupsStub.reset()
    }

    func testTheDirectoryIsPagedAtGraphsLargestPageWithTheRowsFields() async throws {
        GroupsStub.reset([
            .init(fragment: "skiptoken=2", status: 200, body: #"{"value":["# + groupJSON("g2", "Second") + "]}"),
            .init(fragment: "/v1.0/groups?", status: 200, body: #"{"value":["# + groupJSON("g1", "First", extra: #""mail":"f@x.example","membershipRule":null,"createdDateTime":"2024-01-01T00:00:00Z""#)
                  + #"],"@odata.nextLink":"https://graph.microsoft.com/v1.0/groups?$skiptoken=2"}"#)
        ])
        let service = Harness().service
        let first = try await service.directoryPage(after: nil)
        XCTAssertEqual(first.items.map(\.id), ["g1"])
        XCTAssertEqual(first.items.first?.mail, "f@x.example")
        XCTAssertNotNil(first.items.first?.created)
        let sent = try XCTUnwrap(GroupsStub.sent.first?.url)
        XCTAssertTrue(sent.contains("$top=999"), sent)
        XCTAssertTrue(sent.contains("$select=" + DirectoryGroup.listFields.joined(separator: ",")), sent)
        let next = try XCTUnwrap(first.next)
        let second = try await service.directoryPage(after: next)
        XCTAssertEqual(second.items.map(\.id), ["g2"])
        XCTAssertNil(second.next)
    }

    func testTheGraphSearchIsTheAdvancedQuery() async throws {
        let service = Harness().service
        _ = try await service.searchDirectory(#"sa"les"#)
        let sent = try XCTUnwrap(GroupsStub.sent.first)
        XCTAssertEqual(sent.headers["ConsistencyLevel"], "eventual")
        XCTAssertTrue(sent.url.contains(#"$search="displayName:sales" OR "description:sales""#), sent.url)
        XCTAssertTrue(sent.url.contains("$count=true"))
        let none = try await service.searchDirectory("s")
        XCTAssertEqual(none, [])
        XCTAssertEqual(GroupsStub.sent.count, 1, "one character asks Graph nothing")
    }
}

final class GroupSearchTextTests: XCTestCase {

    /// A backslash in what is typed would escape the next character of the `$search` term,
    /// so it is taken out with the quotes, on the group's side and the person's (G1 R3-2).
    func testBackslashesAndQuotesAreTakenOutOfEverySearch() async throws {
        let service = Harness().service
        GroupsStub.reset()
        _ = try await service.searchDirectory(#"sa\les\"#)
        _ = try await service.search(#"sa\l"es"#)
        _ = try await service.searchMembers(of: "g1", #"ja\ne"#)
        let urls = GroupsStub.sent.map(\.url)
        XCTAssertEqual(urls.count, 3, "\(urls)")
        XCTAssertTrue(urls[0].contains(#"$search="displayName:sales" OR "description:sales""#), urls[0])
        XCTAssertTrue(urls[1].contains(#"$search="displayName:sales""#), urls[1])
        XCTAssertTrue(urls[2].contains(#"$search="displayName:jane""#), urls[2])
        XCTAssertFalse(urls.contains { $0.contains("\\") }, "\(urls)")
        let none = try await service.search(#"\\a"#)
        XCTAssertEqual(none, [])
        XCTAssertEqual(GroupsStub.sent.count, 3, "one character left asks Graph nothing")
    }
}

final class GroupListFillTests: XCTestCase {

    private final class Pages: @unchecked Sendable {
        let lock = NSLock()
        var asked: [URL?] = []
        var failures: [Int: [GraphError]] = [:]
        let total: Int
        let size: Int
        init(total: Int, size: Int) { self.total = total; self.size = size }
        func page(_ next: URL?) throws -> GroupListPage<Int> {
            let start = next.flatMap { Int($0.lastPathComponent) } ?? 0
            let failure: GraphError? = lock.withLock {
                asked.append(next)
                if var queue = failures[start], !queue.isEmpty {
                    let error = queue.removeFirst()
                    failures[start] = queue
                    return error
                }
                return nil
            }
            if let failure { throw failure }
            let end = min(start + size, total)
            return GroupListPage(items: Array(start..<end), next: end < total ? URL(string: "https://graph.microsoft.com/p/" + String(end)) : nil)
        }
    }

    private final class Seen: @unchecked Sendable {
        let lock = NSLock()
        var items: [Int] = []
        func add(_ more: [Int]) { lock.withLock { items += more } }
    }

    /// A fill whose task is cancelled while a page is out says so, and asks for no page
    /// after it: the Groups module cancels its fills on sign-out and on a change of
    /// organization (G1 R3-1).
    func testACancelledFillReportsCancelledAndAsksForNothingMore() async {
        let asked = Locked<Int>(0)
        let started = AsyncStream<Void>.makeStream()
        let fill = Task {
            await GroupListFill.run(sleep: { _ in }, page: { (next: URL?) -> GroupListPage<Int> in
                asked.mutate { $0 += 1 }
                started.continuation.yield()
                try await Task.sleep(for: .seconds(30))
                return GroupListPage(items: [1], next: URL(string: "https://graph.microsoft.com/p/1"))
            }, onPage: { _, _ in })
        }
        for await _ in started.stream { break }
        fill.cancel()
        let outcome = await fill.value
        XCTAssertEqual(outcome, .cancelled)
        XCTAssertEqual(asked.value, 1)
    }

    func testAFillStopsAtTheCapAndCarriesOnFromWhereItStopped() async {
        let pages = Pages(total: 25, size: 5)
        let seen = Seen()
        let first = await GroupListFill.run(maxItems: 10, sleep: { _ in }, page: { try pages.page($0) }, onPage: { added, _ in seen.add(added) })
        guard case .capped(let next) = first else { return XCTFail("\(first)") }
        XCTAssertEqual(seen.items, Array(0..<10))
        let totals = Locked<[Int]>([])
        let rest = await GroupListFill.run(from: next, loaded: 10, maxItems: 10, sleep: { _ in }, page: { try pages.page($0) },
                                           onPage: { added, total in seen.add(added); totals.mutate { $0.append(total) } })
        guard case .capped(let again) = rest else { return XCTFail("\(rest)") }
        XCTAssertEqual(seen.items, Array(0..<20), "carried on from page three, another cap's worth")
        XCTAssertEqual(totals.value, [15, 20], "the running total counts what was already on screen")
        let last = await GroupListFill.run(from: again, loaded: 20, maxItems: 10, sleep: { _ in }, page: { try pages.page($0) }, onPage: { added, _ in seen.add(added) })
        XCTAssertEqual(last, .complete)
        XCTAssertEqual(seen.items, Array(0..<25))
        XCTAssertEqual(pages.asked.filter { $0 == nil }.count, 1, "the first page was asked for once")
    }

    func testAFillThatCarriesOnBelowTheCapCountsWhatIsLoadedAgainstIt() async {
        let pages = Pages(total: 25, size: 5)
        pages.failures[10] = [.sessionEnded(.home)]
        let seen = Seen()
        let first = await GroupListFill.run(maxItems: 15, sleep: { _ in }, page: { try pages.page($0) }, onPage: { added, _ in seen.add(added) })
        guard case .failed(_, let failedAt?) = first else { return XCTFail("\(first)") }
        XCTAssertEqual(seen.items, Array(0..<10))
        let totals = Locked<[Int]>([])
        let rest = await GroupListFill.run(from: failedAt, loaded: 10, maxItems: 15, sleep: { _ in }, page: { try pages.page($0) },
                                           onPage: { added, total in seen.add(added); totals.mutate { $0.append(total) } })
        XCTAssertEqual(rest, .capped(next: URL(string: "https://graph.microsoft.com/p/15")!))
        XCTAssertEqual(seen.items, Array(0..<15), "five more to reach the cap, not another fifteen")
        XCTAssertEqual(totals.value, [15])
    }

    func testAPassingFailureIsAskedAgainAndTheEndOfTheSessionIsCarried() async {
        let pages = Pages(total: 15, size: 5)
        pages.failures[5] = [.serviceUnavailable(status: 503)]
        pages.failures[10] = [.sessionEnded(.home)]
        let seen = Seen()
        let outcome = await GroupListFill.run(sleep: { _ in }, page: { try pages.page($0) }, onPage: { added, _ in seen.add(added) })
        XCTAssertEqual(outcome, .failed(.sessionEnded(.home), next: URL(string: "https://graph.microsoft.com/p/10")))
        XCTAssertEqual(seen.items, Array(0..<10), "the 503 was asked again; the end stopped it with what loaded")
        XCTAssertEqual(SessionEndHeard.carried(by: GraphError.sessionEnded(.home)), .home)
    }

    /// Loop task 43: a page whose sign-in answered for another account stops the fill with
    /// what loaded, where it was cancelled, and is not asked for again: the fill never asked
    /// a cancelled page again either, and a different account will not change by asking.
    func testADifferentAccountStopsTheFillAndIsNotAskedAgain() async {
        let pages = Pages(total: 15, size: 5)
        pages.failures[5] = [.differentAccount]
        let seen = Seen()
        let outcome = await GroupListFill.run(sleep: { _ in }, page: { try pages.page($0) }, onPage: { added, _ in seen.add(added) })
        XCTAssertEqual(outcome, .failed(.differentAccount, next: URL(string: "https://graph.microsoft.com/p/5")))
        XCTAssertEqual(seen.items, Array(0..<5))
        XCTAssertEqual(pages.asked.filter { $0?.absoluteString.hasSuffix("/p/5") == true }.count, 1, "asked for once")
        XCTAssertNil(GraphError.differentAccount.fillRetryProblem)
        XCTAssertFalse(GraphError.differentAccount.refusesTheLink)
    }

    func testARefusedLinkLeavesNothingToCarryOnFrom() async {
        let pages = Pages(total: 15, size: 5)
        pages.failures[5] = [.badRequest(code: "Directory_ExpiredPageToken")]
        let outcome = await GroupListFill.run(sleep: { _ in }, page: { try pages.page($0) }, onPage: { _, _ in })
        XCTAssertEqual(outcome, .failed(.badRequest(code: "Directory_ExpiredPageToken"), next: nil))
    }

    func testTheDemoDirectoryFillsThroughTheProvider() async {
        let demo = DemoGroupWritesProvider(latency: .zero)
        let ids = Locked<[String]>([])
        let outcome = await GroupListFill.directory(demo, sleep: { _ in }) { added, _ in ids.mutate { $0 += added.map(\.id) } }
        XCTAssertEqual(outcome, .complete)
        XCTAssertEqual(ids.value.count, DemoGroupWritesProvider.groups.count, "five a page, each group once")
        XCTAssertEqual(Set(ids.value), Set(DemoGroupWritesProvider.groups.map(\.id)))
    }
}

private final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T
    init(_ value: T) { stored = value }
    var value: T { lock.withLock { stored } }
    func mutate(_ change: (inout T) -> Void) { lock.withLock { change(&stored) } }
}

// MARK: - 2. a group's page

final class GroupPageReadTests: XCTestCase {

    override func setUp() {
        super.setUp()
        GroupsStub.reset([
            .init(fragment: "/members/$count", status: 200, body: "12", plainTextOnly: true),
            .init(fragment: "/owners/$count", status: 200, body: "2", plainTextOnly: true),
            .init(fragment: "/groups/g1?", status: 200,
                  body: groupJSON("g1", "HD-VPN Users", extra: #""assignedLicenses":[{"skuId":"sku"}],"groupTypes":[],"securityEnabled":true,"mailEnabled":false"#)),
            .init(fragment: "conditionalAccess", status: 200,
                  body: #"{"value":[{"displayName":"Require MFA","state":"enabled","conditions":{"users":{"excludeGroups":["g1"]}}}]}"#),
            .init(fragment: "appRoleAssignments", status: 200, body: #"{"value":[{"id":"ara"}]}"#),
            .init(fragment: "/members?", status: 200,
                  body: ##"{"value":[{"@odata.type":"#microsoft.graph.user","id":"u1","displayName":"Jane","userPrincipalName":"jane@x.example"},{"@odata.type":"#microsoft.graph.device","id":"d1","displayName":"PC-1"}]}"##),
            .init(fragment: "/owners?", status: 200, body: ##"{"value":[{"@odata.type":"#microsoft.graph.user","id":"u2","displayName":"Raj"}]}"##)
        ])
    }

    func testThePageReadsTheGroupItsFactsAndBothCounts() async throws {
        let page = try await Harness().service.page(for: "g1", administrativeUnit: "Helpdesk")
        XCTAssertEqual(page.group.name, "HD-VPN Users")
        XCTAssertTrue(page.group.assignsLicenses, "the page's own read carries the licences")
        XCTAssertEqual(page.memberCount, 12)
        XCTAssertEqual(page.ownerCount, 2)
        XCTAssertEqual(page.facts.conditionalAccessExcludes, ["Require MFA"])
        XCTAssertEqual(page.facts.grantsAppAccess, true)
        XCTAssertEqual(page.facts.pim, .none)
        let groupRead = try XCTUnwrap(GroupsStub.sent("/groups/g1?").first?.url)
        XCTAssertTrue(groupRead.contains("$select=" + DirectoryGroup.pageFields.joined(separator: ",")), groupRead)
        XCTAssertEqual(GroupsStub.sent("/owners/$count").first?.headers["ConsistencyLevel"], "eventual")
        XCTAssertEqual(Set(page.badges(GroupWritePolicy(mode: .all))), [.conditionalAccess, .licensing, .appAccess])
    }

    /// Graph answers a `$count` read only as text/plain, and 415 to one that accepts only
    /// application/json. Build 15 sent application/json, so both counts said "Couldn't
    /// count" on every group (2026-12-02). The stand-in answers as Graph does.
    func testBothCountsAskForPlainTextAndAreRead() async throws {
        let page = try await Harness().service.page(for: "g1", administrativeUnit: "Helpdesk")
        XCTAssertEqual(page.memberCount, 12)
        XCTAssertEqual(page.ownerCount, 2)
        XCTAssertEqual(page.facts.memberCount, 12)
        for fragment in ["/members/$count", "/owners/$count"] {
            let sent = try XCTUnwrap(GroupsStub.sent(fragment).first, fragment)
            XCTAssertEqual(sent.headers["Accept"], "text/plain", fragment)
            XCTAssertEqual(sent.headers["ConsistencyLevel"], "eventual", fragment)
        }
        XCTAssertEqual(GroupsStub.sent("/groups/g1?").first?.headers["Accept"], "application/json",
                       "the group's own read still asks for JSON")
    }

    /// The facts shown before a member change read the member count the same way.
    func testTheFactsBeforeAChangeReadTheMemberCount() async throws {
        let service = Harness().service
        let facts = await service.facts(for: DirectoryGroup(id: "g1", displayName: "HD-VPN Users"), in: GroupWriteContext())
        XCTAssertEqual(facts.memberCount, 12)
        XCTAssertEqual(GroupsStub.sent("/members/$count").first?.headers["Accept"], "text/plain")
    }

    func testEveryReadIsInTheReadOnlyRegistrationAndNoneIsAWrite() async throws {
        let harness = Harness()
        let service = harness.service
        _ = try await service.page(for: "g1", administrativeUnit: "Helpdesk")
        _ = try await service.directoryPage(after: nil)
        _ = try await service.searchDirectory("vpn")
        _ = try await service.membersPage(of: "g1", after: nil)
        _ = try await service.ownersPage(of: "g1", after: nil)
        _ = try await service.searchMembers(of: "g1", "jane")
        let asked = Set(harness.auth.scopesAsked.flatMap { $0 })
        XCTAssertFalse(asked.isEmpty)
        XCTAssertTrue(asked.isSubset(of: Set(AppRegistration.read.scopes)), "asked outside the read registration: \(asked.subtracting(AppRegistration.read.scopes))")
        XCTAssertFalse(asked.contains(GroupWriteScopes.write))
        XCTAssertFalse(asked.contains("Group.ReadWrite.All"))
        XCTAssertTrue(GroupsStub.sent.allSatisfy { $0.method == "GET" })
    }

    func testMembersAndOwnersArePagedWithTheirKinds() async throws {
        let service = Harness().service
        let members = try await service.membersPage(of: "g1", after: nil)
        XCTAssertEqual(members.items.map(\.kind), [.person, .device])
        let sent = try XCTUnwrap(GroupsStub.sent("/groups/g1/members?").first?.url)
        XCTAssertTrue(sent.contains("$top=999") && sent.contains("$select=id,displayName,userPrincipalName,mail"), sent)
        let owners = try await service.ownersPage(of: "g1", after: nil)
        XCTAssertEqual(owners.items.map(\.id), ["u2"])
        _ = try await service.searchMembers(of: "g1", "ja")
        let search = try XCTUnwrap(GroupsStub.sent("$search").last)
        XCTAssertTrue(search.url.contains("/groups/g1/members?"), search.url)
        XCTAssertTrue(search.url.contains(#"$search="displayName:ja""#), search.url)
        XCTAssertEqual(search.headers["ConsistencyLevel"], "eventual")
        XCTAssertEqual(GroupListSearch.filter(GroupListSearch.members(members.items), query: "jane@").map(\.id), ["u1"])
    }

    /// G2 R1-1: an organization that granted the directory read but not PIM for groups, or
    /// not the policies read. The page still reads, says which facts it could not check, and
    /// says a permission was missing, so the app can offer the request. A context read
    /// without the policies is not kept: once the permission is granted, the next page
    /// finds them.
    func testAPermissionNotGrantedForPIMOrThePoliciesIsSaidAndTheContextIsNotKept() async throws {
        let pimMissing = Harness(auth: ScopedAuth(consentFor: [GroupWriteScopes.pim]))
        let withoutPIM = try await pimMissing.service.page(for: "g1", administrativeUnit: "Helpdesk")
        XCTAssertEqual(withoutPIM.facts.pim, .unknown)
        XCTAssertTrue(withoutPIM.readsNeedingConsent)
        XCTAssertEqual(withoutPIM.facts.conditionalAccessExcludes, ["Require MFA"], "the rest of the page is read")

        let policiesMissing = Harness(auth: ScopedAuth(consentFor: [GroupWriteScopes.policies]))
        let withoutPolicies = try await policiesMissing.service.page(for: "g1", administrativeUnit: "Helpdesk")
        XCTAssertTrue(withoutPolicies.readsNeedingConsent)
        XCTAssertEqual(withoutPolicies.facts.pim, .none)
        let cached = await policiesMissing.service.cachedContext
        XCTAssertNil(cached, "a context read without the policies is not used for ten minutes")

        let granted = try await Harness().service.page(for: "g1", administrativeUnit: "Helpdesk")
        XCTAssertFalse(granted.readsNeedingConsent)
    }

    /// G2 R2-2: a page left while it loads cancels its reads. The context those reads did
    /// not finish is not kept, so the next page, nothing cancelled, reads the policies
    /// again and finds the group excluded, not "policies that could not be read".
    func testACancelledPageReadDoesNotKeepItsContext() async throws {
        GroupsStub.lock.withLock { GroupsStub.heldGet = ("conditionalAccess", 0.5) }
        let harness = Harness()
        let service = harness.service
        let task = Task { try await service.page(for: "g1", administrativeUnit: "Helpdesk") }
        let deadline = Date().addingTimeInterval(4)
        while GroupsStub.sent("conditionalAccess").isEmpty, Date() < deadline { try? await Task.sleep(for: .milliseconds(5)) }
        XCTAssertEqual(GroupsStub.sent("conditionalAccess").count, 1, "the policies read is out")
        task.cancel()
        _ = try? await task.value
        let cached = await service.cachedContext
        XCTAssertNil(cached, "a context read in a cancelled task is not used for ten minutes")

        GroupsStub.lock.withLock { GroupsStub.heldGet = nil }
        let page = try await service.page(for: "g1", administrativeUnit: "Helpdesk")
        XCTAssertEqual(GroupsStub.sent("conditionalAccess").count, 2, "the policies were read again")
        XCTAssertEqual(page.facts.conditionalAccessExcludes, ["Require MFA"])
        XCTAssertEqual(page.facts.conditionalAccessIncludes, [])
    }

    /// The PIM read meets Microsoft's end; the group's own read went through first. The
    /// page says the end, not a page of "couldn't check PIM".
    func testAnEndHeardByOneFactReadEndsThePage() async {
        let harness = Harness(auth: ScopedAuth(endFor: [GroupWriteScopes.pim]))
        do {
            _ = try await harness.service.page(for: "g1", administrativeUnit: "Helpdesk")
            XCTFail("the page should carry the end")
        } catch {
            XCTAssertEqual(error as? GraphError, .sessionEnded(.customer("Contoso")))
        }
        XCTAssertFalse(GroupsStub.sent("/groups/g1?").isEmpty, "the group itself was read")
    }

    /// The policies read hears the end while the group's own read finds nobody signed in:
    /// the end is what the page throws, and the context read across it is not kept.
    func testAnEndHeardByTheContextIsHandedOnAndNotKept() async throws {
        let harness = Harness(auth: ScopedAuth(endFor: [GroupWriteScopes.policies], consentFor: [GroupWriteScopes.directory]))
        do {
            _ = try await harness.service.page(for: "g1", administrativeUnit: "Helpdesk")
            XCTFail("the page should carry the end")
        } catch {
            XCTAssertEqual(error as? GraphError, .sessionEnded(.customer("Contoso")))
        }
        let cached = await harness.service.cachedContext
        XCTAssertNil(cached, "a context read across the end is not used for ten minutes")
    }

    /// Whichever of the reads run together hears Microsoft's end, the page says the end
    /// (M4: reads run together hand it on). Each run holds the eight reads' token requests
    /// until all have asked, lets one of them hear the end and answers the rest, and finds
    /// which read that was from the one request that never reached Graph. The runs go on
    /// until every read has been the one. A context read across the end is not kept.
    func testWhicheverReadHearsTheEndThePageSaysIt() async throws {
        let routes = GroupsStub.routes + [.init(fragment: "/directory/administrativeUnits?", status: 200, body: #"{"value":[{"id":"au1"}]}"#)]
        let reads = ["/groups/g1?", "/directory/administrativeUnits?", "/me/ownedObjects", "conditionalAccess",
                     "eligibilitySchedules", "appRoleAssignments", "/members/$count", "/owners/$count"]
        let contextReads: Set<String> = ["/directory/administrativeUnits?", "/me/ownedObjects", "conditionalAccess"]
        var heardBy: Set<String> = []
        for run in 0..<200 where heardBy.count < reads.count {
            GroupsStub.reset(routes)
            let auth = OneEndAuth(held: reads.count, endAt: run % reads.count + 1)
            let harness = Harness(auth: ScopedAuth(), graphAuth: auth, gate: GateStub())
            let error = await pageError(harness)
            XCTAssertFalse(auth.barrierTimedOut, "the page no longer runs \(reads.count) reads together")
            let missed = reads.filter { GroupsStub.sent($0).isEmpty }
            XCTAssertEqual(missed.count, 1, "\(missed)")
            guard missed.count == 1, let read = missed.first else { continue }
            heardBy.insert(read)
            XCTAssertEqual(error as? GraphError, .sessionEnded(.customer("Contoso")), "heard by \(read)")
            if contextReads.contains(read) {
                let cached = await harness.service.cachedContext
                XCTAssertNil(cached, "a context read across the end heard by \(read) is not kept")
            }
        }
        XCTAssertEqual(heardBy, Set(reads))

        // The unit's members go out only once the unit is found, after the other reads are
        // answered: the ninth token request is theirs.
        GroupsStub.reset(routes)
        let auth = OneEndAuth(held: reads.count, endAt: reads.count + 1)
        let harness = Harness(auth: ScopedAuth(), graphAuth: auth, gate: GateStub())
        let error = await pageError(harness)
        XCTAssertTrue(reads.allSatisfy { !GroupsStub.sent($0).isEmpty })
        XCTAssertTrue(GroupsStub.sent("/administrativeUnits/au1/members").isEmpty, "the unit's members read heard the end")
        XCTAssertEqual(error as? GraphError, .sessionEnded(.customer("Contoso")))
        let cached = await harness.service.cachedContext
        XCTAssertNil(cached)
    }

    private func pageError(_ harness: Harness) async -> Error? {
        do {
            _ = try await harness.service.page(for: "g1", administrativeUnit: "Helpdesk")
            return nil
        } catch {
            return error
        }
    }

    func testAMemberCountThatFailsForAnotherReasonIsUnknownNotAnEnd() async throws {
        GroupsStub.reset(GroupsStub.routes.filter { $0.fragment != "/members/$count" } + [.init(fragment: "/members/$count", status: 403, body: "{}")])
        let page = try await Harness().service.page(for: "g1", administrativeUnit: "Helpdesk")
        XCTAssertNil(page.memberCount)
        XCTAssertEqual(page.ownerCount, 2)
    }

    func testAGroupThatIsGoneFailsThePage() async {
        GroupsStub.reset(GroupsStub.routes.filter { $0.fragment != "/groups/g1?" } + [.init(fragment: "/groups/g1?", status: 404, body: "{}")])
        do {
            _ = try await Harness().service.page(for: "g1", administrativeUnit: "Helpdesk")
            XCTFail("a 404 on the group fails the page")
        } catch {
            XCTAssertEqual(error as? GraphError, .notFound)
        }
    }
}

// MARK: - 3. member changes from the group's side

final class GroupChangeReviewTests: XCTestCase {

    private let all = GroupWritePolicy(mode: .all)
    private let jane = GroupMember(userId: "u1", label: "Jane Okafor")
    private let raj = GroupMember(userId: "u2", label: "Raj Patel")
    private let mei = GroupMember(userId: "u3", label: "Mei Tanaka")

    private func page(_ group: DirectoryGroup, _ facts: GroupFacts = GroupFacts()) -> GroupPage {
        GroupPage(group: group, facts: facts, ownerCount: 1)
    }

    func testEachPersonIsDecidedAndNamedAndAMemberAlreadyIsSaidApart() throws {
        let group = DirectoryGroup(id: "g1", displayName: "VPN Users")
        let review = GroupChangeReview.adding([jane, raj, jane, mei], to: page(group), policy: all, strict: false, knownMembers: ["u2"])
        XCTAssertEqual(review.changes.map(\.member.userId), ["u1", "u2", "u3"], "chosen twice, named once")
        XCTAssertEqual(review.toSend.map(\.member.userId), ["u1", "u3"])
        XCTAssertEqual(review.refused.map(\.reviewLine), ["Raj Patel will not be added. Already a member of VPN Users."])
        XCTAssertEqual(review.toSend.map(\.reviewLine), ["Jane Okafor will be added.", "Mei Tanaka will be added."])
        XCTAssertEqual(review.actions.map(\.request.path), ["/groups/g1/members/$ref", "/groups/g1/members/$ref"])
        XCTAssertEqual(review.actions.map(\.title), ["Add member", "Add member"], "said from the group's side")
        XCTAssertEqual(review.actions.map(\.target.id), ["g1/u1", "g1/u3"])
        XCTAssertTrue(review.actions.allSatisfy { $0.request.scopes == [GroupWriteScopes.write] })
        XCTAssertEqual(review.tier, .confirm)
        XCTAssertEqual(GroupChangeReview.adding([jane], to: page(group), policy: all, strict: true, knownMembers: []).tier, .destructive)
    }

    func testAGroupThePolicyRefusesRefusesEveryoneWithTheReason() {
        let dynamic = DirectoryGroup(id: "d", displayName: "All Staff", groupTypes: ["DynamicMembership"])
        let review = GroupChangeReview.adding([jane, raj], to: page(dynamic), policy: all, strict: false, knownMembers: [])
        XCTAssertTrue(review.toSend.isEmpty)
        XCTAssertNil(review.tier)
        XCTAssertEqual(review.refused.map(\.reviewLine), [
            "Jane Okafor will not be added. Dynamic group: its rule decides the members.",
            "Raj Patel will not be added. Dynamic group: its rule decides the members."
        ])
        let tagged = GroupWritePolicy(mode: .tagged, prefix: "HD-", administrativeUnit: "Helpdesk")
        let plain = GroupChangeReview.adding([jane], to: page(DirectoryGroup(id: "p", displayName: "Finance")), policy: tagged, strict: false, knownMembers: [])
        XCTAssertEqual(plain.refused.first?.refusal, "Not a helpdesk group. Your organization allows changes to groups in Helpdesk, groups starting HD-, and groups you own.")
    }

    func testTheLicenceLineReadsRightForSeveralPeople() {
        let licensed = DirectoryGroup(id: "l", displayName: "E5", assignedLicenses: [.init(skuId: "s")])
        let several = GroupChangeReview.adding([jane, raj], to: page(licensed), policy: all, strict: false, knownMembers: [])
        XCTAssertTrue(several.warnings.contains("This group assigns licenses. Adding them uses a license for each person."), "\(several.warnings)")
        let one = GroupChangeReview.adding([jane, raj], to: page(licensed), policy: all, strict: false, knownMembers: ["u2"])
        XCTAssertTrue(one.warnings.contains("This group assigns licenses. Adding them uses a license."), "one newcomer: \(one.warnings)")
        XCTAssertEqual(all.decide(licensed, GroupFacts(), adding: true).warnings, ["This group assigns licenses. Adding them uses a license."],
                       "the person's side reads as before")
    }

    func testRemovingOneMemberFromTheGroupsSide() throws {
        let group = DirectoryGroup(id: "g1", displayName: "VPN Users")
        let person = DirectoryMember(id: "u1", displayName: "Jane Okafor")
        let review = GroupChangeReview.removing(person, from: page(group), policy: all, strict: false, knownMembers: ["u1"])
        let action = try XCTUnwrap(review.actions.first)
        XCTAssertEqual(action.request.method, .delete)
        XCTAssertEqual(action.request.path, "/groups/g1/members/u1/$ref")
        XCTAssertEqual(action.title, "Remove member")
        XCTAssertEqual(review.changes.first?.reviewLine, "Jane Okafor will be removed.")

        // G3: a nested group, an app or a contact is still changed in Entra; a device is
        // removed here (GroupDeviceChangeTests).
        for other in [DirectoryMember(id: "g2", odataType: "#microsoft.graph.group", displayName: "Nested"),
                      DirectoryMember(id: "s1", odataType: "#microsoft.graph.servicePrincipal", displayName: "App"),
                      DirectoryMember(id: "c1", odataType: "#microsoft.graph.orgContact", displayName: "Contact")] {
            let refused = GroupChangeReview.removing(other, from: page(group), policy: all, strict: false, knownMembers: [other.id])
            XCTAssertEqual(refused.refused.first?.refusal, GroupChangeReview.onlyPeopleAndDevices, other.title)
            XCTAssertTrue(refused.actions.isEmpty, other.title)
        }
        XCTAssertEqual(GroupChangeReview.removing(person, from: page(group), policy: all, strict: false, knownMembers: []).refused.first?.refusal,
                       "Not a member of VPN Users.")
        let excluded = GroupFacts(conditionalAccessExcludes: ["Require MFA"])
        let typed = GroupChangeReview.removing(person, from: page(group, excluded), policy: all, strict: false)
        XCTAssertEqual(typed.tier, .destructive, "an exclusion group asks for the typed name from this side too")
        XCTAssertTrue(typed.warnings.contains("Removing them puts them back under Require MFA."))
    }

    /// A removal from the group's page meets the same policy as from a person's page: a
    /// group the policy refuses sends nothing and says the policy's reason.
    func testARemovalThePolicyRefusesSendsNothingAndSaysWhy() {
        let person = DirectoryMember(id: "u1", displayName: "Jane Okafor")
        let plain = DirectoryGroup(id: "g1", displayName: "VPN Users")
        let tagged = GroupWritePolicy(mode: .tagged, prefix: "HD-", administrativeUnit: "Helpdesk")
        let cases: [(String, DirectoryGroup, GroupFacts, GroupWritePolicy)] = [
            ("dynamic", DirectoryGroup(id: "d", displayName: "All Staff", groupTypes: ["DynamicMembership"]), GroupFacts(), all),
            ("role-assignable", DirectoryGroup(id: "r", displayName: "Helpdesk Admins", isAssignableToRole: true), GroupFacts(), all),
            ("PIM", plain, GroupFacts(pim: .eligible), all),
            ("synced", DirectoryGroup(id: "s", displayName: "Finance (AD)", onPremisesSyncEnabled: true), GroupFacts(), all),
            ("mail only", DirectoryGroup(id: "m", displayName: "Sales DL", securityEnabled: false, mailEnabled: true), GroupFacts(), all),
            ("changes off", plain, GroupFacts(), GroupWritePolicy(mode: .none)),
            ("not tagged", DirectoryGroup(id: "p", displayName: "Finance"), GroupFacts(), tagged)
        ]
        for (name, group, facts, policy) in cases {
            let expected = policy.decide(group, facts, adding: false).blockedReason
            XCTAssertNotNil(expected, name)
            for strict in [false, true] {
                let review = GroupChangeReview.removing(person, from: page(group, facts), policy: policy, strict: strict, knownMembers: ["u1"])
                XCTAssertTrue(review.actions.isEmpty, name)
                XCTAssertNil(review.tier, name)
                XCTAssertEqual(review.refused.first?.refusal, expected, name)
            }
        }
        XCTAssertEqual(GroupChangeReview.removing(person, from: page(DirectoryGroup(id: "p", displayName: "Finance")), policy: tagged,
                                                  strict: false).refused.first?.refusal,
                       "Not a helpdesk group. Your organization allows changes to groups in Helpdesk, groups starting HD-, and groups you own.")
    }

    /// The organization's strict confirmation applies to a removal from this side too.
    func testStrictConfirmationAppliesToARemoval() throws {
        let person = DirectoryMember(id: "u1", displayName: "Jane Okafor")
        let group = DirectoryGroup(id: "g1", displayName: "VPN Users")
        XCTAssertEqual(GroupChangeReview.removing(person, from: page(group), policy: all, strict: false).tier, .confirm)
        let strict = GroupChangeReview.removing(person, from: page(group), policy: all, strict: true)
        XCTAssertEqual(strict.tier, .destructive)
        XCTAssertEqual(try XCTUnwrap(strict.actions.first).request.method, .delete)
    }
}

final class GroupChangeRunTests: XCTestCase {

    private let group = DirectoryGroup(id: "g1", displayName: "VPN Users")
    private let people = [GroupMember(userId: "u1", label: "Jane"), GroupMember(userId: "u2", label: "Raj"), GroupMember(userId: "u3", label: "Mei")]

    private func actions() -> [WriteAction] {
        GroupChangeReview.adding(people, to: GroupPage(group: group, facts: GroupFacts(), ownerCount: 1),
                                 policy: GroupWritePolicy(mode: .all), strict: false, knownMembers: []).actions
    }

    func testEachIsSentAndLoggedOnItsOwnAndOnePersonsRefusalDoesNotStopTheRest() async {
        let harness = Harness()
        // The second add is answered 400, as Graph answers a reference that already exists.
        let answers = Locked<[Int]>([204, 400, 204])
        let run = await GroupChangeRun.sending(actions()) { action, checkingRoles in
            let status = answers.value.first ?? 204
            answers.mutate { $0.removeFirst() }
            GroupsStub.reset([.init(fragment: "members/$ref", status: status, body: status == 400 ? #"{"error":{"code":"Request_BadRequest","message":"x"}}"# : "")])
            return await harness.service.runner.run(action, checkingRoles: checkingRoles)
        }
        XCTAssertEqual(run.sent.map(\.outcome), [.requested(requestId: "rid"), .failed(.badRequest(code: "Request_BadRequest")), .requested(requestId: "rid")])
        XCTAssertTrue(run.notSent.isEmpty)
        XCTAssertNil(run.stoppedBy)
        let entries = await harness.log.entries(tenantId: "t")
        XCTAssertEqual(entries.count, 3, "one log line each")
        XCTAssertEqual(Set(entries.map(\.targetId)), ["g1/u1", "g1/u2", "g1/u3"])
    }

    func testTheServiceChecksRolesOnceAndStopsWhereTheRestWouldFailToo() async {
        GroupsStub.reset([.init(fragment: "members/$ref", status: 403, body: "{}")])
        let harness = Harness()
        let run = await harness.service.runEach(actions())
        XCTAssertEqual(run.sent.count, 1)
        XCTAssertEqual(run.sent.first?.outcome, .notAuthorized(eligible: []))
        XCTAssertEqual(run.notSent.map(\.target.id), ["g1/u2", "g1/u3"])
        XCTAssertEqual(run.stoppedBy, .notAuthorized(eligible: []))
        XCTAssertEqual(GroupsStub.sent("members/$ref").count, 1, "nothing more was sent")
        XCTAssertEqual(harness.gate.calls, 1)
        let entries = await harness.log.entries(tenantId: "t")
        XCTAssertEqual(entries.count, 1)
    }

    func testAllSentClearsTheContextAndChecksRolesOnce() async {
        GroupsStub.reset([.init(fragment: "members/$ref", status: 204, body: "")])
        let harness = Harness()
        _ = await harness.service.context(administrativeUnit: "Helpdesk")
        let before = await harness.service.cachedContext
        XCTAssertNotNil(before)
        let run = await harness.service.runEach(actions())
        XCTAssertEqual(run.requested.count, 3)
        XCTAssertEqual(GroupsStub.sent("members/$ref").map(\.method), ["POST", "POST", "POST"])
        XCTAssertEqual(harness.gate.calls, 1, "the role check runs once for the review, not once a person")
        let after = await harness.service.cachedContext
        XCTAssertNil(after)
    }

    func testARoleToActivateStopsTheReviewBeforeAnythingIsSent() async {
        let eligible = [EligibleAccess(id: "e", kind: .directoryRole(roleDefinitionId: GroupWriteRoles.groupsAdministrator, directoryScopeId: "/"),
                                       displayName: "Groups Administrator", eligibilityEndsAt: nil)]
        GroupsStub.reset([.init(fragment: "members/$ref", status: 204, body: "")])
        let harness = Harness(gate: GateStub(eligible: eligible))
        let run = await harness.service.runEach(actions())
        XCTAssertEqual(run.stoppedBy, .needsActivation(eligible: eligible))
        XCTAssertEqual(run.notSent.count, 2)
        XCTAssertTrue(GroupsStub.sent("members/$ref").isEmpty)
    }

    func testACancelledRunSendsNothingMoreAfterTheChangeInFlight() async {
        let calls = Locked<[String]>([])
        let all = actions()
        let task = Task { () -> GroupChangeRun in
            await GroupChangeRun.sending(all) { action, _ in
                calls.mutate { $0.append(action.target.id) }
                // A sign-out, a change of organization or the sheet going away lands while
                // the first answer is on its way.
                withUnsafeCurrentTask { $0?.cancel() }
                return .requested(requestId: "rid")
            }
        }
        let run = await task.value
        XCTAssertEqual(calls.value, ["g1/u1"], "the closure was called once")
        XCTAssertEqual(run.sent.map(\.outcome), [.requested(requestId: "rid")])
        XCTAssertEqual(run.notSent.map(\.target.id), ["g1/u2", "g1/u3"])
    }

    /// R1 review R3-1: leaving the app while the check before a change is out (it waits
    /// its turn on the main actor) sends nothing, even when the check then says yes.
    func testACancellationDuringTheCheckSendsNothingMore() async {
        let calls = Locked<[String]>([])
        let checks = Locked<Int>(0)
        let all = actions()
        let task = Task { () -> GroupChangeRun in
            await GroupChangeRun.sending(all, while: {
                checks.mutate { $0 += 1 }
                // The second check: the app leaves while it is out, and it still answers yes.
                if checks.value == 2 { withUnsafeCurrentTask { $0?.cancel() } }
                return true
            }) { action, _ in
                calls.mutate { $0.append(action.target.id) }
                return .requested(requestId: "rid")
            }
        }
        let run = await task.value
        XCTAssertEqual(checks.value, 2)
        XCTAssertEqual(calls.value, ["g1/u1"], "nothing was sent after the cancellation")
        XCTAssertEqual(run.sent.map(\.outcome), [.requested(requestId: "rid")])
        XCTAssertEqual(run.notSent.map(\.target.id), ["g1/u2", "g1/u3"])
    }

    /// G2 R1-4: the app leaving the screen cancels a run while the first change is out.
    /// That change is not cut off: Microsoft's answer is what the run reports and the log
    /// keeps. The next change is not sent.
    func testCancellingTheServicesRunLetsTheChangeInFlightFinishAndSendsNoMore() async {
        GroupsStub.reset([.init(fragment: "members/$ref", status: 204, body: "")])
        GroupsStub.lock.withLock { GroupsStub.postDelay = 0.4 }
        let harness = Harness()
        let all = actions()
        let service = harness.service
        let task = Task { await service.runEach(all) }
        let deadline = Date().addingTimeInterval(4)
        while GroupsStub.sent("members/$ref").isEmpty, Date() < deadline { try? await Task.sleep(for: .milliseconds(5)) }
        XCTAssertEqual(GroupsStub.sent("members/$ref").count, 1, "the first change is out")
        task.cancel()
        let run = await task.value
        XCTAssertEqual(run.sent.map(\.outcome), [.requested(requestId: "rid")], "the change in flight was answered, not cut off")
        XCTAssertEqual(run.notSent.map(\.target.id), ["g1/u2", "g1/u3"])
        XCTAssertEqual(GroupsStub.sent("members/$ref").count, 1, "nothing more was sent")
        let entries = await harness.log.entries(tenantId: "t")
        XCTAssertEqual(entries.count, 1)
    }

    /// S2: the service asks before each change whether group changes are still on, and
    /// sends nothing once they are off. The change already answered stays answered.
    func testTheServiceSendsNoChangeOnceGroupChangesAreOff() async {
        GroupsStub.reset([.init(fragment: "members/$ref", status: 204, body: "")])
        let harness = Harness()
        let asked = Locked<Int>(0)
        let run = await harness.service.runEach(actions(), while: {
            asked.mutate { $0 += 1 }
            return asked.value == 1
        })
        XCTAssertEqual(asked.value, 2, "asked before the first and the second, then stopped")
        XCTAssertEqual(run.sent.map(\.outcome), [.requested(requestId: "rid")])
        XCTAssertEqual(run.notSent.map(\.target.id), ["g1/u2", "g1/u3"])
        XCTAssertNil(run.stoppedBy)
        XCTAssertEqual(GroupsStub.sent("members/$ref").count, 1, "nothing more was sent")
        let entries = await harness.log.entries(tenantId: "t")
        XCTAssertEqual(entries.count, 1)
    }

    func testWhatStopsARun() {
        XCTAssertFalse(GroupChangeRun.stops(.requested(requestId: nil)))
        XCTAssertFalse(GroupChangeRun.stops(.failed(.badRequest(code: nil))))
        XCTAssertFalse(GroupChangeRun.stops(.failed(.notFound)))
        XCTAssertTrue(GroupChangeRun.stops(.failed(.consentRequired)))
        XCTAssertTrue(GroupChangeRun.stops(.failed(.throttled(retryAfter: 5))))
        XCTAssertTrue(GroupChangeRun.stops(.failed(.serviceUnavailable(status: 503))))
        let challenge = ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#)!
        XCTAssertTrue(GroupChangeRun.stops(.challenged(challenge)))
        XCTAssertTrue(GroupChangeRun.stops(.needsActivation(eligible: [])))
    }
}

// MARK: - 4. the demo

final class DemoGroupDirectoryTests: XCTestCase {

    func testTheDemoHasEveryKindAndEveryBadge() async throws {
        let demo = DemoGroupWritesProvider(latency: .zero)
        XCTAssertEqual(Set(DemoGroupWritesProvider.groups.map(\.kind)), Set(GroupKind.allCases))
        let policy = GroupWritePolicy(mode: .tagged, prefix: "HD-")
        var seen = Set<GroupBadge>()
        for group in DemoGroupWritesProvider.groups {
            let page = try await demo.page(for: group.id, administrativeUnit: "Helpdesk Managed Groups")
            seen.formUnion(page.badges(policy))
            let listed = try await demo.membersPage(of: group.id, after: nil).items.count
            XCTAssertEqual(page.memberCount, listed, group.name)
        }
        XCTAssertEqual(seen, Set(GroupBadge.allCases).subtracting([.pimUnknown]))
    }

    func testTheLargeDemoHasEveryKindAndListBadgeAndMoreThanAPage() async throws {
        let large = DemoGroupWritesProvider.largeDirectory()
        XCTAssertEqual(large.count, 2_000)
        XCTAssertEqual(Set(large.map(\.kind)), Set(GroupKind.allCases))
        XCTAssertEqual(Set(large.flatMap(\.listBadges)), [.dynamic, .synced, .roleAssignable, .teams])
        XCTAssertTrue(large.contains { $0.ruleIsPaused })

        let demo = DemoGroupWritesProvider(latency: .zero, large: true)
        let count = Locked(0)
        let outcome = await GroupListFill.directory(demo, sleep: { _ in }) { _, total in count.mutate { $0 = total } }
        XCTAssertEqual(outcome, .complete)
        XCTAssertEqual(count.value, 2_000 + DemoGroupWritesProvider.groups.count)

        let members = Locked(0)
        let capped = await GroupListFill.members(of: "lg-7", demo, maxItems: 1_500, sleep: { _ in }) { _, total in members.mutate { $0 = total } }
        guard case .capped = capped else { return XCTFail("\(capped)") }
        XCTAssertEqual(members.value, 1_998, "two pages of 999, then the cap")
        let page = try await demo.page(for: "lg-7", administrativeUnit: "x")
        XCTAssertEqual(page.memberCount, 5_000)
        let byName = try await demo.searchMembers(of: "lg-7", "User 0042")
        XCTAssertEqual(byName.map(\.id), ["lu-42"])
    }

    func testAddingSeveralAndRemovingOneShowOnBothSides() async throws {
        let demo = DemoGroupWritesProvider(latency: .zero)
        let printers = try await demo.page(for: "g-hd-printers", administrativeUnit: "Helpdesk Managed Groups")
        let before = try await demo.membersPage(of: "g-hd-printers", after: nil).items
        XCTAssertEqual(before.map(\.kind), [.device, .device])
        let people = [GroupMember(userId: "u-jane", label: "Jane Okafor"), GroupMember(userId: "u-d3", label: "Ines Osei")]
        let review = GroupChangeReview.adding(people, to: printers, policy: GroupWritePolicy(mode: .tagged, prefix: "HD-"),
                                              strict: false, knownMembers: Set(before.map(\.id)))
        XCTAssertEqual(review.toSend.count, 2)
        let run = await demo.runEach(review.actions)
        XCTAssertEqual(run.requested.count, 2)
        let after = try await demo.membersPage(of: "g-hd-printers", after: nil).items
        XCTAssertEqual(Set(after.map(\.title)), ["PRN-FLOOR3-01", "WS-LAB-009", "Jane Okafor", "Ines Osei"])
        let janesGroups = try await demo.groups(of: people[0]).map(\.id)
        XCTAssertTrue(janesGroups.contains("g-hd-printers"), "the person's side agrees")

        let jane = try XCTUnwrap(after.first { $0.id == "u-jane" })
        let removal = GroupChangeReview.removing(jane, from: printers, policy: GroupWritePolicy(mode: .tagged, prefix: "HD-"), strict: false)
        _ = await demo.runEach(removal.actions)
        let finally = try await demo.membersPage(of: "g-hd-printers", after: nil).items
        XCTAssertFalse(finally.contains { $0.id == "u-jane" })
        let entry = await demo.lastLogEntry(userId: "u-jane")
        XCTAssertEqual(entry?.actionId, "group.removeMember")
        XCTAssertEqual(entry?.actionTitle, "Remove member")
    }
}
