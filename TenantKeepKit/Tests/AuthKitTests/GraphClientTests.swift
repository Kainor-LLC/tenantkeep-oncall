import XCTest
@testable import AuthKit

// The shared Graph client. What is tested is what can be wrong without anybody noticing:
// the URL it builds, how each status maps, that 429 waits exactly as long as asked and no
// longer, that a write is never retried, that the request-id reaches the tracer, and that
// the observer sees a template and never a real path.

// MARK: - doubles

/// Records what was asked of it, and can be told to fail per scope.
private final class RecordingAuth: AuthManaging, @unchecked Sendable {
    var account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")

    var failures: [String: AuthError] = [:]
    private(set) var calls: [(scopes: [String], interactive: Bool)] = []

    var currentAccount: AdminAccount? { get async { account } }

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        calls.append((scopes, allowInteractive))
        if let first = scopes.first, let error = failures[first] { throw error }
        return "token-for-" + scopes.joined(separator: "+")
    }

    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Serves canned HTTP responses in order, per path substring.
private final class StubProtocol: URLProtocol {
    struct Reply {
        var status: Int
        var body: String
        var headers: [String: String] = [:]
        /// The URL system's own failure in place of an answer: a dropped connection, a
        /// timeout, a request cut off.
        var failure: URLError.Code? = nil
    }
    nonisolated(unsafe) static var replies: [String: [Reply]] = [:]
    nonisolated(unsafe) static var requests: [URLRequest] = []
    /// Runs as each request arrives, with how many have arrived: for something that happens
    /// while a walk is out, such as the session ending.
    nonisolated(unsafe) static var onRequest: ((Int) -> Void)?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.requests.append(request)
        Self.onRequest?(Self.requests.count)
        let path = request.url?.absoluteString ?? ""
        let key = Self.replies.keys.first { path.lowercased().contains($0.lowercased()) }
        let reply = key.flatMap { k -> Reply? in
            guard var queue = Self.replies[k], !queue.isEmpty else { return nil }
            let next = queue.removeFirst()
            Self.replies[k] = queue
            return next
        } ?? Reply(status: 599, body: "{}")

        if let failure = reply.failure {
            client?.urlProtocol(self, didFailWithError: URLError(failure))
            return
        }
        let response = HTTPURLResponse(
            url: request.url!, statusCode: reply.status,
            httpVersion: "HTTP/1.1", headerFields: reply.headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset() { replies = [:]; requests = []; onRequest = nil }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubProtocol.self]
        return URLSession(configuration: cfg)
    }
}

/// Captures what the client asked to wait for, instead of waiting.
private final class SleepLog: @unchecked Sendable {
    private let lock = NSLock()
    private var waits: [TimeInterval] = []
    var recorded: [TimeInterval] { lock.lock(); defer { lock.unlock() }; return waits }
    func sleeper() -> GraphClient.Sleeper {
        { [self] seconds in
            lock.lock(); waits.append(seconds); lock.unlock()
        }
    }
}

private final class RecordBox: @unchecked Sendable {
    private let lock = NSLock()
    private var records: [GraphCallRecord] = []
    var all: [GraphCallRecord] { lock.lock(); defer { lock.unlock() }; return records }
    func observer() -> GraphClient.Observer {
        { [self] record in lock.lock(); records.append(record); lock.unlock() }
    }
}

private struct Policy: Decodable, Equatable {
    let id: String
    let displayName: String
    let modifiedDateTime: Date?
}

// MARK: - tests

final class GraphClientTests: XCTestCase {

    private var auth: RecordingAuth!
    private var sleeps: SleepLog!
    private var tracer: GraphResponseTracer!
    private var records: RecordBox!
    private var client: GraphClient!
    private var ledger: SharedSessionLedger!
    /// Where Microsoft's end of a session is kept, the test's own (loop task 42b).
    private var sessionEnds: SessionEndRecord!
    private var sessionEndsSuite: String!

    private let scopes = ["Policy.Read.All"]

    override func setUp() {
        super.setUp()
        makeFixture()
    }

    override func tearDown() {
        dropFixture()
        super.tearDown()
    }

    /// Everything a test starts from, fresh: for a test that runs several cases in turn.
    private func makeFixture() {
        StubProtocol.reset()
        auth = RecordingAuth()
        sleeps = SleepLog()
        tracer = GraphResponseTracer()
        records = RecordBox()
        ledger = SharedSessionLedger()
        sessionEndsSuite = "GraphClientTests." + UUID().uuidString
        sessionEnds = SessionEndRecord(defaults: UserDefaults(suiteName: sessionEndsSuite)!)
        client = GraphClient(
            auth: auth,
            session: StubProtocol.session(),
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: records.observer(),
            tracer: tracer,
            sleep: sleeps.sleeper(),
            jitter: { _ in 0 },
            ledger: ledger,
            sessionEnds: sessionEnds)
    }

    private func dropFixture() {
        StubProtocol.reset()
        UserDefaults().removePersistentDomain(forName: sessionEndsSuite)
    }

    /// Microsoft ends the session going on, heard by some other request: its answer kept for
    /// that session, as the sign-in keeps it (`SilentRequest`), then the session ended in the
    /// ledger. Nothing here ends the client's connection.
    private func microsoftEnds(_ standing: SessionStanding = .ended) -> @Sendable () -> Void {
        let ledger = self.ledger!
        let sessionEnds = self.sessionEnds!
        return {
            sessionEnds.keep(standing, endingSession: ledger.ended)
            ledger.endSession()
        }
    }

    private func policies(_ version: GraphAPIVersion = .v1_0) -> GraphRequest {
        GraphRequest(
            version: version,
            path: "/identity/conditionalAccess/policies",
            query: [URLQueryItem(name: "$select", value: "id,displayName")],
            scopes: scopes)
    }

    private let policyBody = #"{"value":[{"id":"p1","displayName":"Require MFA","modifiedDateTime":"2026-10-20T08:15:30.1234567Z"}]}"#

    // MARK: building

    func test_theURLCarriesTheVersionThePathAndTheQuery() {
        let url = client.url(for: policies(.beta)).absoluteString
        XCTAssertTrue(url.hasPrefix("https://graph.microsoft.com/beta/identity/conditionalAccess/policies?"), url)
        XCTAssertTrue(url.contains("$select=id,displayName"), url)
    }

    func test_aPathWithoutALeadingSlashIsNormalised() {
        let request = GraphRequest(path: "users", scopes: scopes)
        XCTAssertEqual(request.path, "/users")
        XCTAssertEqual(request.template, "/users")
        XCTAssertEqual(client.url(for: request).absoluteString, "https://graph.microsoft.com/v1.0/users")
    }

    func test_theBearerTokenAndAcceptHeaderAreSet() async throws {
        StubProtocol.replies = ["policies": [.init(status: 200, body: policyBody)]]
        _ = try await client.send(policies())
        let sent = try XCTUnwrap(StubProtocol.requests.first)
        XCTAssertEqual(sent.value(forHTTPHeaderField: "Authorization"), "Bearer token-for-Policy.Read.All")
        XCTAssertEqual(sent.value(forHTTPHeaderField: "Accept"), "application/json")
        XCTAssertEqual(sent.httpMethod, "GET")
    }

    /// A request that names its own Accept sends that one in place of application/json:
    /// a `$count` read, which Graph answers only as text/plain (2026-12-02).
    func test_aRequestThatNamesItsOwnAcceptSendsThatOne() async throws {
        StubProtocol.replies = ["policies": [.init(status: 200, body: "3")]]
        var request = policies()
        request.headers = ["Accept": "text/plain"]
        let response = try await client.send(request)
        let sent = try XCTUnwrap(StubProtocol.requests.first)
        XCTAssertEqual(sent.value(forHTTPHeaderField: "Accept"), "text/plain")
        XCTAssertEqual(String(data: response.data, encoding: .utf8), "3")
    }

    func test_theTokenIsRequestedSilentlyForTheRequestScopes() async throws {
        StubProtocol.replies = ["policies": [.init(status: 200, body: policyBody)]]
        _ = try await client.send(policies())
        XCTAssertEqual(auth.calls.count, 1)
        XCTAssertEqual(auth.calls.first?.scopes, scopes)
        XCTAssertEqual(auth.calls.first?.interactive, false)
    }

    // MARK: decoding

    func test_aSuccessDecodesWithGraphDates() async throws {
        StubProtocol.replies = ["policies": [.init(status: 200, body: policyBody)]]
        let page = try await client.collection(Policy.self, from: policies())
        XCTAssertEqual(page.items.map(\.id), ["p1"])
        XCTAssertFalse(page.truncated)
        let modified = try XCTUnwrap(page.items.first?.modifiedDateTime)
        XCTAssertEqual(modified, GraphDates.parse("2026-10-20T08:15:30.123Z"))
    }

    func test_anUnreadableBodyIsADecodeFailure() async {
        StubProtocol.replies = ["policies": [.init(status: 200, body: "not json")]]
        await assertThrows(.decodeFailure) { try await client.collection(Policy.self, from: policies()) }
    }

    func test_graphDatesParseWithAndWithoutFractions() throws {
        let plain = try XCTUnwrap(GraphDates.parse("2026-10-25T12:34:56Z"))
        let seven = try XCTUnwrap(GraphDates.parse("2026-10-25T12:34:56.1234567Z"))
        let three = try XCTUnwrap(GraphDates.parse("2026-10-25T12:34:56.123Z"))
        let one = try XCTUnwrap(GraphDates.parse("2026-10-25T12:34:56.1Z"))
        XCTAssertEqual(seven, three)
        XCTAssertEqual(one.timeIntervalSince(plain), 0.1, accuracy: 0.001)
        XCTAssertEqual(seven.timeIntervalSince(plain), 0.123, accuracy: 0.001)
        XCTAssertNil(GraphDates.parse("yesterday"))
    }

    // MARK: status mapping

    /// Fix 3: a read's 401 without a claims challenge is `unauthorized`, which each module
    /// reads as its role line. It was consent required, a permission prompt for an account
    /// that had already consented.
    func test_aRead401IsUnauthorized() async {
        StubProtocol.replies = ["policies": [.init(status: 401, body: "{}")]]
        await assertThrows(.unauthorized) { try await client.send(policies()) }
    }

    /// A write's 401 through `send` stays consent required, as before fix 3.
    func test_aWrite401IsConsentRequiredAsBefore() async {
        StubProtocol.replies = ["policies": [.init(status: 401, body: "{}")]]
        let write = GraphRequest(method: .patch, path: "/identity/conditionalAccess/policies", scopes: ["Policy.Read.All"])
        await assertThrows(.consentRequired) { try await client.send(write) }
    }

    func test_403IsNotAuthorized() async {
        StubProtocol.replies = ["policies": [.init(status: 403, body: "{}")]]
        await assertThrows(.notAuthorized) { try await client.send(policies()) }
    }

    func test_404IsNotFound() async {
        StubProtocol.replies = ["policies": [.init(status: 404, body: "{}")]]
        await assertThrows(.notFound) { try await client.send(policies()) }
    }

    func test_400CarriesTheGraphErrorCodeAndNotTheMessage() async {
        let body = #"{"error":{"code":"Request_UnsupportedQuery","message":"Tenant contoso.com cannot filter on that"}}"#
        StubProtocol.replies = ["policies": [.init(status: 400, body: body)]]
        await assertThrows(.badRequest(code: "Request_UnsupportedQuery")) { try await client.send(policies()) }
    }

    func test_5xxIsServiceUnavailable() async {
        StubProtocol.replies = ["policies": [.init(status: 503, body: ""), .init(status: 503, body: "")]]
        await assertThrows(.serviceUnavailable(status: 503)) { try await client.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 2, "one retry, then the failure")
    }

    func test_a500IsNotRetried() async {
        StubProtocol.replies = ["policies": [.init(status: 500, body: ""), .init(status: 200, body: policyBody)]]
        await assertThrows(.serviceUnavailable(status: 500)) { try await client.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(sleeps.recorded, [])
    }

    func test_anUnexpectedStatusIsTransport() async {
        StubProtocol.replies = ["policies": [.init(status: 418, body: "")]]
        await assertThrows(.transport(status: 418)) { try await client.send(policies()) }
    }

    // MARK: throttling

    func test_a429OnAGETWaitsForRetryAfterThenSucceeds() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "3"]),
            .init(status: 200, body: policyBody),
        ]]
        let response = try await client.send(policies())
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(sleeps.recorded, [3])
        XCTAssertEqual(StubProtocol.requests.count, 2)
        XCTAssertEqual(records.all.last?.retries, 1)
    }

    func test_aMissingRetryAfterUsesThePolicyDefault() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: ""),
            .init(status: 200, body: policyBody),
        ]]
        _ = try await client.send(policies())
        XCTAssertEqual(sleeps.recorded, [2])
    }

    /// Second review, R2-27: never sooner than Graph said. A wait longer than the client
    /// keeps goes back to the caller with Graph's number.
    func test_aRetryAfterLongerThanTheClientWaitsIsHandedBackNotShortened() async {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "30"]),
            .init(status: 200, body: policyBody),
        ]]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(policies()) }
        XCTAssertEqual(sleeps.recorded, [], "not asked again at 10 seconds")
        XCTAssertEqual(StubProtocol.requests.count, 1)
    }

    func test_a503WithALongRetryAfterIsNotAskedAgainEarly() async {
        StubProtocol.replies = ["policies": [
            .init(status: 503, body: "", headers: ["Retry-After": "45"]),
            .init(status: 200, body: policyBody),
        ]]
        await assertThrows(.serviceUnavailable(status: 503)) { try await client.send(policies()) }
        XCTAssertEqual(sleeps.recorded, [])
    }

    func test_429BeyondTheRetryBudgetIsThrottled() async {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 429, body: "", headers: ["Retry-After": "7"]),
        ]]
        await assertThrows(.throttled(retryAfter: 7)) { try await client.send(policies()) }
        XCTAssertEqual(sleeps.recorded, [1, 1])
        XCTAssertEqual(StubProtocol.requests.count, 3)
    }

    func test_a429OnAPOSTIsNeverRetried() async {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        let post = GraphRequest(
            method: .post, path: "/identity/conditionalAccess/policies",
            body: Data("{}".utf8), scopes: scopes)
        await assertThrows(.throttled(retryAfter: 1)) { try await client.send(post) }
        XCTAssertEqual(sleeps.recorded, [])
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(StubProtocol.requests.first?.httpMethod, "POST")
        XCTAssertEqual(StubProtocol.requests.first?.value(forHTTPHeaderField: "Content-Type"), "application/json")
    }

    func test_a503OnAGETIsRetriedOnceThenSucceeds() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 503, body: ""),
            .init(status: 200, body: policyBody),
        ]]
        let response = try await client.send(policies())
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(sleeps.recorded, [2], "no Retry-After: the policy default")
        XCTAssertEqual(records.all.last?.retries, 1)
    }

    func test_a504HonoursRetryAfter() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 504, body: "", headers: ["Retry-After": "4"]),
            .init(status: 200, body: policyBody),
        ]]
        _ = try await client.send(policies())
        XCTAssertEqual(sleeps.recorded, [4])
    }

    func test_a503OnAPOSTIsNeverRetried() async {
        StubProtocol.replies = ["policies": [.init(status: 503, body: ""), .init(status: 200, body: policyBody)]]
        let post = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies", body: Data("{}".utf8), scopes: scopes)
        await assertThrows(.serviceUnavailable(status: 503)) { try await client.send(post) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(sleeps.recorded, [])
    }

    func test_aReadOnlyPOSTGetsAGETsRetry() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        let read = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies", body: Data("{}".utf8),
                                scopes: scopes, readOnly: true)
        let response = try await client.send(read)
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(sleeps.recorded, [1])
        XCTAssertEqual(StubProtocol.requests.count, 2)
    }

    func test_readOnlyNeverMakesAPatchOrDeleteRetryable() async {
        for method in [GraphRequest.Method.patch, .delete] {
            StubProtocol.reset()
            StubProtocol.replies = ["policies": [
                .init(status: 429, body: "", headers: ["Retry-After": "1"]),
                .init(status: 200, body: policyBody),
            ]]
            let write = GraphRequest(method: method, path: "/identity/conditionalAccess/policies", body: Data("{}".utf8),
                                     scopes: scopes, readOnly: true)
            XCTAssertFalse(write.isRetryable)
            await assertThrows(.throttled(retryAfter: 1)) { try await client.send(write) }
            XCTAssertEqual(StubProtocol.requests.count, 1, method.rawValue)
        }
    }

    func test_a429SlowsTheNextReadToo() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "3"]),
            .init(status: 200, body: policyBody),
            .init(status: 200, body: policyBody),
        ]]
        _ = try await client.send(policies())
        _ = try await client.send(policies())
        XCTAssertEqual(sleeps.recorded.count, 2, "the second read waits out what is left of the first one's 429")
        XCTAssertEqual(sleeps.recorded.first, 3)
        XCTAssertGreaterThan(sleeps.recorded.last ?? 0, 2)
        XCTAssertLessThanOrEqual(sleeps.recorded.last ?? 0, 3)
    }

    func test_aWriteNeverWaitsForTheThrottle() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "3"]),
            .init(status: 200, body: policyBody),
            .init(status: 204, body: ""),
        ]]
        _ = try await client.send(policies())
        let write = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies", body: Data("{}".utf8), scopes: scopes)
        _ = try await client.send(write)
        XCTAssertEqual(sleeps.recorded, [3], "the write went when it was sent")
    }

    func test_jitterIsAddedToEveryWait() async throws {
        let jittered = GraphClient(
            auth: auth, session: StubProtocol.session(),
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            tracer: tracer, sleep: sleeps.sleeper(), jitter: { $0 / 2 })
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "4"]),
            .init(status: 200, body: policyBody),
        ]]
        _ = try await jittered.send(policies())
        XCTAssertEqual(sleeps.recorded, [6])
    }

    // MARK: throttling per workload (third review, S2)

    private func get(_ path: String) -> GraphRequest {
        GraphRequest(path: path, scopes: scopes)
    }

    private func hunting() -> GraphRequest {
        GraphRequest(method: .post, path: "/security/runHuntingQuery", body: Data("{}".utf8),
                     scopes: ["ThreatHunting.Read.All"], readOnly: true)
    }

    /// Every path the app sends today, through this client or its own session, and the
    /// workload it is held under after a 429.
    func test_theWorkloadIsThePathsFirstSegment() {
        let expected: [(String, String)] = [
            ("/admin/serviceAnnouncement/healthOverviews", "admin"),
            ("/admin/serviceAnnouncement/issues", "admin"),
            ("/admin/serviceAnnouncement/messages", "admin"),
            ("/applications", "applications"),
            ("/auditLogs/directoryAudits", "auditlogs"),
            ("/auditLogs/signIns", "auditlogs"),
            ("/deviceAppManagement/vppTokens", "deviceappmanagement"),
            ("/devices", "devices"),
            ("/deviceManagement/applePushNotificationCertificate", "devicemanagement"),
            ("/deviceManagement/managedDevices", "devicemanagement"),
            ("/deviceManagement/managedDevices/d1", "devicemanagement"),
            ("/deviceManagement/managedDevices/d1/retrieveDeviceLocalAdminAccountDetail", "devicemanagement"),
            ("/deviceManagement/managedDevices/d1/retrieveMacOSManagedDeviceLocalAdminAccountDetail", "devicemanagement"),
            ("/deviceManagement/managedDevices/d1/rotateLocalAdminPassword", "devicemanagement"),
            ("/directory/administrativeUnits", "directory"),
            ("/directory/administrativeUnits/a1/members/microsoft.graph.group", "directory"),
            ("/directory/deviceLocalCredentials/e1", "directory"),
            ("/directoryObjects/getByIds", "directoryobjects"),
            ("/directoryRoleTemplates", "directoryroletemplates"),
            ("/groups", "groups"),
            ("/groups/g1", "groups"),
            ("/groups/g1/members", "groups"),
            ("/groups/g1/owners", "groups"),
            ("/groups/g1/owners/$count", "groups"),
            ("/groups/g1/appRoleAssignments", "groups"),
            ("/groups/g1/members/$count", "groups"),
            ("/groups/g1/members/$ref", "groups"),
            ("/groups/g1/members/u1/$ref", "groups"),
            ("/identity/conditionalAccess/namedLocations", "identity"),
            ("/identity/conditionalAccess/policies", "identity"),
            ("/identityGovernance/privilegedAccess/group/assignmentApprovals/r1/stages/s1", "identitygovernance"),
            ("/identityGovernance/privilegedAccess/group/assignmentScheduleRequests", "identitygovernance"),
            ("/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/filterByCurrentUser(on='approver')", "identitygovernance"),
            ("/identityGovernance/privilegedAccess/group/eligibilitySchedules", "identitygovernance"),
            ("/identityGovernance/privilegedAccess/group/eligibilitySchedules/filterByCurrentUser(on='principal')", "identitygovernance"),
            ("/identityProtection/riskyUsers/u1", "identityprotection"),
            ("/informationProtection/bitlocker/recoveryKeys", "informationprotection"),
            ("/informationProtection/bitlocker/recoveryKeys/k1", "informationprotection"),
            ("/me/ownedObjects/microsoft.graph.group", "me"),
            ("/policies/roleManagementPolicies", "policies"),
            ("/roleManagement/directory/roleAssignmentApprovals/r1/steps/s1", "rolemanagement"),
            ("/roleManagement/directory/roleAssignmentScheduleInstances/filterByCurrentUser(on='principal')", "rolemanagement"),
            ("/roleManagement/directory/roleAssignmentScheduleRequests", "rolemanagement"),
            ("/roleManagement/directory/roleAssignmentScheduleRequests/filterByCurrentUser(on='approver')", "rolemanagement"),
            ("/roleManagement/directory/roleEligibilitySchedules/filterByCurrentUser(on='principal')", "rolemanagement"),
            ("/security/incidents", "security"),
            ("/security/incidents/i1", "security"),
            ("/security/runHuntingQuery", "security.hunting"),
            ("/security/microsoft.graph.security.runHuntingQuery", "security.hunting"),
            ("/security/secureScores", "security"),
            ("/servicePrincipals", "serviceprincipals"),
            ("/servicePrincipals/s1/oauth2PermissionGrants", "serviceprincipals"),
            ("/users", "users"),
            ("/users/u1", "users"),
            ("/users/u1/authentication/methods", "users"),
            ("/users/u1/authentication/temporaryAccessPassMethods", "users"),
            ("/users/u1/managedDevices", "users"),
            ("/users/u1/memberOf/microsoft.graph.group", "users"),
            ("/users/u1/revokeSignInSessions", "users"),
        ]
        for (path, workload) in expected {
            XCTAssertEqual(GraphClient.workload(of: path), workload, path)
            XCTAssertEqual(GraphClient.workload(of: GraphRequest(path: path, scopes: scopes).path), workload, path)
        }
        XCTAssertEqual(GraphClient.workload(of: "users/u1"), "users", "a path written without its slash")
        XCTAssertEqual(GraphClient.workload(of: "/DeviceManagement/managedDevices"), "devicemanagement", "case does not split a workload")
    }

    func test_a429FromHuntingNeverDelaysAReadOfTheSignInLog() async throws {
        StubProtocol.replies = [
            "runHuntingQuery": [.init(status: 429, body: "", headers: ["Retry-After": "30"])],
            "signIns": [.init(status: 200, body: policyBody)],
        ]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(hunting()) }
        let response = try await client.send(get("/auditLogs/signIns"))
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(sleeps.recorded, [], "the sign-in log is another workload and goes at once")
    }

    func test_a429FromAnIntuneFillNeverDelaysADirectoryRead() async throws {
        StubProtocol.replies = [
            "managedDevices": [.init(status: 429, body: "", headers: ["Retry-After": "45"])],
            "/users": [.init(status: 200, body: policyBody)],
        ]
        await assertThrows(.throttled(retryAfter: 45)) { try await client.send(get("/deviceManagement/managedDevices")) }
        _ = try await client.send(get("/users"))
        XCTAssertEqual(sleeps.recorded, [])
    }

    func test_aReadToTheSameWorkloadWaitsOutTheHold() async throws {
        StubProtocol.replies = [
            "incidents": [.init(status: 429, body: "", headers: ["Retry-After": "30"])],
            "secureScores": [.init(status: 200, body: policyBody)],
        ]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(get("/security/incidents")) }
        _ = try await client.send(get("/security/secureScores"))
        XCTAssertEqual(sleeps.recorded.count, 1, "the Secure Score read waits out what is left of the incidents 429")
        XCTAssertGreaterThan(sleeps.recorded.first ?? 0, 29)
        XCTAssertLessThanOrEqual(sleeps.recorded.first ?? 0, 30)
    }

    func test_aHoldWithinAWorkloadIsAtMostTheLongestHold() async throws {
        StubProtocol.replies = [
            "incidents": [.init(status: 429, body: "", headers: ["Retry-After": "300"])],
            "secureScores": [.init(status: 200, body: policyBody)],
        ]
        await assertThrows(.throttled(retryAfter: 300)) { try await client.send(get("/security/incidents")) }
        _ = try await client.send(get("/security/secureScores"))
        XCTAssertEqual(sleeps.recorded.count, 1)
        XCTAssertGreaterThan(sleeps.recorded.first ?? 0, GraphClient.longestHold - 1)
        XCTAssertLessThanOrEqual(sleeps.recorded.first ?? 0, GraphClient.longestHold)
    }

    /// Advanced hunting is its own workload (S2 review R1-1): its 429 holds neither the
    /// incidents read nor the Secure Score read, though both are under /security.
    func test_a429FromHuntingNeverDelaysIncidentsOrSecureScore() async throws {
        StubProtocol.replies = [
            "runHuntingQuery": [.init(status: 429, body: "", headers: ["Retry-After": "30"])],
            "incidents": [.init(status: 200, body: policyBody)],
            "secureScores": [.init(status: 200, body: policyBody)],
        ]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(hunting()) }
        _ = try await client.send(get("/security/incidents"))
        _ = try await client.send(get("/security/secureScores"))
        XCTAssertEqual(sleeps.recorded, [], "incidents and Secure Score go at once after hunting's 429")
    }

    /// And the other way: a 429 on incidents holds no hunting query.
    func test_a429FromIncidentsNeverDelaysHunting() async throws {
        StubProtocol.replies = [
            "incidents": [.init(status: 429, body: "", headers: ["Retry-After": "30"])],
            "runHuntingQuery": [.init(status: 200, body: policyBody)],
        ]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(get("/security/incidents")) }
        _ = try await client.send(hunting())
        XCTAssertEqual(sleeps.recorded, [], "a hunting query goes at once after the incidents 429")
    }

    /// A second hunting query still waits out the first one's 429.
    func test_a429FromHuntingHoldsTheNextHuntingQuery() async throws {
        StubProtocol.replies = [
            "runHuntingQuery": [.init(status: 429, body: "", headers: ["Retry-After": "30"]),
                                .init(status: 200, body: policyBody)],
        ]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(hunting()) }
        _ = try await client.send(hunting())
        XCTAssertEqual(sleeps.recorded.count, 1, "the next hunting query waits out what is left of the hold")
        XCTAssertGreaterThan(sleeps.recorded.first ?? 0, 29)
        XCTAssertLessThanOrEqual(sleeps.recorded.first ?? 0, 30)
    }

    /// A write is not sent again and never waits on a hold. Its 429 holds reads to its own
    /// workload, as it held every read before, and no other workload's.
    func test_aWrites429HoldsOnlyItsOwnWorkload() async throws {
        StubProtocol.replies = [
            "revokeSignInSessions": [.init(status: 429, body: "", headers: ["Retry-After": "3"])],
            "/users/u1/managedDevices": [.init(status: 200, body: policyBody)],
            "/identity/": [.init(status: 200, body: policyBody)],
        ]
        let write = GraphRequest(method: .post, path: "/users/u1/revokeSignInSessions", body: Data("{}".utf8),
                                 scopes: ["User.RevokeSessions.All"])
        await assertThrows(.throttled(retryAfter: 3)) { try await client.send(write) }
        XCTAssertEqual(StubProtocol.requests.count, 1, "the write is not sent again")
        _ = try await client.send(policies())
        XCTAssertEqual(sleeps.recorded, [], "Conditional Access is another workload")
        _ = try await client.send(get("/users/u1/managedDevices"))
        XCTAssertEqual(sleeps.recorded.count, 1, "a read of users waits out the write's 429")
        XCTAssertLessThanOrEqual(sleeps.recorded.first ?? 0, 3)
    }

    func test_aWriteNeverWaitsOnItsOwnWorkloadsHold() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "30"]),
            .init(status: 204, body: ""),
        ]]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(policies()) }
        let write = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies", body: Data("{}".utf8), scopes: scopes)
        _ = try await client.send(write)
        XCTAssertEqual(sleeps.recorded, [], "the write went when it was sent")
    }

    // MARK: diagnostics

    func test_aFailureRecordsTheRequestIdInTheTracer() async {
        StubProtocol.replies = ["policies": [
            .init(status: 403, body: "{}", headers: ["request-id": "11111111-2222-3333-4444-555555555555"]),
        ]]
        await assertThrows(.notAuthorized) { try await client.send(policies()) }
        XCTAssertEqual(tracer.attributableRequestId(httpStatus: 403), "11111111-2222-3333-4444-555555555555")
    }

    func test_aSuccessRecordsNothingInTheTracer() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 200, body: policyBody, headers: ["request-id": "11111111-2222-3333-4444-555555555555"]),
        ]]
        _ = try await client.send(policies())
        XCTAssertNil(tracer.attributableRequestId(httpStatus: nil))
    }

    func test_theObserverSeesTheTemplateAndNotThePath() async throws {
        StubProtocol.replies = ["users": [.init(status: 200, body: "{}")]]
        let request = GraphRequest(
            version: .beta,
            path: "/users/aaaaaaaa-1111-2222-3333-444455556666",
            template: "/users/{id}",
            scopes: ["User.Read.All"])
        _ = try await client.send(request)
        let record = try XCTUnwrap(records.all.last)
        XCTAssertEqual(record.template, "/users/{id}")
        XCTAssertEqual(record.version, .beta)
        XCTAssertEqual(record.method, .get)
        XCTAssertEqual(record.httpStatus, 200)
        XCTAssertEqual(record.retries, 0)
    }

    func test_theObserverSeesAFailureToo() async {
        StubProtocol.replies = ["policies": [.init(status: 500, body: "")]]
        await assertThrows(.serviceUnavailable(status: 500)) { try await client.send(policies()) }
        XCTAssertEqual(records.all.last?.httpStatus, 500)
        XCTAssertNil(records.all.last?.urlErrorCode, "an answer, not a URL failure")
    }

    /// Loop task 36. A request the URL system failed reaches the record with its code, so a
    /// report says offline, dropped, timed out or cut off rather than only no answer. The
    /// error the caller sees is unchanged.
    func test_theObserverSeesTheURLSystemsCodeForAFailureWithoutAnAnswer() async {
        let cases: [(URLError.Code, GraphError, Int)] = [
            (.networkConnectionLost, .transport(status: -1), -1005),
            (.notConnectedToInternet, .transport(status: -1), -1009),
            (.timedOut, .transport(status: -1), -1001),
            (.cancelled, .cancelled, -999),
        ]
        for (failure, thrown, code) in cases {
            StubProtocol.replies = ["policies": [.init(status: 0, body: "", failure: failure)]]
            await assertThrows(thrown) { try await client.send(policies()) }
            let record = records.all.last
            XCTAssertNil(record?.httpStatus, "\(code)")
            XCTAssertEqual(record?.urlErrorCode, code)
        }
    }

    // MARK: auth

    /// A refused refresh is carried through with where it was heard, sent nowhere (M4). Until
    /// M4 it read as consent required, so a module's screen said a permission was missing.
    func test_aRefusedRefreshIsCarriedThroughWithWhereItWasHeard() async {
        auth.failures = ["Policy.Read.All": .sessionEnded(.home)]
        await assertThrows(.sessionEnded(.home)) { try await client.send(policies()) }
        auth.failures = ["Policy.Read.All": .sessionEnded(.customer("Contoso Ltd."))]
        await assertThrows(.sessionEnded(.customer("Contoso Ltd."))) { try await client.send(policies()) }
        auth.failures = ["Policy.Read.All": .sessionEnded(.customer(nil))]
        await assertThrows(.sessionEnded(.customer(nil))) {
            try await client.collection(Policy.self, from: policies())
        }
        XCTAssertTrue(StubProtocol.requests.isEmpty)
        XCTAssertEqual(GraphError.sessionEnded(.home).sessionEndHeard, .home)
        XCTAssertNil(GraphError.consentRequired.sessionEndHeard)
        XCTAssertEqual(SessionEndHeard.carried(by: GraphError.sessionEnded(.customer("Contoso"))), .customer("Contoso"))
        XCTAssertEqual(SessionEndHeard.carried(by: AuthError.sessionEnded(.home)), .home)
        XCTAssertNil(SessionEndHeard.carried(by: GraphError.consentRequired))
    }

    /// The other refusals the sign-in gives silently read as before: consent required.
    func test_theOtherSilentRefusalsStillReadAsConsentRequired() async {
        for refusal in [AuthError.consentRequired, .interactionRequired, .noAccount] {
            auth.failures = ["Policy.Read.All": refusal]
            await assertThrows(.consentRequired) { try await client.send(policies()) }
        }
        XCTAssertTrue(StubProtocol.requests.isEmpty)
    }

    func test_aConsentFailureFromAuthNeverReachesTheNetwork() async {
        auth.failures = ["Policy.Read.All": .consentRequired]
        await assertThrows(.consentRequired) { try await client.send(policies()) }
        XCTAssertTrue(StubProtocol.requests.isEmpty)
        XCTAssertNil(records.all.last?.httpStatus)
    }

    func test_aCancelledSignInIsCancelled() async {
        auth.failures = ["Policy.Read.All": .userCancelled]
        await assertThrows(.cancelled) { try await client.send(policies()) }
        XCTAssertTrue(StubProtocol.requests.isEmpty)
    }

    // MARK: paging

    func test_aCollectionFollowsTheNextLink() async throws {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: first), .init(status: 200, body: second)]]
        let page = try await client.collection(Policy.self, from: policies())
        XCTAssertEqual(page.items.map(\.id), ["p1", "p2"])
        XCTAssertFalse(page.truncated)
        XCTAssertEqual(StubProtocol.requests.count, 2)
        XCTAssertTrue(StubProtocol.requests.last?.url?.absoluteString.contains("skiptoken=abc") == true)
    }

    func test_aCollectionAsksForOneTokenForTheWholeWalk() async throws {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=def"}"#
        let third = #"{"value":[{"id":"p3","displayName":"C"}]}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: first), .init(status: 200, body: second), .init(status: 200, body: third)]]
        let page = try await client.collection(Policy.self, from: policies())
        XCTAssertEqual(page.items.map(\.id), ["p1", "p2", "p3"])
        XCTAssertEqual(auth.calls.count, 1, "three pages, one token")
        XCTAssertEqual(Set(StubProtocol.requests.compactMap { $0.value(forHTTPHeaderField: "Authorization") }).count, 1)
    }

    func test_aCollectionStopsAtThePageBudgetAndSaysSo() async throws {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: first)]]
        let page = try await client.collection(Policy.self, from: policies(), maxPages: 1)
        XCTAssertEqual(page.items.map(\.id), ["p1"])
        XCTAssertTrue(page.truncated)
        XCTAssertEqual(page.nextLink?.absoluteString.contains("skiptoken=abc"), true)
        XCTAssertEqual(StubProtocol.requests.count, 1)
    }

    // Third review W1: a walk out when the session ends sends no further page with its token.
    func test_aWalkStopsBetweenPagesOnceItsSessionHasEnded() async {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: first), .init(status: 200, body: second)]]
        let ledger = self.ledger!
        StubProtocol.onRequest = { count in if count == 1 { ledger.endSession() } }
        // No answer from Microsoft kept for the session: cancelled (loop task 42c).
        await assertThrows(.cancelled) { try await client.collection(Policy.self, from: policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1, "no page after the end")
        XCTAssertEqual(auth.calls.count, 1, "nor a token asked for one")
    }

    /// A session begun after the end, the same person's included, is not the walk's.
    func test_aWalkDoesNotCarryOnIntoASessionBegunAfterItsOwnEnded() async {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: first), .init(status: 200, body: second)]]
        let ledger = self.ledger!
        let person = auth.account.id
        StubProtocol.onRequest = { count in
            if count == 1 { ledger.endSession(); _ = ledger.began(for: person, holder: UUID()) }
        }
        await assertThrows(.cancelled) { try await client.collection(Policy.self, from: policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
    }

    /// A walk that continues from a next-page link checks the same way.
    func test_aWalkFromANextLinkStopsOnceItsSessionHasEnded() async {
        let start = URL(string: "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc")!
        let second = #"{"value":[{"id":"p2","displayName":"B"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=def"}"#
        let third = #"{"value":[{"id":"p3","displayName":"C"}]}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: second), .init(status: 200, body: third)]]
        let ledger = self.ledger!
        StubProtocol.onRequest = { count in if count == 1 { ledger.endSession() } }
        await assertThrows(.cancelled) { try await client.collection(Policy.self, at: start, like: policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
    }

    /// A sign-in that begins in another window while the walk is out ends nothing: the walk
    /// carries on, as before.
    func test_aWalkInAStandingSessionCarriesOn() async throws {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: first), .init(status: 200, body: second)]]
        let ledger = self.ledger!
        let person = auth.account.id
        StubProtocol.onRequest = { count in if count == 1 { _ = ledger.began(for: person, holder: UUID()) } }
        let page = try await client.collection(Policy.self, from: policies())
        XCTAssertEqual(page.items.map(\.id), ["p1", "p2"])
        XCTAssertEqual(StubProtocol.requests.count, 2)
    }

    // Q7's review: a 429, 503 or 504 is asked again with the token already in hand, after a
    // wait. Once the session that token belongs to has ended, it is not sent again.
    func test_aRetryIsNotSentOnceTheSessionHasEnded() async {
        for status in [429, 503, 504] {
            StubProtocol.reset()
            StubProtocol.replies = ["policies": [
                .init(status: status, body: "", headers: ["Retry-After": "1"]),
                .init(status: 200, body: policyBody),
            ]]
            let ledger = self.ledger!
            StubProtocol.onRequest = { count in if count == 1 { ledger.endSession() } }
            await assertThrows(.cancelled) { try await client.send(policies()) }
            XCTAssertEqual(StubProtocol.requests.count, 1, "not sent again after the end: \(status)")
        }
    }

    /// A page of a walk retries only while the walk's session stands, the first page and a
    /// later one alike.
    func test_aPagesRetryIsNotSentOnceTheWalksSessionHasEnded() async {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        StubProtocol.replies = ["policies": [
            .init(status: 200, body: first),
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: second),
        ]]
        let ledger = self.ledger!
        StubProtocol.onRequest = { count in if count == 2 { ledger.endSession() } }
        await assertThrows(.cancelled) { try await client.collection(Policy.self, from: policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 2, "the held token is not sent again")
        XCTAssertEqual(auth.calls.count, 1)
    }

    /// A session begun after the end, the same person's included, is not the request's.
    func test_aRetryDoesNotCarryOnIntoASessionBegunAfterItsOwnEnded() async {
        StubProtocol.replies = ["policies": [
            .init(status: 503, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        let ledger = self.ledger!
        let person = auth.account.id
        StubProtocol.onRequest = { count in
            if count == 1 { ledger.endSession(); _ = ledger.began(for: person, holder: UUID()) }
        }
        await assertThrows(.cancelled) { try await client.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
    }

    /// In a standing session the retry goes as before, a sign-in beginning elsewhere
    /// included.
    func test_aRetryInAStandingSessionGoesAsBefore() async throws {
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        let ledger = self.ledger!
        let person = auth.account.id
        StubProtocol.onRequest = { count in if count == 1 { _ = ledger.began(for: person, holder: UUID()) } }
        let response = try await client.send(policies())
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(StubProtocol.requests.count, 2)
    }

    /// A page waits out its workload's hold, up to a minute, with the walk's token in hand.
    /// A session that ended during that wait sends nothing more (Q23a review, R1-2).
    func test_aPageWaitingOutAHoldIsNotSentOnceTheWalksSessionHasEnded() async {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/security/secureScores?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        StubProtocol.replies = [
            "incidents": [.init(status: 429, body: "", headers: ["Retry-After": "30"])],
            "secureScores": [.init(status: 200, body: first), .init(status: 200, body: second)],
        ]
        let ledger = self.ledger!
        let waits = SleepLog()
        let counted = waits.sleeper()
        // The second wait is page two's: the session ends while it waits.
        let sleeper: GraphClient.Sleeper = { seconds in
            try await counted(seconds)
            if waits.recorded.count == 2 { ledger.endSession() }
        }
        let client = GraphClient(
            auth: auth, session: StubProtocol.session(),
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: records.observer(), tracer: tracer, sleep: sleeper, jitter: { _ in 0 }, ledger: ledger)
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(get("/security/incidents")) }
        await assertThrows(.cancelled) {
            try await client.collection(Policy.self, from: get("/security/secureScores"))
        }
        XCTAssertEqual(waits.recorded.count, 2, "both pages waited out the incidents hold")
        XCTAssertEqual(StubProtocol.requests.count, 2, "the incidents read and page one; page two is not sent")
    }

    func test_aNextLinkToAnotherHostIsNeverFollowed() async {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com.example.net/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        StubProtocol.replies = ["policies": [.init(status: 200, body: first)]]
        await assertThrows(.decodeFailure) { try await client.collection(Policy.self, from: policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
    }

    func test_onlyHttpsGraphLinksArePageLinks() {
        XCTAssertTrue(GraphClient.isPageLink(URL(string: "https://graph.microsoft.com/v1.0/x?$skiptoken=a")!))
        XCTAssertTrue(GraphClient.isPageLink(URL(string: "https://GRAPH.microsoft.com/beta/x")!))
        XCTAssertFalse(GraphClient.isPageLink(URL(string: "http://graph.microsoft.com/v1.0/x")!))
        XCTAssertFalse(GraphClient.isPageLink(URL(string: "https://graph.microsoft.com.example.net/v1.0/x")!))
        XCTAssertFalse(GraphClient.isPageLink(URL(string: "https://example.com/graph.microsoft.com")!))
    }

    // MARK: the session's end (loop task 35)

    /// A 429, and the session ends (a sign-out or a switch) during Graph's wait: the retry
    /// after the wait sends nothing on the invalidated connection, which would stop the app,
    /// and the read ends as a cancellation. A real URLSession, really invalidated.
    func test_aSessionEndingDuringA429WaitSendsNoSecondRequest() async {
        let connection = SessionConnection(StubProtocol.session())
        let waited = SleepLog()
        let client = GraphClient(
            auth: auth, connection: connection,
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            tracer: tracer,
            sleep: { seconds in
                _ = try await waited.sleeper()(seconds)
                connection.end()
            },
            jitter: { _ in 0 },
            ledger: ledger)
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "3"]),
            .init(status: 200, body: policyBody),
        ]]
        await assertThrows(.cancelled) { try await client.send(policies()) }
        XCTAssertEqual(waited.recorded, [3], "it waited as Graph asked")
        XCTAssertEqual(StubProtocol.requests.count, 1, "no second request after the end")
        XCTAssertTrue(connection.hasEnded)
    }

    /// After the end nothing is asked of the sign-in and nothing is sent, a write included:
    /// nothing went, so the write is cancelled, not "no answer".
    func test_anEndedConnectionAsksForNoTokenAndSendsNothing() async {
        let connection = SessionConnection(StubProtocol.session())
        let client = GraphClient(auth: auth, connection: connection, tracer: tracer, sleep: sleeps.sleeper(),
                                 jitter: { _ in 0 }, ledger: ledger)
        StubProtocol.replies = ["policies": [.init(status: 200, body: policyBody)]]
        connection.end()
        await assertThrows(.cancelled) { try await client.send(policies()) }
        let write = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies",
                                 body: Data("{}".utf8), scopes: scopes)
        await assertThrows(.cancelled) { try await client.send(write) }
        XCTAssertEqual(StubProtocol.requests.count, 0)
        XCTAssertTrue(auth.calls.isEmpty, "no token asked for")
    }

    // MARK: what the record says a failure was (loop task 42)

    /// A read cut off while it was out, and one whose task was cancelled, end as a
    /// cancellation in the record, with -999 where the URL system gave it.
    func test_aCutOffReadIsRecordedAsCancelled() async {
        StubProtocol.replies = ["policies": [.init(status: 0, body: "", failure: .cancelled)]]
        await assertThrows(.cancelled) { try await client.send(policies()) }
        XCTAssertEqual(records.all.last?.cancelled, true)
        XCTAssertEqual(records.all.last?.urlErrorCode, -999)
        XCTAssertNil(records.all.last?.httpStatus)
    }

    /// A read refused because its session's connection had ended, before it was sent and on
    /// a 429's retry after the end: a cancellation in the record, with no URL code, which is
    /// what tells it apart from a failed sign-in or a dropped connection.
    func test_aReadRefusedAfterTheEndIsRecordedAsCancelled() async {
        let connection = SessionConnection(StubProtocol.session())
        let client = GraphClient(auth: auth, connection: connection, observer: records.observer(), tracer: tracer,
                                 sleep: sleeps.sleeper(), jitter: { _ in 0 }, ledger: ledger)
        connection.end()
        await assertThrows(.cancelled) { try await client.send(policies()) }
        XCTAssertEqual(records.all.last?.cancelled, true)
        XCTAssertNil(records.all.last?.urlErrorCode)
        XCTAssertNil(records.all.last?.httpStatus)

        let retried = SessionConnection(StubProtocol.session())
        let retrying = GraphClient(
            auth: auth, connection: retried,
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: records.observer(), tracer: tracer,
            sleep: { _ in retried.end() }, jitter: { _ in 0 }, ledger: ledger)
        StubProtocol.replies = ["policies": [.init(status: 429, body: "", headers: ["Retry-After": "3"])]]
        await assertThrows(.cancelled) { try await retrying.send(policies()) }
        XCTAssertEqual(records.all.last?.cancelled, true)
        XCTAssertEqual(records.all.last?.httpStatus, 429, "the status the first attempt met")
        XCTAssertNil(records.all.last?.urlErrorCode)
    }

    /// A dropped connection, a timeout and offline are not cancellations; nor is a 409, nor a
    /// sign-in that failed for its own reason.
    func test_aDroppedConnectionAnAnsweredRefusalAndAFailedSignInAreNotCancelled() async {
        for failure in [URLError.Code.networkConnectionLost, .timedOut, .notConnectedToInternet] {
            StubProtocol.replies = ["policies": [.init(status: 0, body: "", failure: failure)]]
            await assertThrows(.transport(status: -1)) { try await client.send(policies()) }
            XCTAssertEqual(records.all.last?.cancelled, false, "\(failure)")
            XCTAssertEqual(records.all.last?.urlErrorCode, failure.rawValue)
        }
        StubProtocol.replies = ["policies": [.init(status: 409, body: "{}")]]
        await assertThrows(.transport(status: 409)) { try await client.send(policies()) }
        XCTAssertEqual(records.all.last?.cancelled, false)
        XCTAssertEqual(records.all.last?.httpStatus, 409)

        auth.failures = ["Policy.Read.All": .underlying("library")]
        await assertThrows(.transport(status: -1)) { try await client.send(policies()) }
        XCTAssertEqual(records.all.last?.cancelled, false)
        XCTAssertNil(records.all.last?.urlErrorCode)
    }

    /// A sign-in that did not finish is the client's cancellation, and the record says so.
    func test_aCancelledSignInIsRecordedAsCancelled() async {
        auth.failures = ["Policy.Read.All": .userCancelled]
        await assertThrows(.cancelled) { try await client.send(policies()) }
        XCTAssertEqual(records.all.last?.cancelled, true)
    }

    /// The token's session ended in the ledger by Microsoft while its connection stood,
    /// during a 429's wait and during a workload's hold: the call throws the session's end,
    /// as the sign-in does when it meets it, sends nothing more, and the record says why,
    /// where it said throttled after the 429 and gave nothing at all after the hold (loop
    /// task 42, R1-1). Until loop task 42b it threw consent required.
    func test_aReadRefusedByTheLedgerSaysSoInTheRecord() async {
        let ends = microsoftEnds()
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        StubProtocol.onRequest = { count in if count == 1 { ends() } }
        await assertThrows(.sessionEnded(.home)) { try await client.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(records.all.last?.refusal, .tokensSessionEnded)
        XCTAssertEqual(records.all.last?.httpStatus, 429, "the status the first attempt met")
        XCTAssertNil(records.all.last?.urlErrorCode)

        StubProtocol.reset()
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "30"]),
            .init(status: 200, body: policyBody),
        ]]
        let endsDuringTheHold = microsoftEnds()
        let holding = GraphClient(
            auth: auth, session: StubProtocol.session(),
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: records.observer(), tracer: tracer,
            sleep: { _ in endsDuringTheHold() }, jitter: { _ in 0 }, ledger: ledger, sessionEnds: sessionEnds)
        await assertThrows(.throttled(retryAfter: 30)) { try await holding.send(policies()) }
        await assertThrows(.sessionEnded(.home)) { try await holding.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1, "the read waiting out the hold is not sent")
        XCTAssertEqual(records.all.last?.refusal, .tokensSessionEnded)
        XCTAssertNil(records.all.last?.httpStatus)
        // Microsoft's end found after the wait, before the first send: never sent, the
        // report's sent=no (L7's review, R1-6).
        XCTAssertEqual(records.all.last?.endedBeforeSending, true)
        XCTAssertEqual(records.all.last?.neverSent, true)
    }

    /// The ledger moved with no answer from Microsoft kept for the session (a sign-out or an
    /// erase in another window, this connection still standing), at each of the three places
    /// the client refuses for it: a workload's hold, a retry, and a walk between pages. Each
    /// throws cancelled, and the record says cancelled, where both said consent required
    /// (loop task 42c, Connor's "Treat as cancelled"). An answer kept for an earlier session
    /// is not this session's.
    func test_aLedgerRefusalWithNoEndFromMicrosoftIsCancelledAtEverySite() async {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        for keptEarlier in [false, true] {
            // A retry after a 429.
            dropFixture(); makeFixture()
            var ledger = self.ledger!
            if keptEarlier { sessionEnds.keep(.ended, endingSession: ledger.ended); ledger.endSession() }
            StubProtocol.replies = ["policies": [
                .init(status: 429, body: "", headers: ["Retry-After": "1"]),
                .init(status: 200, body: policyBody),
            ]]
            let retryLedger = ledger
            StubProtocol.onRequest = { count in if count == 1 { retryLedger.endSession() } }
            await assertThrows(.cancelled) { try await client.send(policies()) }
            XCTAssertEqual(StubProtocol.requests.count, 1, "retry, kept earlier \(keptEarlier): not sent again")
            XCTAssertEqual(records.all.last?.refusal, .cancelled)
            XCTAssertEqual(records.all.last?.httpStatus, 429)

            // A workload's hold.
            dropFixture(); makeFixture()
            ledger = self.ledger!
            if keptEarlier { sessionEnds.keep(.ended, endingSession: ledger.ended); ledger.endSession() }
            let holdLedger = ledger
            StubProtocol.replies = ["policies": [.init(status: 429, body: "", headers: ["Retry-After": "30"])]]
            let holding = GraphClient(
                auth: auth, session: StubProtocol.session(),
                retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
                observer: records.observer(), tracer: tracer,
                sleep: { _ in holdLedger.endSession() }, jitter: { _ in 0 }, ledger: ledger, sessionEnds: sessionEnds)
            await assertThrows(.throttled(retryAfter: 30)) { try await holding.send(policies()) }
            await assertThrows(.cancelled) { try await holding.send(policies()) }
            XCTAssertEqual(StubProtocol.requests.count, 1, "hold, kept earlier \(keptEarlier): the read is not sent")
            XCTAssertEqual(records.all.last?.refusal, .cancelled)
            XCTAssertNil(records.all.last?.httpStatus)

            // A walk, between pages.
            dropFixture(); makeFixture()
            ledger = self.ledger!
            if keptEarlier { sessionEnds.keep(.ended, endingSession: ledger.ended); ledger.endSession() }
            let walkLedger = ledger
            StubProtocol.replies = ["policies": [.init(status: 200, body: first), .init(status: 200, body: second)]]
            StubProtocol.onRequest = { count in if count == 1 { walkLedger.endSession() } }
            await assertThrows(.cancelled) { try await client.collection(Policy.self, from: policies()) }
            XCTAssertEqual(StubProtocol.requests.count, 1, "walk, kept earlier \(keptEarlier): no page after the end")
            XCTAssertEqual(auth.calls.count, 1)
            // Between pages nothing is sent, so the client writes no call line for the page it
            // refused, here as for Microsoft's end in 42b: the one line is the first page's,
            // and the screen's own line records the cancel.
            XCTAssertEqual(records.all.count, 1, "walk, kept earlier \(keptEarlier): no line for a page not sent")
            XCTAssertNil(records.all.last?.refusal)
            XCTAssertEqual(records.all.last?.httpStatus, 200)
        }
    }

    /// An end held while a sign-in was open, then the session ending in the ledger, then a
    /// read refused by the ledger as the first thing to read the record: Microsoft's end,
    /// not the cancelled of a sign-out (loop task 42c, from 42b's review). It fell to the
    /// cancelled case while the record compared the session before carrying the held end out.
    func test_aHeldEndIsTheSessionsEndAtTheFirstLedgerRefusal() async {
        let ledger = self.ledger!
        let sessionEnds = self.sessionEnds!
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        StubProtocol.onRequest = { count in
            guard count == 1 else { return }
            _ = ledger.ask(through: .read, interactive: true)           // a sign-in open
            sessionEnds.hold(.ended, endingSession: ledger.ended, in: ledger)
            ledger.endSession()                                          // a sign-out elsewhere
        }
        await assertThrows(.sessionEnded(.home)) { try await client.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(records.all.last?.refusal, .tokensSessionEnded)
    }

    /// The ledger never refuses a write (loop task 42c, item 9). A POST sent while its
    /// workload is held after a 429, with the ledger moved since, Microsoft's end kept for
    /// that session or not: it does not wait out the hold, is not refused by the ledger, and
    /// goes to the sign-in and then to Graph exactly once, as before; Graph's answer is what
    /// comes back, and the record says only its status.
    func test_theLedgerNeverRefusesAWrite() async throws {
        for microsofts in [false, true] {
            dropFixture(); makeFixture()
            let ledger = self.ledger!
            StubProtocol.replies = [
                "deviceCategories": [.init(status: 429, body: "", headers: ["Retry-After": "30"])],
                "rebootNow": [.init(status: 204, body: "")],
            ]
            await assertThrows(.throttled(retryAfter: 30)) {
                try await client.send(GraphRequest(path: "/deviceManagement/deviceCategories", scopes: scopes))
            }
            XCTAssertTrue(sleeps.recorded.isEmpty, "a wait longer than the client keeps is not waited")
            if microsofts { sessionEnds.keep(.ended, endingSession: ledger.ended) }
            ledger.endSession()

            let write = GraphRequest(method: .post, path: "/deviceManagement/managedDevices/dev-1/rebootNow",
                                     template: "/deviceManagement/managedDevices/{id}/rebootNow",
                                     scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"])
            XCTAssertFalse(write.isRetryable)
            XCTAssertEqual(GraphClient.workload(of: write.path), GraphClient.workload(of: "/deviceManagement/deviceCategories"),
                           "the write's workload is the one held")
            let response = try await client.sendUnvalidated(write)
            XCTAssertEqual(response.status, 204, "Microsoft's end kept: \(microsofts)")
            XCTAssertTrue(sleeps.recorded.isEmpty, "the write did not wait out the hold")
            XCTAssertEqual(StubProtocol.requests.count, 2, "the read, then the write once")
            XCTAssertEqual(auth.calls.filter { $0.scopes == write.scopes }.count, 1, "its token asked for once")
            XCTAssertNil(records.all.last?.refusal, "not refused by the ledger")
            XCTAssertEqual(records.all.last?.httpStatus, 204)
            XCTAssertEqual(records.all.last?.method, .post)

            // Refused only as before: a 429 on the write comes back once, not retried, not waited.
            StubProtocol.replies["rebootNow"] = [.init(status: 429, body: "", headers: ["Retry-After": "1"])]
            let refused = try await client.sendUnvalidated(write)
            XCTAssertEqual(refused.status, 429)
            XCTAssertEqual(StubProtocol.requests.count, 3, "sent once more for the second write, and not again")
            XCTAssertTrue(sleeps.recorded.isEmpty)
            XCTAssertNil(records.all.last?.refusal)
        }
    }

    /// Every place the client refuses a request because the ledger says Microsoft ended the
    /// token's session, its connection still standing, throws that end with where it was
    /// heard: a 429's or a 503's retry, a page's retry, a workload's hold, and a walk between
    /// pages. An end heard in a customer names none (the record names nobody), and an erase
    /// is heard at home (loop task 42b).
    func test_everyLedgerRefusalThrowsTheSessionsEndWithWhereItWasHeard() async {
        let first = #"{"value":[{"id":"p1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc"}"#
        let second = #"{"value":[{"id":"p2","displayName":"B"}]}"#
        let heardAs: [(SessionStanding, SessionEndHeard)] = [
            (.ended, .home), (.endedInCustomer, .customer(nil)), (.disabled, .home),
        ]
        for (standing, heard) in heardAs {
            // A retry after a 429 or a 503.
            for status in [429, 503] {
                dropFixture(); makeFixture()
                let ends = microsoftEnds(standing)
                StubProtocol.replies = ["policies": [
                    .init(status: status, body: "", headers: ["Retry-After": "1"]),
                    .init(status: 200, body: policyBody),
                ]]
                StubProtocol.onRequest = { count in if count == 1 { ends() } }
                await assertThrows(.sessionEnded(heard)) { try await client.send(policies()) }
                XCTAssertEqual(StubProtocol.requests.count, 1, "\(standing) \(status): not sent again")
                XCTAssertEqual(records.all.last?.refusal, .tokensSessionEnded)
            }

            // A walk, between pages.
            dropFixture(); makeFixture()
            let endsBetweenPages = microsoftEnds(standing)
            StubProtocol.replies = ["policies": [.init(status: 200, body: first), .init(status: 200, body: second)]]
            StubProtocol.onRequest = { count in if count == 1 { endsBetweenPages() } }
            await assertThrows(.sessionEnded(heard)) { try await client.collection(Policy.self, from: policies()) }
            XCTAssertEqual(StubProtocol.requests.count, 1, "\(standing): no page after the end")
            XCTAssertEqual(auth.calls.count, 1)

            // A page's retry.
            dropFixture(); makeFixture()
            let endsInAPagesWait = microsoftEnds(standing)
            StubProtocol.replies = ["policies": [
                .init(status: 200, body: first),
                .init(status: 429, body: "", headers: ["Retry-After": "1"]),
                .init(status: 200, body: second),
            ]]
            StubProtocol.onRequest = { count in if count == 2 { endsInAPagesWait() } }
            await assertThrows(.sessionEnded(heard)) { try await client.collection(Policy.self, from: policies()) }
            XCTAssertEqual(StubProtocol.requests.count, 2, "\(standing): the held token is not sent again")
            XCTAssertEqual(records.all.last?.refusal, .tokensSessionEnded)

            // A workload's hold.
            dropFixture(); makeFixture()
            let endsDuringTheHold = microsoftEnds(standing)
            StubProtocol.replies = ["policies": [.init(status: 429, body: "", headers: ["Retry-After": "30"])]]
            let holding = GraphClient(
                auth: auth, session: StubProtocol.session(),
                retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
                observer: records.observer(), tracer: tracer,
                sleep: { _ in endsDuringTheHold() }, jitter: { _ in 0 }, ledger: ledger, sessionEnds: sessionEnds)
            await assertThrows(.throttled(retryAfter: 30)) { try await holding.send(policies()) }
            await assertThrows(.sessionEnded(heard)) { try await holding.send(policies()) }
            XCTAssertEqual(StubProtocol.requests.count, 1, "\(standing): the read waiting out the hold is not sent")
            XCTAssertEqual(records.all.last?.refusal, .tokensSessionEnded)
            XCTAssertNil(records.all.last?.httpStatus)
        }
    }

    /// A sign-out ends the connection before the ledger, and stays a cancellation even when
    /// an answer from Microsoft was kept for that session (loop task 42b).
    func test_anEndedConnectionStaysCancelledWhateverTheLedgerHeard() async {
        let ends = microsoftEnds()
        let retried = SessionConnection(StubProtocol.session())
        let retrying = GraphClient(
            auth: auth, connection: retried,
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: records.observer(), tracer: tracer,
            sleep: { _ in retried.end(); ends() }, jitter: { _ in 0 }, ledger: ledger, sessionEnds: sessionEnds)
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        await assertThrows(.cancelled) { try await retrying.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(records.all.last?.refusal, .cancelled)
    }

    /// A write is never held or retried, so the ledger never refuses one here: it goes to the
    /// sign-in, which refuses it once the session has ended, and nothing is sent, nor sent
    /// again (loop task 42b).
    func test_aWriteAfterMicrosoftsEndIsSentNowhere() async {
        let ends = microsoftEnds()
        StubProtocol.replies = ["policies": [.init(status: 429, body: "", headers: ["Retry-After": "30"])]]
        await assertThrows(.throttled(retryAfter: 30)) { try await client.send(policies()) }
        ends()
        for refusal in [AuthError.noAccount, .sessionEnded(.home)] {
            auth.failures = ["Policy.ReadWrite.ConditionalAccess": refusal]
            let write = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies",
                                     body: Data("{}".utf8), scopes: ["Policy.ReadWrite.ConditionalAccess"])
            do {
                _ = try await client.sendUnvalidated(write)
                XCTFail("a write after the end was sent")
            } catch {}
        }
        XCTAssertEqual(StubProtocol.requests.count, 1, "only the read before the end")
        XCTAssertEqual(auth.calls.filter { $0.scopes == ["Policy.ReadWrite.ConditionalAccess"] }.count, 2,
                       "each write asked for its token once, and was not asked again")
    }

    /// A sign-out ends the connection before the ledger. A read asleep in a 429's wait or a
    /// workload's hold then is cancelled, as the send would have been, not refused as
    /// consent required (loop task 42, R1-1).
    func test_aReadAsleepWhenTheConnectionAndLedgerEndIsCancelled() async {
        let ledger = self.ledger!
        let retried = SessionConnection(StubProtocol.session())
        let retrying = GraphClient(
            auth: auth, connection: retried,
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: records.observer(), tracer: tracer,
            sleep: { _ in retried.end(); ledger.endSession() }, jitter: { _ in 0 }, ledger: ledger)
        StubProtocol.replies = ["policies": [
            .init(status: 429, body: "", headers: ["Retry-After": "1"]),
            .init(status: 200, body: policyBody),
        ]]
        await assertThrows(.cancelled) { try await retrying.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(records.all.last?.refusal, .cancelled)
        XCTAssertEqual(records.all.last?.httpStatus, 429)

        StubProtocol.reset()
        let held = SessionConnection(StubProtocol.session())
        let holding = GraphClient(
            auth: auth, connection: held,
            retryPolicy: GraphRetryPolicy(maxRetries: 2, maxWait: 10, defaultWait: 2),
            observer: records.observer(), tracer: tracer,
            sleep: { _ in held.end(); ledger.endSession() }, jitter: { _ in 0 }, ledger: ledger)
        StubProtocol.replies = ["policies": [.init(status: 429, body: "", headers: ["Retry-After": "30"])]]
        await assertThrows(.throttled(retryAfter: 30)) { try await holding.send(policies()) }
        await assertThrows(.cancelled) { try await holding.send(policies()) }
        XCTAssertEqual(StubProtocol.requests.count, 1)
        XCTAssertEqual(records.all.last?.refusal, .cancelled)
        XCTAssertNil(records.all.last?.httpStatus)
    }

    /// The sign-in's refusals say what they were in the record, as the error thrown does
    /// (loop task 42, R1-2). A token request that failed for its own reason says so too,
    /// `signInFailed`, where it left the refusal empty and read as a Graph request that got
    /// no answer (C2, item 20).
    func test_aRefusedTokenSaysWhyInTheRecord() async {
        let cases: [(AuthError, GraphError, GraphCallRefusal?)] = [
            (.consentRequired, .consentRequired, .consentRequired),
            (.interactionRequired, .consentRequired, .consentRequired),
            (.noAccount, .consentRequired, .consentRequired),
            (.sessionEnded(.home), .sessionEnded(.home), .signInSessionEnded),
            (.userCancelled, .cancelled, .cancelled),
            // Loop task 43: carried through as what it is, where it was cancelled.
            (.differentAccount, .differentAccount, .differentAccount),
            (.tenantMismatch, .transport(status: -1), .signInFailed),
            (.underlying("library"), .transport(status: -1), .signInFailed),
        ]
        for (refused, thrown, recorded) in cases {
            auth.failures = ["Policy.Read.All": refused]
            await assertThrows(thrown) { try await client.send(policies()) }
            XCTAssertEqual(records.all.last?.refusal, recorded, "\(refused)")
            XCTAssertNil(records.all.last?.httpStatus)
            XCTAssertNil(records.all.last?.urlErrorCode)
        }
        XCTAssertTrue(StubProtocol.requests.isEmpty)
    }

    /// A write's 401 stays what its status says in the record, though it throws consent
    /// required: nothing the client decided itself.
    func test_aWritesRefusalByStatusLeavesTheRecordsRefusalEmpty() async {
        StubProtocol.replies = ["policies": [.init(status: 401, body: "{}")]]
        let write = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies",
                                 body: Data("{}".utf8), scopes: scopes)
        await assertThrows(.consentRequired) { try await client.send(write) }
        XCTAssertNil(records.all.last?.refusal)
        XCTAssertEqual(records.all.last?.httpStatus, 401)
    }

    /// A write cut off may have reached Microsoft, so it ends as no answer and the record
    /// keeps it a transport failure with its -999 (R2-21).
    func test_aCutOffWriteIsNotRecordedAsCancelled() async {
        StubProtocol.replies = ["policies": [.init(status: 0, body: "", failure: .cancelled)]]
        let write = GraphRequest(method: .post, path: "/identity/conditionalAccess/policies",
                                 body: Data("{}".utf8), scopes: scopes)
        await assertThrows(.transport(status: 0)) { try await client.send(write) }
        XCTAssertEqual(records.all.last?.cancelled, false)
        XCTAssertEqual(records.all.last?.urlErrorCode, -999)
    }

    // MARK: helpers

    private func assertThrows<T>(
        _ expected: GraphError,
        file: StaticString = #filePath, line: UInt = #line,
        _ body: () async throws -> T
    ) async {
        do {
            _ = try await body()
            XCTFail("expected \(expected)", file: file, line: line)
        } catch let error as GraphError {
            XCTAssertEqual(error, expected, file: file, line: line)
        } catch {
            XCTFail("expected GraphError, got \(error)", file: file, line: line)
        }
    }

    // Second review, R2-21: a write stopped while it was out may have reached Microsoft.
    func testAWriteCutOffIsNoAnswerAndAReadCutOffIsACancellation() {
        let write = GraphRequest(method: .post, path: "/users/u/revokeSignInSessions", body: Data("{}".utf8), scopes: ["User.RevokeSessions.All"])
        let read = GraphRequest(path: "/users", scopes: ["User.Read.All"])
        let query = GraphRequest(method: .post, path: "/security/runHuntingQuery", body: Data("{}".utf8), scopes: ["ThreatHunting.Read.All"], readOnly: true)
        XCTAssertEqual(GraphClient.cutOff(write), .transport(status: 0))
        XCTAssertEqual(GraphClient.cutOff(read), .cancelled)
        XCTAssertEqual(GraphClient.cutOff(query), .cancelled, "a POST that only reads is a read")
    }
}
