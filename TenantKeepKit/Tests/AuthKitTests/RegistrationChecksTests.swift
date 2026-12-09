import XCTest
@testable import AuthKit

// The checks on an organization's own app registrations (A5). Each refusal and the pass is
// run by value: the real `AppRegistration` table, and `GraphClient` on a stand-in session
// whose answers each test sets.

// MARK: - doubles

/// Records the scopes each token was asked for.
private final class ChecksAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [[String]] = []
    var scopesAsked: [[String]] { lock.withLock { asked } }

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "person.tenant", tenantId: RegistrationChecksTests.tenant, username: "admin@example.com") }
    }

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { asked.append(scopes) }
        return "token"
    }

    func signIn() async throws -> AdminAccount { await currentAccount! }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers by a substring of the decoded URL, in a world of its own per test, so a request a
/// test leaves behind takes nothing from the next one.
private final class ChecksStub: URLProtocol {
    struct Reply {
        var status: Int = 200
        var body: String = "{}"
        var failure: URLError.Code? = nil
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var replies: [String: [String: Reply]] = [:]
    nonisolated(unsafe) private static var seen: [String: [String]] = [:]
    static let header = "X-Checks-World"

    static func set(_ world: String, _ answers: [String: Reply]) { lock.withLock { replies[world] = answers; seen[world] = [] } }
    static func requests(_ world: String) -> [String] { lock.withLock { seen[world] ?? [] } }
    static func drop(_ world: String) { lock.withLock { replies[world] = nil; seen[world] = nil } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let world = request.value(forHTTPHeaderField: Self.header) ?? ""
        let url = request.url?.absoluteString.removingPercentEncoding ?? ""
        let reply: Reply = Self.lock.withLock {
            guard Self.seen[world] != nil else { return Reply(status: 599) }
            Self.seen[world]?.append(url)
            return Self.replies[world]?.first { url.contains($0.key) }?.value ?? Reply(status: 599)
        }
        if let failure = reply.failure {
            client?.urlProtocol(self, didFailWithError: URLError(failure))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func session(_ world: String) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ChecksStub.self]
        cfg.httpAdditionalHeaders = [header: world]
        return URLSession(configuration: cfg)
    }
}

// MARK: - tests

final class RegistrationChecksTests: XCTestCase {

    static let tenant = "11111111-2222-4333-8444-555555555555"
    private let otherTenant = "99999999-8888-4777-8666-555555555555"
    private let readId = "aaaaaaaa-0000-4000-8000-000000000001"
    private let writeId = "bbbbbbbb-0000-4000-8000-000000000002"

    private var world = ""
    private var auth: ChecksAuth!
    private var checks: RegistrationChecks!
    private var endsSuite = ""

    override func setUp() {
        super.setUp()
        world = UUID().uuidString
        ChecksStub.set(world, [:])
        auth = ChecksAuth()
        endsSuite = "RegistrationChecksTests." + world
        let graph = GraphClient(auth: auth, session: ChecksStub.session(world), retryPolicy: .none,
                                tracer: GraphResponseTracer(), sleep: { _ in }, jitter: { _ in 0 },
                                ledger: SharedSessionLedger(),
                                sessionEnds: SessionEndRecord(defaults: UserDefaults(suiteName: endsSuite)!))
        checks = RegistrationChecks(graph: graph)
    }

    override func tearDown() {
        ChecksStub.drop(world)
        UserDefaults().removePersistentDomain(forName: endsSuite)
        super.tearDown()
    }

    // MARK: helpers

    private func organization(tenant: String = RegistrationChecksTests.tenant, write: Bool = false) throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: tenant, readClientId: readId, writeClientId: write ? writeId : nil, origin: .enteredInApp)
    }

    /// What a read app holding exactly the read registration's list is granted.
    private var readList: [String] { AppRegistration.read.scopes }

    private func owner(_ id: String, _ tenant: String) -> ChecksStub.Reply {
        ChecksStub.Reply(body: #"{"appOwnerOrganizationId":""# + tenant + #""}"#)
    }

    private func principalKey(_ id: String) -> String { "servicePrincipals(appId='" + id + "')" }

    private func answer(_ answers: [String: ChecksStub.Reply]) { ChecksStub.set(world, answers) }

    private var requests: [String] { ChecksStub.requests(world) }

    private func run(_ organization: OrganizationRegistration, tid: String? = RegistrationChecksTests.tenant,
                     granted: [String]? = nil, pin: String? = nil) async -> RegistrationRefusal? {
        await checks.afterSignIn(organization, tenantPin: pin, tokenTenant: tid, granted: granted ?? readList)
    }

    // MARK: the pass

    func testAConfigurationOwnedByTheSignedInOrganizationPasses() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant), principalKey(writeId): owner(writeId, Self.tenant)])
        let refusal = await run(try organization(write: true))
        XCTAssertNil(refusal)
        // One read for each app, each asking only for what it needs and selecting one field.
        XCTAssertEqual(requests.count, 2)
        XCTAssertTrue(requests[0].contains(principalKey(readId)) && requests[0].contains("$select=appOwnerOrganizationId"), requests[0])
        XCTAssertTrue(requests[1].contains(principalKey(writeId)), requests[1])
        XCTAssertEqual(auth.scopesAsked, [["Application.Read.All"], ["Application.Read.All"]])
    }

    func testTheOwnershipReadUsesDirectoryReadWhenApplicationReadIsNotGranted() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant)])
        let granted = readList.filter { $0 != "Application.Read.All" }
        let refusal = await run(try organization(), granted: granted)
        XCTAssertNil(refusal)
        XCTAssertEqual(auth.scopesAsked, [["Directory.Read.All"]])
    }

    func testTheTenantIdIsComparedInAnyCasing() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant.uppercased())])
        let refusal = await run(try organization(tenant: Self.tenant.uppercased()), tid: " " + Self.tenant.uppercased())
        XCTAssertNil(refusal)
    }

    // MARK: write permission on the read app

    func testEveryWritePermissionInTheTableIsRefusedOnTheReadApp() async throws {
        let writes = AppRegistration.allCases.filter { $0 != .read }.flatMap(\.scopes)
            .filter { scope in !AppRegistration.read.scopes.contains { $0.lowercased() == scope.lowercased() } }
        XCTAssertGreaterThanOrEqual(writes.count, 10, "the table's writes")
        for write in writes {
            let refusal = await run(try organization(), granted: readList + [write])
            XCTAssertEqual(refusal, .writeOnReadApp([write]), write)
        }
        XCTAssertTrue(requests.isEmpty, "a write on the read app is refused before anything is read")
    }

    func testTheWriteRefusalNamesEveryWriteOnceAsGrantedAndSaysToMoveThem() async throws {
        // Microsoft's own spelling, in a token's space-separated `scp`, with Graph's address on one.
        let granted = readList + ["GroupMember.ReadWrite.All https://graph.microsoft.com/User.RevokeSessions.All",
                                  "groupmember.readwrite.all", "User.Read.All"]
        let refusal = await run(try organization(), granted: granted)
        XCTAssertEqual(refusal, .writeOnReadApp(["GroupMember.ReadWrite.All", "https://graph.microsoft.com/User.RevokeSessions.All"]))
        XCTAssertEqual(refusal?.line, "Your organization's read app holds permissions that can make changes: GroupMember.ReadWrite.All and https://graph.microsoft.com/User.RevokeSessions.All. Move them to the write app, then sign in again.")
        XCTAssertEqual(refusal?.diagnosticsKind, "writeOnReadApp")
    }

    /// A write registration may hold a read (User Actions holds User.Read.All, Group
    /// Membership Device.Read.All). Those are reads, and the read app holds them.
    func testAReadAWriteRegistrationAlsoHoldsIsNotAWrite() {
        XCTAssertEqual(RegistrationChecks.writePermissions(in: readList), [])
        XCTAssertEqual(RegistrationChecks.writePermissions(in: ["User.Read.All", "Device.Read.All", "openid", "profile"]), [])
        XCTAssertEqual(RegistrationChecks.writePermissions(in: ["DeviceManagementManagedDevices.PrivilegedOperations.All"]),
                       ["DeviceManagementManagedDevices.PrivilegedOperations.All"])
    }

    // MARK: tenant match

    func testATokenForAnotherTenantIsRefused() async throws {
        answer([principalKey(readId): owner(readId, otherTenant)])
        let refusal = await run(try organization(), tid: otherTenant)
        XCTAssertEqual(refusal, .tenantMismatch)
        XCTAssertTrue(requests.isEmpty, "a GUID is compared on the device")
        XCTAssertEqual(refusal?.diagnosticsKind, "tenantMismatch")
    }

    func testATokenThatNamesNoTenantIsRefused() async throws {
        let none = await run(try organization(), tid: nil)
        let blank = await run(try organization(), tid: "  ")
        XCTAssertEqual(none, .tenantMismatch)
        XCTAssertEqual(blank, .tenantMismatch)
    }

    func testADomainThatIsVerifiedInTheTokensTenantPasses() async throws {
        answer(["/organization": .init(body: #"{"value":[{"id":""# + Self.tenant + #"","verifiedDomains":[{"name":"contoso.onmicrosoft.com"},{"name":"Contoso.com"}]}]}"#),
                principalKey(readId): owner(readId, Self.tenant)])
        let refusal = await run(try organization(tenant: "contoso.com"))
        XCTAssertNil(refusal)
        XCTAssertTrue(requests.first?.contains("/v1.0/organization?$select=id,verifiedDomains") == true, requests.first ?? "none")
        XCTAssertEqual(auth.scopesAsked.first, ["Directory.Read.All"])
    }

    func testADomainNotVerifiedInTheTokensTenantIsRefused() async throws {
        answer(["/organization": .init(body: #"{"value":[{"id":""# + Self.tenant + #"","verifiedDomains":[{"name":"fabrikam.com"}]}]}"#),
                principalKey(readId): owner(readId, Self.tenant)])
        let refusal = await run(try organization(tenant: "contoso.com"))
        XCTAssertEqual(refusal, .tenantMismatch)
        XCTAssertFalse(requests.contains { $0.contains("servicePrincipals") }, "nothing else is read once the tenant fails")
    }

    func testADomainOfAnotherOrganizationIsRefused() async throws {
        answer(["/organization": .init(body: #"{"value":[{"id":""# + otherTenant + #"","verifiedDomains":[{"name":"contoso.com"}]}]}"#)])
        let refusal = await run(try organization(tenant: "contoso.com"))
        XCTAssertEqual(refusal, .tenantMismatch)
    }

    func testADomainCannotBeConfirmedWithoutDirectoryRead() async throws {
        let granted = readList.filter { $0 != "Directory.Read.All" }
        let refusal = await run(try organization(tenant: "contoso.com"), granted: granted)
        XCTAssertEqual(refusal, .tenantUnconfirmed(.noPermission))
        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(refusal?.diagnosticsKind, "tenantUnconfirmed.noPermission")
    }

    func testADomainReadThatFailsRefusesByKind() async throws {
        let cases: [(ChecksStub.Reply, RegistrationCheckReadFailure)] = [
            (.init(status: 403), .forbidden), (.init(status: 404), .notFound),
            (.init(failure: .cancelled), .cutOff), (.init(failure: .notConnectedToInternet), .unreachable),
            (.init(status: 503), .unreachable), (.init(body: "not json"), .unexpectedAnswer)
        ]
        for (reply, failure) in cases {
            answer(["/organization": reply])
            let refusal = await run(try organization(tenant: "contoso.com"))
            XCTAssertEqual(refusal, .tenantUnconfirmed(failure), String(describing: failure))
        }
    }

    // MARK: ownership

    func testAReadAppOwnedByAnotherOrganizationIsRefused() async throws {
        answer([principalKey(readId): owner(readId, otherTenant)])
        let refusal = await run(try organization(write: true))
        XCTAssertEqual(refusal, .notOwned(.read))
        XCTAssertEqual(refusal?.diagnosticsKind, "notOwned.read")
        XCTAssertEqual(requests.count, 1, "the write app is not read once the read app fails")
    }

    func testAWriteAppOwnedByAnotherOrganizationIsRefused() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant), principalKey(writeId): owner(writeId, otherTenant)])
        let refusal = await run(try organization(write: true))
        XCTAssertEqual(refusal, .notOwned(.write))
        XCTAssertEqual(refusal?.diagnosticsKind, "notOwned.write")
    }

    func testAPrincipalWithNoOwnerIsNotOwned() async throws {
        answer([principalKey(readId): .init(body: #"{"appOwnerOrganizationId":null}"#)])
        let refusal = await run(try organization())
        XCTAssertEqual(refusal, .notOwned(.read))
    }

    func testOwnershipCannotBeReadWithoutEitherPermission() async throws {
        let granted = readList.filter { $0 != "Application.Read.All" && $0 != "Directory.Read.All" }
        let refusal = await run(try organization(), granted: granted)
        XCTAssertEqual(refusal, .ownerUnreadable(.read, .noPermission))
        XCTAssertTrue(requests.isEmpty, "nothing is asked for that Microsoft did not grant")
        XCTAssertTrue(auth.scopesAsked.isEmpty)
    }

    /// Item 6: a 403, a 404, a cut-off and no network each refuse, by kind, for either app.
    func testAnOwnershipReadThatFailsRefusesByKind() async throws {
        let cases: [(ChecksStub.Reply, RegistrationCheckReadFailure)] = [
            (.init(status: 403), .forbidden), (.init(status: 401), .forbidden), (.init(status: 404), .notFound),
            (.init(failure: .cancelled), .cutOff), (.init(failure: .notConnectedToInternet), .unreachable),
            (.init(failure: .timedOut), .unreachable), (.init(status: 500), .unreachable),
            (.init(status: 429), .unreachable), (.init(status: 400), .unexpectedAnswer), (.init(body: "[1]"), .unexpectedAnswer)
        ]
        for (reply, failure) in cases {
            answer([principalKey(readId): reply])
            let read = await run(try organization(write: true))
            XCTAssertEqual(read, .ownerUnreadable(.read, failure), "read app, " + failure.rawValue)

            answer([principalKey(readId): owner(readId, Self.tenant), principalKey(writeId): reply])
            let write = await run(try organization(write: true))
            XCTAssertEqual(write, .ownerUnreadable(.write, failure), "write app, " + failure.rawValue)
        }
    }

    // MARK: Kainor's own IDs and the tenant pin

    func testEveryOneOfKainorsClientIdsIsRefusedAsEitherApp() throws {
        XCTAssertEqual(AppRegistration.allCases.count, 9)
        for registration in AppRegistration.allCases {
            let kainor = registration.clientId.uppercased()
            let asRead = try OrganizationRegistration(tenant: Self.tenant, readClientId: kainor, writeClientId: nil, origin: .enteredInApp)
            let asWrite = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: kainor, origin: .managedConfiguration)
            XCTAssertEqual(RegistrationChecks.atEntry(asRead, tenantPin: nil), .kainorsOwnRegistration, registration.rawValue)
            XCTAssertEqual(RegistrationChecks.atEntry(asWrite, tenantPin: nil), .kainorsOwnRegistration, registration.rawValue)
        }
        XCTAssertNil(RegistrationChecks.atEntry(try organization(write: true), tenantPin: nil))
    }

    func testKainorsIdIsRefusedAfterSignInBeforeAnythingIsRead() async throws {
        let kainor = try OrganizationRegistration(tenant: Self.tenant, readClientId: AppRegistration.read.clientId,
                                                  writeClientId: nil, origin: .managedConfiguration)
        let refusal = await run(kainor)
        XCTAssertEqual(refusal, .kainorsOwnRegistration)
        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(refusal?.line, "That client ID is TenantKeep's own app registration, not your organization's. Enter the client IDs of the apps your organization created.")
    }

    func testATenantOtherThanThePinClashes() async throws {
        XCTAssertEqual(RegistrationChecks.atEntry(try organization(), tenantPin: otherTenant), .clashesWithTenantPin)
        XCTAssertEqual(RegistrationChecks.atEntry(try organization(tenant: "contoso.com"), tenantPin: Self.tenant), .clashesWithTenantPin,
                       "a domain cannot be compared with a pin on the device, as A3 decided")
        XCTAssertNil(RegistrationChecks.atEntry(try organization(), tenantPin: " " + Self.tenant.uppercased()))
        let refusal = await run(try organization(), pin: otherTenant)
        XCTAssertEqual(refusal, .clashesWithTenantPin)
        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(RegistrationRefusal.from(.clashesWithTenantPin), .clashesWithTenantPin)
        XCTAssertNil(RegistrationRefusal.from(.settingsDisagree))
        XCTAssertNil(RegistrationRefusal.from(.invalid(.tenantMissing)))
    }

    // MARK: words and diagnostics

    private var everyRefusal: [RegistrationRefusal] {
        var all: [RegistrationRefusal] = [.kainorsOwnRegistration, .clashesWithTenantPin, .writeOnReadApp(["GroupMember.ReadWrite.All"]), .tenantMismatch]
        for failure in RegistrationCheckReadFailure.allCases {
            all.append(.tenantUnconfirmed(failure))
            for app in OrganizationApp.allCases { all.append(.ownerUnreadable(app, failure)) }
        }
        for app in OrganizationApp.allCases { all.append(.notOwned(app)) }
        return all
    }

    func testEachKindHasItsOwnDiagnosticsKindWithNoIdInIt() {
        let kinds = everyRefusal.map(\.diagnosticsKind)
        XCTAssertEqual(Set(kinds).count, kinds.count, "one kind for each refusal")
        let guid = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
        for kind in kinds {
            XCTAssertNil(kind.range(of: guid, options: .regularExpression), kind)
            XCTAssertFalse(kind.contains("."+"com") || kind.contains("ReadWrite"), kind)
        }
        XCTAssertEqual(RegistrationRefusal.ownerUnreadable(.write, .unreachable).diagnosticsKind, "ownerUnreadable.write.unreachable")
    }

    func testEveryLineIsPlainWordsWithNoDashOrExclamation() {
        for refusal in everyRefusal {
            let line = refusal.line
            XCTAssertFalse(line.isEmpty)
            XCTAssertFalse(line.contains("\u{2014}") || line.contains("\u{2013}") || line.contains("!"), line)
            XCTAssertTrue(line.hasSuffix("."), line)
        }
        XCTAssertEqual(RegistrationRefusal.notOwned(.write).line,
                       "The write app isn't owned by your organization, so TenantKeep won't sign in through it. Use an app registration created in your own tenant.")
        XCTAssertEqual(RegistrationRefusal.ownerUnreadable(.read, .unreachable).line,
                       "TenantKeep couldn't reach Microsoft to check who owns the read app, so it isn't used yet. Try again when you're connected.")
    }
}
