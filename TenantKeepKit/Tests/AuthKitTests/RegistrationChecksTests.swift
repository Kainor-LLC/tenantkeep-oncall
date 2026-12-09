import XCTest
@testable import AuthKit

// The checks on an organization's own app registrations (A5, and A5b's allow-list, the read
// token as the only source of what the read app holds, the write app not yet set up, and the
// record a restore and the write app's tokens wait on). Each refusal and the pass is run by
// value: the real `AppRegistration` table, and `GraphClient` on a stand-in session whose
// answers each test sets, through the same `RegistrationChecks.init` the app calls.

// MARK: - doubles

/// An access token as Microsoft's is shaped: three parts, the middle one the claims in
/// base64url. Only `scp` and `tid` are read.
func checksToken(scp: [String]?, tid: String?) -> String {
    var claims: [String: Any] = ["aud": "https://graph.microsoft.com"]
    if let scp { claims["scp"] = scp.joined(separator: " ") }
    if let tid { claims["tid"] = tid }
    let data = try! JSONSerialization.data(withJSONObject: claims)
    let payload = data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    return "eyJhbGciOiJub25lIn0." + payload + ".c2ln"
}

/// Records the scopes each token was asked for, and answers with `readToken` (or `failure`)
/// for every request: the checks' own request for the read token, and each read's.
private final class ChecksAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [[String]] = []
    private var answer: String
    private var failing: AuthError?
    /// Fails only requests for these scopes.
    private var failingFor: [String]?
    var scopesAsked: [[String]] { lock.withLock { asked } }

    init(readToken: String) { answer = readToken }

    func set(readToken: String) { lock.withLock { answer = readToken } }
    func fail(_ error: AuthError?, for scopes: [String]? = nil) { lock.withLock { failing = error; failingFor = scopes } }

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "person.tenant", tenantId: RegistrationChecksTests.tenant, username: "admin@example.com") }
    }

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try lock.withLock {
            asked.append(scopes)
            if let failing, failingFor == nil || failingFor == scopes { throw failing }
            return answer
        }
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
        auth = ChecksAuth(readToken: checksToken(scp: AppRegistration.read.scopes, tid: Self.tenant))
        endsSuite = "RegistrationChecksTests." + world
        let session = ChecksStub.session(world)
        let suite = endsSuite
        checks = RegistrationChecks(auth: auth) { watched in
            GraphClient(auth: watched, session: session, retryPolicy: .none,
                        tracer: GraphResponseTracer(), sleep: { _ in }, jitter: { _ in 0 },
                        ledger: SharedSessionLedger(),
                        sessionEnds: SessionEndRecord(defaults: UserDefaults(suiteName: suite)!))
        }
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

    /// The checks, with the read app's token saying `granted` and `tid`.
    private func run(_ organization: OrganizationRegistration, tid: String? = RegistrationChecksTests.tenant,
                     granted: [String]? = nil, pin: String? = nil) async -> RegistrationCheckResult {
        auth.set(readToken: checksToken(scp: granted ?? readList, tid: tid))
        return await checks.afterSignIn(organization, tenantPin: pin)
    }

    private func refusal(_ organization: OrganizationRegistration, tid: String? = RegistrationChecksTests.tenant,
                         granted: [String]? = nil, pin: String? = nil) async -> RegistrationRefusal? {
        await run(organization, tid: tid, granted: granted, pin: pin).refusal
    }

    // MARK: the pass

    func testAConfigurationOwnedByTheSignedInOrganizationPasses() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant), principalKey(writeId): owner(writeId, Self.tenant)])
        let result = await run(try organization(write: true))
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
        // One read for each app, each asking only for what it needs and selecting one field.
        let sent = requests
        guard sent.count == 2 else { return XCTFail("expected two reads, got " + String(describing: sent)) }
        XCTAssertTrue(sent[0].contains(principalKey(readId)) && sent[0].contains("$select=appOwnerOrganizationId"), sent[0])
        XCTAssertTrue(sent[1].contains(principalKey(writeId)), sent[1])
        // The read token first, for the sign-in permissions, then one token for each read.
        XCTAssertEqual(auth.scopesAsked, [SignInScopes.all, ["Application.Read.All"], ["Application.Read.All"]])
    }

    func testTheOwnershipReadUsesDirectoryReadWhenApplicationReadIsNotGranted() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant)])
        let granted = readList.filter { $0 != "Application.Read.All" }
        let result = await run(try organization(), granted: granted)
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
        XCTAssertEqual(auth.scopesAsked, [SignInScopes.all, ["Directory.Read.All"]])
    }

    func testTheTenantIdIsComparedInAnyCasing() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant.uppercased())])
        let result = await run(try organization(tenant: Self.tenant.uppercased()), tid: " " + Self.tenant.uppercased())
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
    }

    // MARK: the allow-list (decided by Connor 2026-12-09)

    /// Item 1: exactly what TenantKeep asks the read app for, the directory reads the checks
    /// use and the OpenID scopes pass.
    func testTheExactAllowListPasses() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant)])
        let granted = readList + ["Application.Read.All", "Directory.Read.All", "User.Read", "openid", "profile", "offline_access", "email"]
        let result = await run(try organization(), granted: granted)
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
        XCTAssertEqual(RegistrationChecks.notAllowed(in: granted), [])
        XCTAssertEqual(RegistrationChecks.allowedOnReadApp.count, Set((readList + ["User.Read", "openid", "profile", "offline_access", "email"]).map { $0.lowercased() }).count,
                       "the read list, its two directory reads, User.Read and the four OpenID scopes, nothing more")
    }

    /// A5c item 1 (Connor 2026-12-09): the Entra portal gives every new registration
    /// User.Read, so a read app holding it passes, in Microsoft's spelling or its full name.
    /// The permissions beside it, the writes on the signed-in person and on every user, are
    /// still refused, and named.
    func testUserReadOnTheReadAppPassesAndItsNeighboursAreStillRefused() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant)])
        let result = await run(try organization(), granted: readList + ["User.Read", "https://graph.microsoft.com/user.read"])
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))

        for neighbour in ["User.ReadWrite", "User.ReadWrite.All", "User.Read.Write", "User.Read.Self", "Mail.Read"] {
            let refusal = await refusal(try organization(), granted: readList + ["User.Read", neighbour])
            XCTAssertEqual(refusal, .notAllowedOnReadApp([neighbour]), neighbour)
        }
    }

    /// Item 1: Directory.ReadWrite.All is in no registration's table, so A5's list of writes
    /// let it through. The allow-list refuses it, and names it.
    func testDirectoryReadWriteIsRefusedAndNamed() async throws {
        XCTAssertFalse(AppRegistration.allCases.flatMap(\.scopes).contains("Directory.ReadWrite.All"),
                       "the case the write table missed")
        let refusal = await refusal(try organization(), granted: readList + ["Directory.ReadWrite.All"])
        XCTAssertEqual(refusal, .notAllowedOnReadApp(["Directory.ReadWrite.All"]))
        XCTAssertEqual(refusal?.line, "Your organization's read app holds permissions TenantKeep doesn't ask it for: Directory.ReadWrite.All. Remove them, or move them to the write app, then sign in again.")
        XCTAssertTrue(requests.isEmpty, "refused before anything is read")
    }

    func testAnUnknownScopeIsRefusedAndNamed() async throws {
        let refusal = await refusal(try organization(), granted: readList + ["Mail.Read"])
        XCTAssertEqual(refusal, .notAllowedOnReadApp(["Mail.Read"]))
        XCTAssertEqual(refusal?.diagnosticsKind, "notAllowedOnReadApp")
    }

    func testEveryWritePermissionInTheTableIsRefusedOnTheReadApp() async throws {
        let writes = AppRegistration.allCases.filter { $0 != .read }.flatMap(\.scopes)
            .filter { scope in !AppRegistration.read.scopes.contains { $0.lowercased() == scope.lowercased() } }
        XCTAssertGreaterThanOrEqual(writes.count, 10, "the table's writes")
        for write in writes {
            let refusal = await refusal(try organization(), granted: readList + [write])
            XCTAssertEqual(refusal, .notAllowedOnReadApp([write]), write)
        }
        XCTAssertTrue(requests.isEmpty, "a write on the read app is refused before anything is read")
    }

    func testTheRefusalNamesEachOnceAsGranted() async throws {
        // Microsoft's own spelling, with Graph's address on one, and one repeated in another case.
        let granted = readList + ["GroupMember.ReadWrite.All", "https://graph.microsoft.com/User.RevokeSessions.All",
                                  "groupmember.readwrite.all", "User.Read.All"]
        let refusal = await refusal(try organization(), granted: granted)
        XCTAssertEqual(refusal, .notAllowedOnReadApp(["GroupMember.ReadWrite.All", "https://graph.microsoft.com/User.RevokeSessions.All"]))
        XCTAssertEqual(refusal?.line, "Your organization's read app holds permissions TenantKeep doesn't ask it for: GroupMember.ReadWrite.All and https://graph.microsoft.com/User.RevokeSessions.All. Remove them, or move them to the write app, then sign in again.")
    }

    /// Item 1: a read the read app lacks is not a refusal here; the 9b check names it.
    func testAMissingReadIsNotARefusal() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant)])
        let granted = readList.filter { !$0.hasPrefix("BitLockerKey") && !$0.hasPrefix("AuditLog") }
        XCTAssertLessThan(granted.count, readList.count)
        let result = await run(try organization(), granted: granted)
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
    }

    // MARK: the read token is the only source (A5 R1-4)

    /// Item 2: what is checked is the read token's `scp`. The checks ask for that token
    /// themselves, for the sign-in permissions, and there is no parameter a list could be
    /// handed in through: a token whose `scp` holds a write is refused whatever else says
    /// the app holds.
    func testWhatIsCheckedIsTheReadTokensScp() async throws {
        let refusal = await refusal(try organization(), granted: readList + ["DeviceManagementManagedDevices.PrivilegedOperations.All"])
        XCTAssertEqual(refusal, .notAllowedOnReadApp(["DeviceManagementManagedDevices.PrivilegedOperations.All"]))
        XCTAssertEqual(auth.scopesAsked.first, SignInScopes.all, "the read app's token, asked for by the checks")
    }

    /// Item 2: a token with no `scp` is refused. `GrantedReadScopes.choose` would fall back
    /// to the answer's `scopes` for such a token, which say only what was asked for; that
    /// list cannot reach the allow-list.
    func testATokenWithNoScpIsRefusedNotFilledFromAnotherList() async throws {
        let noScp = checksToken(scp: nil, tid: Self.tenant)
        XCTAssertEqual(GrantedReadScopes.choose(resultScopes: readList, accessToken: noScp).scopes, readList,
                       "the 9b list falls back to the answer's scopes")
        auth.set(readToken: noScp)
        let result = await checks.afterSignIn(try organization(), tenantPin: nil)
        XCTAssertEqual(result, .refused(.readTokenUnavailable(.unexpectedAnswer)))
        auth.set(readToken: "not a token")
        let garbage = await checks.afterSignIn(try organization(), tenantPin: nil)
        XCTAssertEqual(garbage, .refused(.readTokenUnavailable(.unexpectedAnswer)))
        XCTAssertTrue(requests.isEmpty)
    }

    func testNoReadTokenRefusesByKind() async throws {
        let cases: [(AuthError, RegistrationCheckReadFailure)] = [
            (.noAccount, .cutOff), (.sessionEnded(.home), .cutOff), (.userCancelled, .cutOff),
            (.interactionRequired, .forbidden), (.consentRequired, .forbidden), (.differentAccount, .forbidden),
            (.underlying("offline"), .unreachable)
        ]
        for (error, failure) in cases {
            auth.fail(error)
            let result = await checks.afterSignIn(try organization(), tenantPin: nil)
            XCTAssertEqual(result, .refused(.readTokenUnavailable(failure)), String(describing: error))
        }
        auth.fail(.tenantMismatch)
        let mismatch = await checks.afterSignIn(try organization(), tenantPin: nil)
        XCTAssertEqual(mismatch, .refused(.tenantMismatch), "the sign-in's own tenant guard")
        XCTAssertTrue(requests.isEmpty)
    }

    // MARK: tenant match

    func testATokenForAnotherTenantIsRefused() async throws {
        answer([principalKey(readId): owner(readId, otherTenant)])
        let refusal = await refusal(try organization(), tid: otherTenant)
        XCTAssertEqual(refusal, .tenantMismatch)
        XCTAssertTrue(requests.isEmpty, "a GUID is compared on the device")
        XCTAssertEqual(refusal?.diagnosticsKind, "tenantMismatch")
    }

    func testATokenThatNamesNoTenantIsRefused() async throws {
        let none = await refusal(try organization(), tid: nil)
        let blank = await refusal(try organization(), tid: "  ")
        XCTAssertEqual(none, .tenantMismatch)
        XCTAssertEqual(blank, .tenantMismatch)
    }

    /// A5 R1-5: a read's token that came back for another tenant (the sign-in's §3.3 guard)
    /// reaches the checks through GraphClient as a lost connection. It is said as a tenant
    /// mismatch, not as "couldn't reach Microsoft".
    func testAReadWhoseTokenCameBackForAnotherTenantIsATenantMismatch() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant)])
        auth.fail(.tenantMismatch, for: ["Application.Read.All"])
        let owner = await checks.afterSignIn(try organization(), tenantPin: nil)
        XCTAssertEqual(owner, .refused(.tenantMismatch))

        answer(["/organization": .init(body: "{}")])
        auth.fail(.tenantMismatch, for: ["Directory.Read.All"])
        let domain = await checks.afterSignIn(try organization(tenant: "contoso.com"), tenantPin: nil)
        XCTAssertEqual(domain, .refused(.tenantMismatch))
        XCTAssertTrue(requests.isEmpty, "nothing was sent with either")
    }

    func testADomainThatIsVerifiedInTheTokensTenantPasses() async throws {
        answer(["/organization": .init(body: #"{"value":[{"id":""# + Self.tenant + #"","verifiedDomains":[{"name":"contoso.onmicrosoft.com"},{"name":"Contoso.com"}]}]}"#),
                principalKey(readId): owner(readId, Self.tenant)])
        let result = await run(try organization(tenant: "contoso.com"))
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
        XCTAssertTrue(requests.first?.contains("/v1.0/organization?$select=id,verifiedDomains") == true, requests.first ?? "none")
        XCTAssertEqual(auth.scopesAsked.dropFirst().first, ["Directory.Read.All"])
    }

    func testADomainNotVerifiedInTheTokensTenantIsRefused() async throws {
        answer(["/organization": .init(body: #"{"value":[{"id":""# + Self.tenant + #"","verifiedDomains":[{"name":"fabrikam.com"}]}]}"#),
                principalKey(readId): owner(readId, Self.tenant)])
        let refusal = await refusal(try organization(tenant: "contoso.com"))
        XCTAssertEqual(refusal, .tenantMismatch)
        XCTAssertFalse(requests.contains { $0.contains("servicePrincipals") }, "nothing else is read once the tenant fails")
    }

    func testADomainOfAnotherOrganizationIsRefused() async throws {
        answer(["/organization": .init(body: #"{"value":[{"id":""# + otherTenant + #"","verifiedDomains":[{"name":"contoso.com"}]}]}"#)])
        let refusal = await refusal(try organization(tenant: "contoso.com"))
        XCTAssertEqual(refusal, .tenantMismatch)
    }

    func testADomainCannotBeConfirmedWithoutDirectoryRead() async throws {
        let granted = readList.filter { $0 != "Directory.Read.All" }
        let refusal = await refusal(try organization(tenant: "contoso.com"), granted: granted)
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
            let refusal = await refusal(try organization(tenant: "contoso.com"))
            XCTAssertEqual(refusal, .tenantUnconfirmed(failure), String(describing: failure))
        }
    }

    // MARK: ownership

    func testAReadAppOwnedByAnotherOrganizationIsRefused() async throws {
        answer([principalKey(readId): owner(readId, otherTenant)])
        let refusal = await refusal(try organization(write: true))
        XCTAssertEqual(refusal, .notOwned(.read))
        XCTAssertEqual(refusal?.diagnosticsKind, "notOwned.read")
        XCTAssertEqual(requests.count, 1, "the write app is not read once the read app fails")
    }

    func testAWriteAppOwnedByAnotherOrganizationIsRefused() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant), principalKey(writeId): owner(writeId, otherTenant)])
        let refusal = await refusal(try organization(write: true))
        XCTAssertEqual(refusal, .notOwned(.write))
        XCTAssertEqual(refusal?.diagnosticsKind, "notOwned.write")
    }

    func testAPrincipalWithNoOwnerIsNotOwned() async throws {
        answer([principalKey(readId): .init(body: #"{"appOwnerOrganizationId":null}"#)])
        let refusal = await refusal(try organization())
        XCTAssertEqual(refusal, .notOwned(.read))
    }

    func testOwnershipCannotBeReadWithoutEitherPermission() async throws {
        let granted = readList.filter { $0 != "Application.Read.All" && $0 != "Directory.Read.All" }
        let refusal = await refusal(try organization(), granted: granted)
        XCTAssertEqual(refusal, .ownerUnreadable(.read, .noPermission))
        XCTAssertTrue(requests.isEmpty, "nothing is asked for that Microsoft did not grant")
        XCTAssertEqual(auth.scopesAsked, [SignInScopes.all], "only the read token")
    }

    /// A 403, a 404, a cut-off and no network each refuse, by kind, for either app, except
    /// the write app's 404, which is the write app not set up yet (A5 R1-2).
    func testAnOwnershipReadThatFailsRefusesByKind() async throws {
        let cases: [(ChecksStub.Reply, RegistrationCheckReadFailure)] = [
            (.init(status: 403), .forbidden), (.init(status: 401), .forbidden), (.init(status: 404), .notFound),
            (.init(failure: .cancelled), .cutOff), (.init(failure: .notConnectedToInternet), .unreachable),
            (.init(failure: .timedOut), .unreachable), (.init(status: 500), .unreachable),
            (.init(status: 429), .unreachable), (.init(status: 400), .unexpectedAnswer), (.init(body: "[1]"), .unexpectedAnswer)
        ]
        for (reply, failure) in cases {
            answer([principalKey(readId): reply])
            let read = await refusal(try organization(write: true))
            XCTAssertEqual(read, .ownerUnreadable(.read, failure), "read app, " + failure.rawValue)

            answer([principalKey(readId): owner(readId, Self.tenant), principalKey(writeId): reply])
            let write = await run(try organization(write: true))
            if failure == .notFound {
                XCTAssertEqual(write, .passed(writeAppNotSetUp: true), "write app, notFound")
            } else {
                XCTAssertEqual(write, .refused(.ownerUnreadable(.write, failure)), "write app, " + failure.rawValue)
            }
        }
    }

    /// Item 5: a write app with no service principal yet does not refuse the read sign-in.
    /// A read app's 404 still does.
    func testAWriteAppNotYetSetUpPassesAndAReadAppNotFoundRefuses() async throws {
        answer([principalKey(readId): owner(readId, Self.tenant), principalKey(writeId): .init(status: 404)])
        let write = await run(try organization(write: true))
        XCTAssertEqual(write, .passed(writeAppNotSetUp: true))
        XCTAssertFalse(RegistrationCheckResult.writeAppNotSetUpLine.isEmpty)

        answer([principalKey(readId): .init(status: 404)])
        let read = await run(try organization(write: true))
        XCTAssertEqual(read, .refused(.ownerUnreadable(.read, .notFound)))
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
        let refusal = await refusal(kainor)
        XCTAssertEqual(refusal, .kainorsOwnRegistration)
        XCTAssertTrue(requests.isEmpty)
        XCTAssertTrue(auth.scopesAsked.isEmpty, "not even the read token")
        XCTAssertEqual(refusal?.line, "That client ID is TenantKeep's own app registration, not your organization's. Enter the client IDs of the apps your organization created.")
    }

    func testATenantOtherThanThePinClashes() async throws {
        XCTAssertEqual(RegistrationChecks.atEntry(try organization(), tenantPin: otherTenant), .clashesWithTenantPin)
        XCTAssertEqual(RegistrationChecks.atEntry(try organization(tenant: "contoso.com"), tenantPin: Self.tenant), .clashesWithTenantPin,
                       "a domain cannot be compared with a pin on the device, as A3 decided")
        XCTAssertNil(RegistrationChecks.atEntry(try organization(), tenantPin: " " + Self.tenant.uppercased()))
        let refusal = await refusal(try organization(), pin: otherTenant)
        XCTAssertEqual(refusal, .clashesWithTenantPin)
        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(RegistrationRefusal.from(.clashesWithTenantPin), .clashesWithTenantPin)
        XCTAssertNil(RegistrationRefusal.from(.settingsDisagree))
        XCTAssertNil(RegistrationRefusal.from(.invalid(.tenantMissing)))
    }

    // MARK: words and diagnostics

    private var everyRefusal: [RegistrationRefusal] {
        var all: [RegistrationRefusal] = [.kainorsOwnRegistration, .clashesWithTenantPin, .notAllowedOnReadApp(["Directory.ReadWrite.All"]), .tenantMismatch]
        for failure in RegistrationCheckReadFailure.allCases {
            all.append(.tenantUnconfirmed(failure))
            all.append(.readTokenUnavailable(failure))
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

    /// A5 R1-5: no sentence ends on "so it isn't used", which left "it" to be guessed.
    func testEveryLineIsPlainWordsWithNoDashOrExclamationAndNamesWhatWasNotUsed() {
        for refusal in everyRefusal {
            let line = refusal.line
            XCTAssertFalse(line.isEmpty)
            XCTAssertFalse(line.contains("\u{2014}") || line.contains("\u{2013}") || line.contains("!"), line)
            XCTAssertTrue(line.hasSuffix("."), line)
            XCTAssertFalse(line.contains("so it isn't used"), line)
        }
        XCTAssertEqual(RegistrationRefusal.notOwned(.write).line,
                       "The write app isn't owned by your organization, so TenantKeep won't sign in through it. Use an app registration created in your own tenant.")
        XCTAssertEqual(RegistrationRefusal.ownerUnreadable(.read, .unreachable).line,
                       "TenantKeep couldn't reach Microsoft to check who owns the read app, so TenantKeep didn't use your organization's app registrations this time. Try again when you're connected.")
        XCTAssertEqual(RegistrationRefusal.clashesWithTenantPin.line,
                       "This app registration names a different tenant than the one your organization pins TenantKeep to, so TenantKeep didn't use your organization's app registrations.")
    }
}

// MARK: - the record a restore and the write app wait on

final class RegistrationChecksPassedTests: XCTestCase {

    private let tenant = "11111111-2222-4333-8444-555555555555"
    private let readId = "aaaaaaaa-0000-4000-8000-000000000001"
    private let writeId = "bbbbbbbb-0000-4000-8000-000000000002"

    private func organization(write: String? = "bbbbbbbb-0000-4000-8000-000000000002") throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: tenant, readClientId: readId, writeClientId: write, origin: .enteredInApp)
    }

    private func kept() -> (RegistrationChecksPassed, UserDefaults, String) {
        let suite = "RegistrationChecksPassedTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        return (RegistrationChecksPassed(defaults: defaults), defaults, suite)
    }

    /// Item 3: under an organization's own registrations, a session is restored only once
    /// that configuration passed the checks; cleared, as a sign-in begins, it is not.
    func testARestoreUnderAnOrganizationsRegistrationsWaitsForAPass() throws {
        let (checked, defaults, _) = kept()
        let source = RegistrationSource(organization: try organization())
        XCTAssertEqual(SessionRestore.through(.read).allowed(by: source, checked: checked), .signIn)
        XCTAssertEqual(SessionRestore.through(.read).allowed(by: .kainor, checked: checked), .through(.read),
                       "Kainor's registrations are not held back")

        checked.record(try organization(), writeAppSetUp: true)
        XCTAssertEqual(SessionRestore.through(.read).allowed(by: source, checked: checked), .through(.read))
        // Kept in the defaults, so the next launch and the background check read it too.
        XCTAssertEqual(SessionRestore.through(.read).allowed(by: source, checked: RegistrationChecksPassed(defaults: defaults)),
                       .through(.read))

        checked.clear()
        XCTAssertEqual(SessionRestore.through(.read).allowed(by: source, checked: checked), .signIn)
        XCTAssertEqual(SessionRestore.clearThenSignIn.allowed(by: source, checked: checked), .clearThenSignIn)
        XCTAssertEqual(SessionRestore.through(.actions).allowed(by: source, checked: checked), .clearThenSignIn,
                       "A2's rule still comes first")
    }

    /// A pass for one configuration is not a pass for another.
    func testAPassIsForThatConfigurationOnly() throws {
        let (checked, _, _) = kept()
        checked.record(try organization(), writeAppSetUp: true)
        XCTAssertTrue(checked.passed(try organization()))
        XCTAssertFalse(checked.passed(try organization(write: nil)))
        let other = try OrganizationRegistration(tenant: tenant, readClientId: "cccccccc-0000-4000-8000-000000000003",
                                                 writeClientId: writeId, origin: .enteredInApp)
        XCTAssertFalse(checked.passed(other))
        XCTAssertFalse(checked.allowsRestore(under: RegistrationSource(organization: other)))
    }

    /// Item 5: no token through the write app until the checks found it set up; the read
    /// app's, and Kainor's, are never held back.
    func testTheWriteAppIsHeldUntilItWasFoundSetUp() throws {
        let (checked, _, _) = kept()
        let source = RegistrationSource(organization: try organization())
        let writes: [AppRegistration] = [.actions, .roleActivation, .deviceActions, .userActions, .accountRecovery, .groupMembership]

        for registration in writes { XCTAssertFalse(checked.allowsTokens(through: registration, under: source), registration.rawValue) }
        XCTAssertTrue(checked.allowsTokens(through: .read, under: source))
        XCTAssertTrue(checked.allowsTokens(through: .alerts, under: source), "Instant alerts stay Kainor's")

        checked.record(try organization(), writeAppSetUp: false)
        for registration in writes { XCTAssertFalse(checked.allowsTokens(through: registration, under: source), "not set up: " + registration.rawValue) }

        checked.record(try organization(), writeAppSetUp: true)
        for registration in writes { XCTAssertTrue(checked.allowsTokens(through: registration, under: source), registration.rawValue) }

        for registration in AppRegistration.allCases {
            XCTAssertTrue(RegistrationChecksPassed(defaults: nil).allowsTokens(through: registration, under: .kainor), registration.rawValue)
        }
    }

    /// R1-1: the two decisions `MSALAuthManager` makes, for a manager held to no record (the
    /// Mac menu bar app's, made without one until A7) and for one held to a record nothing has
    /// passed (the iPhone's, before a sign-in's checks). Under the organization's `signIn.`
    /// keys the Mac restores and asks its write app for tokens as before A5b; the iPhone does
    /// neither.
    func testAManagerHeldToNoRecordRestoresAndUsesTheWriteAppAsBefore() throws {
        let managed = try OrganizationRegistration(tenant: tenant, readClientId: readId, writeClientId: writeId, origin: .managedConfiguration)
        let source = RegistrationSource(organization: managed)
        let writes: [AppRegistration] = [.actions, .roleActivation, .deviceActions, .userActions, .accountRecovery, .groupMembership]
        let mac: RegistrationChecksPassed? = nil
        let phone: RegistrationChecksPassed? = RegistrationChecksPassed(defaults: nil)

        XCTAssertEqual(SessionRestore.through(.read).allowed(by: source, checked: mac), .through(.read))
        XCTAssertEqual(SessionRestore.through(.read).allowed(by: source, checked: phone), .signIn)
        XCTAssertEqual(SessionRestore.through(.actions).allowed(by: source, checked: mac), .clearThenSignIn,
                       "A2's rule still holds with no record")
        for registration in writes {
            XCTAssertTrue(RegistrationChecksPassed.allowsTokens(mac, through: registration, under: source), registration.rawValue)
            XCTAssertFalse(RegistrationChecksPassed.allowsTokens(phone, through: registration, under: source), registration.rawValue)
        }
        XCTAssertTrue(RegistrationChecksPassed.allowsTokens(phone, through: .read, under: source))
    }
}
