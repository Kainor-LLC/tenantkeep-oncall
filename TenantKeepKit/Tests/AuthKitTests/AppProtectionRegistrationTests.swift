import XCTest
@testable import AuthKit

// A6b (CUSTOM-APP-PLAN.md, decided by Connor 2026-12-09): an organization's optional app
// protection app. Its value and validation, where it is kept, which client app protection
// resolves to and what the Intune App SDK is told, the link's `protection` part, and the
// checks after a sign-in: owned by the organization, and granted Microsoft Mobile Application
// Management's one permission and nothing else. The checks run by value through the same
// `RegistrationChecks.init` the app calls, on `GraphClient` over a stand-in session.

// MARK: - doubles

/// Answers every token request with the read token, and records the scopes each asked for.
private final class ProtectionAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [[String]] = []
    private var answer: String
    var scopesAsked: [[String]] { lock.withLock { asked } }

    init(readToken: String) { answer = readToken }
    func set(readToken: String) { lock.withLock { answer = readToken } }

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "person.tenant", tenantId: AppProtectionRegistrationTests.tenant, username: "admin@example.com") }
    }

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock {
            asked.append(scopes)
            return answer
        }
    }

    func signIn() async throws -> AdminAccount { await currentAccount! }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers by the longest key the decoded URL contains, in a world of its own per test, so
/// a service principal's read and its grants' read, whose addresses share a beginning, each
/// get their own answer.
private final class ProtectionStub: URLProtocol {
    struct Reply {
        var status: Int = 200
        var body: String = "{}"
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var replies: [String: [String: Reply]] = [:]
    nonisolated(unsafe) private static var seen: [String: [String]] = [:]
    static let header = "X-Protection-World"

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
            let matching = (Self.replies[world] ?? [:]).filter { url.contains($0.key) }
            return matching.max { $0.key.count < $1.key.count }?.value ?? Reply(status: 599)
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
        cfg.protocolClasses = [ProtectionStub.self]
        cfg.httpAdditionalHeaders = [header: world]
        return URLSession(configuration: cfg)
    }
}

// MARK: - tests

final class AppProtectionRegistrationTests: XCTestCase {

    static let tenant = "11111111-2222-4333-8444-555555555555"
    private let otherTenant = "99999999-8888-4777-8666-555555555555"
    private let readId = "aaaaaaaa-0000-4000-8000-000000000001"
    private let writeId = "bbbbbbbb-0000-4000-8000-000000000002"
    private let protectionId = "cccccccc-0000-4000-8000-000000000003"
    /// Microsoft Mobile Application Management's service principal in the organization.
    private let mamObjectId = "dddddddd-0000-4000-8000-000000000004"
    private let graphObjectId = "eeeeeeee-0000-4000-8000-000000000005"
    /// The app protection app's service principal in the organization: its grants are read
    /// under this object ID.
    private let protectionObjectId = "ffffffff-0000-4000-8000-000000000006"

    /// The one permission the app protection app may hold, as a grant spells it.
    private var mamPermission: String {
        String(AppRegistration.appProtection.serviceScopes[0].split(separator: "/").last!)
    }

    private var world = ""
    private var auth: ProtectionAuth!
    private var checks: RegistrationChecks!
    private var endsSuite = ""

    override func setUp() {
        super.setUp()
        world = UUID().uuidString
        ProtectionStub.set(world, [:])
        auth = ProtectionAuth(readToken: checksToken(scp: AppRegistration.read.scopes, tid: Self.tenant))
        endsSuite = "AppProtectionRegistrationTests." + world
        let session = ProtectionStub.session(world)
        let suite = endsSuite
        checks = RegistrationChecks(auth: auth) { watched in
            GraphClient(auth: watched, session: session, retryPolicy: .none,
                        tracer: GraphResponseTracer(), sleep: { _ in }, jitter: { _ in 0 },
                        ledger: SharedSessionLedger(),
                        sessionEnds: SessionEndRecord(defaults: UserDefaults(suiteName: suite)!))
        }
    }

    override func tearDown() {
        ProtectionStub.drop(world)
        UserDefaults().removePersistentDomain(forName: endsSuite)
        super.tearDown()
    }

    // MARK: helpers

    private func organization(write: Bool = false, protection: String? = nil,
                              origin: OrganizationRegistration.Origin = .enteredInApp) throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: write ? writeId : nil,
                                     appProtectionClientId: protection ?? protectionId, origin: origin)
    }

    private func principal(_ id: String) -> String { "servicePrincipals(appId='" + id + "')" }
    private var grantsAddress: String { "servicePrincipals/" + protectionObjectId + "/oauth2PermissionGrants" }

    private func owner(_ tenant: String) -> ProtectionStub.Reply {
        ProtectionStub.Reply(body: #"{"appOwnerOrganizationId":""# + tenant + #""}"#)
    }

    private func grants(_ list: [(resource: String, scope: String)], nextLink: String? = nil) -> ProtectionStub.Reply {
        var body: [String: Any] = ["value": list.map { ["resourceId": $0.resource, "scope": $0.scope] }]
        if let nextLink { body["@odata.nextLink"] = nextLink }
        let data = try! JSONSerialization.data(withJSONObject: body)
        return ProtectionStub.Reply(body: String(decoding: data, as: UTF8.self))
    }

    /// The app protection app's owner read, which also asks for the object ID.
    private func protectionOwner(_ tenant: String, objectId: String? = nil) -> ProtectionStub.Reply {
        ProtectionStub.Reply(body: #"{"id":""# + (objectId ?? protectionObjectId) + #"","appOwnerOrganizationId":""# + tenant + #""}"#)
    }

    private var mam: ProtectionStub.Reply { ProtectionStub.Reply(body: #"{"id":""# + mamObjectId + #""}"#) }

    /// The read app and the app protection app owned by the organization, and Microsoft
    /// Mobile Application Management's service principal, plus `more`.
    private func answer(grants list: [(resource: String, scope: String)], _ more: [String: ProtectionStub.Reply] = [:]) {
        var answers = [principal(readId): owner(Self.tenant), principal(protectionId): protectionOwner(Self.tenant),
                       grantsAddress: grants(list), principal(AppRegistration.appManagementAppId): mam]
        answers.merge(more) { _, new in new }
        ProtectionStub.set(world, answers)
    }

    private var requests: [String] { ProtectionStub.requests(world) }

    private func run(_ organization: OrganizationRegistration, granted: [String]? = nil) async -> RegistrationCheckResult {
        auth.set(readToken: checksToken(scp: granted ?? AppRegistration.read.scopes, tid: Self.tenant))
        return await checks.afterSignIn(organization, tenantPin: nil)
    }

    // MARK: - the value

    func testTheAppProtectionAppIsOptionalTrimmedAndLowercased() throws {
        let given = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: nil,
                                                 appProtectionClientId: "  " + protectionId.uppercased() + " ", origin: .enteredInApp)
        XCTAssertEqual(given.appProtectionClientId, protectionId)
        for none in [nil, "", "   "] as [String?] {
            let left = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: nil,
                                                    appProtectionClientId: none, origin: .enteredInApp)
            XCTAssertNil(left.appProtectionClientId)
        }
        let unnamed = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: nil, origin: .enteredInApp)
        XCTAssertNil(unnamed.appProtectionClientId)
    }

    func testAnAppProtectionAppThatIsNotAGUIDOrIsAnotherAppIsRefused() {
        let cases: [(String, OrganizationRegistration.Problem)] = [
            ("not-a-guid", .appProtectionClientIdNotGUID),
            (protectionId.replacingOccurrences(of: "-", with: ""), .appProtectionClientIdNotGUID),
            (readId.uppercased(), .appProtectionClientIdSameAsAnother),
            (writeId, .appProtectionClientIdSameAsAnother),
        ]
        for (value, problem) in cases {
            XCTAssertThrowsError(try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: writeId,
                                                              appProtectionClientId: value, origin: .enteredInApp), value) { error in
                XCTAssertEqual(error as? OrganizationRegistration.Problem, problem, value)
            }
        }
    }

    // MARK: - which app enrols

    func testAppProtectionResolvesToTheOrganizationsAppAtItsTenantWhenNamed() throws {
        let source = RegistrationSource(organization: try organization())
        let resolved = try XCTUnwrap(source.resolve(.appProtection))
        XCTAssertEqual(resolved.clientId, protectionId)
        XCTAssertEqual(resolved.tenant, Self.tenant)
        XCTAssertEqual(resolved.authority.absoluteString, "https://login.microsoftonline.com/" + Self.tenant)
        XCTAssertNotEqual(resolved.clientId, source.resolve(.read)?.clientId, "never the read app")
        XCTAssertEqual(source.sharing(.appProtection), .appProtection, "a client of its own, shared with no other registration")
        XCTAssertEqual(source.registrations(withClientId: protectionId.uppercased(), among: AppRegistration.allCases), [.appProtection])
    }

    func testAppProtectionStaysKainorsWithoutOne() throws {
        let unnamed = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: writeId, origin: .enteredInApp)
        for source in [RegistrationSource(organization: unnamed), .kainor] {
            let resolved = try XCTUnwrap(source.resolve(.appProtection))
            XCTAssertEqual(resolved.clientId, AppRegistration.appProtection.clientId)
            XCTAssertNil(resolved.tenant)
            XCTAssertEqual(resolved.authority, RegistrationSource.kainorAuthority)
        }
    }

    func testTheSDKIsToldTheOrganizationsAppAndAChangeStartsOver() throws {
        let theirs = AppProtectionEnrolment.for(RegistrationSource(organization: try organization()))
        XCTAssertEqual(theirs.clientIdOverride, protectionId)
        XCTAssertEqual(theirs.authorityOverride, "https://login.microsoftonline.com/" + Self.tenant)

        let unnamed = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: nil, origin: .enteredInApp)
        XCTAssertEqual(AppProtectionEnrolment.for(RegistrationSource(organization: unnamed)), .infoPlist)
        XCTAssertEqual(AppProtectionEnrolment.for(.kainor), .infoPlist)

        // Held under Kainor's and now the organization's, or the other way: unenrolled first.
        XCTAssertTrue(theirs.startsOver(accountHeld: true, held: .infoPlist))
        XCTAssertTrue(AppProtectionEnrolment.infoPlist.startsOver(accountHeld: true, held: theirs))
        XCTAssertFalse(theirs.startsOver(accountHeld: true, held: theirs))
        XCTAssertFalse(theirs.startsOver(accountHeld: false, held: .infoPlist))
    }

    // MARK: - where it is kept

    func testEveryStoreKeepsTheAppProtectionApp() throws {
        let suite = "AppProtectionRegistrationTests.stores." + world
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { UserDefaults().removePersistentDomain(forName: suite) }
        let entered = try organization(write: true)

        let store = OrganizationRegistrationStore(defaults: defaults)
        XCTAssertTrue(store.save(entered))
        XCTAssertEqual(store.load(), entered)
        XCTAssertEqual(store.load()?.appProtectionClientId, protectionId)

        RegistrationsInUse(defaults: defaults).adopt(RegistrationSource(organization: entered))
        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source.organization?.appProtectionClientId, protectionId)

        // A pass belongs to the configuration with its app protection app: another one, or
        // none, has not passed.
        let checked = RegistrationChecksPassed(defaults: defaults)
        checked.record(entered, writeAppSetUp: true)
        XCTAssertTrue(checked.passed(entered))
        let another = try organization(write: true, protection: "ffffffff-0000-4000-8000-000000000006")
        XCTAssertFalse(checked.passed(another))
        let none = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: writeId, origin: .enteredInApp)
        XCTAssertFalse(checked.passed(none))
        XCTAssertFalse(checked.allowsRestore(under: RegistrationSource(organization: another)))
    }

    func testARecordKeptBeforeTheFieldExistedStillReads() throws {
        let suite = "AppProtectionRegistrationTests.older." + world
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { UserDefaults().removePersistentDomain(forName: suite) }
        let older = try JSONSerialization.data(withJSONObject: ["tenant": Self.tenant, "readClientId": readId])
        defaults.set(older, forKey: OrganizationRegistrationStore.key)
        let loaded = try XCTUnwrap(OrganizationRegistrationStore(defaults: defaults).load())
        XCTAssertNil(loaded.appProtectionClientId)
        XCTAssertEqual(loaded.readClientId, readId)
    }

    // MARK: - managed

    func testTheManagedKeyAloneLocksAndIsRefusedByKind() throws {
        let alone = ManagedSignIn.reading(tenantId: nil, readClientId: nil, writeClientId: nil,
                                          appProtectionClientId: protectionId, tenantPin: nil)
        XCTAssertEqual(alone, .refused(.invalid(.tenantMissing)))
        XCTAssertTrue(alone.locks)

        let bad = ManagedSignIn.reading(tenantId: Self.tenant, readClientId: readId, writeClientId: nil,
                                        appProtectionClientId: "nope", tenantPin: nil)
        XCTAssertEqual(bad, .refused(.invalid(.appProtectionClientIdNotGUID)))

        let good = ManagedSignIn.reading(tenantId: Self.tenant, readClientId: readId, writeClientId: nil,
                                         appProtectionClientId: protectionId, tenantPin: Self.tenant)
        XCTAssertEqual(good, .configured(try organization(origin: .managedConfiguration)))

        let clash = ManagedSignIn.reading(tenantId: Self.tenant, readClientId: readId, writeClientId: nil,
                                          appProtectionClientId: protectionId, tenantPin: otherTenant)
        XCTAssertEqual(clash, .refused(.clashesWithTenantPin))
    }

    // MARK: - the link

    func testTheLinksProtectionPartIsTheAppProtectionApp() throws {
        let link = try XCTUnwrap(URL(string: "tenantkeep-oncall://registration?tenant=" + Self.tenant + "&read=" + readId
                                         + "&PROTECTION=" + protectionId.uppercased()))
        XCTAssertEqual(RegistrationLink.parse(link), .success(try organization()))
        XCTAssertEqual(RegistrationLink.knownParameters, ["tenant", "read", "write", "protection"])

        let bad = try XCTUnwrap(URL(string: "tenantkeep-oncall://registration?tenant=" + Self.tenant + "&read=" + readId + "&protection=" + readId))
        XCTAssertEqual(RegistrationLink.parse(bad), .failure(.invalid(.appProtectionClientIdSameAsAnother)))

        let twice = try XCTUnwrap(URL(string: "tenantkeep-oncall://registration?tenant=" + Self.tenant + "&read=" + readId
                                          + "&protection=" + protectionId + "&protection=" + protectionId))
        XCTAssertEqual(RegistrationLink.parse(twice), .failure(.malformed))
    }

    // MARK: - at entry

    /// A6 R1-4: a managed app may add query parameters of its own to a link it opens under a
    /// policy. Beside known parts that are complete and valid they are ignored, whatever
    /// their names or values, and the link reads as it would without them; through the
    /// Intune scheme twin as well.
    func testUnknownPartsBesideCompleteValidKnownOnesAreIgnored() throws {
        let base = "registration?tenant=" + Self.tenant + "&read=" + readId + "&protection=" + protectionId
        for extra in ["&extra=1", "&oid=abc&oid=def", "&tenant_hint=x&redirect=y&authority=common", "&flag", "&EXTRA="] {
            for scheme in [RegistrationLink.scheme, RegistrationLink.intuneScheme] {
                let link = try XCTUnwrap(URL(string: scheme + "://" + base + extra))
                XCTAssertEqual(RegistrationLink.parse(link), .success(try organization()), scheme + extra)
            }
            let first = try XCTUnwrap(URL(string: "tenantkeep-oncall://registration?" + String(extra.dropFirst())
                                              + "&tenant=" + Self.tenant + "&read=" + readId + "&protection=" + protectionId))
            XCTAssertEqual(RegistrationLink.parse(first), .success(try organization()), "first: " + extra)
        }
    }

    /// Beside known parts that are incomplete or invalid, a part this does not know is
    /// refused as one: a link for a later version is never half applied. Without one, the
    /// known parts' own refusal stands, and a known part given twice is still malformed.
    func testUnknownPartsBesideUnusableKnownOnesAreRefused() throws {
        func parse(_ query: String) throws -> Result<OrganizationRegistration, RegistrationLink.Problem> {
            RegistrationLink.parse(try XCTUnwrap(URL(string: "tenantkeep-oncall://registration?" + query)))
        }
        XCTAssertEqual(try parse("tenant=" + Self.tenant + "&extra=1"), .failure(.unknownParameter))
        XCTAssertEqual(try parse("read=" + readId + "&extra=1"), .failure(.unknownParameter))
        XCTAssertEqual(try parse("tenant=" + Self.tenant + "&read=" + readId + "&protection=nope&extra=1"), .failure(.unknownParameter))
        XCTAssertEqual(try parse("extra=1"), .failure(.unknownParameter))
        XCTAssertEqual(try parse("tenant=" + Self.tenant + "&read=" + readId + "&protection=nope"),
                       .failure(.invalid(.appProtectionClientIdNotGUID)))
        XCTAssertEqual(try parse("tenant=" + Self.tenant + "&read=" + readId + "&read=" + readId + "&extra=1"), .failure(.malformed))
    }

    /// The Mac's reading (it runs no Intune App SDK): a part this does not know is refused
    /// even beside complete, valid known parts, and a link without one reads as it does on
    /// the phone, the protection part included.
    func testRefusingUnknownPartsRefusesEvenBesideCompleteValidKnownOnes() throws {
        let base = "tenantkeep-oncall://registration?tenant=" + Self.tenant + "&read=" + readId + "&protection=" + protectionId
        for extra in ["&extra=1", "&flag", "&EXTRA="] {
            let link = try XCTUnwrap(URL(string: base + extra))
            XCTAssertEqual(RegistrationLink.parse(link, refusingUnknownParameters: true), .failure(.unknownParameter), extra)
            XCTAssertEqual(RegistrationLink.parse(link), .success(try organization()), extra)
        }
        XCTAssertEqual(RegistrationLink.parse(try XCTUnwrap(URL(string: base)), refusingUnknownParameters: true),
                       .success(try organization()))
        XCTAssertEqual(RegistrationLink.parse(try XCTUnwrap(URL(string: "tenantkeep-oncall://registration?tenant=" + Self.tenant + "&read=nope")),
                                              refusingUnknownParameters: true),
                       .failure(.invalid(.readClientIdNotGUID)))
    }

    func testKainorsTenantKeepAppProtectionIsNotTheOrganizationsOwn() throws {
        let kainors = try organization(protection: AppRegistration.appProtection.clientId.uppercased())
        XCTAssertEqual(RegistrationChecks.atEntry(kainors, tenantPin: nil), .kainorsOwnRegistration)
        XCTAssertNil(RegistrationChecks.atEntry(try organization(), tenantPin: nil))
    }

    // MARK: - after sign-in

    func testAnOwnedAppProtectionAppHoldingOnlyMAMsPermissionPasses() async throws {
        answer(grants: [(mamObjectId, mamPermission), (mamObjectId, " " + mamPermission.lowercased() + " ")])
        let result = await run(try organization())
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
        let sent = requests
        XCTAssertTrue(sent.contains { $0.contains(principal(protectionId)) && $0.contains("$select=id,appOwnerOrganizationId") }, "\(sent)")
        XCTAssertTrue(sent.contains { $0.contains(principal(readId)) && $0.contains("$select=appOwnerOrganizationId") && !$0.contains("$select=id,") },
                      "the read app's owner read is unchanged: \(sent)")
        XCTAssertTrue(sent.contains { $0.contains(grantsAddress) && $0.contains("$select=resourceId,scope") }, "\(sent)")
        XCTAssertTrue(sent.contains { $0.contains(principal(AppRegistration.appManagementAppId)) }, "\(sent)")
        // The grants and the service's own read go through Directory.Read.All, which the read
        // registration already holds.
        XCTAssertTrue(AppRegistration.read.scopes.contains("Directory.Read.All"))
        XCTAssertEqual(Array(auth.scopesAsked.suffix(2)), [["Directory.Read.All"], ["Directory.Read.All"]])
    }

    func testAnAppProtectionAppWithNoGrantsPassesWithoutReadingTheService() async throws {
        answer(grants: [])
        let result = await run(try organization())
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
        XCTAssertFalse(requests.contains { $0.contains(principal(AppRegistration.appManagementAppId)) })
    }

    func testWithoutAnAppProtectionAppNothingOfItIsRead() async throws {
        answer(grants: [])
        let unnamed = try OrganizationRegistration(tenant: Self.tenant, readClientId: readId, writeClientId: nil, origin: .enteredInApp)
        let result = await run(unnamed)
        XCTAssertEqual(result, .passed(writeAppNotSetUp: false))
        XCTAssertEqual(requests.count, 1, "the read app's owner only: \(requests)")
    }

    func testAGrantOnMicrosoftGraphOrAnotherPermissionIsRefusedAndNamed() async throws {
        answer(grants: [(mamObjectId, mamPermission + " Extra.Permission"),
                        (graphObjectId, "Directory.Read.All openid"),
                        (graphObjectId, "Directory.Read.All")])
        let result = await run(try organization())
        XCTAssertEqual(result, .refused(.notAllowedOnAppProtectionApp(["Extra.Permission", "Directory.Read.All", "openid"])))
        let line = result.refusal?.line ?? ""
        XCTAssertTrue(line.hasPrefix("Your organization's app protection app holds permissions TenantKeep doesn't ask it for: "), line)
        XCTAssertTrue(line.contains("Extra.Permission") && line.contains("openid"), line)
    }

    func testMAMsPermissionNamedOnAnotherServiceIsStillRefused() async throws {
        answer(grants: [(graphObjectId, mamPermission)])
        let result = await run(try organization())
        XCTAssertEqual(result, .refused(.notAllowedOnAppProtectionApp([mamPermission])))
    }

    func testWithNoMAMServiceInTheOrganizationEveryGrantIsOutside() async throws {
        answer(grants: [(mamObjectId, mamPermission)],
               [principal(AppRegistration.appManagementAppId): ProtectionStub.Reply(status: 404, body: #"{"error":{"code":"Request_ResourceNotFound"}}"#)])
        let result = await run(try organization())
        XCTAssertEqual(result, .refused(.notAllowedOnAppProtectionApp([mamPermission])))
    }

    func testAnAppProtectionAppAnotherOrganizationOwnsIsRefused() async throws {
        answer(grants: [], [principal(protectionId): owner(otherTenant)])
        let result = await run(try organization())
        XCTAssertEqual(result, .refused(.notOwned(.appProtection)))
        XCTAssertEqual(result.refusal?.line,
                       "The app protection app isn't owned by your organization, so TenantKeep won't sign in through it. Use an app registration created in your own tenant.")
    }

    /// Unlike the write app, an app protection app Microsoft has no record of is refused.
    func testAnAppProtectionAppMicrosoftHasNoRecordOfIsRefused() async throws {
        answer(grants: [], [principal(protectionId): ProtectionStub.Reply(status: 404, body: #"{"error":{"code":"Request_ResourceNotFound"}}"#)])
        let result = await run(try organization())
        XCTAssertEqual(result, .refused(.ownerUnreadable(.appProtection, .notFound)))
    }

    func testGrantsThatCannotBeReadRefuse() async throws {
        answer(grants: [], [grantsAddress: ProtectionStub.Reply(status: 403, body: #"{"error":{"code":"Authorization_RequestDenied"}}"#)])
        let forbidden = await run(try organization())
        XCTAssertEqual(forbidden, .refused(.appProtectionGrantsUnreadable(.forbidden)))

        // Only Application.Read.All: the owner can be read, the grants cannot.
        answer(grants: [])
        let withoutDirectoryRead = AppRegistration.read.scopes.filter { $0 != "Directory.Read.All" }
        let noPermission = await run(try organization(), granted: withoutDirectoryRead)
        XCTAssertEqual(noPermission, .refused(.appProtectionGrantsUnreadable(.noPermission)))
        XCTAssertFalse(requests.contains { $0.contains("oauth2PermissionGrants") }, "nothing sent without the permission")
    }

    /// The grants go under the object ID Microsoft gave; an answer without a GUID there sends
    /// nothing further and refuses.
    func testAnOwnerAnswerWithoutAnObjectIdRefusesBeforeReadingTheGrants() async throws {
        for body in [#"{"appOwnerOrganizationId":""# + Self.tenant + #""}"#,
                     #"{"id":"../users","appOwnerOrganizationId":""# + Self.tenant + #""}"#] {
            answer(grants: [(mamObjectId, mamPermission)], [principal(protectionId): ProtectionStub.Reply(body: body)])
            let result = await run(try organization())
            XCTAssertEqual(result, .refused(.appProtectionGrantsUnreadable(.unexpectedAnswer)), body)
            XCTAssertFalse(requests.contains { $0.contains("oauth2PermissionGrants") }, "\(requests)")
        }
    }

    /// Grants past the last page read are grants not seen: refused, never passed.
    func testGrantsBeyondThePagesReadRefuse() async throws {
        let next = "https://graph.microsoft.com/v1.0/" + grantsAddress + "?$skiptoken=more"
        answer(grants: [], [grantsAddress: grants([(mamObjectId, mamPermission)], nextLink: next)])
        let result = await run(try organization())
        XCTAssertEqual(result, .refused(.appProtectionGrantsUnreadable(.unexpectedAnswer)))
    }

    /// The write app's "not set up yet" still passes, with the app protection app checked too.
    func testAWriteAppNotSetUpStillPassesWithTheAppProtectionAppChecked() async throws {
        answer(grants: [(mamObjectId, mamPermission)],
               [principal(writeId): ProtectionStub.Reply(status: 404, body: #"{"error":{"code":"Request_ResourceNotFound"}}"#)])
        let result = await run(try organization(write: true))
        XCTAssertEqual(result, .passed(writeAppNotSetUp: true))
        XCTAssertTrue(requests.contains { $0.contains(grantsAddress) })

        answer(grants: [(graphObjectId, "Directory.Read.All")],
               [principal(writeId): ProtectionStub.Reply(status: 404, body: #"{"error":{"code":"Request_ResourceNotFound"}}"#)])
        let refused = await run(try organization(write: true))
        XCTAssertEqual(refused, .refused(.notAllowedOnAppProtectionApp(["Directory.Read.All"])))
    }

    func testTheAllowListIsMAMsOnePermission() {
        XCTAssertEqual(RegistrationChecks.allowedOnAppProtectionApp, [ReadPermissionCheck.normalize(mamPermission)])
        XCTAssertTrue(AppRegistration.appProtection.serviceScopes[0].hasPrefix(AppRegistration.appManagementResource))
    }

    // MARK: - words and diagnostics

    func testTheNewRefusalsHaveTheirOwnKindsAndPlainLines() {
        var all: [RegistrationRefusal] = [.notAllowedOnAppProtectionApp(["Extra.Permission"]), .notOwned(.appProtection)]
        for failure in RegistrationCheckReadFailure.allCases {
            all.append(.appProtectionGrantsUnreadable(failure))
            all.append(.ownerUnreadable(.appProtection, failure))
        }
        let kinds = all.map(\.diagnosticsKind)
        XCTAssertEqual(Set(kinds).count, kinds.count)
        for kind in kinds {
            XCTAssertNotNil(kind.range(of: "^[A-Za-z]{3,40}(\\.[A-Za-z]{3,40}){0,2}$", options: .regularExpression), kind)
            XCTAssertFalse(kind.contains("Extra"), kind)
        }
        XCTAssertEqual(RegistrationRefusal.appProtectionGrantsUnreadable(.forbidden).diagnosticsKind, "appProtectionGrantsUnreadable.forbidden")
        for refusal in all {
            let line = refusal.line
            XCTAssertTrue(line.hasSuffix("."), line)
            XCTAssertFalse(line.contains("\u{2014}") || line.contains("\u{2013}") || line.contains("!"), line)
            XCTAssertFalse(line.contains("so it isn't used"), line)
        }
    }
}
