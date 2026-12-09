import XCTest
@testable import AuthKit

/// Which client ID and authority each registration signs in with (CUSTOM-APP-PLAN.md, A1):
/// Kainor's exactly as before with no configuration, the organization's own apps with one,
/// and Instant alerts and app protection Kainor's either way. Then the two places in
/// AuthKit that name a client ID, the approval link and the approval lookup, run through it.
final class RegistrationSourceTests: XCTestCase {

    private let tenantId = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let readId = "11111111-2222-3333-4444-555555555555"
    private let writeId = "66666666-7777-8888-9999-aaaaaaaaaaaa"

    /// Kainor's client IDs as they were before the source existed, written out so a change
    /// to either the list or the source's default fails here.
    private let kainorIds: [AppRegistration: String] = [
        .read: "e5b148e7-9689-40b2-9b09-9d0bef133049",
        .actions: "50c9aa83-4f5c-4203-a3c0-adab54a2ba3a",
        .roleActivation: "315a1b17-88ea-4255-9b1f-b945cf84750b",
        .deviceActions: "308de19e-a4d9-41b1-98c4-e9e136f74718",
        .userActions: "8b0d25f4-ce24-42e8-b179-ff3f8f824b6c",
        .accountRecovery: "0bd2d07f-98fd-45c3-8b88-62752bc1dd6b",
        .groupMembership: "8642d2ad-9722-42c5-959c-3058a3cc1f60",
        .alerts: "d7c387b7-8e67-4957-bc67-4b71824a60ea",
        .appProtection: "eaea8770-7305-4806-ae1c-7a03d2ef28fe"
    ]

    private let writes: [AppRegistration] = [.actions] + AppRegistration.separateWrites

    private func organization(write: String? = "66666666-7777-8888-9999-aaaaaaaaaaaa",
                              tenant: String = "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                              origin: OrganizationRegistration.Origin = .enteredInApp) throws -> RegistrationSource {
        RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readId, writeClientId: write, origin: origin))
    }

    // MARK: - resolution

    func testWithNoConfigurationEveryRegistrationIsKainorsAsBefore() {
        XCTAssertEqual(Set(kainorIds.keys), Set(AppRegistration.allCases))
        for registration in AppRegistration.allCases {
            for source in [RegistrationSource.kainor, RegistrationSource(organization: nil),
                           RegistrationSource.choosing(managed: .absent, entered: nil)] {
                let resolved = source.resolve(registration)
                XCTAssertEqual(resolved?.clientId, kainorIds[registration], registration.rawValue)
                XCTAssertEqual(resolved?.clientId, registration.clientId, registration.rawValue)
                XCTAssertNil(resolved?.tenant, registration.rawValue)
                // The authority MSALAuthManager builds every client with today.
                XCTAssertEqual(resolved?.authority.absoluteString, "https://login.microsoftonline.com/common", registration.rawValue)
                XCTAssertEqual(source.clientId(for: registration), kainorIds[registration])
            }
        }
    }

    func testTheOrganizationsReadAppSignsInAtItsTenant() throws {
        let resolved = try organization().resolve(.read)
        XCTAssertEqual(resolved?.clientId, readId)
        XCTAssertEqual(resolved?.tenant, tenantId)
        XCTAssertEqual(resolved?.authority.absoluteString, "https://login.microsoftonline.com/" + tenantId)
    }

    func testEveryWriteRegistrationIsTheOrganizationsWriteApp() throws {
        let source = try organization()
        for registration in writes {
            let resolved = source.resolve(registration)
            XCTAssertEqual(resolved?.clientId, writeId, registration.rawValue)
            XCTAssertEqual(resolved?.authority.absoluteString, "https://login.microsoftonline.com/" + tenantId, registration.rawValue)
        }
    }

    /// No write app: nothing to sign into for a write, and never Kainor's in its place.
    func testWithNoWriteAppAWriteResolvesToNothing() throws {
        let source = try organization(write: nil)
        for registration in writes {
            XCTAssertNil(source.resolve(registration), registration.rawValue)
            XCTAssertNil(source.clientId(for: registration), registration.rawValue)
        }
        XCTAssertEqual(source.clientId(for: .read), readId)
    }

    func testADomainTenantIsTheAuthority() throws {
        let source = try organization(tenant: "Contoso.com")
        XCTAssertEqual(source.resolve(.read)?.authority.absoluteString, "https://login.microsoftonline.com/contoso.com")
        XCTAssertEqual(source.resolve(.deviceActions)?.authority.absoluteString, "https://login.microsoftonline.com/contoso.com")
    }

    /// Instant alerts and app protection stay Kainor's under any configuration (the plan's
    /// section 1), with or without a write app.
    func testAlertsAndAppProtectionStayKainors() throws {
        for source in [try organization(), try organization(write: nil), try organization(origin: .managedConfiguration)] {
            for registration in [AppRegistration.alerts, .appProtection] {
                let resolved = source.resolve(registration)
                XCTAssertEqual(resolved?.clientId, kainorIds[registration], registration.rawValue)
                XCTAssertNil(resolved?.tenant, registration.rawValue)
                XCTAssertEqual(resolved?.authority, RegistrationSource.kainorAuthority, registration.rawValue)
            }
        }
    }

    func testManagedConfigurationWinsOverEntered() throws {
        let managed = try OrganizationRegistration(tenant: tenantId, readClientId: readId, writeClientId: nil, origin: .managedConfiguration)
        let entered = try OrganizationRegistration(tenant: "contoso.com", readClientId: writeId, writeClientId: nil, origin: .enteredInApp)
        XCTAssertEqual(RegistrationSource.choosing(managed: .configured(managed), entered: entered).organization, managed)
        XCTAssertEqual(RegistrationSource.choosing(managed: .absent, entered: entered).organization, entered)
        XCTAssertEqual(RegistrationSource.choosing(managed: .configured(managed), entered: nil).organization, managed)
        // Managed keys that cannot be used lock the setting all the same: Kainor's, never
        // the configuration entered in the app (A3).
        XCTAssertEqual(RegistrationSource.choosing(managed: .refused(.clashesWithTenantPin), entered: entered), .kainor)
        XCTAssertEqual(RegistrationSource.choosing(managed: .refused(.invalid(.readClientIdMissing)), entered: entered), .kainor)
    }

    func testRegistrationsByClientId() throws {
        let source = try organization()
        XCTAssertEqual(source.registrations(withClientId: writeId.uppercased(), among: AppRegistration.allCases), writes)
        XCTAssertEqual(source.registrations(withClientId: readId, among: AppRegistration.allCases), [.read])
        XCTAssertEqual(RegistrationSource.kainor.registrations(withClientId: kainorIds[.actions]!, among: AppRegistration.allCases), [.actions])
        XCTAssertEqual(RegistrationSource.kainor.registrations(withClientId: readId, among: AppRegistration.allCases), [])
    }

    // MARK: - the approval link

    private func query(_ url: URL?) -> [String: String] {
        let items = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
        return Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
    }

    /// With Kainor's registrations the link is the one built before the source existed,
    /// character for character, for every registration and each way of naming the tenant.
    func testTheApprovalLinkIsUnchangedWithKainors() {
        for registration in AppRegistration.allCases {
            for tenant in [nil, "", tenantId, "contoso.com"] as [String?] {
                let segment = (tenant?.isEmpty == false ? tenant! : "organizations")
                var expected = URLComponents(string: "https://login.microsoftonline.com/" + segment + "/v2.0/adminconsent")!
                expected.queryItems = [
                    URLQueryItem(name: "client_id", value: kainorIds[registration]),
                    URLQueryItem(name: "scope", value: registration.qualifiedScopes.joined(separator: " ")),
                    URLQueryItem(name: "redirect_uri", value: AdminConsentLink.consentPage),
                    URLQueryItem(name: "state", value: "oncall." + registration.rawValue)
                ]
                XCTAssertEqual(AdminConsentLink.url(registration: registration, tenant: tenant, source: .kainor), expected.url, registration.rawValue)
            }
        }
    }

    /// A single-tenant app is approved in its own tenant, so the link goes there whatever
    /// tenant the caller named.
    func testTheApprovalLinkNamesTheOrganizationsAppAndTenant() throws {
        let source = try organization()
        for tenant in [nil, "fabrikam.com"] as [String?] {
            let read = AdminConsentLink.url(registration: .read, tenant: tenant, source: source)
            XCTAssertEqual(query(read)["client_id"], readId)
            XCTAssertEqual(read?.path, "/" + tenantId + "/v2.0/adminconsent")
            let write = AdminConsentLink.url(registration: .roleActivation, tenant: tenant, source: source)
            XCTAssertEqual(query(write)["client_id"], writeId)
            XCTAssertEqual(write?.path, "/" + tenantId + "/v2.0/adminconsent")
            XCTAssertEqual(query(write)["state"], "oncall.roleActivation")
        }
        // Alerts stay Kainor's, approved where they always were.
        let alerts = AdminConsentLink.url(registration: .alerts, source: source)
        XCTAssertEqual(query(alerts)["client_id"], kainorIds[.alerts])
        XCTAssertEqual(alerts?.path, "/organizations/v2.0/adminconsent")
    }

    func testNoApprovalLinkForAWriteWithNoWriteApp() throws {
        let source = try organization(write: nil)
        XCTAssertNil(AdminConsentLink.url(registration: .deviceActions, source: source))
        XCTAssertNil(AdminConsentLink.url(registration: .actions, source: source))
        XCTAssertNotNil(AdminConsentLink.url(registration: .read, source: source))
    }

    // MARK: - what MSAL is built from (A2)

    /// The source the sign-in manager asks for every request is the one in use
    /// (`RegistrationsInUse`, A3): Kainor's with nothing adopted, the organization's once one
    /// is adopted, kept for the next launch with where it came from, and Kainor's again once
    /// that is adopted. Saving a configuration entered in the app does not change it: only
    /// `adopt` does, after the app has signed out and emptied every cache.
    func testTheSourceInUseIsWhatWasLastAdoptedAndOutlivesALaunch() throws {
        let name = "RegistrationSourceTests.inUse." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let inUse = RegistrationsInUse(defaults: defaults)
        let store = OrganizationRegistrationStore(defaults: defaults)

        XCTAssertEqual(inUse.source, .kainor)
        XCTAssertEqual(inUse.source.resolve(.read)?.authority.absoluteString, "https://login.microsoftonline.com/common")

        let entered = try XCTUnwrap(try organization().organization)
        XCTAssertTrue(store.save(entered))
        XCTAssertEqual(inUse.source, .kainor, "saving what was entered is not adopting it")
        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source, .kainor)

        inUse.adopt(RegistrationSource(organization: entered))
        let source = inUse.source
        XCTAssertEqual(source.organization, entered)
        XCTAssertEqual(source.resolve(.read), ResolvedRegistration(clientId: readId, tenant: tenantId))
        XCTAssertEqual(source.resolve(.read)?.authority.absoluteString, "https://login.microsoftonline.com/" + tenantId)
        XCTAssertEqual(source.resolve(.deviceActions)?.clientId, writeId)
        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source, source, "the next launch reads what was adopted")

        let managed = try XCTUnwrap(try organization(write: nil, origin: .managedConfiguration).organization)
        inUse.adopt(RegistrationSource(organization: managed))
        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source.organization?.origin, .managedConfiguration)
        XCTAssertNil(RegistrationsInUse(defaults: defaults).source.organization?.writeClientId)

        inUse.adopt(.kainor)
        XCTAssertEqual(inUse.source, .kainor)
        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source, .kainor)
        XCTAssertEqual(RegistrationsInUse(defaults: nil).source, .kainor)
    }

    /// Once the kept record is removed from under it (the erase after a wipe), `readAgain`
    /// makes this process read what the next launch will (A3 R1-2). Until then it keeps
    /// what it read.
    func testReadingAgainAfterTheRecordIsRemovedGivesWhatTheNextLaunchReads() throws {
        let name = "RegistrationSourceTests.readAgain." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let inUse = RegistrationsInUse(defaults: defaults)
        let managed = try XCTUnwrap(try organization(write: nil, origin: .managedConfiguration).organization)
        inUse.adopt(RegistrationSource(organization: managed))

        defaults.removeObject(forKey: "organizationRegistration.inUse")
        XCTAssertEqual(inUse.source.organization, managed, "what was read is kept until it is read again")
        inUse.readAgain()
        XCTAssertEqual(inUse.source, .kainor)
        XCTAssertEqual(inUse.source, RegistrationsInUse(defaults: defaults).source)
    }

    /// What was kept and no longer passes validation reads as Kainor's.
    func testAKeptSourceThatNoLongerValidatesIsKainors() throws {
        let name = "RegistrationSourceTests.inUseBad." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let bad = try JSONSerialization.data(withJSONObject: ["tenant": "common", "readClientId": readId, "origin": "enteredInApp"])
        defaults.set(bad, forKey: "organizationRegistration.inUse")
        XCTAssertEqual(RegistrationsInUse(defaults: defaults).source, .kainor)
    }

    /// One MSAL client per client ID and authority. With Kainor's registrations each stands
    /// for itself, as each had its own client before; under an organization's own, every
    /// write registration shares the write app's client and is recorded under `.actions`.
    func testWhichRegistrationStandsForEachClient() throws {
        for registration in AppRegistration.allCases {
            XCTAssertEqual(RegistrationSource.kainor.sharing(registration), registration, registration.rawValue)
        }
        XCTAssertEqual(Set(AppRegistration.allCases.compactMap { RegistrationSource.kainor.resolve($0) }).count,
                       AppRegistration.allCases.count, "one client each")

        let source = try organization()
        XCTAssertEqual(source.sharing(.read), .read)
        for registration in writes { XCTAssertEqual(source.sharing(registration), .actions, registration.rawValue) }
        XCTAssertEqual(source.sharing(.alerts), .alerts)
        XCTAssertEqual(source.sharing(.appProtection), .appProtection)

        let noWrite = try organization(write: nil)
        for registration in writes { XCTAssertNil(noWrite.sharing(registration), registration.rawValue) }
    }

    /// Item 3: an install from before the split reads through `.actions`, Kainor's original
    /// registration. Under an organization's own apps `.actions` is its write app, so reads
    /// stay on `.read` whatever the route was told; writes route as before.
    func testReadsNeverGoThroughTheOrganizationsWriteApp() {
        XCTAssertEqual(RegistrationRoute(readsThroughOriginal: true).client(for: .read), .actions)
        let organization = RegistrationRoute(combined: Set(AppRegistration.separateWrites), readsThroughOriginal: true,
                                             organizationApps: true)
        XCTAssertEqual(organization.client(for: .read), .read)
        XCTAssertEqual(organization.client(for: .deviceActions), .actions)
        XCTAssertEqual(RegistrationRoute(organizationApps: true).client(for: .roleActivation), .roleActivation)
        XCTAssertEqual(RegistrationRoute(organizationApps: true).client(for: .alerts), .alerts)
    }

    /// Item 3, at a launch: a session found on `.actions` alone is restored through it only
    /// with Kainor's registrations. Under an organization's own, the caches are emptied and
    /// the person signs in through the read app.
    func testARestoreNeverGoesThroughTheOrganizationsWriteApp() throws {
        let source = try organization()
        XCTAssertEqual(SessionRestore.through(.actions).allowed(by: .kainor), .through(.actions))
        XCTAssertEqual(SessionRestore.through(.actions).allowed(by: source), .clearThenSignIn)
        for plan in [SessionRestore.through(.read), .signIn, .clearThenSignIn] {
            XCTAssertEqual(plan.allowed(by: source), plan)
            XCTAssertEqual(plan.allowed(by: .kainor), plan)
        }
    }

    // MARK: - the approval lookup

    private var suite: String!

    override func setUp() {
        super.setUp()
        ProbeStub.reset()
        suite = "RegistrationSourceTests." + UUID().uuidString
    }

    override func tearDown() {
        ProbeStub.reset()
        UserDefaults().removePersistentDomain(forName: suite)
        super.tearDown()
    }

    private func graph() -> GraphClient {
        GraphClient(
            auth: ProbeAuth(),
            session: ProbeStub.session(),
            retryPolicy: GraphRetryPolicy(maxRetries: 0, maxWait: 0, defaultWait: 0),
            sleep: { _ in },
            jitter: { _ in 0 },
            ledger: SharedSessionLedger(),
            sessionEnds: SessionEndRecord(defaults: UserDefaults(suiteName: suite)!))
    }

    /// The `appId in (...)` filter of the one principal lookup, in the order it was sent.
    private func askedIds() -> [String] {
        guard let request = ProbeStub.requests.first(where: { $0.url?.path.hasSuffix("/servicePrincipals") == true }),
              let url = request.url,
              let filter = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "$filter" })?.value,
              let open = filter.firstIndex(of: "("), let close = filter.lastIndex(of: ")") else { return [] }
        return filter[filter.index(after: open)..<close].split(separator: ",").map { $0.replacingOccurrences(of: "'", with: "") }
    }

    func testTheLookupAsksForKainorsAppsAsBefore() async {
        ProbeStub.replies["/servicePrincipals?"] = #"{"value":[{"id":"sp-actions","appId":"50c9aa83-4f5c-4203-a3c0-adab54a2ba3a"}]}"#
        ProbeStub.replies["sp-actions/oauth2PermissionGrants"] = #"{"value":[{"consentType":"AllPrincipals","scope":"RoleAssignmentSchedule.ReadWrite.Directory"}]}"#

        let approved = await ApprovalProbe(graph: graph(), source: .kainor).approvedScopes(for: [.roleActivation, .actions])

        XCTAssertEqual(askedIds(), [kainorIds[.roleActivation]!, kainorIds[.actions]!])
        XCTAssertEqual(approved?[.actions], ["roleassignmentschedule.readwrite.directory"])
        XCTAssertEqual(approved?[.roleActivation], [])
    }

    /// Every write registration is the one write app, so its approvals are each of theirs,
    /// and the app is asked for once.
    func testTheLookupAsksForTheOrganizationsWriteAppOnce() async throws {
        ProbeStub.replies["/servicePrincipals?"] = #"{"value":[{"id":"sp-write","appId":"66666666-7777-8888-9999-AAAAAAAAAAAA"}]}"#
        ProbeStub.replies["sp-write/oauth2PermissionGrants"] = #"{"value":[{"consentType":"AllPrincipals","scope":"RoleAssignmentSchedule.ReadWrite.Directory GroupMember.ReadWrite.All"},{"consentType":"Principal","scope":"User.RevokeSessions.All"}]}"#

        let approved = await ApprovalProbe(graph: graph(), source: try organization())
            .approvedScopes(for: AppRegistration.separateWrites + [.actions])

        XCTAssertEqual(askedIds(), [writeId])
        let expected: Set<String> = ["roleassignmentschedule.readwrite.directory", "groupmember.readwrite.all"]
        for registration in writes {
            XCTAssertEqual(approved?[registration], expected, registration.rawValue)
        }
    }

    func testTheLookupAsksForTheOrganizationsReadApp() async throws {
        ProbeStub.replies["/servicePrincipals?"] = #"{"value":[]}"#
        let approved = await ApprovalProbe(graph: graph(), source: try organization()).approvedScopes(for: [.read, .appProtection])
        XCTAssertEqual(askedIds(), [readId, kainorIds[.appProtection]!])
        XCTAssertEqual(approved?[.read], [])
        XCTAssertEqual(approved?[.appProtection], [])
    }

    /// No write app: nothing to look up for a write, so nothing is sent and nothing counts
    /// as approved.
    func testWithNoWriteAppAWriteLookupSendsNothing() async throws {
        let approved = await ApprovalProbe(graph: graph(), source: try organization(write: nil))
            .approvedScopes(for: [.roleActivation, .actions])
        XCTAssertTrue(ProbeStub.requests.isEmpty)
        XCTAssertEqual(approved?[.roleActivation], [])
        XCTAssertEqual(approved?[.actions], [])
        XCTAssertNil(ApprovalProbe.choose(for: .roleActivation, approved: approved))
    }
}

// MARK: - doubles

private final class ProbeAuth: AuthManaging, @unchecked Sendable {
    let account = AdminAccount(
        id: "aaaaaaaa-1111-2222-3333-444455556666.4470dc21-a4b7-4729-a232-56d4c0eedf73",
        tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
        username: "admin@example.com",
        objectId: "aaaaaaaa-1111-2222-3333-444455556666")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers each request with the body whose key the URL contains, and records it.
private final class ProbeStub: URLProtocol {
    nonisolated(unsafe) static var replies: [String: String] = [:]
    nonisolated(unsafe) static var requests: [URLRequest] = []

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.requests.append(request)
        let url = request.url?.absoluteString ?? ""
        let body = Self.replies.first { url.contains($0.key) }?.value
        let response = HTTPURLResponse(url: request.url!, statusCode: body == nil ? 404 : 200,
                                       httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((body ?? "{}").utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset() { replies = [:]; requests = [] }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ProbeStub.self]
        return URLSession(configuration: cfg)
    }
}
