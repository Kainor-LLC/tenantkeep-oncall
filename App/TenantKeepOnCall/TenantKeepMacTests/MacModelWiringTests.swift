import XCTest
import AuthKit
import InventoryKit
import PrivilegedAccessKit
@testable import TenantKeep_Menu_Bar

// M1, the first tests of the Mac menu bar app's own code. Reviews of C1, C3b and C9 each
// found that the wiring in `MacModel` had no test: the decisions are in the package and
// tested there, but deleting the one line in the Mac model that calls each of them passed
// every gate. These run `MacModel` itself, hosted in TenantKeep Menu Bar.
//
// The model here is built in demo mode with a test's own device source and eligible access
// reader (`MacModel.init(demoInventory:privileged:)`), so nothing reaches Microsoft. The
// host's own model restores nothing under XCTest (`MacModel.hostsTests`).
//
// What no test here reaches: `MSALAuthManager` itself, whose interactive sign-in cannot run
// in a test. The C9 tests run `signIn()` with a stand-in for what it asks of the sign-in
// manager (`MacSignInSource`): the sign-in, which throws, and the detail it kept. The live
// path's choice of the sign-in manager as that source is the one line they do not reach.

/// A sign-in that fails with `error`, having kept `kept`, as `MSALAuthManager` does.
private actor FailingSignIn: MacSignInSource {
    let error: Error
    let kept: AuthFailureDetail?

    init(_ error: Error, kept: AuthFailureDetail?) {
        self.error = error
        self.kept = kept
    }

    func signIn() async throws -> AdminAccount { throw error }
    var lastAuthFailure: AuthFailureDetail? { kept }
}

/// Eligible access read from a script: each read takes the next answer.
private actor ScriptedEligibleAccess: PrivilegedAccessProviding {
    private var answers: [Result<[EligibleAccess], PrivilegedAccessError>]

    init(_ answers: [Result<[EligibleAccess], PrivilegedAccessError>]) {
        self.answers = answers
    }

    func eligibleAccess() async throws -> [EligibleAccess] {
        guard !answers.isEmpty else { throw PrivilegedAccessError.cancelled }
        return try answers.removeFirst().get()
    }

    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }

    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?,
                  duration: String, policy: ActivationPolicy?) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }

    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
}

/// Signed in as one person. The tests that use it send nothing before the session ends.
private actor SignedInAuth: AuthManaging {
    var currentAccount: AdminAccount? { AdminAccount(id: "a.t", tenantId: "t", username: "admin@example.com") }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "t" }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

/// Signed in as one person, refusing every token and counting the asks. A reader on a
/// connection that has ended refuses before it asks; one on a URLSession of its own asks,
/// and is refused here, so it sends nothing either.
private actor TokenCountingAuth: AuthManaging {
    private(set) var asked = 0
    var currentAccount: AdminAccount? { AdminAccount(id: "a.t", tenantId: "t", username: "admin@example.com") }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        asked += 1
        throw AuthError.interactionRequired
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers every request on this Mac with 500, so nothing a test asks reaches Microsoft,
/// even when the wiring under test is broken and a request is created.
private final class LocalOnly: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    nonisolated static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [LocalOnly.self]
        return URLSession(configuration: cfg)
    }
}

private let helpdesk = EligibleAccess(
    id: "schedule-1",
    kind: .directoryRole(roleDefinitionId: "729827e3-9c14-49f7-bb1b-9608f156bbb8", directoryScopeId: "/"),
    displayName: "Helpdesk Administrator", eligibilityEndsAt: nil)

@MainActor
final class MacModelWiringTests: XCTestCase {

    func testTheHostRestoresNothingUnderTests() {
        // The host app's own model would otherwise restore this Mac's sign-in and read the
        // tenant while the tests run. A model made as the host makes it starts signed out
        // and is not restoring: `restoring` is set before the restore task starts.
        XCTAssertTrue(MacModel.hostsTests)
        let model = MacModel()
        XCTAssertFalse(model.restoring)
        XCTAssertEqual(model.mode, .signedOut)
    }

    // MARK: C1, the device list's session ends with the Mac's

    func testSignOutEmptiesTheInventoryTheDeviceListReadFrom() async throws {
        let inventory = DemoInventoryProvider(latency: .zero, pageSize: 5)
        let model = MacModel(demoInventory: inventory, privileged: ScriptedEligibleAccess([]))
        await model.devicesTabOpened()
        let loaded = try await inventory.cachedDevices()
        XCTAssertFalse(loaded.isEmpty, "the demo fleet should have loaded")
        XCTAssertEqual(model.devices.count, loaded.count)

        await model.signOut()

        XCTAssertEqual(model.mode, .signedOut)
        XCTAssertTrue(model.devices.isEmpty)
        // `forgetSession()` ends the list's session in a task of its own: give it a moment.
        var cached = try await inventory.cachedDevices()
        for _ in 0..<100 where !cached.isEmpty {
            try await Task.sleep(for: .milliseconds(20))
            cached = try await inventory.cachedDevices()
        }
        XCTAssertTrue(cached.isEmpty, "the sign-out left the inventory's cache of the tenant's devices in memory")
    }

    // MARK: L4, the session's connection ends with the session

    private func liveModel(auth: any AuthManaging = SignedInAuth()) -> (MacModel, MenuBarLiveConnection) {
        let connection = MenuBarLiveConnection(auth: auth, pageSize: 5,
                                               connection: SessionConnection(LocalOnly.session()))
        let account = AdminAccount(id: "a.t", tenantId: "t", username: "admin@example.com")
        return (MacModel(liveConnection: connection, auth: auth, account: account), connection)
    }

    private func assertRefused(_ live: MenuBarLiveConnection, file: StaticString = #filePath, line: UInt = #line) async {
        XCTAssertTrue(live.connection.hasEnded, "the session's connection was left open", file: file, line: line)
        do {
            _ = try await live.connection.data(for: URLRequest(url: URL(string: "https://graph.microsoft.com/v1.0/organization")!))
            XCTFail("a request after the session's end was sent", file: file, line: line)
        } catch {
            XCTAssertTrue(error is SessionConnectionEnded, "\(error)", file: file, line: line)
        }
        do {
            _ = try await live.inventory.loadFirstPage()
            XCTFail("the inventory of a session that ended read", file: file, line: line)
        } catch {
            XCTAssertTrue(error is InventoryClosed, "\(error)", file: file, line: line)
        }
    }

    func testSignOutEndsTheSessionsConnection() async {
        let (model, live) = liveModel()
        XCTAssertEqual(model.mode, .live)
        XCTAssertFalse(live.connection.hasEnded)

        await model.signOut()

        XCTAssertEqual(model.mode, .signedOut)
        await assertRefused(live)
    }

    func testTheDemoInPlaceOfALiveSessionEndsItsConnection() async {
        let (model, live) = liveModel()

        model.enterDemo()

        XCTAssertEqual(model.mode, .demo)
        await assertRefused(live)
        await model.signOut()
    }

    // L4 review, R1-1: Tenant Pulse, Privileged Access and the approval read are the
    // session's, made where `goLive` makes them (`useSession`). With the connection ended and
    // the model still live, as at the moment of a sign-out, each read is refused by the
    // connection before a token is asked. A reader built on a URLSession of its own asks the
    // sign-in for a token instead, which the stand-in refuses, so nothing is sent either way.

    func testTenantPulseReadsThroughTheSessionsConnection() async {
        let auth = TokenCountingAuth()
        let (model, live) = liveModel(auth: auth)
        live.end()

        let watch = GraphCallWatch()
        await watch.watching { await model.loadPulse() }

        let asked = await auth.asked
        XCTAssertEqual(asked, 0, "Tenant Pulse asked for a token after its session's connection ended")
        XCTAssertTrue(watch.calls.contains { $0.template == "/admin/serviceAnnouncement/healthOverviews" && $0.cancelled },
                      "Tenant Pulse's read was not refused by the session's connection: \(watch.calls)")
        XCTAssertTrue(watch.calls.allSatisfy(\.cancelled), "\(watch.calls)")
        await model.signOut()
    }

    func testPrivilegedAccessReadsThroughTheSessionsConnection() async {
        let auth = TokenCountingAuth()
        let (model, live) = liveModel(auth: auth)
        live.end()

        await model.loadRoles()

        let asked = await auth.asked
        XCTAssertEqual(asked, 0, "Privileged Access asked for a token after its session's connection ended")
        // Refused by the ended connection: a read cut off, not a permission to grant.
        XCTAssertEqual(model.rolesError, MenuBarActivation.interruptedReadLine)
        await model.signOut()
    }

    func testTheApprovalReadGoesThroughTheSessionsConnection() async {
        let auth = TokenCountingAuth()
        let (model, live) = liveModel(auth: auth)
        live.end()

        let watch = GraphCallWatch()
        await watch.watching { await model.settleActivationRouteForTests() }

        let asked = await auth.asked
        XCTAssertEqual(asked, 0, "the approval read asked for a token after its session's connection ended")
        XCTAssertEqual(watch.calls.map(\.template), ["/servicePrincipals"],
                       "the approval read was not made through the session's Graph client")
        XCTAssertTrue(watch.calls.allSatisfy(\.cancelled), "\(watch.calls)")
        await model.signOut()
    }

    // MARK: C12 review R1-1, the demo shows no failed sign-in's line

    func testTheDemoClearsAFailedSignInsLineAndItsApprovalLink() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        await model.signOut()
        model.signInStandIn = FailingSignIn(AuthError.consentRequired, kept: nil)
        await model.signIn()
        XCTAssertNotNil(model.message)
        XCTAssertNotNil(model.approvalLink)

        model.enterDemo()

        XCTAssertNil(model.message)
        XCTAssertNil(model.approvalLink)
        await model.signOut()
    }

    // MARK: C9, the sign-in failure line reads the kept detail

    func testADeclineKeptBySignInSaysTheMacsApprovalLineWithTheLink() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        let declined = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")
        model.signInStandIn = FailingSignIn(AuthError.userCancelled, kept: declined)

        await model.signIn()

        XCTAssertEqual(model.message, SignInFailureLine.mac(for: AuthError.userCancelled, kept: declined))
        XCTAssertEqual(model.message, SignInFailureLine.macConsent(.declined))
        XCTAssertEqual(model.approvalLink, AdminConsentLink.url(registration: .read, source: .kainor))
        XCTAssertFalse(model.busy)
    }

    /// A2 review R1-3: an organization's configuration in this Mac's UserDefaults (managed
    /// preferences, `defaults write`) does not reach the Mac before A7. The approval link
    /// stays Kainor's read registration at `common`.
    ///
    /// The configuration is put in the argument domain, which `UserDefaults.standard` reads
    /// first and keeps in memory only, so a crash mid-test leaves nothing in this Mac's
    /// preferences for A7 to read (review R2-2). It is written through a scratch suite, so
    /// the test does not spell the store's key.
    func testAConfigurationInUserDefaultsDoesNotReachTheMac() async throws {
        let organization = try OrganizationRegistration(
            tenant: "4470dc21-a4b7-4729-a232-56d4c0eedf73", readClientId: "11111111-2222-4333-8444-555555555555",
            writeClientId: nil, origin: .enteredInApp)
        let suite = "TenantKeepMacTests.registration." + UUID().uuidString
        let scratch = try XCTUnwrap(UserDefaults(suiteName: suite))
        XCTAssertTrue(OrganizationRegistrationStore(defaults: scratch).save(organization))
        let entered = scratch.persistentDomain(forName: suite) ?? [:]
        scratch.removePersistentDomain(forName: suite)
        XCTAssertFalse(entered.isEmpty)
        let arguments = UserDefaults.standard.volatileDomain(forName: UserDefaults.argumentDomain)
        UserDefaults.standard.setVolatileDomain(arguments.merging(entered) { _, new in new }, forName: UserDefaults.argumentDomain)
        addTeardownBlock {
            UserDefaults.standard.setVolatileDomain(arguments, forName: UserDefaults.argumentDomain)
        }
        XCTAssertEqual(OrganizationRegistrationStore.standard.load(), organization,
                       "the configuration is where the iPhone's store reads it")

        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        let declined = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")
        model.signInStandIn = FailingSignIn(AuthError.userCancelled, kept: declined)

        await model.signIn()

        XCTAssertEqual(model.approvalLink, AdminConsentLink.url(registration: .read, source: .kainor))
        XCTAssertNotEqual(model.approvalLink,
                          AdminConsentLink.url(registration: .read, source: RegistrationSource(organization: organization)))
        XCTAssertEqual(MacModel.registrations, .kainor)
    }

    func testACancelWithNoDeclineSaysNothing() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        model.message = "an earlier line"
        model.signInStandIn = FailingSignIn(AuthError.userCancelled, kept: nil)

        await model.signIn()

        XCTAssertNil(model.message)
        XCTAssertNil(model.approvalLink)
    }

    func testAnErrorThatIsNotTheSignInManagersSaysTheMacsLine() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: ScriptedEligibleAccess([]))
        model.signInStandIn = FailingSignIn(URLError(.notConnectedToInternet), kept: nil)

        await model.signIn()

        XCTAssertEqual(model.message, SignInFailureLine.didNotComplete)
        XCTAssertNil(model.approvalLink)
    }

    // MARK: C3b, the Roles view is kept as the iPhone keeps it

    func testAFirstReadCutOffSaysItWasInterrupted() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero),
                             privileged: ScriptedEligibleAccess([.failure(.cancelled)]))

        await model.loadRoles()

        XCTAssertEqual(model.rolesError, MenuBarActivation.interruptedReadLine)
        XCTAssertTrue(model.eligible.isEmpty)
    }

    func testAReadCutOffAfterAnAnswerLeavesTheListAndSaysNothing() async {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero),
                             privileged: ScriptedEligibleAccess([.success([helpdesk]), .failure(.cancelled)]))

        await model.loadRoles()
        XCTAssertEqual(model.eligible, [helpdesk])
        XCTAssertNil(model.rolesError)

        await model.loadRoles()

        XCTAssertEqual(model.eligible, [helpdesk])
        XCTAssertNil(model.rolesError)
    }

    func testAReadCutOffAfterNothingEligibleStillSaysNothingIsEligible() async {
        // Nothing eligible is an empty list with no line, which the view shows as nothing
        // eligible. A later read cut off leaves that, not the interrupted line (C3b).
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero),
                             privileged: ScriptedEligibleAccess([.failure(.noEligibleAccess), .failure(.cancelled)]))

        await model.loadRoles()
        XCTAssertNil(model.rolesError)
        XCTAssertTrue(model.eligible.isEmpty)

        await model.loadRoles()

        XCTAssertNil(model.rolesError)
        XCTAssertTrue(model.eligible.isEmpty)
    }

    // MARK: - the organization's own app registrations from managed preferences (A3, item 6)

    private let pinned = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

    /// A policy from forced values, as `Policy.current()` reads only what the organization forced.
    private func policy(_ forced: [String: Any]) -> MacModel.Policy {
        MacModel.Policy { forced[$0] }
    }

    /// No `signIn.` key forced: Kainor's registrations, as before.
    func testWithNoManagedSignInKeysTheMacUsesKainors() {
        let none = policy(["tenant.pin": pinned])
        XCTAssertEqual(none.signIn, .absent)
        XCTAssertEqual(MacModel.source(for: none), .kainor)
        XCTAssertEqual(MacModel.source(for: policy([:])), .kainor)
    }

    /// The same three keys as the iPhone, forced: the organization's own registrations at its
    /// tenant, with the write app when it is given.
    func testForcedSignInKeysAreTheOrganizationsRegistrations() throws {
        let forced = policy(["signIn.tenantId": pinned.uppercased(), "signIn.readClientId": readApp,
                             "signIn.writeClientId": writeApp, "tenant.pin": pinned])
        let expected = try OrganizationRegistration(tenant: pinned, readClientId: readApp, writeClientId: writeApp,
                                                    origin: .managedConfiguration)
        XCTAssertEqual(forced.signIn, .configured(expected))
        let source = MacModel.source(for: forced)
        XCTAssertEqual(source.organization, expected)
        XCTAssertEqual(source.resolve(.read)?.authority.absoluteString, "https://login.microsoftonline.com/" + pinned)
        XCTAssertEqual(source.resolve(.roleActivation)?.clientId, writeApp)
    }

    /// The clash rule against this Mac's `tenant.pin`: nothing custom applies.
    func testASignInTenantThatIsNotTheMacsPinClashes() {
        let clash = policy(["signIn.tenantId": otherTenant, "signIn.readClientId": readApp, "tenant.pin": pinned])
        XCTAssertEqual(clash.signIn, .refused(.clashesWithTenantPin))
        XCTAssertEqual(MacModel.source(for: clash), .kainor)
    }

    /// Malformed forced values, or values of another type than text, are refused by kind and
    /// give Kainor's, never a guess.
    func testMalformedForcedKeysAreRefusedByKind() {
        XCTAssertEqual(policy(["signIn.tenantId": pinned]).signIn, .refused(.invalid(.readClientIdMissing)))
        XCTAssertEqual(policy(["signIn.tenantId": pinned, "signIn.readClientId": 42]).signIn,
                       .refused(.invalid(.readClientIdNotGUID)))
        XCTAssertEqual(policy(["signIn.readClientId": readApp]).signIn, .refused(.invalid(.tenantMissing)))
        XCTAssertEqual(MacModel.source(for: policy(["signIn.tenantId": "common", "signIn.readClientId": readApp])), .kainor)
    }

    /// At launch: a source that is not the one the caches were last filled under empties
    /// every cache first, and is recorded only once they are empty.
    func testALaunchWithAChangedSourceEmptiesTheCachesFirst() async throws {
        let organization = try OrganizationRegistration(tenant: pinned, readClientId: readApp, writeClientId: nil,
                                                        origin: .managedConfiguration)
        let wanted = RegistrationSource(organization: organization)
        let inUse = RegistrationsInUse(defaults: nil)
        var forgets = 0

        await MacModel.settleRegistrations(wanted, inUse: inUse, forget: { forgets += 1; return false })
        XCTAssertEqual(forgets, 1)
        XCTAssertEqual(inUse.source, .kainor, "not recorded while the caches could not be emptied")

        await MacModel.settleRegistrations(wanted, inUse: inUse, forget: { forgets += 1; return true })
        XCTAssertEqual(forgets, 2)
        XCTAssertEqual(inUse.source, wanted)

        await MacModel.settleRegistrations(wanted, inUse: inUse, forget: { forgets += 1; return true })
        XCTAssertEqual(forgets, 2, "the same source empties nothing")

        await MacModel.settleRegistrations(.kainor, inUse: inUse, forget: { forgets += 1; return true })
        XCTAssertEqual(forgets, 3, "removing the managed keys empties the caches too")
        XCTAssertEqual(inUse.source, .kainor)
    }
}
