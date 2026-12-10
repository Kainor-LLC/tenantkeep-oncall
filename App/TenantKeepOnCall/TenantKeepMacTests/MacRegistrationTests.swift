import XCTest
import AuthKit
import InventoryKit
import PrivilegedAccessKit
@testable import TenantKeep_Menu_Bar

// A7, an organization's own app registrations on the Mac menu bar app. These run the Mac's
// own code: `MacRegistrationFlow` (typed entry, a pasted link, the confirmation step, the way
// back), `MacModel.changeOrganizationRegistration` (sign out, empty the caches, keep and put in
// use), the managed lock, `MacModel.signIn()` with the A5 checks after it, through the real
// `RegistrationChecks` over a stub that answers on this Mac, and the activation with no write
// app.
//
// The checks read the read app's token's `scp` and `tid` claims (A5b), so the stand-in answers
// every token request with a token shaped as Microsoft's, holding what the test grants.
//
// The launch's restore (`start()`, through `startForTests()`) is run too: the stand-in decides
// as `MSALAuthManager.restoreSession` does, through AuthKit's `SessionRestore.allowed(by:checked:)`
// over the model's own record (`checksPassed`) and configuration in use, and the model empties a
// held-back sign-in and says why.
//
// What no test here reaches: `MSALAuthManager` itself (the sign-in at the organization's tenant
// authority, its `forgetEveryone`, `keepsAnyone`, `keptPeople`, its refusal of a restore or of a write-app
// token under the record it is handed), going live after a restore (that needs the real
// sign-in manager), and the menu's SwiftUI, "Try the demo" disabled while signing in included.
// The sign-in manager is stood in for by `StandInSignIn`, as the C9 tests do. That `prepare()`
// hands the real manager the model's record is seen on the manager it makes, by reflection,
// not by what the manager then does with it (A7c). Nor does a test reach a live activation's
// sign-in from `MacModel.activate`, so that it hands `MenuBarActivation` the organization's
// own write app (A7d) is seen in the source only; `MenuBarActivationTests` runs the line.

/// An access token as Microsoft's is shaped: `scp` (left out when `scp` is nil) and `tid`.
private func shapedToken(scp: [String]?, tid: String) -> String {
    var claims: [String: Any] = ["tid": tid]
    if let scp { claims["scp"] = scp.joined(separator: " ") }
    let data = try! JSONSerialization.data(withJSONObject: claims)
    let payload = data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    return "eyJhbGciOiJub25lIn0." + payload + ".c2ln"
}

/// A sign-in that signs in as `account`, whose read app's token holds `granted` (no `scp` when
/// nil) for the account's tenant, and counts what is asked of it. It keeps whoever signed in
/// until a refusal or an emptying takes them, and restores as the sign-in manager does when
/// held to a record (`holdRestore`).
private actor StandInSignIn: MacRestoreSource {
    let account: AdminAccount
    let granted: [String]?
    let emptied: Bool
    private(set) var signIns = 0
    private(set) var refused: [AdminAccount] = []
    private(set) var forgets = 0
    private(set) var restores = 0
    private(set) var refusedRestores: [AdminAccount] = []
    private(set) var kept = false
    private var gate: (checked: RegistrationChecksPassed, inUse: RegistrationsInUse)?
    private var during: (@Sendable () async -> Void)?

    init(account: AdminAccount, granted: [String]?, emptied: Bool = true) {
        self.account = account
        self.granted = granted
        self.emptied = emptied
    }

    /// Restores as `MSALAuthManager.restoreSession` decides when handed `checked`, under the
    /// source `inUse` gives.
    func holdRestore(to checked: RegistrationChecksPassed, inUse: RegistrationsInUse) {
        gate = (checked, inUse)
    }

    /// Runs `step` while Microsoft's page would be open, before the sign-in returns.
    func whileSigningIn(_ step: @escaping @Sendable () async -> Void) {
        during = step
    }

    func signIn() async throws -> AdminAccount {
        signIns += 1
        if let during { await during() }
        kept = true
        return account
    }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var currentAccount: AdminAccount? { account }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        shapedToken(scp: granted, tid: account.tenantId)
    }
    func signOut(account: AdminAccount) async throws { kept = false }
    func refuseSignIn(account: AdminAccount) async throws { refused.append(account); kept = false }
    func forgetEveryone() async -> Bool {
        forgets += 1
        if emptied { kept = false }
        return emptied
    }
    /// The launch's restore finds `account` while it is kept, and, when held to a record,
    /// only once the configuration in use passed the checks.
    func restoreSession() async -> AdminAccount? {
        restores += 1
        guard kept else { return nil }
        if let gate, SessionRestore.through(.read).allowed(by: gate.inUse.source, checked: gate.checked) != .through(.read) {
            return nil
        }
        return account
    }
    func refuseRestore(account: AdminAccount) async throws { refusedRestores.append(account) }
    var lastSessionStanding: SessionStanding? { nil }
    var keepsAnyone: Bool { kept }
    var keptPeople: Set<String>? { kept ? [account.id] : [] }
}

/// A sign-in that fails with `error`, after running `during` where Microsoft's page would be
/// open. Its caches hold `keeping`, and `caching`, when given, is kept by the sign-in before it
/// fails, as the sign-in library keeps a person Microsoft returned. A read of the caches after
/// the sign-in runs `whileReading` before it answers, where an erase can finish, and answers
/// nil (could not tell) before the sign-in when `unreadableBefore` and after it when
/// `unreadableAfter`.
private actor RefusedSignIn: MacSignInSource {
    let error: Error
    let during: (@Sendable () async -> Void)?
    let caching: String?
    let whileReading: (@Sendable () async -> Void)?
    let unreadableBefore: Bool
    let unreadableAfter: Bool
    private var people: Set<String>
    private var signedIn = false
    init(_ error: Error, during: (@Sendable () async -> Void)? = nil, keeping: Set<String> = [], caching: String? = nil,
         whileReading: (@Sendable () async -> Void)? = nil, unreadableBefore: Bool = false, unreadableAfter: Bool = false) {
        self.error = error
        self.during = during
        self.people = keeping
        self.caching = caching
        self.whileReading = whileReading
        self.unreadableBefore = unreadableBefore
        self.unreadableAfter = unreadableAfter
    }
    func signIn() async throws -> AdminAccount {
        if let during { await during() }
        if let caching { people.insert(caching) }
        signedIn = true
        throw error
    }
    var keptPeople: Set<String>? {
        get async {
            guard signedIn else { return unreadableBefore ? nil : people }
            if let whileReading { await whileReading() }
            return unreadableAfter ? nil : people
        }
    }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var currentAccount: AdminAccount? { nil }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
    func refuseSignIn(account: AdminAccount) async throws {}
    func forgetEveryone() async -> Bool { true }
}

/// Answers Graph on this Mac: a service principal's owner is `owner`, except an app in
/// `missing`, which has none (404); anything else is 500. Every request is recorded by path.
private final class OwnerStub: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var ownerValue = ""
    nonisolated(unsafe) private static var missingApps: [String] = []
    nonisolated(unsafe) private static var paths: [String] = []

    static func reset(owner: String, missing: [String] = []) {
        lock.withLock { ownerValue = owner; missingApps = missing; paths = [] }
    }

    static var requested: [String] { lock.withLock { paths } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let url = request.url!
        let path = url.path.removingPercentEncoding ?? url.path
        let (owner, missing) = Self.lock.withLock { Self.paths.append(path); return (Self.ownerValue, Self.missingApps) }
        let isPrincipal = path.contains("/servicePrincipals(")
        let isMissing = isPrincipal && missing.contains { path.contains("'" + $0 + "'") }
        let body = isPrincipal && !isMissing ? Data(("{\"appOwnerOrganizationId\":\"" + owner + "\"}").utf8) : Data()
        let status = isMissing ? 404 : (isPrincipal ? 200 : 500)
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [OwnerStub.self]
        return URLSession(configuration: cfg)
    }
}

private actor NoEligibleAccess: PrivilegedAccessProviding {
    func eligibleAccess() async throws -> [EligibleAccess] { [] }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?,
                  duration: String, policy: ActivationPolicy?) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
}

private actor NoToken: AuthManaging {
    var currentAccount: AdminAccount? { nil }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

/// A store in memory, as `OrganizationRegistrationStore` keeps one.
nonisolated private final class MemoryStore: OrganizationRegistrationStoring, @unchecked Sendable {
    var kept: OrganizationRegistration?
    func load() -> OrganizationRegistration? { kept }
    func save(_ registration: OrganizationRegistration) -> Bool {
        guard registration.origin == .enteredInApp else { return false }
        kept = registration
        return true
    }
    func clear() { kept = nil }
}

@MainActor
final class MacRegistrationTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

    private func entered(write: String? = nil) throws -> OrganizationRegistration {
        try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: write, origin: .enteredInApp)
    }

    private func policy(_ forced: [String: Any]) -> MacModel.Policy {
        MacModel.Policy { forced[$0] }
    }

    /// Signed out, nothing forced, Kainor's in use, nothing entered, a sign-in that signs in
    /// to `tenant`, and every token request already answered.
    private func signedOutModel(signIn: (any MacSignInSource)? = nil,
                                forced: [String: Any] = [:]) async -> (MacModel, MemoryStore) {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: NoEligibleAccess())
        await model.signOut()
        let store = MemoryStore()
        model.registrationStore = store
        model.policyNow = { [forced] in MacModel.Policy { forced[$0] } }
        model.tokenRequests = TokenRequestsInFlight()
        model.signInStandIn = signIn ?? StandInSignIn(
            account: AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com"),
            granted: ["Application.Read.All"])
        return (model, store)
    }

    // MARK: - typed entry

    func testEntrySaysEachFieldsProblemUnderIt() async {
        let (model, _) = await signedOutModel()
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        XCTAssertEqual(flow.screen, .entry)

        flow.continueEntry()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: .tenant, sentence: MacRegistrationFlow.sentence(for: .tenantMissing)))

        flow.tenant = "common"
        flow.continueEntry()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: .tenant, sentence: MacRegistrationFlow.sentence(for: .tenantNotRecognized)))

        flow.tenant = tenant
        flow.readClientId = "not-a-guid"
        flow.continueEntry()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: .read, sentence: MacRegistrationFlow.sentence(for: .readClientIdNotGUID)))

        flow.readClientId = readApp
        flow.writeClientId = readApp.uppercased()
        flow.continueEntry()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: .write, sentence: MacRegistrationFlow.sentence(for: .writeClientIdSameAsRead)))
        XCTAssertEqual(flow.screen, .entry, "nothing that fails goes on to the confirmation step")
    }

    /// A5's entry check: TenantKeep's own client IDs are not the organization's.
    func testEntryRefusesTenantKeepsOwnClientID() async {
        let (model, _) = await signedOutModel()
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.tenant = tenant
        flow.readClientId = AppRegistration.read.clientId

        flow.continueEntry()

        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: nil, sentence: RegistrationRefusal.kainorsOwnRegistration.line))
        XCTAssertEqual(flow.screen, .entry)
    }

    func testEntryRefusesATenantThatIsNotTheMacsPin() async {
        let (model, _) = await signedOutModel(forced: ["tenant.pin": otherTenant])
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.tenant = tenant
        flow.readClientId = readApp

        flow.continueEntry()

        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: nil, sentence: RegistrationRefusal.clashesWithTenantPin.line))
    }

    func testEntryThatPassesShowsEveryIDInFullAndKeepsNothing() async throws {
        let (model, store) = await signedOutModel()
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.tenant = "  " + tenant.uppercased() + " "
        flow.readClientId = readApp
        flow.writeClientId = writeApp

        flow.continueEntry()

        let expected = try entered(write: writeApp)
        XCTAssertEqual(flow.screen, .confirm(expected))
        XCTAssertNil(flow.problem)
        XCTAssertEqual(MacRegistrationFlow.rows(expected).map(\.value), [tenant, readApp, writeApp])
        XCTAssertEqual(MacRegistrationFlow.rows(try entered()).last?.value, MacRegistrationFlow.noWriteApp)
        XCTAssertNil(store.kept, "nothing is kept before the person confirms")
        XCTAssertEqual(model.registrations, .kainor)
    }

    // MARK: - a pasted link

    func testAPastedLinkOpensTheSameConfirmation() async throws {
        let (model, store) = await signedOutModel()
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.link = " tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + " "

        flow.continueWithLink()

        XCTAssertEqual(flow.screen, .confirm(try entered()))
        XCTAssertNil(store.kept)
    }

    func testAPastedLinkThatCannotBeUsedSaysWhy() async {
        let (model, _) = await signedOutModel()
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()

        flow.link = "https://example.com/registration"
        flow.continueWithLink()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: .link, sentence: MacRegistrationFlow.notALinkLine))

        // A part TenantKeep doesn't know, beside known parts that can't be used on their own
        // (A6d item 4, the iPhone's rule).
        flow.link = "tenantkeep-oncall://registration?tenant=" + tenant + "&extra=1"
        flow.continueWithLink()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: .link, sentence: MacRegistrationFlow.unknownPartLine))

        flow.link = "tenantkeep-oncall://registration?tenant=" + tenant + "&read=nope"
        flow.continueWithLink()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: .link, sentence: MacRegistrationFlow.sentence(for: .readClientIdNotGUID)))

        flow.link = "tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + AppRegistration.read.clientId
        flow.continueWithLink()
        XCTAssertEqual(flow.problem, MacRegistrationFlow.Problem(field: nil, sentence: RegistrationRefusal.kainorsOwnRegistration.line))
        XCTAssertEqual(flow.screen, .entry)
    }

    /// A6d item 4: the iPhone's rule for a part TenantKeep doesn't know, ignored beside known
    /// parts that can be used on their own; and `protection=` shown on the confirmation step.
    func testAPastedLinkIsReadByTheIPhonesRulesAndShowsItsAppProtectionApp() async throws {
        let (model, store) = await signedOutModel()
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.link = "tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + "&extra=1"

        flow.continueWithLink()

        XCTAssertNil(flow.problem)
        XCTAssertEqual(flow.screen, .confirm(try entered()), "a part it does not know is ignored")

        let protectionApp = "cccccccc-0000-4000-8000-000000000003"
        flow.back()
        flow.link = "tenantkeep-oncall://registration?tenant=" + tenant + "&read=" + readApp + "&protection=" + protectionApp
        flow.continueWithLink()
        guard case .confirm(let registration) = flow.screen else { return XCTFail("\(String(describing: flow.screen))") }
        XCTAssertEqual(registration.appProtectionClientId, protectionApp)
        XCTAssertEqual(MacRegistrationFlow.rows(registration).map(\.label), ["Tenant", "Read app", "Write app", "App protection app"])
        XCTAssertEqual(MacRegistrationFlow.rows(registration).last?.value, protectionApp)
        XCTAssertEqual(MacRegistrationFlow.appProtectionLine(registration), MacRegistrationFlow.notUsedHereLine)
        XCTAssertNil(MacRegistrationFlow.appProtectionLine(try entered()))
        XCTAssertEqual(MacRegistrationFlow.rows(try entered()).count, 3, "no row without one")
        XCTAssertNil(store.kept)
    }

    // MARK: - confirm and cancel

    func testCancelKeepsNothingAndEmptiesNothing() async throws {
        let signIn = StandInSignIn(account: AdminAccount(id: "a", tenantId: tenant, username: "a@example.com"), granted: [])
        let (model, store) = await signedOutModel(signIn: signIn)
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.tenant = tenant
        flow.readClientId = readApp
        flow.continueEntry()
        XCTAssertEqual(flow.screen, .confirm(try entered()))

        flow.cancel()

        XCTAssertNil(flow.screen)
        XCTAssertNil(store.kept)
        XCTAssertEqual(model.registrations, .kainor)
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 0)
        XCTAssertTrue(flow.tenant.isEmpty)
    }

    func testConfirmEmptiesTheCachesThenKeepsAndUsesTheConfiguration() async throws {
        let signIn = StandInSignIn(account: AdminAccount(id: "a", tenantId: tenant, username: "a@example.com"), granted: [])
        let (model, store) = await signedOutModel(signIn: signIn)
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.tenant = tenant
        flow.readClientId = readApp
        flow.continueEntry()

        let made = await flow.confirm()

        XCTAssertTrue(made)
        XCTAssertNil(flow.screen)
        XCTAssertEqual(flow.finished, MacRegistrationFlow.savedLine)
        XCTAssertEqual(store.kept, try entered())
        XCTAssertEqual(model.registrations, RegistrationSource(organization: try entered()))
        XCTAssertEqual(model.registrationsSetting.line, "Your organization's, saved on this Mac")
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 1)
    }

    func testConfirmWhileSignedInSignsOutFirst() async throws {
        let connection = MenuBarLiveConnection(auth: NoToken(), pageSize: 5)
        let model = MacModel(liveConnection: connection, auth: NoToken(),
                             account: AdminAccount(id: "a.t", tenantId: "t", username: "admin@example.com"))
        let store = MemoryStore()
        model.registrationStore = store
        model.policyNow = { MacModel.Policy { _ in nil } }
        model.tokenRequests = TokenRequestsInFlight()
        model.signInStandIn = StandInSignIn(account: AdminAccount(id: "a", tenantId: tenant, username: "a@example.com"), granted: [])

        let answer = await model.changeOrganizationRegistration(try entered())

        XCTAssertEqual(answer, .changed)
        XCTAssertEqual(model.mode, .signedOut)
        XCTAssertTrue(connection.connection.hasEnded)
        XCTAssertEqual(store.kept, try entered())
    }

    func testCachesThatCannotBeEmptiedRefuseAndKeepNothing() async throws {
        let signIn = StandInSignIn(account: AdminAccount(id: "a", tenantId: tenant, username: "a@example.com"),
                                   granted: [], emptied: false)
        let (model, store) = await signedOutModel(signIn: signIn)
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.tenant = tenant
        flow.readClientId = readApp
        flow.continueEntry()

        let made = await flow.confirm()

        XCTAssertFalse(made)
        XCTAssertEqual(flow.refusal, MacRegistrationChangeAnswer.refused(.cachesNotEmptied, signedOut: false).sentence)
        XCTAssertEqual(flow.screen, .confirm(try entered()), "the step stays, to try again or cancel")
        XCTAssertNil(store.kept)
        XCTAssertEqual(model.registrations, .kainor)
    }

    func testATokenRequestStillOutRefusesTheChange() async throws {
        let (model, store) = await signedOutModel()
        let requests = TokenRequestsInFlight()
        requests.begin()
        model.tokenRequests = requests
        model.tokenRequestsLimit = .milliseconds(50)

        let answer = await model.changeOrganizationRegistration(try entered())

        XCTAssertEqual(answer, .refused(.requestsStillOut, signedOut: false))
        XCTAssertNil(store.kept)
        XCTAssertEqual(model.registrations, .kainor)
    }

    func testDemoRefusesAChange() async throws {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: NoEligibleAccess())
        let store = MemoryStore()
        model.registrationStore = store

        let answer = await model.changeOrganizationRegistration(try entered())

        XCTAssertEqual(answer, .refused(.demo, signedOut: false))
        XCTAssertNil(store.kept)
        await model.signOut()
    }

    // MARK: - the way back

    func testTheWayBackClearsTheConfigurationAfterItsOwnConfirmation() async throws {
        let signIn = StandInSignIn(account: AdminAccount(id: "a", tenantId: tenant, username: "a@example.com"), granted: [])
        let (model, store) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        XCTAssertTrue(model.registrationsSetting.offersWayBack)
        let flow = MacRegistrationFlow(model: model)

        flow.openWayBack()
        XCTAssertEqual(flow.screen, .wayBack)
        XCTAssertNotNil(store.kept, "opening the step changes nothing")

        let made = await flow.confirm()

        XCTAssertTrue(made)
        XCTAssertEqual(flow.finished, MacRegistrationFlow.wentBackLine)
        XCTAssertNil(store.kept)
        XCTAssertEqual(model.registrations, .kainor)
        XCTAssertFalse(model.registrationsSetting.offersWayBack)
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 2)
    }

    func testCancellingTheWayBackKeepsTheConfiguration() async throws {
        let (model, store) = await signedOutModel()
        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        let flow = MacRegistrationFlow(model: model)
        flow.openWayBack()

        flow.cancel()

        XCTAssertEqual(store.kept, try entered())
        XCTAssertEqual(model.registrations, RegistrationSource(organization: try entered()))
    }

    // MARK: - the managed lock

    func testManagedPreferencesWinAndLockTheSetting() async throws {
        let forced: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp]
        let signIn = StandInSignIn(account: AdminAccount(id: "a", tenantId: tenant, username: "a@example.com"), granted: [])
        let (model, store) = await signedOutModel(signIn: signIn, forced: forced)
        store.kept = try OrganizationRegistration(tenant: otherTenant, readClientId: writeApp, writeClientId: nil,
                                                  origin: .enteredInApp)
        let managed = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil,
                                                   origin: .managedConfiguration)

        XCTAssertEqual(model.wantedRegistrations, RegistrationSource(organization: managed),
                       "the managed configuration wins over one entered on this Mac")
        let setting = model.registrationsSetting
        XCTAssertTrue(setting.isLocked)
        XCTAssertFalse(setting.offersEntry)
        XCTAssertFalse(setting.offersWayBack)
        XCTAssertEqual(setting.lockReason, "Your organization sets these through a configuration profile on this Mac, so they can't be changed here.")

        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        XCTAssertNil(flow.screen)
        XCTAssertEqual(flow.refusal, MacRegistrationChangeRefusal.managed.sentence)
        flow.openWayBack()
        XCTAssertNil(flow.screen)

        let answer = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(answer, .refused(.managed, signedOut: false))
        let wayBack = await model.changeOrganizationRegistration(nil)
        XCTAssertEqual(wayBack, .refused(.managed, signedOut: false))
        XCTAssertEqual(store.kept?.tenant, otherTenant, "nothing entered on this Mac changed")
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 0)
    }

    func testManagedKeysThatCannotBeUsedLockWithTheirReason() async {
        let forced: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp, "tenant.pin": otherTenant]
        let (model, _) = await signedOutModel(forced: forced)

        XCTAssertEqual(model.wantedRegistrations, .kainor)
        XCTAssertEqual(model.registrationsSetting.lockReason,
                       "Your organization's configuration profile names app registrations TenantKeep can't use, because its tenant is not the one TenantKeep is pinned to, so TenantKeep's are used. They can't be changed here.")
    }

    // MARK: - the checks after sign-in

    /// Under the organization's own registrations, a read app another organization owns is
    /// refused: the person is signed out, every cache emptied, and the menu says why.
    func testARefusedCheckSignsOutEmptiesTheCachesAndSaysWhy() async throws {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All"])
        let (model, _) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        OwnerStub.reset(owner: otherTenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertEqual(model.message, RegistrationRefusal.notOwned(.read).line)
        XCTAssertNil(model.approvalLink)
        XCTAssertEqual(model.mode, .signedOut)
        let refused = await signIn.refused
        XCTAssertEqual(refused, [account])
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 2, "once for the change, once for the refusal")
        XCTAssertEqual(OwnerStub.requested, ["/v1.0/servicePrincipals(appId='" + readApp + "')"])
    }

    /// A5b's allow-list: a permission outside it on the read app (here a write) is refused by
    /// name, before anything is read.
    func testAReadAppHoldingAWriteIsRefusedBeforeAnyRead() async throws {
        let write = try XCTUnwrap(AppRegistration.roleActivation.scopes.first)
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All", write])
        let (model, _) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertEqual(model.message, RegistrationRefusal.notAllowedOnReadApp([write]).line)
        let refused = await signIn.refused
        XCTAssertEqual(refused, [account])
        XCTAssertTrue(OwnerStub.requested.isEmpty)
    }

    func testChecksThatPassSayNothingAndRefuseNobody() async throws {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All"])
        let (model, _) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered(write: writeApp))
        XCTAssertEqual(changed, .changed)
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertNil(model.message)
        let refused = await signIn.refused
        XCTAssertTrue(refused.isEmpty)
        XCTAssertEqual(OwnerStub.requested, ["/v1.0/servicePrincipals(appId='" + readApp + "')",
                                             "/v1.0/servicePrincipals(appId='" + writeApp + "')"])
        let organization = try XCTUnwrap(model.registrations.organization)
        XCTAssertTrue(model.checksPassed.passed(organization), "the pass is recorded for the configuration in use")
        XCTAssertTrue(model.checksPassed.writeAppChecked(organization), "its write app was found set up and owned")
    }

    /// A token for the read app with no `scp` claim: what it holds can't be checked, so it is
    /// refused.
    func testAReadTokenNamingNoPermissionsIsRefused() async throws {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: nil)
        let (model, _) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertEqual(model.message, RegistrationRefusal.readTokenUnavailable(.unexpectedAnswer).line)
        let refused = await signIn.refused
        XCTAssertEqual(refused, [account])
        XCTAssertTrue(OwnerStub.requested.isEmpty)
        XCTAssertFalse(model.checksPassed.passed(try entered()))
    }

    /// A write app with no service principal in the organization yet passes as not set up: the
    /// sign-in goes on, and the record says its write app is not to be used (A5 R1-2).
    func testAWriteAppNotSetUpYetPassesAndIsRecordedAsNotSetUp() async throws {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All"])
        let (model, _) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered(write: writeApp))
        XCTAssertEqual(changed, .changed)
        OwnerStub.reset(owner: tenant, missing: [writeApp])
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertNil(model.message)
        let refused = await signIn.refused
        XCTAssertTrue(refused.isEmpty)
        let organization = try XCTUnwrap(model.registrations.organization)
        XCTAssertTrue(model.checksPassed.passed(organization))
        XCTAssertFalse(model.checksPassed.writeAppChecked(organization))
    }

    func testWithTenantKeepsRegistrationsNoCheckIsMade() async {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: [])
        let (model, _) = await signedOutModel(signIn: signIn)
        OwnerStub.reset(owner: otherTenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertNil(model.message)
        XCTAssertTrue(OwnerStub.requested.isEmpty)
        let refused = await signIn.refused
        XCTAssertTrue(refused.isEmpty)
    }

    /// Managed keys forced since launch are put in use at the next sign-in, after every cache
    /// is emptied, and that sign-in is checked under them.
    func testASignInPutsANewManagedConfigurationInUseFirstAndChecksIt() async throws {
        let forced: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp]
        let account = AdminAccount(id: "a." + tenant, tenantId: otherTenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All"])
        let (model, _) = await signedOutModel(signIn: signIn, forced: forced)
        XCTAssertEqual(model.registrations, .kainor)
        XCTAssertTrue(model.registrationsSetting.changeWaiting)
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertEqual(model.registrations.organization?.readClientId, readApp)
        XCTAssertEqual(model.message, RegistrationRefusal.tenantMismatch.line, "signed in to another organization")
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 2, "once to put it in use, once for the refusal")
    }

    /// Microsoft's approval page returns to Kainor's web address, which the organization's
    /// apps do not list, so no approval link is offered under them.
    func testNoApprovalLinkUnderTheOrganizationsOwnRegistrations() async throws {
        let (model, _) = await signedOutModel()
        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        model.signInStandIn = RefusedSignIn(AuthError.consentRequired)

        await model.signIn()

        XCTAssertNotNil(model.message)
        XCTAssertNil(model.approvalLink)
    }

    // MARK: - the launch's restore (R1-1, A5b R1-1)

    /// A model under the organization's own registrations, and a stand-in that restores as the
    /// sign-in manager does when handed the model's record.
    private func heldModel(write: String? = nil) async throws -> (MacModel, StandInSignIn, AdminAccount) {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All"])
        let (model, _) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered(write: write))
        XCTAssertEqual(changed, .changed)
        await signIn.holdRestore(to: model.checksPassed, inUse: model.registrationsInUse)
        model.restoreStandIn = signIn
        return (model, signIn, account)
    }

    /// A sign-in the library kept under the organization's own registrations, whose checks
    /// never passed here (the app quit while they ran): the restore holds it back, every cache
    /// is emptied and the menu says why, before anything is read.
    func testARestoreWhoseChecksNeverPassedIsRefused() async throws {
        let (model, signIn, _) = try await heldModel()
        _ = try await signIn.signIn()

        await model.startForTests()

        let restores = await signIn.restores
        XCTAssertEqual(restores, 1)
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 2, "once for the change, once for the held-back restore")
        let kept = await signIn.kept
        XCTAssertFalse(kept)
        XCTAssertEqual(model.message, MacModel.restoreNotCheckedLine)
        XCTAssertEqual(model.mode, .signedOut)
    }

    /// Nobody kept, as after a configuration is first saved: nothing is emptied or said.
    func testAHeldBackRestoreWithNobodyKeptSaysNothing() async throws {
        let (model, signIn, _) = try await heldModel()

        await model.startForTests()

        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 1, "only the change's")
        XCTAssertNil(model.message)
    }

    /// Checks that passed at the sign-in let the next launch restore it.
    func testARestoreAfterTheChecksPassedIsNotRefused() async throws {
        let (model, signIn, account) = try await heldModel()
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()
        await model.signIn()
        XCTAssertNil(model.message)

        await model.startForTests()

        let restored = await signIn.restoreSession()
        XCTAssertEqual(restored, account, "the record lets the sign-in manager restore")
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 1, "only the change's")
        XCTAssertNil(model.message)
    }

    /// A later sign-in whose checks refused, and whose refusal did not take (the library kept
    /// the account again, as a failed sign-out would): the record of the earlier pass went when
    /// that sign-in began, so the restore holds it back.
    func testARestoreAfterARefusedSignInIsRefusedEvenIfTheEarlierOnePassed() async throws {
        let (model, signIn, _) = try await heldModel()
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()
        await model.signIn()
        XCTAssertNil(model.message)
        OwnerStub.reset(owner: otherTenant)
        // Each sign-in's checks end the connection they read on.
        model.checksSession = OwnerStub.session()
        await model.signIn()
        XCTAssertEqual(model.message, RegistrationRefusal.notOwned(.read).line)
        _ = try await signIn.signIn()

        await model.startForTests()

        let kept = await signIn.kept
        XCTAssertFalse(kept)
        XCTAssertEqual(model.message, MacModel.restoreNotCheckedLine)
    }

    /// The record names the configuration that passed: another one in use is not restored.
    func testAPassForOneConfigurationDoesNotRestoreUnderAnother() throws {
        let record = RegistrationChecksPassed(defaults: nil)
        record.record(try entered(write: writeApp), writeAppSetUp: true)
        XCTAssertTrue(record.passed(try OrganizationRegistration(tenant: tenant.uppercased(), readClientId: readApp.uppercased(),
                                                                 writeClientId: writeApp, origin: .managedConfiguration)))
        XCTAssertFalse(record.passed(try entered()), "the same read app without its write app is another configuration")
        record.clear()
        XCTAssertFalse(record.passed(try entered(write: writeApp)))
    }

    func testWithTenantKeepsRegistrationsARestoreNeedsNoCheck() async {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: [])
        let (model, _) = await signedOutModel(signIn: signIn)
        await signIn.holdRestore(to: model.checksPassed, inUse: model.registrationsInUse)
        _ = try? await signIn.signIn()
        model.restoreStandIn = signIn

        await model.startForTests()

        let restored = await signIn.restoreSession()
        XCTAssertEqual(restored, account)
        let forgets = await signIn.forgets
        XCTAssertEqual(forgets, 0)
        XCTAssertNil(model.message)
    }

    // MARK: - a managed change put in use at a sign-in (R1-2, R1-4)

    /// A token request under the old source still with Microsoft: the sign-in neither empties
    /// the caches nor adopts the new source, and signs nobody in. Once it has answered, the
    /// next sign-in does both, and the menu is drawn again.
    func testASignInWaitsForTokenRequestsBeforePuttingAManagedChangeInUse() async throws {
        let forced: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp]
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All"])
        let (model, _) = await signedOutModel(signIn: signIn, forced: forced)
        let requests = TokenRequestsInFlight()
        requests.begin()
        model.tokenRequests = requests
        model.tokenRequestsLimit = .milliseconds(50)
        let drawn = model.registrationChanges

        await model.signIn()

        XCTAssertEqual(model.registrations, .kainor)
        XCTAssertEqual(model.message, MacRegistrationChangeRefusal.requestsStillOut.sentence)
        var signIns = await signIn.signIns
        XCTAssertEqual(signIns, 0)
        var forgets = await signIn.forgets
        XCTAssertEqual(forgets, 0)
        XCTAssertEqual(model.registrationChanges, drawn)

        requests.end()
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()
        await model.signIn()

        XCTAssertEqual(model.registrations.organization?.readClientId, readApp)
        XCTAssertNil(model.message)
        signIns = await signIn.signIns
        XCTAssertEqual(signIns, 1)
        forgets = await signIn.forgets
        XCTAssertEqual(forgets, 1)
        XCTAssertEqual(model.registrationChanges, drawn + 1, "the menu's registrations line is drawn again")
    }

    func testASignInThatCannotEmptyTheCachesDoesNotPutAManagedChangeInUse() async {
        let forced: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp]
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: [], emptied: false)
        let (model, _) = await signedOutModel(signIn: signIn, forced: forced)

        await model.signIn()

        XCTAssertEqual(model.registrations, .kainor)
        XCTAssertEqual(model.message, MacRegistrationChangeRefusal.cachesNotEmptied.sentence)
        let signIns = await signIn.signIns
        XCTAssertEqual(signIns, 0)
    }

    // MARK: - the line while a change waits (R1-5)

    func testTheWaitingLineNamesTheOrganizationOnlyWhenItIsTheCause() throws {
        let saved = RegistrationSource(organization: try entered())
        let managed = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil,
                                                   origin: .managedConfiguration)
        let forced = MacModel.Policy { ["signIn.tenantId": tenant, "signIn.readClientId": readApp][$0] }.signIn

        XCTAssertNil(MacRegistrationsSetting(inUse: saved, managed: .absent, wanted: saved).changeWaitingLine)
        XCTAssertEqual(MacRegistrationsSetting(inUse: .kainor, managed: .absent, wanted: saved).changeWaitingLine,
                       MacRegistrationsSetting.savedNextLine, "a saved configuration whose caches could not be emptied yet")
        XCTAssertEqual(MacRegistrationsSetting(inUse: saved, managed: .absent, wanted: .kainor).changeWaitingLine,
                       MacRegistrationsSetting.tenantKeepsNextLine)
        XCTAssertEqual(MacRegistrationsSetting(inUse: .kainor, managed: forced, wanted: RegistrationSource(organization: managed)).changeWaitingLine,
                       MacRegistrationsSetting.organizationChangedLine)
        XCTAssertEqual(MacRegistrationsSetting(inUse: RegistrationSource(organization: managed), managed: .absent, wanted: .kainor).changeWaitingLine,
                       MacRegistrationsSetting.organizationChangedLine, "the organization removed its keys")
    }

    // MARK: - writes

    func testActivationWithNoWriteAppSaysSoAndSendsNothing() async throws {
        let connection = MenuBarLiveConnection(auth: NoToken(), pageSize: 5)
        let model = MacModel(liveConnection: connection, auth: NoToken(),
                             account: AdminAccount(id: "a.t", tenantId: tenant, username: "admin@example.com"))
        model.policyNow = { MacModel.Policy { _ in nil } }
        model.registrationsInUse.adopt(RegistrationSource(organization: try entered()))
        let access = EligibleAccess(id: "s", kind: .directoryRole(roleDefinitionId: "r", directoryScopeId: "/"),
                                    displayName: "Helpdesk Administrator", eligibilityEndsAt: nil)

        let line = await model.activate(access, justification: "ticket 1", duration: ActivationRequest.defaultDuration)

        XCTAssertEqual(line, MacModel.noWriteAppLine)
        XCTAssertFalse(model.busy)
        await model.signOut()
    }

    /// A write app the checks found not set up at this sign-in: the activation says so in the
    /// iPhone's words and sends nothing. Found set up, that line is not said.
    func testActivationThroughAWriteAppNotSetUpSaysSoAndSendsNothing() async throws {
        let connection = MenuBarLiveConnection(auth: NoToken(), pageSize: 5)
        let model = MacModel(liveConnection: connection, auth: NoToken(),
                             account: AdminAccount(id: "a.t", tenantId: tenant, username: "admin@example.com"))
        model.policyNow = { MacModel.Policy { _ in nil } }
        let organization = try entered(write: writeApp)
        model.registrationsInUse.adopt(RegistrationSource(organization: organization))
        model.checksPassed.record(organization, writeAppSetUp: false)
        let access = EligibleAccess(id: "s", kind: .directoryRole(roleDefinitionId: "r", directoryScopeId: "/"),
                                    displayName: "Helpdesk Administrator", eligibilityEndsAt: nil)

        let line = await model.activate(access, justification: "ticket 1", duration: ActivationRequest.defaultDuration)

        XCTAssertEqual(line, RegistrationCheckResult.writeAppNotSetUpLine)
        XCTAssertFalse(model.busy)

        model.checksPassed.record(organization, writeAppSetUp: true)
        let after = await model.activate(access, justification: "ticket 1", duration: ActivationRequest.defaultDuration)
        XCTAssertNotEqual(after, RegistrationCheckResult.writeAppNotSetUpLine)
        await model.signOut()
    }

    // MARK: - A7c, the leftovers of A7 and A7b

    /// A7b R1-1: the sign-in manager `prepare()` makes is held to the model's own record of
    /// which configuration passed the checks, the one `signIn()` writes. Without it the manager
    /// would restore a session whose checks never passed.
    func testPrepareHandsTheSignInManagerTheModelsRecord() throws {
        let model = MacModel(demoInventory: DemoInventoryProvider(latency: .zero), privileged: NoEligibleAccess())
        let made = try XCTUnwrap(model.preparedForTests(), "the sign-in library could not start in the test host")

        let handed = Mirror(reflecting: made).children.first { $0.label == "checksPassed" }?.value
        let record = try XCTUnwrap(handed as? RegistrationChecksPassed, "the manager was made with no record")
        XCTAssertTrue(record === model.checksPassed)
        XCTAssertTrue(model.preparedForTests() === made, "made once")
    }

    /// A7b R1-2: a sign-in refused for the organization's approval, under its own app
    /// registrations, says where its administrator approves them, as the iPhone's sign-in
    /// screen does, with no link. Under TenantKeep's the link is offered and the line is not
    /// added; a failure that is not about approval gets no such line.
    func testAnApprovalFailureUnderTheOrganizationsOwnSaysWhereToApprove() async throws {
        let (model, _) = await signedOutModel()
        model.signInStandIn = RefusedSignIn(AuthError.consentRequired)
        await model.signIn()
        let kainors = try XCTUnwrap(model.message)
        XCTAssertNotNil(model.approvalLink)
        XCTAssertFalse(kainors.contains(MacModel.organizationApprovalLine))

        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        model.signInStandIn = RefusedSignIn(AuthError.consentRequired)
        await model.signIn()

        XCTAssertEqual(model.message, kainors + " " + MacModel.organizationApprovalLine)
        XCTAssertNil(model.approvalLink)

        model.signInStandIn = RefusedSignIn(AuthError.tenantMismatch)
        await model.signIn()
        let other = try XCTUnwrap(model.message)
        XCTAssertFalse(other.contains(MacModel.organizationApprovalLine))
    }

    /// A7b R1-3: the source is decided before Microsoft's page opens. TenantKeep's put back in
    /// use while the page is open, as an erase does, does not let the sign-in skip the checks
    /// of the organization's registrations it went through.
    func testTheChecksRunUnderTheSourceInUseWhenTheSignInBegan() async throws {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: ["Application.Read.All"])
        let (model, _) = await signedOutModel(signIn: signIn)
        let changed = await model.changeOrganizationRegistration(try entered())
        XCTAssertEqual(changed, .changed)
        let inUse = model.registrationsInUse
        await signIn.whileSigningIn { inUse.adopt(.kainor) }
        OwnerStub.reset(owner: otherTenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertEqual(model.registrations, .kainor, "the stand-in's erase took")
        XCTAssertEqual(OwnerStub.requested, ["/v1.0/servicePrincipals(appId='" + readApp + "')"])
        XCTAssertEqual(model.message, RegistrationRefusal.notOwned(.read).line)
        let refused = await signIn.refused
        XCTAssertEqual(refused, [account])
    }

    /// A7b R1-6: "Saved" is said after the confirm, and goes once a later sign-in begins, so it
    /// is not shown again after that sign-in and a sign-out.
    func testTheSavedLineGoesAfterALaterSignInAndSignOut() async throws {
        let (model, _) = await signedOutModel()
        let flow = MacRegistrationFlow(model: model)
        flow.openEntry()
        flow.tenant = tenant
        flow.readClientId = readApp
        flow.continueEntry()
        let made = await flow.confirm()
        XCTAssertTrue(made)
        XCTAssertEqual(flow.finished, MacRegistrationFlow.savedLine)
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()

        await model.signIn()
        await model.signOut()

        XCTAssertNil(flow.finished)
    }

    /// A7 R2-1: a cancelled sign-in leaves the record of an earlier pass, so a sign-in kept
    /// from before is still restored at the next launch. One that returns an account clears it
    /// before its own checks (`testARestoreAfterARefusedSignInIsRefusedEvenIfTheEarlierOnePassed`).
    func testACancelledSignInKeepsTheEarlierPass() async throws {
        let (model, signIn, account) = try await heldModel()
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()
        await model.signIn()
        let organization = try XCTUnwrap(model.registrations.organization)
        XCTAssertTrue(model.checksPassed.passed(organization))
        model.signInStandIn = RefusedSignIn(AuthError.userCancelled)

        await model.signIn()

        XCTAssertNil(model.message, "nothing is said for a cancel")
        XCTAssertTrue(model.checksPassed.passed(organization))
        await model.startForTests()
        let restored = await signIn.restoreSession()
        XCTAssertEqual(restored, account)
        XCTAssertNil(model.message)
    }

    // MARK: - A7d, the pass record cleared before Microsoft's page opens

    /// A7c R1-2 and R2-1: under the organization's own registrations an earlier pass is gone
    /// before Microsoft's page opens, so the sign-in library never keeps a new person while it
    /// still stands. The new sign-in's own checks record it again.
    func testTheEarlierPassIsClearedBeforeMicrosoftsPageOpens() async throws {
        let (model, signIn, _) = try await heldModel()
        OwnerStub.reset(owner: tenant)
        model.checksSession = OwnerStub.session()
        await model.signIn()
        let organization = try XCTUnwrap(model.registrations.organization)
        XCTAssertTrue(model.checksPassed.passed(organization))
        await model.signOut()
        let record = model.checksPassed
        let seen = Seen()
        await signIn.whileSigningIn { seen.passed = record.passed(organization) }
        // The checks end their connection when they are done: a new one for this sign-in.
        model.checksSession = OwnerStub.session()

        await model.signIn()

        XCTAssertEqual(seen.passed, false, "the earlier pass stood while the page was open")
        XCTAssertTrue(model.checksPassed.passed(organization), "this sign-in's checks passed")
    }

    /// A sign-in that fails or is cancelled puts the earlier pass back as it was, its write app
    /// found set up included, so a sign-in kept from before is still restored. It was cleared
    /// while the page was open.
    func testAFailedSignInPutsTheEarlierPassBackAsItWas() async throws {
        let (model, signIn, account) = try await heldModel(write: writeApp)
        let organization = try XCTUnwrap(model.registrations.organization)
        model.checksPassed.record(organization, writeAppSetUp: true)
        _ = try await signIn.signIn()
        let record = model.checksPassed
        for error in [AuthError.consentRequired, AuthError.userCancelled, AuthError.underlying("offline")] {
            let seen = Seen()
            model.signInStandIn = RefusedSignIn(error, during: { seen.passed = record.passed(organization) })

            await model.signIn()

            XCTAssertEqual(seen.passed, false, "cleared while the page was open")
            XCTAssertTrue(model.checksPassed.passed(organization))
            XCTAssertTrue(model.checksPassed.writeAppChecked(organization))
        }
        await model.startForTests()
        let restored = await signIn.restoreSession()
        XCTAssertEqual(restored, account)
    }

    /// An erase while the page is open removes the record and puts TenantKeep's back in use: a
    /// sign-in that then fails does not put the earlier pass back.
    func testAnEraseWhileThePageIsOpenKeepsThePassRemoved() async throws {
        let (model, _, _) = try await heldModel()
        let organization = try XCTUnwrap(model.registrations.organization)
        model.checksPassed.record(organization, writeAppSetUp: false)
        let record = model.checksPassed
        let inUse = model.registrationsInUse
        model.signInStandIn = RefusedSignIn(AuthError.userCancelled, during: {
            record.clear()
            inUse.adopt(.kainor)
        })

        await model.signIn()

        XCTAssertEqual(model.registrations, .kainor)
        XCTAssertFalse(model.checksPassed.passed(organization))
    }

    /// A5d item 7 (A7d R2-1): a sign-in that fails after the sign-in library kept someone it
    /// did not keep before does not put the earlier pass back, so no pass stands for a person
    /// the checks have not seen, and the next launch does not restore them.
    func testAFailedSignInThatKeptSomeoneNewLeavesThePassRemoved() async throws {
        let (model, _, account) = try await heldModel(write: writeApp)
        let organization = try XCTUnwrap(model.registrations.organization)
        model.checksPassed.record(organization, writeAppSetUp: true)
        model.signInStandIn = RefusedSignIn(AuthError.tenantMismatch, keeping: [account.id], caching: "someone.new")

        await model.signIn()

        XCTAssertFalse(model.checksPassed.passed(organization))
        XCTAssertFalse(model.checksPassed.writeAppChecked(organization))
    }

    /// The same failure when the sign-in library keeps nobody new, the person kept before
    /// signing in again included, puts the earlier pass back as it was.
    func testAFailedSignInThatKeptNobodyNewPutsThePassBack() async throws {
        let (model, _, account) = try await heldModel(write: writeApp)
        let organization = try XCTUnwrap(model.registrations.organization)
        for caching in [nil, account.id] {
            model.checksPassed.record(organization, writeAppSetUp: true)
            model.signInStandIn = RefusedSignIn(AuthError.tenantMismatch, keeping: [account.id], caching: caching)

            await model.signIn()

            XCTAssertTrue(model.checksPassed.passed(organization))
            XCTAssertTrue(model.checksPassed.writeAppChecked(organization))
        }
    }

    /// A5d-b R1-1: an erase that finishes while the caches are read after a failed sign-in
    /// (the read queues behind the erase's emptying on the sign-in manager) removes the record
    /// and puts TenantKeep's back in use, and the earlier pass stays removed.
    func testAnEraseDuringTheReadAfterAFailedSignInKeepsThePassRemoved() async throws {
        let (model, _, account) = try await heldModel(write: writeApp)
        let organization = try XCTUnwrap(model.registrations.organization)
        model.checksPassed.record(organization, writeAppSetUp: true)
        let record = model.checksPassed
        let inUse = model.registrationsInUse
        model.signInStandIn = RefusedSignIn(AuthError.userCancelled, keeping: [account.id], whileReading: {
            record.clear()
            inUse.adopt(.kainor)
        })

        await model.signIn()

        XCTAssertEqual(model.registrations, .kainor)
        XCTAssertFalse(model.checksPassed.passed(organization), "the pass was put back after the erase")
    }

    /// A5d-b R1-2: when the caches cannot tell who they hold, before the sign-in or after it,
    /// the earlier pass is not put back.
    func testAFailedSignInWhoseCachesCannotTellLeavesThePassRemoved() async throws {
        let (model, _, account) = try await heldModel(write: writeApp)
        let organization = try XCTUnwrap(model.registrations.organization)
        for unreadableBefore in [true, false] {
            model.checksPassed.record(organization, writeAppSetUp: true)
            model.signInStandIn = RefusedSignIn(AuthError.tenantMismatch, keeping: [account.id],
                                                unreadableBefore: unreadableBefore, unreadableAfter: !unreadableBefore)

            await model.signIn()

            XCTAssertFalse(model.checksPassed.passed(organization), unreadableBefore ? "unreadable before" : "unreadable after")
        }
    }

    /// Under TenantKeep's registrations no pass is read, and a sign-in that does not finish
    /// leaves a record of another configuration as it was, as before A7d.
    func testUnderTenantKeepsAFailedSignInLeavesTheRecordAsItWas() async throws {
        let (model, _) = await signedOutModel()
        let organization = try entered()
        model.checksPassed.record(organization, writeAppSetUp: false)
        model.signInStandIn = RefusedSignIn(AuthError.userCancelled)

        await model.signIn()

        XCTAssertEqual(model.registrations, .kainor)
        XCTAssertTrue(model.checksPassed.passed(organization))
    }

    /// A7 R2-4: "Try the demo" during a sign-in does nothing, so a pass cannot go live over
    /// the demo.
    func testTheDemoIsNotEnteredWhileASignInIsUnderWay() async throws {
        let account = AdminAccount(id: "a." + tenant, tenantId: tenant, username: "admin@example.com")
        let signIn = StandInSignIn(account: account, granted: [])
        let (model, _) = await signedOutModel(signIn: signIn)
        await signIn.whileSigningIn { await model.enterDemo() }

        await model.signIn()

        XCTAssertEqual(model.mode, .signedOut)
        XCTAssertNotEqual(model.account?.username, "demo@demo.example")
    }
}

/// What a step run while Microsoft's page would be open saw.
private final class Seen: @unchecked Sendable {
    var passed: Bool?
}
