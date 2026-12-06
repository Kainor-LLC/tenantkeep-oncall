import XCTest
import AuthKit
import CredentialKit
import InventoryKit
import TenantPulseKit
import PrivilegedAccessKit
import DeviceActionsKit
import ActionGateKit
import SecurityKit
import ConditionalAccessKit
import SignInTriageKit
import UserActionsKit
import SavedSearchKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// Messages say what happened: fix 3 of the session-ended fixes (CAE-PLAN.md, section 6,
// findings 5, 6, 8 and 9). With a clean session the device list told an account without an
// Intune role that its session had expired; a read that failed while rows were on screen
// showed nothing at all, so after a revoke with the app open nobody met Sign in again; and
// Privileged Access called a refused refresh a missing permission and every challenge that
// survived Activate's one retry a Conditional Access refusal. These run the screens' models,
// most of them from Graph's answer to the screen.

/// The sign-in a session's services are built on: silent requests answer, and a request
/// carrying claims is the interactive sign-in. Keeps every request.
private final class ScreenAuth: AuthManaging, @unchecked Sendable {
    struct Ask: Equatable {
        let scopes: [String]
        let claims: String?
        let interactive: Bool
    }
    private let lock = NSLock()
    private var recorded: [Ask] = []
    var asks: [Ask] { lock.withLock { recorded } }
    var withClaims: [Ask] { asks.filter { $0.claims != nil } }
    /// How the one retry's sign-in ends, when it does not finish.
    var signInRefusal: AuthError?
    /// Silent requests Microsoft refuses the refresh for, by their first scope.
    var refusedRefresh: Set<String> = []
    /// Interactive requests with no claims, Activate's first, Microsoft refuses the refresh
    /// for: the sign-in manager hears the end and throws it.
    var refusedInteractive = false

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(Ask(scopes: scopes, claims: claims, interactive: allowInteractive)) }
        if claims != nil, let signInRefusal { throw signInRefusal }
        if claims == nil, allowInteractive, refusedInteractive { throw AuthError.sessionEnded(.home) }
        if !allowInteractive, let first = scopes.first, refusedRefresh.contains(first) { throw AuthError.sessionEnded(.home) }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private let revokedClaims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
private let policyClaims = #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#

/// How many times something ran.
private final class Tally { var value = 0 }

/// The person's own organization, for the refusals the sign-in manager reads.
private let msalHome = "11111111-1111-4111-8111-111111111111"

/// MSAL 1.9.0's key names, as `MSALError.m` defines them.
private let msalKeys = SessionStanding.AnswerKeys(
    domain: "MSALErrorDomain", codes: "MSALSTSErrorCodesKey", description: "MSALErrorDescriptionKey",
    oauthError: "MSALOAuthErrorKey", subError: "MSALOAuthSubErrorKey")

/// A refresh token Entra refused, as MSAL hands it back.
private func msalRefusal(subError: String? = nil, codes: [Int]? = nil) -> NSError {
    var info: [String: Any] = ["MSALErrorDescriptionKey": "User interaction is required", "MSALOAuthErrorKey": "invalid_grant"]
    if let subError { info["MSALOAuthSubErrorKey"] = subError }
    if let codes { info["MSALSTSErrorCodesKey"] = codes.map { NSNumber(value: $0) } }
    return NSError(domain: "MSALErrorDomain", code: -50002, userInfo: info)
}

/// Microsoft Graph, stood in for: each request gets the next answer, devices when none is left.
private final class Graph: URLProtocol {
    enum Answer {
        case plain401
        case challenged(String)
        case body(String)
    }
    nonisolated(unsafe) static var answers: [Answer] = []
    nonisolated(unsafe) static var sent: [String] = []
    static let lock = NSLock()

    static let firstPage = #"{"value":[{"id":"m1","deviceName":"LT-FIELD-207","operatingSystem":"Windows","azureADDeviceId":"e1"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=x"}"#
    static let lastPage = #"{"value":[{"id":"m2","deviceName":"LT-FIELD-208","operatingSystem":"Windows","azureADDeviceId":"e2"}]}"#
    static let onePage = #"{"value":[{"id":"m1","deviceName":"LT-FIELD-207","operatingSystem":"Windows","azureADDeviceId":"e1"}]}"#
    /// A last page in which LT-FIELD-208 has left Intune and LT-FIELD-209 has joined.
    static let changedLastPage = #"{"value":[{"id":"m3","deviceName":"LT-FIELD-209","operatingSystem":"Windows","azureADDeviceId":"e3"}]}"#

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let answer: Answer = Self.lock.withLock {
            Self.sent.append(request.httpMethod ?? "GET")
            return Self.answers.isEmpty ? .body(Self.onePage) : Self.answers.removeFirst()
        }
        let status: Int
        var headers: [String: String] = [:]
        var body = "{}"
        switch answer {
        case .plain401:
            status = 401
            headers["WWW-Authenticate"] = "Bearer error=\"invalid_token\""
        case .challenged(let claims):
            status = 401
            headers["WWW-Authenticate"] = "Bearer realm=\"\", error=\"insufficient_claims\", claims=\"" + Data(claims.utf8).base64EncodedString() + "\""
        case .body(let json):
            status = json.contains("\"status\"") ? 201 : 200
            body = json
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func reset(_ next: [Answer]) { lock.withLock { answers = next; sent = [] } }
    static var posts: Int { lock.withLock { sent.filter { $0 == "POST" }.count } }
    static var count: Int { lock.withLock { sent.count } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [Graph.self]
        return URLSession(configuration: cfg)
    }
}

/// Waits until `done`, or three seconds, for work that runs in a task of its own.
@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

// MARK: - a 401 without a claims challenge is the account, not the session

@MainActor
final class AccountCannotReadTests: XCTestCase {

    private var auth: ScreenAuth!
    private var graph: GraphClient!

    override func setUp() {
        super.setUp()
        auth = ScreenAuth()
        graph = GraphClient(auth: auth, session: Graph.session(), retryPolicy: .none)
    }

    override func tearDown() {
        Graph.reset([])
        super.tearDown()
    }

    private func assertNotTheSession(_ line: String?, file: StaticString = #filePath, line number: UInt = #line) {
        let text = line ?? ""
        XCTAssertFalse(text.isEmpty, file: file, line: number)
        XCTAssertFalse(text.lowercased().contains("expired"), text, file: file, line: number)
        XCTAssertFalse(text.contains("Sign in again"), text, file: file, line: number)
        XCTAssertFalse(text.contains("hasn't granted"), "not a missing permission: " + text, file: file, line: number)
    }

    /// Finding 6: Intune answered a 401 to an account with no Intune role, and the list said
    /// "Your session expired. Sign in again to continue."
    func testTheDeviceListSaysTheAccountCannotReadDevicesAndNamesAnIntuneRole() async {
        Graph.reset([.plain401])
        let model = DeviceListModel(inventory: DeviceInventoryService(auth: auth, session: Graph.session()))
        await model.load()
        XCTAssertEqual(model.errorMessage, DeviceListModel.notAuthorizedLine)
        XCTAssertTrue(model.errorMessage?.contains("Intune role") ?? false)
        assertNotTheSession(model.errorMessage)
        XCTAssertFalse(model.signInAgain.offer.metChallenge, "Try again, not Sign in again")
    }

    func testConditionalAccessNamesTheRolesThatCanReadPolicies() async {
        Graph.reset([.plain401])
        let model = ConditionalAccessListModel(provider: ConditionalAccessService(graph: graph))
        await model.load()
        XCTAssertEqual(model.errorMessage, ConditionalAccessListModel.describe(ConditionalAccessError.notAuthorized))
        XCTAssertTrue(model.errorMessage?.contains("Security Reader") ?? false)
        XCTAssertFalse(model.lastFailureWasConsent, "no permission prompt for an account that consented")
        assertNotTheSession(model.errorMessage)
    }

    func testSecurityNamesTheRolesThatCanReadIncidents() async {
        Graph.reset([.plain401, .plain401])
        let model = SecurityListModel(provider: SecurityService(graph: graph))
        await model.load()
        XCTAssertEqual(model.errorMessage, SecurityListModel.describe(SecurityError.notAuthorized))
        XCTAssertTrue(model.errorMessage?.contains("Security Reader") ?? false)
        XCTAssertFalse(model.lastFailureWasConsent)
        assertNotTheSession(model.errorMessage)
    }

    func testAPersonsSignInsNameTheRolesThatCanReadTheLog() async {
        Graph.reset([.plain401, .plain401])
        let model = SignInTriageModel(provider: SignInTriageService(graph: graph))
        model.select(DemoSignInTriageProvider.users[0])
        await settle { model.signInsError != nil }
        XCTAssertEqual(model.signInsError, SignInTriageModel.describe(SignInTriageError.notAuthorized))
        XCTAssertTrue(model.signInsError?.contains("Reports Reader") ?? false)
        XCTAssertFalse(model.lastFailureWasConsent)
        assertNotTheSession(model.signInsError)
    }

    func testTenantPulseNamesTheRolesThatCanReadServiceHealth() async {
        Graph.reset(Array(repeating: .plain401, count: 40))
        let model = TenantPulseModel(provider: TenantPulseService(graph: graph))
        await model.load()
        guard case .failed(let message, let needsConsent) = model.health else {
            return XCTFail("expected the health card to fail, got \(model.health)")
        }
        XCTAssertEqual(message, TenantPulseModel.describe(TenantPulseError.notAuthorized))
        XCTAssertTrue(message.contains("Global Reader"))
        XCTAssertFalse(needsConsent)
        assertNotTheSession(message)
    }

    /// The device screen's Management section, through the service and the gate's runner.
    func testTheManagementRecordNamesAnIntuneRole() async {
        Graph.reset([.plain401])
        let runner = ActionRunner(graph: graph, gate: GraphRoleGate(graph: graph, privileged: PrivilegedAccessService(auth: auth, session: Graph.session())),
                                  log: InMemoryShiftLog(), tenantId: { "tenant-1" })
        let service = DeviceActionsService(graph: graph, runner: runner, log: InMemoryShiftLog(), tenantId: { "tenant-1" })
        let model = DeviceActionsModel(target: DeviceActionTarget(summary: DemoInventoryProvider.fleet[0]), provider: service)
        await model.load()
        XCTAssertEqual(model.recordError, DeviceActionsModel.notAuthorizedLine)
        XCTAssertTrue(model.recordError?.contains("Intune role") ?? false)
        assertNotTheSession(model.recordError)
    }

    /// The password section's lines. A read's 401 is `notAuthorized` since fix 3 (the
    /// package's `CredentialReadPlain401Tests` run that), and `consentRequired`, a write's,
    /// no longer says the session expired.
    func testTheLAPSRevealsLinesNameTheRoleAndNoneSaysTheSessionExpired() {
        let role = DeviceDetailModel.describe(CredentialError.notAuthorized)
        XCTAssertTrue(role.contains("Cloud Device Administrator"), role)
        assertNotTheSession(role)
        let refused = DeviceDetailModel.describe(CredentialError.consentRequired)
        XCTAssertEqual(refused, DeviceDetailModel.graphRefusedTheSignIn)
        assertNotTheSession(refused)
        assertNotTheSession(DeviceDetailModel.describe(CredentialError.consentRequired, platform: .macOS))
    }

    /// A policy's audit trail: the policies were read, and it is the audit log Graph
    /// refused. A plain 401 there said the account could not read policies (R1-10).
    func testThePolicysAuditTrailNamesTheRolesThatCanReadTheAuditLog() async {
        Graph.reset([.plain401])
        let policy = DemoConditionalAccessProvider.policies(now: Date())[0]
        let model = ConditionalAccessDetailModel(policy: policy, provider: ConditionalAccessService(graph: graph))
        await model.loadChanges()
        XCTAssertEqual(model.changesError, ConditionalAccessDetailModel.auditLogNotAuthorizedLine)
        XCTAssertTrue(model.changesError?.contains("Reports Reader") ?? false)
        XCTAssertFalse(model.changesError?.contains("policies") ?? true, "it is the audit log that was refused")
        XCTAssertFalse(model.changesNeedConsent)
        assertNotTheSession(model.changesError)
    }

    /// A person's devices, an Intune read, named no role (R1-10).
    func testAPersonsDevicesNameAnIntuneRole() async {
        Graph.reset([.plain401])
        let runner = ActionRunner(graph: graph, gate: GraphRoleGate(graph: graph, privileged: PrivilegedAccessService(auth: auth, session: Graph.session())),
                                  log: InMemoryShiftLog(), tenantId: { "tenant-1" })
        let service = UserActionsService(graph: graph, runner: runner, log: InMemoryShiftLog(), tenantId: { "tenant-1" })
        let model = UserActionsModel(target: UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example"),
                                     provider: service, tapIssuer: DemoTemporaryAccessPassService())
        await model.loadDevices()
        XCTAssertEqual(model.devicesError, UserActionsModel.describeDevices(GraphError.unauthorized))
        XCTAssertTrue(model.devicesError?.contains("Intune role") ?? false)
        assertNotTheSession(model.devicesError)
        XCTAssertEqual(UserActionsModel.describeDevices(URLError(.notConnectedToInternet)), "Couldn't list this person's devices.")
    }

    /// The key list's 401 is `notAuthorized` too, and its line names the roles.
    func testTheKeyListNamesTheRolesThatCanReadKeys() {
        XCTAssertEqual(DeviceDetailModel.describeBitLockerList(CredentialError.notAuthorized), DeviceDetailModel.bitLockerNotAuthorized)
        XCTAssertTrue(DeviceDetailModel.bitLockerNotAuthorized.contains("Cloud Device Administrator"))
    }
}

// MARK: - the BitLocker reveal speaks of a key

@MainActor
final class RecoveryKeyRevealLinesTests: XCTestCase {

    /// Its lines came from the password's copy and spoke of a password, its sign-in failures
    /// included. The reveal itself is not run here: its Face ID gate cannot be passed in a
    /// test. Each line is about a recovery key.
    func testEveryKeyRevealLineSpeaksOfAKeyAndNoneOfAPassword() {
        let errors: [Error] = [
            AuthError.userCancelled, AuthError.consentRequired, AuthError.interactionRequired, AuthError.sessionEnded(.home),
            AuthError.noAccount, AuthError.tenantMismatch, AuthError.differentAccount, AuthError.underlying("MSAL error -50000"),
            CredentialError.consentRequired, CredentialError.notAuthorized, CredentialError.notLapsEnabled,
            CredentialError.throttled(retryAfter: 30), CredentialError.throttled(retryAfter: nil),
            CredentialError.serviceUnavailable(status: 503), CredentialError.transport(status: 502),
            CredentialError.emptyCredentialSet, CredentialError.decodeFailure, URLError(.notConnectedToInternet),
        ]
        for error in errors {
            let line = DeviceDetailModel.describeBitLockerReveal(error)
            XCTAssertFalse(line.isEmpty, "\(error)")
            // The ended sentence names the account's own password changing, which is not
            // the device's. Every other line has no password in it at all.
            if (error as? AuthError) == .sessionEnded(.home) {
                XCTAssertEqual(line, SessionStanding.endedSentence)
                XCTAssertEqual(DeviceDetailModel.describeBitLockerReveal(AuthError.sessionEnded(.customer("contoso.com"))),
                               SessionStanding.endedSentence(heard: .customer("contoso.com")), "heard in a customer (L5)")
            } else {
                XCTAssertFalse(line.lowercased().contains("password"), "\(error): " + line)
            }
            XCTAssertFalse(line.lowercased().contains("laps"), "\(error): " + line)
            XCTAssertFalse(line.lowercased().contains("expired"), "\(error): " + line)
            XCTAssertFalse(line.contains("\u{2014}"), "no em dashes: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation marks: " + line)
        }
        for error in [AuthError.userCancelled, .consentRequired, .interactionRequired, .noAccount, .differentAccount, .underlying("x")] as [Error] {
            XCTAssertTrue(DeviceDetailModel.describeBitLockerReveal(error).contains("recovery key"), "\(error)")
        }
        XCTAssertEqual(DeviceDetailModel.describeBitLockerReveal(CredentialError.notAuthorized), DeviceDetailModel.bitLockerNotAuthorized)
        XCTAssertTrue(DeviceDetailModel.describeBitLockerReveal(URLError(.notConnectedToInternet)).contains("recovery key"))
    }
}

// MARK: - a read that fails with rows on screen says so (finding 5)

@MainActor
final class DeviceListRowsProblemTests: XCTestCase {

    private var auth: ScreenAuth!
    private var model: DeviceListModel!

    override func setUp() {
        super.setUp()
        auth = ScreenAuth()
        model = DeviceListModel(inventory: DeviceInventoryService(auth: auth, pageSize: 1, fillPageSize: 1, session: Graph.session()))
    }

    override func tearDown() {
        Graph.reset([])
        super.tearDown()
    }

    /// The fill's first page lands, then its next page fails: wait for it to stop.
    private func loadAndLetTheFillStop() async {
        await model.load()
        await settle { !model.isFilling }
    }

    /// A pull to refresh that fails with devices on screen says why above them, and the
    /// devices stay. It showed nothing at all.
    func testARefreshThatFailsWithDevicesOnScreenSaysWhyAndKeepsThem() async {
        Graph.reset([.body(Graph.onePage), .plain401, .body(Graph.onePage)])
        await model.load()
        XCTAssertNil(model.problemOverRows)
        await model.load()
        XCTAssertEqual(model.devices.map(\.deviceName), ["LT-FIELD-207"], "the devices on screen stay")
        XCTAssertEqual(model.problemOverRows, DeviceListModel.notAuthorizedLine)
        XCTAssertEqual(model.failedRead, .firstPage)
        XCTAssertFalse(model.signInAgain.offer.metChallenge, "Try again")

        await model.tryAgain()
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(Graph.count, 3)
    }

    /// After a revoke with the list open: the refresh offers Sign in again, as a first load
    /// does, and reads once more after it.
    func testARefreshThatMeetsAChallengeWithDevicesOnScreenOffersSignInAgain() async {
        Graph.reset([.body(Graph.onePage), .challenged(revokedClaims), .body(Graph.onePage)])
        await model.load()
        await model.load()
        XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        XCTAssertEqual(model.devices.count, 1)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: DeviceInventoryService.requiredScopes, claims: revokedClaims, interactive: true)])
        XCTAssertNil(model.problemOverRows)
        XCTAssertFalse(model.signInAgain.offer.metChallenge)
        XCTAssertEqual(Graph.count, 3)
    }

    /// The background fill stopping on a challenge said nothing: the first page stayed on
    /// screen with no line and no button. It says so now, and Sign in again starts the fill
    /// again from where it stopped.
    func testTheFillMeetingAChallengeOffersSignInAgainAndCarriesOnAfterIt() async {
        Graph.reset([.body(Graph.firstPage), .challenged(revokedClaims), .body(Graph.lastPage)])
        await loadAndLetTheFillStop()
        XCTAssertEqual(model.failedRead, .fill)
        XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        XCTAssertEqual(model.devices.map(\.deviceName), ["LT-FIELD-207"])
        XCTAssertEqual(model.problemPlace, .aboveRows, "said where the person is, not under every device (R1-2)")
        XCTAssertEqual(model.endOfListNote, "Loading stopped at 1 device. The top of the list says why.")

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertEqual(model.devices.map(\.deviceName), ["LT-FIELD-207", "LT-FIELD-208"])
        XCTAssertEqual(model.fill, .complete)
        XCTAssertNil(model.problemOverRows)
    }

    /// The fill stopping for any other reason says why, and Try again carries it on.
    func testTheFillStoppingSaysWhyAndTryAgainCarriesItOn() async {
        Graph.reset([.body(Graph.firstPage), .plain401, .body(Graph.lastPage)])
        await loadAndLetTheFillStop()
        XCTAssertEqual(model.failedRead, .fill)
        XCTAssertEqual(model.problemOverRows, DeviceListModel.notAuthorizedLine)
        XCTAssertFalse(model.signInAgain.offer.metChallenge)
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertNotNil(model.endOfListNote, "no Load more, which would ask by itself")

        await model.tryAgain()
        XCTAssertEqual(model.devices.count, 2)
        XCTAssertEqual(model.fill, .complete)
        XCTAssertNil(model.problemOverRows)
    }

    /// A pull to refresh whose first page answers and whose later page fails, with the whole
    /// tenant on screen: said above the devices, where the person who pulled is, and not
    /// under every device (R1-2). Try again reads the tenant again from the first page, not
    /// the rest of the failed walk into the list from before it (R1-12).
    func testARefreshWhoseLaterPageFailsSaysSoAboveTheDevicesAndTryAgainRefreshes() async {
        Graph.reset([.body(Graph.firstPage), .body(Graph.lastPage),
                     .body(Graph.firstPage), .plain401,
                     .body(Graph.firstPage), .body(Graph.changedLastPage)])
        await loadAndLetTheFillStop()
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.count, 2)

        await model.load()
        XCTAssertEqual(model.devices.map(\.deviceName), ["LT-FIELD-207", "LT-FIELD-208"], "the list from before stays")
        XCTAssertEqual(model.problemOverRows, DeviceListModel.notAuthorizedLine)
        XCTAssertEqual(model.failedRead, .firstPage, "the refresh failed, not the list's own fill")
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertEqual(model.endOfListNote, "The refresh didn't finish, so this is the list from before it. The top of the list says why.")

        await model.tryAgain()
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(Graph.count, 6, "a refresh again: its first page and its last")
        XCTAssertEqual(model.devices.map(\.deviceName), ["LT-FIELD-207", "LT-FIELD-209"],
                       "the tenant as it is now: carrying on the failed walk kept the device that left")
    }

    /// The same refresh meeting a claims challenge on its later page: Sign in again reads
    /// the tenant again from the first page.
    func testARefreshWhoseLaterPageMeetsAChallengeSignsInAndRefreshes() async {
        Graph.reset([.body(Graph.firstPage), .body(Graph.lastPage),
                     .body(Graph.firstPage), .challenged(revokedClaims),
                     .body(Graph.firstPage), .body(Graph.changedLastPage)])
        await loadAndLetTheFillStop()
        await model.load()
        XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        XCTAssertEqual(model.devices.count, 2, "the list from before stays")

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(model.devices.map(\.deviceName), ["LT-FIELD-207", "LT-FIELD-209"], "the tenant as it is now")
        XCTAssertEqual(Graph.count, 6)
    }

    /// Load more, by hand, meeting a challenge: it said the sign-in needed renewing and
    /// offered nothing to do about it. It offers Sign in again, which reads that page once
    /// more.
    func testLoadMoreMeetingAChallengeOffersSignInAgainAndReadsThePageOnceMore() async {
        Graph.reset([.body(Graph.firstPage), .plain401, .challenged(revokedClaims), .body(Graph.lastPage)])
        await loadAndLetTheFillStop()
        await model.loadMore()
        XCTAssertEqual(model.failedRead, .nextPage)
        XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        XCTAssertEqual(model.problemPlace, .atTheEnd, "a page asked for by hand is answered where it was asked")
        XCTAssertNil(model.endOfListNote)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertEqual(model.devices.count, 2)
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(Graph.count, 4)
    }
}

/// Security and Conditional Access: what was read, then refused.
private final class ThenRefused: SecurityProviding, ConditionalAccessProviding, @unchecked Sendable {
    let auth: ScreenAuth
    let demoSecurity = DemoSecurityProvider(latency: .milliseconds(1))
    let demoPolicies = DemoConditionalAccessProvider(latency: .milliseconds(1))
    private let lock = NSLock()
    /// What each read after the first meets: nil to be answered.
    var refusal: Error?
    private var reads = 0
    var readCount: Int { lock.withLock { reads } }

    init(auth: ScreenAuth) { self.auth = auth }

    /// Refused after the first read, until an interactive request with the claims for a
    /// challenge.
    private func refuseAfterTheFirst() throws {
        let count = lock.withLock { reads += 1; return reads }
        guard count > 1, let refusal else { return }
        if SignInRenewal.carried(by: refusal) != nil, !auth.withClaims.isEmpty { return }
        throw refusal
    }

    func incidents() async throws -> [SecurityIncident] {
        try refuseAfterTheFirst()
        return try await demoSecurity.incidents()
    }
    func incident(id: String) async throws -> SecurityIncident { try await demoSecurity.incident(id: id) }
    func policies() async throws -> [ConditionalAccessPolicy] {
        try refuseAfterTheFirst()
        return try await demoPolicies.policies()
    }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] { [:] }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] { [] }
    func reset() async {}

    func renewal(_ scopes: [String]) -> SignInRenewal {
        SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: scopes, auth: auth)
    }
}

@MainActor
final class ListsRowsProblemTests: XCTestCase {

    /// What the line over the rows offers, as the row reads it.
    private func offer(_ signIn: SignInAgain, consent: Bool) -> ReadProblemOffer {
        ReadProblemOffer.after(signIn, consentRequired: consent, canRequestPermission: true)
    }

    /// Since fix 3 a read's consent required comes only from the token step, which Try
    /// again repeats and fails the same way. With incidents on screen the line offers the
    /// permission request, as the first load does; it offered Try again (R1-3).
    func testSecurityAPermissionMissingWithIncidentsOnScreenOffersTheRequest() async {
        let provider = ThenRefused(auth: ScreenAuth())
        provider.refusal = SecurityError.consentRequired
        let model = SecurityListModel(provider: provider)
        await model.load()
        await model.load()
        XCTAssertFalse(model.incidents.isEmpty)
        XCTAssertEqual(model.problemOverRows, SecurityListModel.describe(SecurityError.consentRequired))
        XCTAssertTrue(model.lastFailureWasConsent)
        XCTAssertEqual(offer(model.signInAgain, consent: model.lastFailureWasConsent), .requestPermission)
        XCTAssertEqual(ReadProblemOffer.after(model.signInAgain, consentRequired: true, canRequestPermission: false), .tryAgain,
                       "no request to offer in demo mode")
    }

    func testConditionalAccessAPermissionMissingWithPoliciesOnScreenOffersTheRequest() async {
        let provider = ThenRefused(auth: ScreenAuth())
        provider.refusal = ConditionalAccessError.consentRequired
        let model = ConditionalAccessListModel(provider: provider)
        await model.load()
        await model.load()
        XCTAssertFalse(model.policies.isEmpty)
        XCTAssertTrue(model.lastFailureWasConsent)
        XCTAssertEqual(offer(model.signInAgain, consent: model.lastFailureWasConsent), .requestPermission)
    }

    /// A challenge offers Sign in again and anything else Try again, as before.
    func testAChallengeOffersSignInAgainAndAnythingElseTryAgain() async {
        let auth = ScreenAuth()
        let challenged = ThenRefused(auth: auth)
        challenged.refusal = SecurityError.signInRenewal(challenged.renewal(SecurityScopes.module))
        let first = SecurityListModel(provider: challenged)
        await first.load()
        await first.load()
        XCTAssertEqual(offer(first.signInAgain, consent: first.lastFailureWasConsent), .signInAgain)

        let throttled = ThenRefused(auth: ScreenAuth())
        throttled.refusal = SecurityError.throttled(retryAfter: 30)
        let second = SecurityListModel(provider: throttled)
        await second.load()
        await second.load()
        XCTAssertEqual(offer(second.signInAgain, consent: second.lastFailureWasConsent), .tryAgain)
    }

    func testSecurityARefreshThatFailsWithIncidentsOnScreenSaysWhyAndKeepsThem() async {
        let provider = ThenRefused(auth: ScreenAuth())
        provider.refusal = SecurityError.throttled(retryAfter: 30)
        let model = SecurityListModel(provider: provider)
        await model.load()
        let shown = model.incidents.map(\.id)
        XCTAssertFalse(shown.isEmpty)
        await model.load()
        XCTAssertEqual(model.incidents.map(\.id), shown, "the incidents on screen stay")
        XCTAssertEqual(model.problemOverRows, SecurityListModel.describe(SecurityError.throttled(retryAfter: 30)))
        XCTAssertFalse(model.signInAgain.offer.metChallenge, "Try again")
    }

    func testSecurityARefreshThatMeetsAChallengeOffersSignInAgainAndReadsAfterIt() async {
        let auth = ScreenAuth()
        let provider = ThenRefused(auth: auth)
        provider.refusal = SecurityError.signInRenewal(provider.renewal(SecurityScopes.module))
        let model = SecurityListModel(provider: provider)
        await model.load()
        await model.load()
        XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        XCTAssertFalse(model.incidents.isEmpty)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(provider.readCount, 3)
    }

    func testConditionalAccessARefreshThatFailsWithPoliciesOnScreenSaysWhyAndKeepsThem() async {
        let provider = ThenRefused(auth: ScreenAuth())
        provider.refusal = ConditionalAccessError.serviceUnavailable(status: 503)
        let model = ConditionalAccessListModel(provider: provider)
        await model.load()
        let shown = model.policies.map(\.id)
        XCTAssertFalse(shown.isEmpty)
        await model.load()
        XCTAssertEqual(model.policies.map(\.id), shown, "the policies on screen stay")
        XCTAssertEqual(model.problemOverRows, ConditionalAccessListModel.describe(ConditionalAccessError.serviceUnavailable(status: 503)))
        XCTAssertFalse(model.signInAgain.offer.metChallenge)
    }

    func testConditionalAccessARefreshThatMeetsAChallengeOffersSignInAgainAndReadsAfterIt() async {
        let auth = ScreenAuth()
        let provider = ThenRefused(auth: auth)
        provider.refusal = ConditionalAccessError.signInRenewal(provider.renewal(ConditionalAccessScopes.module))
        let model = ConditionalAccessListModel(provider: provider)
        await model.load()
        await model.load()
        XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(provider.readCount, 3)
    }
}

/// The directory: a first page that continues, a second page and a lookup that can be refused.
private final class Directory: SignInTriageProviding, @unchecked Sendable {
    let auth: ScreenAuth
    private let lock = NSLock()
    /// What a page after the first, and a refresh, meets: nil to be answered.
    var pageRefusal: SignInTriageError?
    /// What a lookup meets: nil to be answered.
    var lookupRefusal: SignInTriageError?
    /// What a page after the first meets once the person has signed in again: nil to be
    /// answered. The directory's read failing again after the sign-in, for a reason of its own.
    var pageRefusalAfterSignIn: SignInTriageError?
    private var counts = (pages: 0, lookups: 0)
    var lookups: Int { lock.withLock { counts.lookups } }
    var pages: Int { lock.withLock { counts.pages } }

    init(auth: ScreenAuth) { self.auth = auth }

    private func refused(_ error: SignInTriageError?) -> SignInTriageError? {
        guard let error else { return nil }
        if SignInRenewal.carried(by: error) != nil, !auth.withClaims.isEmpty { return nil }
        return error
    }

    func searchUsers(prefix: String) async throws -> [DirectoryUser] {
        lock.withLock { counts.lookups += 1 }
        if let error = refused(lookupRefusal) { throw error }
        return [DemoSignInTriageProvider.users[1]]
    }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] { [] }
    func directoryPage(after next: URL?) async throws -> DirectoryPage {
        let page = lock.withLock { counts.pages += 1; return counts.pages }
        if page > 1, let error = refused(pageRefusal) { throw error }
        if page > 1, !auth.withClaims.isEmpty, let error = pageRefusalAfterSignIn { throw error }
        if next == nil, page == 1 {
            return DirectoryPage(users: [DemoSignInTriageProvider.users[0]], next: URL(string: "https://graph.microsoft.com/v1.0/users?$skiptoken=x"))
        }
        return DirectoryPage(users: [DemoSignInTriageProvider.users[0]], next: nil)
    }

    func renewal() -> SignInTriageError {
        .signInRenewal(SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: [SignInTriageScopes.users], auth: auth))
    }
}

@MainActor
final class PeopleRowsProblemTests: XCTestCase {

    /// The directory's second page failing kept the first page on screen and said nothing.
    func testALaterPageThatFailsWithPeopleOnScreenSaysWhyAndKeepsThem() async {
        let provider = Directory(auth: ScreenAuth())
        provider.pageRefusal = .throttled(retryAfter: 120)
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertEqual(model.entries.count, 1, "the people on screen stay")
        XCTAssertEqual(model.problemOverRows, PeopleDirectoryModel.describe(.throttled(retryAfter: 120)))
        XCTAssertFalse(model.signInAgain.offer.metChallenge, "Try again")

        provider.pageRefusal = nil
        await model.tryAgain()
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(model.fill, .complete)
    }

    /// After a revoke with the directory open, a refresh offers Sign in again, and reads the
    /// directory once more after it.
    func testARefreshThatMeetsAChallengeWithPeopleOnScreenOffersSignInAgain() async {
        let auth = ScreenAuth()
        let provider = Directory(auth: auth)
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .complete }
        provider.pageRefusal = provider.renewal()
        await model.refresh()
        XCTAssertFalse(model.entries.isEmpty)
        XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertNil(model.problemOverRows)
        XCTAssertFalse(model.signInAgain.offer.metChallenge)
    }

    /// The search's lookup in Graph, refused with a claims challenge, said only that Graph
    /// did not answer. It says the sign-in needs renewing and offers Sign in again, which
    /// searches once more.
    func testALookupThatMeetsAChallengeOffersSignInAgainAndSearchesOnceMore() async {
        let auth = ScreenAuth()
        let provider = Directory(auth: auth)
        provider.pageRefusal = .throttled(retryAfter: 120)
        provider.lookupRefusal = provider.renewal()
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "Raj"
        await settle { model.lookupProblem != nil }
        XCTAssertEqual(model.lookupProblem, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.lookupSignIn.offer.isOffered)
        XCTAssertEqual(provider.lookups, 1)

        await model.lookupSignIn.signIn()
        await settle { !model.isLookingUp && provider.lookups == 2 }
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertNil(model.lookupProblem)
        XCTAssertTrue(model.entries.contains { $0.id == DemoSignInTriageProvider.users[1].id })
    }

    /// A permission missing with people on screen offers the request, as the first load
    /// does (R1-3).
    func testAPermissionMissingWithPeopleOnScreenOffersTheRequest() async {
        let provider = Directory(auth: ScreenAuth())
        provider.pageRefusal = .consentRequired
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertEqual(model.problemOverRows, PeopleDirectoryModel.describe(.consentRequired))
        XCTAssertTrue(model.lastFailureWasConsent)
        XCTAssertEqual(ReadProblemOffer.after(model.signInAgain, consentRequired: model.lastFailureWasConsent, canRequestPermission: true),
                       .requestPermission)
    }

    /// The lookup runs whether or not anyone loaded matches. Refused while a loaded person
    /// matches, it said nothing at all: its line and Sign in again were drawn only for an
    /// empty result (R1-1). They are said beside the people who match.
    func testALookupRefusedWhileLoadedPeopleMatchSaysSoBesideThem() async {
        let auth = ScreenAuth()
        let provider = Directory(auth: auth)
        provider.pageRefusal = .throttled(retryAfter: 120)
        provider.lookupRefusal = provider.renewal()
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "Jane"
        await settle { model.lookupProblem != nil }
        XCTAssertEqual(model.visible.map(\.id), [DemoSignInTriageProvider.users[0].id], "the loaded match stays on screen")
        XCTAssertEqual(model.searchNote, .lookupFailed(SignInRenewal.needsRenewingLine))
        XCTAssertTrue(model.lookupSignIn.offer.isOffered)

        await model.lookupSignIn.signIn()
        await settle { !model.isLookingUp && provider.lookups == 2 }
        XCTAssertNil(model.searchNote, "answered, with a match on screen: nothing more to say")
    }

    /// Fix 3's last review: after one revoke People showed two Sign in again, the directory's
    /// row and the lookup's note, each on its own sign-in, and signing in through one left the
    /// other offered, whose tap sent Microsoft's prompt a second time. One sign-in answers
    /// both, as on the device screen, whichever is tapped.
    ///
    /// Fix 10 (fix 5b's last review, R3-1): also when the directory's read fails again after
    /// the sign-in through its own button. A refresh that succeeds refilters and so reaches
    /// the lookup on its own; one that fails again does not, and only the directory's call
    /// to the lookup answers its note. And Graph is asked no more than once after the sign-in.
    func testOneSignInAnswersBothTheDirectoryAndTheLookup() async {
        for (throughTheLookup, directoryFailsAgain) in [(false, false), (true, false), (false, true)] {
            let pass = "through the lookup's: \(throughTheLookup), the directory fails again: \(directoryFailsAgain)"
            // The revoke: the directory's second page and the search's lookup in Graph both
            // meet the claims challenge, with the first page on screen.
            let auth = ScreenAuth()
            let provider = Directory(auth: auth)
            provider.pageRefusal = provider.renewal()
            provider.lookupRefusal = provider.renewal()
            let again = SignInTriageError.throttled(retryAfter: 120)
            if directoryFailsAgain { provider.pageRefusalAfterSignIn = again }
            let model = PeopleDirectoryModel(provider: provider)
            model.loadIfNeeded()
            await settle { model.fill == .incomplete(loaded: 1) }
            model.query = "Raj"
            await settle { model.lookupProblem != nil }
            XCTAssertEqual(model.problemOverRows, SignInRenewal.needsRenewingLine)
            XCTAssertEqual(model.searchNote, .lookupFailed(SignInRenewal.needsRenewingLine))
            XCTAssertTrue(model.signInAgain.offer.isOffered && model.lookupSignIn.offer.isOffered, "two buttons, one revoke")
            XCTAssertEqual(provider.lookups, 1)

            if throughTheLookup {
                await model.lookupSignIn.signIn()
            } else {
                await model.signInAgain.signIn()
            }
            let directoryLine = directoryFailsAgain ? PeopleDirectoryModel.describe(again) : nil
            await settle { !model.isLookingUp && model.problemOverRows == directoryLine && model.lookupProblem == nil
                && (!directoryFailsAgain || provider.lookups == 2) }
            XCTAssertEqual(auth.withClaims.count, 1, "one sign-in, " + pass)
            XCTAssertEqual(model.problemOverRows, directoryLine, "the directory's row: " + pass)
            XCTAssertNil(model.lookupProblem, "the lookup's note is answered: " + pass)
            if directoryFailsAgain {
                // The list keeps what it had, and gains whoever the lookup found.
                XCTAssertTrue(model.isPartial, pass)
                XCTAssertTrue(model.entries.contains { $0.id == DemoSignInTriageProvider.users[1].id }, pass)
            } else {
                XCTAssertEqual(model.fill, .complete, pass)
            }
            // Settled a little longer, so a second request would have been counted. Failing
            // again, Graph must be asked once; after a refresh that succeeds and ends complete,
            // as here, at most once (the complete directory answers the search itself). A
            // refresh that ends capped can ask again, which this does not run.
            try? await Task.sleep(for: .milliseconds(100))
            if directoryFailsAgain {
                XCTAssertEqual(provider.lookups, 2, "Graph asked once after the sign-in: " + pass)
            } else {
                XCTAssertLessThanOrEqual(provider.lookups, 2, "Graph asked no more than once after the sign-in: " + pass)
            }
        }
    }

    /// Fix 3's last review: the lookup's note offered Search again for a missing permission,
    /// which repeats the silent request and fails the same way, where the rows offer Request
    /// permission. It chooses through `ReadProblemOffer`, as they do.
    func testALookupMissingAPermissionOffersTheRequest() async {
        let provider = Directory(auth: ScreenAuth())
        provider.pageRefusal = .throttled(retryAfter: 120)
        provider.lookupRefusal = .consentRequired
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "Raj"
        await settle { model.lookupProblem != nil }
        XCTAssertTrue(model.lookupFailureWasConsent)
        XCTAssertEqual(model.lookupOffer(canRequestPermission: true), .requestPermission)
        XCTAssertEqual(model.lookupOffer(canRequestPermission: false), .tryAgain, "the demo has no request")

        provider.lookupRefusal = .notAuthorized
        model.searchAgain()
        await settle { !model.isLookingUp && model.lookupProblem != nil }
        XCTAssertFalse(model.lookupFailureWasConsent)
        XCTAssertEqual(model.lookupOffer(canRequestPermission: true), .tryAgain, "Search again for the rest")
    }

    /// Any other failure says why, and what it means for the results.
    func testALookupThatFailsSaysWhy() async {
        let provider = Directory(auth: ScreenAuth())
        provider.pageRefusal = .throttled(retryAfter: 120)
        provider.lookupRefusal = .notAuthorized
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "Raj"
        await settle { model.lookupProblem != nil }
        XCTAssertEqual(model.lookupProblem, PeopleDirectoryModel.describeLookup(SignInTriageError.notAuthorized))
        XCTAssertTrue(model.lookupProblem?.hasPrefix(PeopleDirectoryModel.describe(.notAuthorized)) ?? false)
        XCTAssertFalse(model.lookupSignIn.offer.metChallenge, "Search again")
        XCTAssertEqual(model.searchNote, .lookupFailed(PeopleDirectoryModel.describeLookup(SignInTriageError.notAuthorized)))

        provider.lookupRefusal = nil
        model.searchAgain()
        await settle { !model.isLookingUp && provider.lookups == 2 }
        XCTAssertNil(model.lookupProblem)
    }
}

// MARK: - Privileged Access: what happened (findings 8 and 9)

@MainActor
final class PrivilegedAccessSaysWhatHappenedTests: XCTestCase {

    private var auth: ScreenAuth!
    private var service: PrivilegedAccessService!

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    /// The activation reads the role's policy first, as Activate does when the sheet could
    /// not: none, here.
    private let policyRead = Graph.Answer.body(#"{"value":[]}"#)
    /// The role list, as Graph sends it. Both surfaces are given it: the group reading finds
    /// no group in it.
    private let roleList = Graph.Answer.body(#"{"value":[{"id":"s1","roleDefinitionId":"7698a772-787b-4ac8-901f-60d6b08affd2","directoryScopeId":"/","roleDefinition":{"displayName":"Cloud Device Administrator"}}]}"#)

    override func setUp() {
        super.setUp()
        auth = ScreenAuth()
        service = PrivilegedAccessService(auth: auth, session: Graph.session())
    }

    override func tearDown() {
        Graph.reset([])
        super.tearDown()
    }

    /// The service, as the app's root hands it to the screen.
    private var reads: ActivateFormReads {
        let service = service!
        return ActivateFormReads(
            eligible: {
                do { return .success(try await service.eligibleAccess()) } catch let error as PrivilegedAccessError {
                    return .failure(error)
                } catch { return .failure(.transport) }
            },
            policy: { _ in .unknown },
            recheck: { requestId, access in
                do { return .success(try await service.status(ofRequest: requestId, for: access)) } catch let error as PrivilegedAccessError {
                    return .failure(error)
                } catch { return .failure(.transport) }
            })
    }

    private func activate() async -> PrivilegedAccessError? {
        do {
            _ = try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: .unknown)
            return nil
        } catch {
            return error as? PrivilegedAccessError
        }
    }

    /// A window's root, keeping Microsoft's answers in settings of the test's own, showing
    /// the session `ledger` has going on, in front, with the erase stood in for.
    private func liveWindow(_ ledger: SharedSessionLedger) -> (root: AppRootModel, kept: SessionEndRecord, erasures: Tally) {
        let name = "PrivilegedAccessSaysWhatHappenedTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let kept = SessionEndRecord(defaults: defaults)
        let root = AppRootModel(sessionEnds: kept, ledger: ledger)
        let erasures = Tally()
        root.eraseStandIn = { erasures.value += 1; return true }
        root.inFrontStandIn = { true }
        root.beginShowing(person)
        return (root, kept, erasures)
    }

    private let person = AdminAccount(id: "acct", tenantId: msalHome, username: "tech@example.com", objectId: "oid-1")

    /// What the read's sign-in manager does when Entra refuses its refresh token: keeps the
    /// answer, read by the session check's rules, and ends the session (fix 5a).
    private func refusalHeard(_ refusal: NSError, into kept: SessionEndRecord, ledger: SharedSessionLedger) {
        _ = kept.hear(refusal, keys: msalKeys, askedIn: msalHome, home: msalHome,
                      ask: ledger.ask(through: .roleActivation, interactive: false), ledger: ledger)
        ledger.endSession()
    }

    /// Finding 8: what can be activated, read after Microsoft refused the refresh, said
    /// "Permission not granted yet". It says the session ended. Fix 8: it offered Sign in
    /// again, one interactive request for the read's scopes from a sign-in manager that acts
    /// as nobody by then, which could only answer "You're signed out". It offers what the
    /// session check gives instead: the window ends, the sign-in screen says why, and a
    /// disabled or deleted account is erased. No sign-in is asked for.
    func testARefusedRefreshOffersWhatTheSessionCheckGivesAndNoSignInAgain() async throws {
        for (refusal, standing, erased) in [(msalRefusal(subError: "bad_token"), SessionStanding.ended, 0),
                                            (msalRefusal(codes: [50057]), .disabled, 1),
                                            (msalRefusal(codes: [50034]), .removed, 1)] {
            auth = ScreenAuth()
            service = PrivilegedAccessService(auth: auth, session: Graph.session())
            auth.refusedRefresh = [PrivilegedAccessGraph.roleReadScope, PrivilegedAccessGraph.groupReadScope]
            let ledger = SharedSessionLedger()
            let window = liveWindow(ledger)
            refusalHeard(refusal, into: window.kept, ledger: ledger)

            let state = ActivateFormState()
            await state.load(reads, defaultJustification: "On-call work")
            let failure = try XCTUnwrap(state.failure)
            XCTAssertEqual(failure.title, "Microsoft ended your sign-in")
            XCTAssertEqual(failure.explanation, SessionStanding.endedSentence)
            XCTAssertFalse(failure.isConsent, "not a missing permission")
            XCTAssertFalse(failure.isSignInRenewal, "no Sign in again")
            XCTAssertFalse(state.signInAgain.offer.isOffered, "no Sign in again")
            XCTAssertTrue(state.offersSignInAfterEnd, "what the session check gives")
            XCTAssertNotEqual(failure.title, PrivilegedFailure(.consentRequired).title)

            let asksBefore = auth.asks.count
            await state.signInAfterEnd(using: { await window.root.signInAfterSessionEnded() })
            XCTAssertEqual(window.root.mode, .signedOut, "the window ends: \(standing)")
            XCTAssertEqual(window.root.signInError, try XCTUnwrap(standing.sentence), "and says why")
            XCTAssertEqual(window.erasures.value, erased, "erased only for a disabled or deleted account: \(standing)")
            XCTAssertNil(window.kept.pending, "acted on, once")
            XCTAssertEqual(auth.asks.count, asksBefore, "no sign-in, no read again")
        }
    }

    /// A claims challenge on the same read is not an ended session: it still offers Sign in
    /// again, and not what the session check gives.
    func testAClaimsChallengeStillOffersSignInAgain() async throws {
        Graph.reset([.challenged(revokedClaims), .challenged(revokedClaims)])
        let state = ActivateFormState()
        await state.load(reads, defaultJustification: "On-call work")
        let failure = try XCTUnwrap(state.failure)
        XCTAssertTrue(failure.isSignInRenewal)
        XCTAssertNil(failure.endedScopes)
        XCTAssertTrue(state.signInAgain.offer.isOffered, "Sign in again")
        XCTAssertFalse(state.offersSignInAfterEnd)

        var signIns = 0
        await state.signInAfterEnd(using: { signIns += 1 })
        XCTAssertEqual(signIns, 0, "the ended session's control does nothing for a challenge")

        Graph.reset([roleList, roleList])
        await state.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1, "one interactive request with the claims")
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.eligible.map(\.id), ["s1"])
    }

    /// Check again, after Microsoft refused the refresh: the session ended, said beside the
    /// outcome, which stays.
    func testCheckAgainAfterARefusedRefreshSaysTheSessionEnded() async {
        auth.refusedRefresh = [role.activateScope]
        let state = ActivateFormState()
        state.selected = role
        state.outcome = .pendingApproval(requestId: "r1")
        await state.recheck("r1", for: role, reads)
        XCTAssertTrue(state.lastCheckFailed)
        XCTAssertEqual(state.recheckSignInLine, SessionStanding.endedSentence)
        XCTAssertEqual(state.recheckEndedScopes, [role.activateScope])
        XCTAssertEqual(state.outcome, .pendingApproval(requestId: "r1"), "what is known about the request stays")
        XCTAssertFalse(state.recheckSignIn.offer.metChallenge)
        // What the session check gives, not Sign in again (fix 8).
        XCTAssertFalse(state.recheckSignIn.offer.isOffered)
        XCTAssertTrue(state.offersSignInAfterEnd)
        var taps = 0
        await state.signInAfterEnd(using: { taps += 1 })
        XCTAssertEqual(taps, 1, "the window's control")
    }

    /// Activate, the write: the one retry's sign-in finished and the policy still refused.
    /// The Conditional Access line, kept for exactly this. Sent twice, never three times.
    func testACompletedSignInThatThePolicyRefusedIsTheConditionalAccessLine() async throws {
        Graph.reset([policyRead, .challenged(policyClaims), .challenged(policyClaims)])
        let refused = await activate()
        let error = try XCTUnwrap(refused)
        let failure = PrivilegedFailure(error)
        XCTAssertEqual(failure.title, "Identity verification didn't satisfy your organization")
        XCTAssertEqual(Graph.posts, 2)
        XCTAssertEqual(auth.withClaims.count, 1)
    }

    /// Finding 9: the one retry's sign-in finished and Microsoft asked again for a newer
    /// sign-in, naming no policy. It was called a Conditional Access refusal. Sent twice,
    /// never three times.
    func testAChallengeThatNamesNoPolicyAfterTheRetryIsNotTheConditionalAccessLine() async throws {
        Graph.reset([policyRead, .challenged(revokedClaims), .challenged(revokedClaims)])
        let refused = await activate()
        let error = try XCTUnwrap(refused)
        let failure = PrivilegedFailure(error)
        XCTAssertEqual(failure.title, "Microsoft still asked for a new sign-in")
        XCTAssertEqual(failure.explanation, PrivilegedFailure.activationStillRefusedLine)
        XCTAssertFalse(failure.explanation.contains("Conditional Access"))
        // Step 0's run D: the broker answered with no sign-in sheet, so the line does not say
        // the person signed in again (R1-11).
        XCTAssertFalse(failure.explanation.contains("You signed in again"), failure.explanation)
        XCTAssertTrue(failure.explanation.contains("Nothing was activated."))
        XCTAssertEqual(Graph.posts, 2)
        XCTAssertEqual(auth.withClaims.count, 1)
    }

    /// The one retry's sign-in did not finish: it says why, not "Couldn't reach Microsoft",
    /// and the write was sent once.
    func testARetrysSignInThatDidNotFinishSaysWhyAndSendsNothingMore() async throws {
        Graph.reset([policyRead, .challenged(policyClaims)])
        auth.signInRefusal = .userCancelled
        let refused = await activate()
        let error = try XCTUnwrap(refused)
        let failure = PrivilegedFailure(error)
        XCTAssertEqual(failure.title, "The sign-in didn't finish")
        XCTAssertEqual(failure.explanation, "The Microsoft sign-in was closed before it finished, so nothing was activated.")
        XCTAssertNotEqual(failure.title, PrivilegedFailure(.transport).title)
        XCTAssertEqual(Graph.posts, 1)
    }

    /// The form, ready to activate the one role, as the view leaves it after the read.
    private func readyForm() -> ActivateFormState {
        let state = ActivateFormState()
        state.eligible = [role]
        state.selected = role
        state.justification = "On-call work"
        state.phase = .ready
        return state
    }

    /// Activate as the app's root sends it, with the service.
    private var send: (EligibleAccess, String, String?, String, ActivationPolicy) async -> Result<ActivationOutcome, PrivilegedAccessError> {
        let service = service!
        return { access, justification, ticket, duration, policy in
            do {
                return .success(try await service.activate(
                    access, justification: justification, ticketNumber: ticket, duration: duration, policy: policy))
            } catch let error as PrivilegedAccessError {
                return .failure(error)
            } catch { return .failure(.transport) }
        }
    }

    /// Q6: Activate itself heard that Microsoft ended the session, the first request's
    /// sign-in or the one retry's after a challenge. The form showed the ended sentence with
    /// no control, and Activate stayed enabled until the window ended. Activate is disabled at
    /// once, and the form offers what the session check gives: the window ends and says why.
    func testActivateThatHearsTheEndDisablesActivateAndOffersTheSessionChecksSignIn() async throws {
        for retry in [false, true] {
            auth = ScreenAuth()
            service = PrivilegedAccessService(auth: auth, session: Graph.session())
            if retry {
                Graph.reset([policyRead, .challenged(revokedClaims)])
                auth.signInRefusal = .sessionEnded(.home)
            } else {
                Graph.reset([policyRead])
                auth.refusedInteractive = true
            }
            let ledger = SharedSessionLedger()
            let window = liveWindow(ledger)
            refusalHeard(msalRefusal(subError: "bad_token"), into: window.kept, ledger: ledger)

            let state = readyForm()
            XCTAssertTrue(state.canActivate, "retry \(retry)")
            await state.activate(using: send)

            let failure = try XCTUnwrap(state.failure)
            XCTAssertTrue(failure.explanation.hasPrefix(SessionStanding.endedSentence), failure.explanation)
            XCTAssertEqual(state.phase, .ready)
            XCTAssertFalse(state.canActivate, "no enabled Activate beside the ended sentence: retry \(retry)")
            XCTAssertTrue(state.offersSignInAfterEnd, "what the session check gives: retry \(retry)")
            XCTAssertFalse(failure.isSignInRenewal, "no Sign in again")
            XCTAssertEqual(Graph.posts, retry ? 1 : 0, "nothing more sent")

            // Choosing again or typing does not bring Activate back.
            state.justification = "Something else"
            XCTAssertFalse(state.canActivate)

            let asksBefore = auth.asks.count
            await state.signInAfterEnd(using: { await window.root.signInAfterSessionEnded() })
            XCTAssertEqual(window.root.mode, .signedOut, "the window ends: retry \(retry)")
            XCTAssertEqual(window.root.signInError, try XCTUnwrap(SessionStanding.ended.sentence), "and says why")
            XCTAssertEqual(auth.asks.count, asksBefore, "no sign-in, nothing sent again")
        }
    }

    /// Activate whose sign-in was closed is not an ended session: Activate stays enabled for
    /// another try, and the ended session's control is not offered.
    func testActivateWhoseSignInWasClosedKeepsActivateEnabled() async throws {
        Graph.reset([policyRead, .challenged(policyClaims)])
        auth.signInRefusal = .userCancelled
        let state = readyForm()
        await state.activate(using: send)
        XCTAssertEqual(state.failure?.title, "The sign-in didn't finish")
        XCTAssertNil(state.failure?.endedScopes)
        XCTAssertFalse(state.offersSignInAfterEnd)
        XCTAssertTrue(state.canActivate)
        XCTAssertEqual(Graph.posts, 1)
    }

    /// Reads that answer what can be activated with `eligible`, and a request's status with
    /// Microsoft's end of the session, heard where `heard` says.
    private func standInReads(_ eligible: Result<[EligibleAccess], PrivilegedAccessError>,
                              statusEndHeard heard: SessionEndHeard = .home) -> ActivateFormReads {
        ActivateFormReads(
            eligible: { eligible },
            policy: { _ in .unknown },
            recheck: { _, access in .failure(.sessionEnded(scopes: [access.activateScope], heard: heard)) })
    }

    /// L5: an end heard in a customer, by a read, by Check again or by Activate's own
    /// sign-in, says so in the customer's words, and a reload that then finds nobody signed
    /// in keeps those words. Heard at home, the home sentence, as the tests above.
    func testAnEndHeardInACustomerSaysSoAndAReloadKeepsIt() async throws {
        let heard = SessionEndHeard.customer("contoso.com")
        let customer = SessionStanding.endedSentence(heard: heard)
        XCTAssertNotEqual(customer, SessionStanding.endedSentence)

        let read = PrivilegedFailure(.sessionEnded(scopes: [PrivilegedAccessGraph.roleReadScope], heard: heard))
        XCTAssertEqual(read.title, "Microsoft ended your sign-in")
        XCTAssertEqual(read.explanation, customer)
        XCTAssertEqual(PrivilegedFailure(.sessionEnded(scopes: ["x"], heard: .home)).explanation, SessionStanding.endedSentence)
        let activate = PrivilegedFailure(.signInDidNotFinish(.sessionEnded(heard)))
        XCTAssertEqual(activate.explanation, customer + " Nothing was activated.")
        XCTAssertEqual(activate.endedScopes, PrivilegedAccessGraph.activateScopes)
        XCTAssertEqual(PrivilegedFailure(.signInDidNotFinish(.sessionEnded(.home))).explanation,
                       SessionStanding.endedSentence + " Nothing was activated.")

        for heardBy in ["activate", "read", "check again"] {
            let state = readyForm()
            switch heardBy {
            case "activate":
                await state.activate(using: { _, _, _, _, _ in .failure(.signInDidNotFinish(.sessionEnded(heard))) })
            case "read":
                await state.load(standInReads(.failure(.sessionEnded(scopes: [PrivilegedAccessGraph.roleReadScope], heard: heard))),
                                 defaultJustification: "On-call work")
                XCTAssertEqual(state.failure?.explanation, customer)
            default:
                state.outcome = .pendingApproval(requestId: "r1")
                state.phase = .finished
                await state.recheck("r1", for: role, standInReads(.success([role]), statusEndHeard: heard))
                XCTAssertEqual(state.recheckSignInLine, customer)
                state.outcome = nil
            }
            XCTAssertTrue(state.offersSignInAfterEnd, "\(heardBy) heard the end")

            await state.load(standInReads(.failure(.consentRequired)), defaultJustification: "On-call work")
            let failure = try XCTUnwrap(state.failure)
            XCTAssertEqual(failure.title, "Microsoft ended your sign-in", heardBy)
            XCTAssertEqual(failure.explanation, customer, "the reload keeps the customer's words: \(heardBy)")
            XCTAssertTrue(state.offersSignInAfterEnd, heardBy)
            XCTAssertFalse(state.canActivate, heardBy)
        }
    }

    /// What a read answers once nobody is signed in for it: no account to ask with, which the
    /// service reads as "Permission not granted yet" (a silent request's interactionRequired)
    /// or a refusal (noAccount).
    private let readsWithNobodySignedIn: [PrivilegedAccessError] = [.consentRequired, .notAuthorized]

    /// Q6's review, R1-1: Check again heard the end, then "Activate something else" read the
    /// list again. The status read's ended state outlived the failure it went with, so the
    /// form could show a disabled Activate with no Sign in beside it. A reload clears it
    /// with the failure, and a reload that then finds nobody signed in keeps the ended
    /// failure, with its Sign in.
    func testAReloadAfterCheckAgainHeardTheEndNeverLeavesADisabledActivateWithNoSignIn() async throws {
        for answer in readsWithNobodySignedIn {
            let state = readyForm()
            state.outcome = .pendingApproval(requestId: "r1")
            state.phase = .finished
            await state.recheck("r1", for: role, standInReads(.success([role])))
            XCTAssertTrue(state.offersSignInAfterEnd, "Check again heard the end")

            state.outcome = nil
            await state.load(standInReads(.failure(answer)), defaultJustification: "On-call work")

            XCTAssertEqual(state.phase, .ready)
            XCTAssertNil(state.recheckEndedScopes, "cleared with the failure: \(answer)")
            let failure = try XCTUnwrap(state.failure)
            XCTAssertEqual(failure.title, "Microsoft ended your sign-in", "\(answer)")
            XCTAssertNotNil(failure.endedScopes, "the failure section offers Sign in: \(answer)")
            XCTAssertFalse(failure.isConsent, "no Request permission: \(answer)")
            XCTAssertTrue(state.offersSignInAfterEnd)
            XCTAssertFalse(state.canActivate)
        }

        // A reload that reads the list clears the status read's ended state too: nothing
        // is left disabling Activate with no failure on screen.
        let state = readyForm()
        await state.recheck("r1", for: role, standInReads(.success([role])))
        XCTAssertNotNil(state.recheckEndedScopes)
        await state.load(standInReads(.success([role])), defaultJustification: "On-call work")
        XCTAssertNil(state.recheckEndedScopes)
        XCTAssertNil(state.failure)
        XCTAssertFalse(state.offersSignInAfterEnd)
        XCTAssertTrue(state.canActivate, "nothing disables Activate that the screen does not show")
    }

    /// Q6's review, R1-2: Activate itself, or the list's read, heard the end, and a pull to
    /// refresh read the list again before the window ended. It showed "Permission not granted
    /// yet" with Request permission and an Activate that could only fail. It keeps the ended
    /// failure, Activate stays disabled, and Sign in is still offered.
    func testAPullToRefreshThatFindsNobodySignedInKeepsTheEndedFailure() async throws {
        for answer in readsWithNobodySignedIn {
            for heardBy in ["activate", "read"] {
                let state = readyForm()
                if heardBy == "activate" {
                    await state.activate(using: { _, _, _, _, _ in .failure(.signInDidNotFinish(.sessionEnded(.home))) })
                } else {
                    await state.load(standInReads(.failure(.sessionEnded(scopes: [PrivilegedAccessGraph.roleReadScope], heard: .home))),
                                     defaultJustification: "On-call work")
                    state.eligible = [role]
                    state.selected = role
                }
                XCTAssertTrue(state.offersSignInAfterEnd, "\(heardBy) heard the end")

                await state.load(standInReads(.failure(answer)), defaultJustification: "On-call work")

                let failure = try XCTUnwrap(state.failure)
                XCTAssertEqual(failure.title, "Microsoft ended your sign-in", "\(heardBy), then \(answer)")
                XCTAssertEqual(failure.explanation, SessionStanding.endedSentence)
                XCTAssertFalse(failure.isConsent, "no Request permission: \(heardBy), then \(answer)")
                XCTAssertTrue(state.offersSignInAfterEnd, "Sign in still offered: \(heardBy), then \(answer)")
                XCTAssertFalse(state.canActivate, "no enabled Activate: \(heardBy), then \(answer)")
            }
        }
    }

    /// A form that has not heard the end reads a refusal as before.
    func testAReloadThatHeardNoEndSaysWhatTheReadSays() async throws {
        let state = readyForm()
        await state.load(standInReads(.failure(.consentRequired)), defaultJustification: "On-call work")
        XCTAssertEqual(state.failure?.title, PrivilegedFailure(.consentRequired).title)
        XCTAssertEqual(state.failure?.isConsent, true)
        XCTAssertFalse(state.offersSignInAfterEnd)
    }

    /// Every Privileged Access line follows the rules for words.
    func testTheWordsFollowTheRules() {
        var errors: [PrivilegedAccessError] = [
            .sessionEnded(scopes: ["x"], heard: .home), .claimsChallenge(ClaimsChallenge(json: policyClaims)!),
            .claimsChallenge(ClaimsChallenge(json: revokedClaims)!),
        ]
        errors += [AuthError.userCancelled, .differentAccount, .tenantMismatch, .consentRequired, .interactionRequired,
                   .sessionEnded(.home), .noAccount, .underlying("x")].map { PrivilegedAccessError.signInDidNotFinish($0) }
        for error in errors {
            let failure = PrivilegedFailure(error)
            for line in [failure.title, failure.explanation] {
                XCTAssertFalse(line.isEmpty, "\(error)")
                XCTAssertFalse(line.contains("\u{2014}"), "no em dashes: " + line)
                XCTAssertFalse(line.contains("!"), "no exclamation marks: " + line)
                XCTAssertFalse(line.lowercased().contains("expired"), line)
            }
        }
    }
}

// MARK: - the search across organizations

/// A sign-in that refuses every token with one error.
private struct RefusingAuth: AuthManaging {
    let refusal: Error
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw refusal }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

@MainActor
final class CrossTenantSignInLineTests: XCTestCase {
    /// An organization's row said "Sign in needed" for every failure of its silent token, a
    /// lost connection included (R1-6). Only a failure that is the sign-in says so now.
    func testSignInNeededIsSaidOnlyWhereTheSignInSaidSo() async {
        let cases: [(Error, CrossTenantFailure)] = [
            (AuthError.sessionEnded(.home), .needsSignIn),
            (AuthError.interactionRequired, .needsSignIn),
            (AuthError.noAccount, .needsSignIn),
            (AuthError.consentRequired, .needsSignIn),
            (AuthError.underlying("MSAL error -50000"), .unavailable("Couldn't get a sign-in for this organization.")),
            (URLError(.notConnectedToInternet), .unavailable("Couldn't search this organization.")),
        ]
        for (refusal, expected) in cases {
            do {
                _ = try await CrossTenantSources.live(base: RefusingAuth(refusal: refusal), tenantId: "tenant-2", connection: SessionConnection(Graph.session()))
                XCTFail("expected \(refusal) to stop the search")
            } catch {
                XCTAssertEqual(error as? CrossTenantFailure, expected, "\(refusal)")
            }
        }
    }
}

// MARK: - Instant alerts' registration

@MainActor
final class RelayTokenProblemTests: XCTestCase {
    /// Registering this phone said "Try again, or sign in again" for every failure to get a
    /// token, a lost connection included. Sign in again is said only where Microsoft said a
    /// sign-in is needed.
    func testSignInAgainIsSaidOnlyWhereMicrosoftAskedForASignIn() {
        XCTAssertEqual(RelayCoordinator.tokenProblem(AuthError.sessionEnded(.home)), SessionStanding.endedSentence)
        // Heard in a customer: that customer's sentence (L5).
        XCTAssertEqual(RelayCoordinator.tokenProblem(AuthError.sessionEnded(.customer("contoso.com"))),
                       SessionStanding.endedSentence(heard: .customer("contoso.com")))
        XCTAssertTrue(RelayCoordinator.tokenProblem(AuthError.interactionRequired).contains("sign in again"))
        for error in [AuthError.underlying("MSAL error -50000"), AuthError.consentRequired, AuthError.tenantMismatch,
                      AuthError.userCancelled, URLError(.notConnectedToInternet)] as [Error] {
            let line = RelayCoordinator.tokenProblem(error)
            XCTAssertFalse(line.lowercased().contains("sign in again"), "\(error): " + line)
            XCTAssertFalse(line.lowercased().contains("expired"), "\(error): " + line)
        }
    }
}

/// The watch's activation answers a sign-in that did not finish with what happened, not
/// "Your policy may need a ticket number" (fix 6, from fix 3's last review, R2-3). Nothing
/// was sent then, and a ticket number would not help.
@MainActor
final class WatchActivationLineTests: XCTestCase {
    func testASignInThatDidNotFinishIsNotATicketNumber() {
        for why in [AuthError.userCancelled, .interactionRequired, .noAccount, .underlying("x")] {
            let reply = WatchHandlers.activationFailed(PrivilegedAccessError.signInDidNotFinish(why), name: "Reports Reader")
            XCTAssertEqual(reply.outcome, .failed)
            XCTAssertFalse(reply.message.contains("ticket number"), "\(why): " + reply.message)
            XCTAssertTrue(reply.message.contains("not activated"), "\(why): " + reply.message)
        }
    }

    func testAnEndedSessionSaysMicrosoftEndedIt() {
        for error in [PrivilegedAccessError.signInDidNotFinish(.sessionEnded(.home)), .sessionEnded(scopes: [], heard: .home)] {
            let reply = WatchHandlers.activationFailed(error, name: "Reports Reader")
            XCTAssertTrue(reply.message.hasPrefix("Microsoft ended your sign-in"), reply.message)
            XCTAssertEqual(reply.message, "Microsoft ended your sign-in, so nothing was activated. Open TenantKeep on your iPhone to sign in again.",
                           "heard at home: the words it always had")
        }
    }

    /// L5: heard in a customer, the wrist says so, by name when the phone has one.
    func testAnEndHeardInACustomerSaysSo() {
        for (heard, place) in [(SessionEndHeard.customer("contoso.com"), "contoso.com"), (.customer(nil), "a customer organization")] {
            for error in [PrivilegedAccessError.signInDidNotFinish(.sessionEnded(heard)), .sessionEnded(scopes: [], heard: heard)] {
                let reply = WatchHandlers.activationFailed(error, name: "Reports Reader")
                XCTAssertEqual(reply.outcome, .failed)
                XCTAssertEqual(reply.message, "Microsoft ended your sign-in while TenantKeep was working in " + place
                               + ", so nothing was activated. That organization's sign-in policy can do this. Open TenantKeep on your iPhone to sign in again.")
                XCTAssertFalse(reply.message.contains("\u{2014}"), reply.message)
            }
        }
    }

    func testARefusalStillMentionsTheTicketNumber() {
        let reply = WatchHandlers.activationFailed(PrivilegedAccessError.serviceError(status: 400, code: nil), name: "Reports Reader")
        XCTAssertTrue(reply.message.contains("ticket number"))
    }
}
