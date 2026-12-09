import XCTest
import AuthKit
import CredentialKit
import InventoryKit
import TenantPulseKit
import PrivilegedAccessKit
import SavedSearchKit
import DiagnosticsKit
import LicensingKit
import DeviceActionsKit
import ActionGateKit
import SecurityKit
import ConditionalAccessKit
import SignInTriageKit
import ApprovalsKit
import GroupWritesKit
import UserActionsKit
@testable import TenantKeepOnCall

// "Sign in again" signs in: fix 2 of the session-ended fixes (CAE-PLAN.md, section 6). After a
// revoke, Graph refused the device list with a claims challenge, the screen said the session
// had expired, and its Try again sent the refused token again. These run the screens' models,
// the device list from Graph's answer to the screen.

/// The sign-in a session's services are built on: silent requests answer, and a request
/// carrying claims is the interactive sign-in. Keeps every request.
private final class SessionAuth: AuthManaging, @unchecked Sendable {
    struct Ask: Equatable {
        let scopes: [String]
        let claims: String?
        let interactive: Bool
    }
    private let lock = NSLock()
    private var recorded: [Ask] = []
    var asks: [Ask] { lock.withLock { recorded } }
    var withClaims: [Ask] { asks.filter { $0.claims != nil } }
    /// How the interactive sign-in ends, when it does not finish.
    var signInRefusal: AuthError?

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(Ask(scopes: scopes, claims: claims, interactive: allowInteractive)) }
        if claims != nil, let signInRefusal { throw signInRefusal }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private let revokedClaims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#

/// Microsoft Graph, stood in for: each request gets the next answer.
private final class GraphStandIn: URLProtocol {
    enum Answer {
        case challenged
        case devices
        case noNetwork
    }
    nonisolated(unsafe) static var answers: [Answer] = []
    nonisolated(unsafe) static var sent = 0
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let answer: Answer = Self.lock.withLock {
            Self.sent += 1
            return Self.answers.isEmpty ? .devices : Self.answers.removeFirst()
        }
        switch answer {
        case .noNetwork:
            client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
            return
        case .challenged:
            let header = "Bearer realm=\"\", error=\"insufficient_claims\", claims=\"" + Data(revokedClaims.utf8).base64EncodedString() + "\""
            let response = HTTPURLResponse(url: request.url!, statusCode: 401, httpVersion: nil, headerFields: ["WWW-Authenticate": header])!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data("{}".utf8))
        case .devices:
            let body = #"{"value":[{"id":"m1","deviceName":"LT-FIELD-207","operatingSystem":"Windows","azureADDeviceId":"e1"}]}"#
            let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(body.utf8))
        }
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func reset(_ next: [Answer]) { lock.withLock { answers = next; sent = 0 } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [GraphStandIn.self]
        return URLSession(configuration: cfg)
    }
}

@MainActor
final class DeviceListSignInAgainTests: XCTestCase {

    private var auth: SessionAuth!
    private var model: DeviceListModel!

    override func setUp() {
        super.setUp()
        auth = SessionAuth()
        model = DeviceListModel(inventory: DeviceInventoryService(auth: auth, session: GraphStandIn.session()))
    }

    override func tearDown() {
        GraphStandIn.reset([])
        super.tearDown()
    }

    /// The finding, from Graph's 401 to the screen: the list says the sign-in needs renewing
    /// and offers Sign in again, not "your session expired" and Try again.
    func testAChallengedListSaysTheSignInNeedsRenewingAndOffersSignInAgain() async {
        GraphStandIn.reset([.challenged])
        await model.load()
        XCTAssertEqual(model.errorMessage, SignInRenewal.needsRenewingLine)
        XCTAssertFalse(model.errorMessage?.contains("expired") ?? true)
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        XCTAssertTrue(model.signInAgain.offer.metChallenge, "the screen shows Sign in again in place of Try again")
        XCTAssertTrue(auth.withClaims.isEmpty, "opening the list never shows a sign-in")
    }

    /// Sign in again: one interactive request with Graph's claims, for the list's scopes,
    /// through the auth the list read with. Then the list, once, and it loads.
    func testSignInAgainAsksInteractivelyWithTheClaimsThenReadsOnce() async {
        GraphStandIn.reset([.challenged, .devices])
        await model.load()
        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: DeviceInventoryService.requiredScopes, claims: revokedClaims, interactive: true)])
        XCTAssertEqual(GraphStandIn.sent, 2, "the list was read once more")
        XCTAssertEqual(auth.asks.last, .init(scopes: DeviceInventoryService.requiredScopes, claims: nil, interactive: false),
                       "the read after it is silent")
        XCTAssertEqual(model.devices.map(\.deviceName), ["LT-FIELD-207"])
        XCTAssertNil(model.errorMessage)
        XCTAssertFalse(model.signInAgain.offer.metChallenge)
    }

    /// It cannot loop: a second challenge after signing in is shown, and nothing more is
    /// asked of Microsoft, however often the button would be tapped.
    func testASecondChallengeIsShownAndNotAskedAgain() async {
        GraphStandIn.reset([.challenged, .challenged])
        await model.load()
        await model.signInAgain.signIn()
        XCTAssertEqual(model.errorMessage, SignInRenewal.stillRefusedLine)
        XCTAssertFalse(model.signInAgain.offer.isOffered, "Sign in again is not offered again")
        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertEqual(GraphStandIn.sent, 2)
    }

    /// A sign-in closed before it finished asked nothing with the claims, so it is offered
    /// again with the reason, and the list is not read.
    func testAClosedSignInIsOfferedAgainAndReadsNothing() async {
        GraphStandIn.reset([.challenged])
        auth.signInRefusal = .userCancelled
        await model.load()
        await model.signInAgain.signIn()
        XCTAssertEqual(model.signInAgain.note, SignInRenewal.describe(signInFailure: AuthError.userCancelled))
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        XCTAssertEqual(GraphStandIn.sent, 1)
    }

    /// Try again stays for real retries: no network is not a challenge, and Try again, the
    /// list's load, reads again.
    func testTryAgainStillRepeatsTheReadForANetworkFailure() async {
        GraphStandIn.reset([.noNetwork, .devices])
        await model.load()
        XCTAssertNotNil(model.errorMessage)
        XCTAssertNotEqual(model.errorMessage, SignInRenewal.needsRenewingLine)
        XCTAssertFalse(model.signInAgain.offer.metChallenge, "the screen shows Try again")
        await model.load()
        XCTAssertEqual(GraphStandIn.sent, 2)
        XCTAssertEqual(model.devices.count, 1)
        XCTAssertTrue(auth.withClaims.isEmpty)
    }
}

// MARK: - the device screen's BitLocker list

/// The BitLocker list, refused with a claims challenge until asked once with the claims.
private actor ChallengedKeys: BitLockerKeyProviding {
    let auth: SessionAuth
    private(set) var reads = 0
    init(auth: SessionAuth) { self.auth = auth }

    nonisolated var listScopes: [String] { [LapsCredentialScopes.bitLockerKeysBasic] }
    nonisolated var revealScopes: [String] { [LapsCredentialScopes.bitLockerKeys] }

    func keys(forEntraDeviceId entraDeviceId: String) async throws -> [BitLockerKeyInfo] {
        reads += 1
        guard auth.withClaims.isEmpty else {
            return [BitLockerKeyInfo(id: "key-1", volumeType: .operatingSystemVolume, createdDateTime: nil, deviceId: entraDeviceId)]
        }
        let challenge = ClaimsChallenge(json: revokedClaims)!
        throw CredentialError.signInRenewal(SignInRenewal(challenge: challenge, scopes: listScopes, auth: auth))
    }
    func requestListPermission() async throws {}
    func reveal(keyId: String, info: BitLockerKeyInfo) async throws -> RevealedRecoveryKey {
        throw CredentialError.notAuthorized
    }
}

@MainActor
final class DeviceScreenSignInAgainTests: XCTestCase {
    func testTheKeyListOffersSignInAgainAndLoadsAfterIt() async {
        let auth = SessionAuth()
        let keys = ChallengedKeys(auth: auth)
        let screen = DeviceDetailModel(device: DemoInventoryProvider.fleet[0],
                                       provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                       bitLocker: keys, isDemo: false)
        await screen.loadBitLockerKeys()
        XCTAssertEqual(screen.bitLockerListError, SignInRenewal.needsRenewingLine)
        XCTAssertFalse(screen.bitLockerListNeedsPermission, "not a missing permission")
        XCTAssertTrue(screen.keysSignIn.offer.isOffered)

        await screen.keysSignIn.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: [LapsCredentialScopes.bitLockerKeysBasic], claims: revokedClaims, interactive: true)])
        XCTAssertEqual(screen.bitLockerKeys.map(\.id), ["key-1"])
        XCTAssertNil(screen.bitLockerListError)
        let reads = await keys.reads
        XCTAssertEqual(reads, 2)
    }

    /// The reveal's words for a challenge are the sign-in's, never an expired session. The
    /// reveal itself is not run here: its Face ID gate cannot be passed in a test.
    func testARevealsChallengeSaysTheSignInNeedsRenewing() {
        let renewal = SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: [LapsCredentialScopes.reveal], auth: SessionAuth())
        XCTAssertEqual(DeviceDetailModel.describe(CredentialError.signInRenewal(renewal)), SignInRenewal.needsRenewingLine)
        XCTAssertEqual(DeviceDetailModel.describe(CredentialError.signInRenewal(renewal), platform: .macOS), SignInRenewal.needsRenewingLine)
        XCTAssertEqual(DeviceDetailModel.describeBitLockerReveal(CredentialError.signInRenewal(renewal)), SignInRenewal.needsRenewingLine)
        XCTAssertEqual(DeviceDetailModel.outcome(for: CredentialError.signInRenewal(renewal)), .claimsChallenge)
    }
}

/// The rotation details, refused with a claims challenge until a sign-in with the claims. The
/// reveal is never expected here: a test that reaches it has gone past the meter.
private final class ChallengedLaps: LocalAdminCredentialProviding, @unchecked Sendable {
    let auth: SessionAuth
    let platform: DevicePlatform = .windows
    let capabilities = CredentialCapabilities(supportsMetadata: true, supportsReveal: true, usesBetaAPI: false,
                                              offersPortalHandoff: false, unavailabilityReason: nil)
    let metadataScopes = [LapsCredentialScopes.metadataBasic]
    let revealScopes = [LapsCredentialScopes.reveal]
    private let lock = NSLock()
    private var counts = (metadata: 0, reveal: 0)
    var metadataReads: Int { lock.withLock { counts.metadata } }
    var reveals: Int { lock.withLock { counts.reveal } }

    init(auth: SessionAuth) { self.auth = auth }

    func metadata(for target: DeviceCredentialTarget) async throws -> CredentialMetadata {
        lock.withLock { counts.metadata += 1 }
        guard auth.withClaims.isEmpty else { return CredentialMetadata(lastBackupDateTime: Date(), lastRotationDateTime: Date()) }
        throw CredentialError.signInRenewal(SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: metadataScopes, auth: auth))
    }
    func reveal(for target: DeviceCredentialTarget) async throws -> RevealedCredential {
        lock.withLock { counts.reveal += 1 }
        throw CredentialError.notAuthorized
    }
    func portalURL(for target: DeviceCredentialTarget) -> URL? { nil }
}

@MainActor
final class DeviceScreenCredentialSignInTests: XCTestCase {
    private var auth: SessionAuth!
    private var laps: ChallengedLaps!

    override func setUp() {
        super.setUp()
        auth = SessionAuth()
        laps = ChallengedLaps(auth: auth)
    }

    private func screen(keys: any BitLockerKeyProviding = DemoBitLockerService(latency: .milliseconds(1)),
                        meter: RevealMeter? = nil) -> DeviceDetailModel {
        DeviceDetailModel(device: DemoInventoryProvider.fleet[0], provider: laps, bitLocker: keys,
                          isDemo: false, meter: meter)
    }

    /// Review R1-1: the rotation details' sign-in line goes once they are read after Sign in
    /// again. It was written into the section's error, which their answer never cleared.
    func testTheRotationDetailsSignInLineGoesWhenTheyAreRead() async {
        let screen = screen()
        await screen.loadMetadata()
        XCTAssertEqual(screen.credentialSignInLine, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(screen.credentialSignIn.offer.isOffered)
        XCTAssertNil(screen.errorMessage, "the section's own errors are not the sign-in line")
        XCTAssertNil(screen.statusNote)

        await screen.credentialSignIn.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: [LapsCredentialScopes.metadataBasic], claims: revokedClaims, interactive: true)])
        XCTAssertEqual(laps.metadataReads, 2)
        XCTAssertNotNil(screen.metadata)
        XCTAssertNil(screen.credentialSignInLine)
        XCTAssertNil(screen.errorMessage)
        XCTAssertFalse(screen.credentialSignIn.offer.metChallenge)
    }

    /// Review R1-1: a reveal the meter stops, while the rotation details' offer stands, says
    /// why in the section's error and leaves the sign-in line, which the button sits under,
    /// as it was. The meter is checked before anything else: no Graph call is made.
    func testAMeterRefusalWhileTheOfferStandsIsNotTheSignInLine() async {
        let empty = RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: 0), store: InMemoryRevealLedgerStore())
        let screen = screen(meter: empty)
        await screen.loadMetadata()
        await screen.reveal()
        XCTAssertNotNil(screen.errorMessage)
        XCTAssertNotEqual(screen.errorMessage, SignInRenewal.needsRenewingLine)
        XCTAssertEqual(screen.credentialSignInLine, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(screen.credentialSignIn.offer.isOffered)
        XCTAssertEqual(laps.reveals, 0)
        XCTAssertTrue(auth.withClaims.isEmpty)
    }

    /// Review R1-2, on this screen: after a revoke both the rotation details and the key list
    /// are refused. Sign in again in the password section is one sign-in, and the key list,
    /// waiting on one too, is read again with it rather than keeping a second button.
    func testASignInForTheRotationDetailsReadsTheWaitingKeyListToo() async {
        let keys = ChallengedKeys(auth: auth)
        let screen = screen(keys: keys)
        await screen.loadMetadata()
        await screen.loadBitLockerKeys()
        XCTAssertTrue(screen.keysSignIn.offer.isOffered)

        await screen.credentialSignIn.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertNotNil(screen.metadata)
        XCTAssertEqual(screen.bitLockerKeys.map(\.id), ["key-1"])
        XCTAssertNil(screen.bitLockerListError)
        XCTAssertFalse(screen.keysSignIn.offer.metChallenge)
    }

    /// And the other way: Sign in again on the key list reads the waiting rotation details too.
    func testASignInForTheKeyListReadsTheWaitingRotationDetailsToo() async {
        let keys = ChallengedKeys(auth: auth)
        let screen = screen(keys: keys)
        await screen.loadMetadata()
        await screen.loadBitLockerKeys()

        await screen.keysSignIn.signIn()
        XCTAssertEqual(auth.withClaims.count, 1)
        XCTAssertEqual(screen.bitLockerKeys.map(\.id), ["key-1"])
        XCTAssertNotNil(screen.metadata)
        XCTAssertNil(screen.credentialSignInLine)
        XCTAssertEqual(laps.metadataReads, 2)
    }
}

// MARK: - the device screen's Management section

/// The management record, refused with a claims challenge until a sign-in with the claims.
/// Counts every action sent: none is expected, because a sign-in never sends one.
private actor ChallengedRecord: DeviceActionsProviding {
    let auth: SessionAuth
    private(set) var reads = 0
    private(set) var actionsSent = 0
    init(auth: SessionAuth) { self.auth = auth }

    func record(managedDeviceId: String) async throws -> DeviceRecord {
        reads += 1
        guard auth.withClaims.isEmpty else {
            return DeviceRecord(id: managedDeviceId, managedDeviceOwnerType: "company", deviceEnrollmentType: nil,
                                managementAgent: "mdm", enrollmentProfileName: nil, complianceState: "compliant",
                                lastSyncDateTime: nil, deviceActionResults: [])
        }
        throw DeviceActionsError.signInRenewal(SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: [DeviceActionScopes.read], auth: auth))
    }
    func run(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome {
        actionsSent += 1
        return .failed(.consentRequired)
    }
    func resume(_ kind: DeviceActionKind, on target: DeviceActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        actionsSent += 1
        return .failed(.consentRequired)
    }
    func lastLogEntry(managedDeviceId: String) async -> ShiftLogEntry? { nil }
}

/// Review R2-1: with device actions on, the device screen has three reads that offer Sign in
/// again, the rotation details, the key list and the management record. After a revoke all
/// three are refused; one sign-in from any of them reads the other two again, so no section
/// keeps a button that would only open Microsoft's sign-in a second time.
@MainActor
final class DeviceScreenThreeSectionsSignInTests: XCTestCase {
    private var auth: SessionAuth!
    private var laps: ChallengedLaps!
    private var keys: ChallengedKeys!
    private var record: ChallengedRecord!
    private var screen: DeviceDetailModel!
    private var actions: DeviceActionsModel!

    /// The screen as it opens after a revoke, the actions built through the screen as the
    /// view builds them: every section offers Sign in again, and nothing has asked Microsoft.
    private func openAfterARevoke() async {
        auth = SessionAuth()
        laps = ChallengedLaps(auth: auth)
        keys = ChallengedKeys(auth: auth)
        record = ChallengedRecord(auth: auth)
        let device = DemoInventoryProvider.fleet[0]
        screen = DeviceDetailModel(device: device, provider: laps, bitLocker: keys, isDemo: false)
        actions = screen.linked(DeviceActionsModel(target: DeviceActionTarget(summary: device), provider: record))
        await screen.loadMetadata()
        await screen.loadBitLockerKeys()
        await actions.load()
        XCTAssertTrue(screen.credentialSignIn.offer.isOffered)
        XCTAssertTrue(screen.keysSignIn.offer.isOffered)
        XCTAssertTrue(actions.signInAgain.offer.isOffered)
        XCTAssertEqual(actions.recordError, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(auth.withClaims.isEmpty)
    }

    /// Every section loaded, none offering Sign in again, the record read twice, and no
    /// reveal or action made.
    private func assertEverySectionLoaded(file: StaticString = #filePath, line: UInt = #line) async {
        XCTAssertNotNil(screen.metadata, file: file, line: line)
        XCTAssertNil(screen.credentialSignInLine, file: file, line: line)
        XCTAssertEqual(screen.bitLockerKeys.map(\.id), ["key-1"], file: file, line: line)
        XCTAssertNil(screen.bitLockerListError, file: file, line: line)
        XCTAssertNotNil(actions.record, file: file, line: line)
        XCTAssertNil(actions.recordError, file: file, line: line)
        XCTAssertFalse(screen.credentialSignIn.offer.metChallenge, file: file, line: line)
        XCTAssertFalse(screen.keysSignIn.offer.metChallenge, file: file, line: line)
        XCTAssertFalse(actions.signInAgain.offer.metChallenge, "Management no longer offers Sign in again", file: file, line: line)
        XCTAssertEqual(laps.metadataReads, 2, file: file, line: line)
        XCTAssertEqual(laps.reveals, 0, "a reveal is never made without its own tap", file: file, line: line)
        let keyReads = await keys.reads
        XCTAssertEqual(keyReads, 2, file: file, line: line)
        let recordReads = await record.reads
        XCTAssertEqual(recordReads, 2, file: file, line: line)
        let sent = await record.actionsSent
        XCTAssertEqual(sent, 0, "a sign-in sends no action", file: file, line: line)
    }

    func testASignInFromThePasswordSectionReadsTheKeyListAndTheRecordToo() async {
        await openAfterARevoke()
        await screen.credentialSignIn.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: [LapsCredentialScopes.metadataBasic], claims: revokedClaims, interactive: true)])
        await assertEverySectionLoaded()
    }

    func testASignInFromTheKeyListReadsTheRotationDetailsAndTheRecordToo() async {
        await openAfterARevoke()
        await screen.keysSignIn.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: [LapsCredentialScopes.bitLockerKeysBasic], claims: revokedClaims, interactive: true)])
        await assertEverySectionLoaded()
    }

    func testASignInFromManagementReadsTheRotationDetailsAndTheKeyListToo() async {
        await openAfterARevoke()
        await actions.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: [DeviceActionScopes.read], claims: revokedClaims, interactive: true)])
        await assertEverySectionLoaded()
    }
}

// MARK: - Tenant Pulse, four reads at once

private let healthScope = "ServiceHealth.Read.All"
private let messagesScope = "ServiceMessage.Read.All"
private let expiringScope = "Application.Read.All"

/// The demo's cards after a revoke: health and messages are refused with a claims challenge
/// until a sign-in with the claims after the revoke. One sign-in renews every card on the one
/// registration, as MSAL's cache does; a card in `ownRegistration` is renewed only by a
/// sign-in for its own scope. Secure Score can be refused every time for a reason of its own.
private final class PulseStandIn: TenantPulseProviding, @unchecked Sendable {
    let auth: SessionAuth
    let demo = DemoTenantPulseProvider(latency: .milliseconds(1))
    let ownRegistration: Set<String>
    let scoreNotAuthorized: Bool
    /// The cards' scopes the revoke refuses.
    let refuses: Set<String>
    private let lock = NSLock()
    private var asksAtRevoke = 0
    /// Run as the health card is read, to see the screen while a load is under way.
    var duringHealth: (@MainActor () -> Void)?

    init(auth: SessionAuth, ownRegistration: Set<String> = [], scoreNotAuthorized: Bool = false,
         refuses: Set<String> = [healthScope, messagesScope]) {
        self.auth = auth
        self.ownRegistration = ownRegistration
        self.scoreNotAuthorized = scoreNotAuthorized
        self.refuses = refuses
    }

    /// The sessions are revoked again: every card is refused until a sign-in after now.
    func revoke() {
        let asks = auth.withClaims.count
        lock.withLock { asksAtRevoke = asks }
    }

    private func refuse(_ scope: String) throws {
        guard refuses.contains(scope) else { return }
        let since = auth.withClaims.dropFirst(lock.withLock { asksAtRevoke })
        let renewed = ownRegistration.contains(scope)
            ? since.contains { $0.scopes == [scope] }
            : since.contains { !ownRegistration.contains($0.scopes.first ?? "") }
        guard !renewed else { return }
        throw TenantPulseError.signInRenewal(SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: [scope], auth: auth))
    }
    func health() async throws -> ServiceHealthReport {
        if let duringHealth { await duringHealth() }
        try refuse(healthScope)
        return try await demo.health()
    }
    func messages() async throws -> [ServiceMessage] {
        try refuse(messagesScope)
        return try await demo.messages()
    }
    func expiringItems() async throws -> [ExpiringItem] {
        try refuse(expiringScope)
        return try await demo.expiringItems()
    }
    func secureScore() async throws -> SecureScoreSummary? {
        if scoreNotAuthorized { throw TenantPulseError.notAuthorized }
        return try await demo.secureScore()
    }
}

/// What the screen showed while a read was under way.
@MainActor
private final class LineProbe {
    var seen: [String?] = []
    var buttons: [Bool] = []
}

@MainActor
final class TenantPulseSignInAgainTests: XCTestCase {
    /// One tap is one sign-in, for the first card refused, and then every card is read again
    /// and loads: one sign-in renewed them all. Not one Microsoft prompt for each card.
    func testOneTapIsOneSignInAndEveryCardLoadsAfterIt() async {
        let auth = SessionAuth()
        let model = TenantPulseModel(provider: PulseStandIn(auth: auth))
        await model.load()
        XCTAssertEqual(model.signInLine, SignInRenewal.needsRenewingLine)
        XCTAssertFalse(model.health.isLoaded)
        XCTAssertFalse(model.messages.isLoaded)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims, [.init(scopes: [healthScope], claims: revokedClaims, interactive: true)])
        XCTAssertNil(model.signInLine)
        XCTAssertTrue(model.health.isLoaded)
        XCTAssertTrue(model.messages.isLoaded)
    }

    /// Review R2's note: while the cards are read again after Sign in again, the line goes
    /// with its button. It stayed up alone, saying the sign-in needed renewing, until the
    /// load ended.
    func testTheLineGoesWithTheButtonWhileTheCardsAreReadAgain() async {
        let auth = SessionAuth()
        let pulse = PulseStandIn(auth: auth)
        let model = TenantPulseModel(provider: pulse)
        await model.load()
        XCTAssertEqual(model.signInLine, SignInRenewal.needsRenewingLine)

        let probe = LineProbe()
        pulse.duringHealth = { [weak model] in
            probe.seen.append(model?.signInLine)
            probe.buttons.append(model?.signInAgain.offer.isOffered ?? false)
        }
        await model.signInAgain.signIn()
        XCTAssertEqual(probe.seen, [nil], "no line while the cards are read again")
        XCTAssertEqual(probe.buttons, [false])
        XCTAssertNil(model.signInLine)
    }

    /// A card the first sign-in did not renew is still refused, has not had its own sign-in,
    /// and is offered on the next tap, once. Two taps, two prompts, never more.
    func testACardStillRefusedAfterTheFirstSignInIsOfferedOnTheNextTap() async {
        let auth = SessionAuth()
        let model = TenantPulseModel(provider: PulseStandIn(auth: auth, ownRegistration: [messagesScope]))
        await model.load()
        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.map(\.scopes), [[healthScope]])
        XCTAssertTrue(model.health.isLoaded)
        XCTAssertFalse(model.messages.isLoaded)
        XCTAssertEqual(model.signInLine, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.map(\.scopes), [[healthScope], [messagesScope]])
        XCTAssertTrue(model.messages.isLoaded)
        XCTAssertNil(model.signInLine)
    }

    /// The cards are offered in the order the screen shows them: Expiring above Message Center
    /// (Connor's iPhone, 2026-12-01). With both refused, each on its own registration, the first
    /// tap signs in for Expiring and the second for Message Center.
    func testExpiringIsOfferedBeforeMessageCenter() async {
        let auth = SessionAuth()
        let model = TenantPulseModel(provider: PulseStandIn(auth: auth, ownRegistration: [messagesScope, expiringScope],
                                                            refuses: [messagesScope, expiringScope]))
        await model.load()
        XCTAssertEqual(model.signInLine, SignInRenewal.needsRenewingLine)
        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.map(\.scopes), [[expiringScope]])
        XCTAssertTrue(model.expiring.isLoaded)
        XCTAssertFalse(model.messages.isLoaded)

        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.map(\.scopes), [[expiringScope], [messagesScope]])
        XCTAssertTrue(model.messages.isLoaded)
        XCTAssertNil(model.signInLine)
    }

    /// Review R1-3, at the screen, in its sequence: only health is refused, and Secure Score
    /// fails every load for its own reason. Health is answered after its sign-in, so a later
    /// revoke's challenge on it is a new one, offered, and not called a sign-in that failed.
    func testAnAnsweredCardsNextChallengeIsOfferedWhileAnotherCardKeepsFailing() async {
        let auth = SessionAuth()
        let pulse = PulseStandIn(auth: auth, scoreNotAuthorized: true, refuses: [healthScope])
        let model = TenantPulseModel(provider: pulse)
        await model.load()
        XCTAssertEqual(model.signInLine, SignInRenewal.needsRenewingLine)
        await model.signInAgain.signIn()
        XCTAssertTrue(model.health.isLoaded)
        XCTAssertNil(model.signInLine)

        pulse.revoke()
        await model.load()
        XCTAssertEqual(model.signInLine, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(model.signInAgain.offer.isOffered)
        await model.signInAgain.signIn()
        XCTAssertEqual(auth.withClaims.count, 2, "the new challenge had its own sign-in")
    }
}

// MARK: - the other ways in

@MainActor
final class SignInAgainElsewhereTests: XCTestCase {
    private var renewal: SignInRenewal {
        SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: ["RoleEligibilitySchedule.Read.Directory"], auth: SessionAuth())
    }

    /// Privileged Access: reading what can be activated, refused with a challenge, says the
    /// sign-in needs renewing and offers it, not "Identity verification didn't satisfy your
    /// organization", which is the activation's own words.
    func testPrivilegedAccessSaysTheSignInNeedsRenewingForAReadsChallenge() {
        let failure = PrivilegedFailure(.signInRenewal(renewal))
        XCTAssertTrue(failure.isSignInRenewal)
        XCTAssertFalse(failure.isConsent)
        XCTAssertEqual(failure.explanation, SignInRenewal.needsRenewingLine)
        XCTAssertNotEqual(failure.title, PrivilegedFailure(.claimsChallenge(ClaimsChallenge(json: revokedClaims)!)).title)
        XCTAssertFalse(PrivilegedFailure(.claimsChallenge(ClaimsChallenge(json: revokedClaims)!)).isSignInRenewal)
    }

    /// A search across organizations cannot show a sign-in: a challenge marks the
    /// organization as needing one, and the run goes on.
    func testASearchAcrossOrganizationsMarksAChallengeAsNeedingASignIn() {
        let failure = CrossTenantSources.classify(InventoryError.signInRenewal(renewal)) as? CrossTenantFailure
        XCTAssertEqual(failure, .needsSignIn)
    }
}

// MARK: - every other screen that reads (review R3-1)

/// A revoke, stood in for, for the screens below. Each read is refused with a claims challenge
/// for the scopes it names, in its module's own error, until an interactive request carrying
/// the claims has been made since the revoke. Counts every read, and every change sent: none
/// is expected, because a sign-in never sends one.
private final class Revoke: @unchecked Sendable {
    let auth: SessionAuth
    private let lock = NSLock()
    private var asksAtRevoke = 0
    private var readCount = 0
    private var writeCount = 0

    init(auth: SessionAuth) { self.auth = auth }

    var reads: Int { lock.withLock { readCount } }
    var writes: Int { lock.withLock { writeCount } }

    /// The sessions are revoked again: every read is refused until a sign-in after now.
    func again() {
        let asks = auth.withClaims.count
        lock.withLock { asksAtRevoke = asks }
    }

    /// One read through these scopes: the renewal Microsoft refuses it with, or nil when it
    /// is answered.
    func read(_ scopes: [String]) -> SignInRenewal? {
        let asks = auth.withClaims.count
        let refused = lock.withLock { () -> Bool in
            readCount += 1
            return asks <= asksAtRevoke
        }
        guard refused else { return nil }
        return SignInRenewal(challenge: ClaimsChallenge(json: revokedClaims)!, scopes: scopes, auth: auth)
    }

    /// A change was sent.
    func wrote() { lock.withLock { writeCount += 1 } }
}

private final class RevokedSecurity: SecurityProviding {
    let revoke: Revoke
    let demo = DemoSecurityProvider(latency: .milliseconds(1))
    init(_ revoke: Revoke) { self.revoke = revoke }

    func incidents() async throws -> [SecurityIncident] {
        if let renewal = revoke.read(SecurityScopes.module) { throw SecurityError.signInRenewal(renewal) }
        return try await demo.incidents()
    }
    func incident(id: String) async throws -> SecurityIncident { try await demo.incident(id: id) }
    func reset() async {}
}

/// The policy list and a policy's audit log. A test reads one of them, never both.
private final class RevokedConditionalAccess: ConditionalAccessProviding {
    let revoke: Revoke
    let demo = DemoConditionalAccessProvider(latency: .milliseconds(1))
    init(_ revoke: Revoke) { self.revoke = revoke }

    func policies() async throws -> [ConditionalAccessPolicy] {
        if let renewal = revoke.read(ConditionalAccessScopes.module) { throw ConditionalAccessError.signInRenewal(renewal) }
        return try await demo.policies()
    }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] {
        try await demo.names(for: references)
    }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] {
        if let renewal = revoke.read(ConditionalAccessScopes.changes) { throw ConditionalAccessError.signInRenewal(renewal) }
        return try await demo.changes(forPolicyId: policyId)
    }
    func reset() async {}
}

/// The directory, one page of one person, and a person's sign-ins. A test reads one of them.
private final class RevokedPeople: SignInTriageProviding {
    let revoke: Revoke
    let demo = DemoSignInTriageProvider(latency: .milliseconds(1))
    init(_ revoke: Revoke) { self.revoke = revoke }

    func searchUsers(prefix: String) async throws -> [DirectoryUser] { try await demo.searchUsers(prefix: prefix) }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] {
        if let renewal = revoke.read([SignInTriageScopes.signIns, SignInTriageScopes.policies]) {
            throw SignInTriageError.signInRenewal(renewal)
        }
        return try await demo.signIns(query)
    }
    func directoryPage(after next: URL?) async throws -> DirectoryPage {
        if let renewal = revoke.read([SignInTriageScopes.users]) { throw SignInTriageError.signInRenewal(renewal) }
        return DirectoryPage(users: [DemoSignInTriageProvider.users[0]], next: nil)
    }
}

private final class RevokedApprovals: ApprovalsProviding {
    let revoke: Revoke
    init(_ revoke: Revoke) { self.revoke = revoke }

    func pending() async throws -> [PendingApproval] {
        if let renewal = revoke.read([ApprovalScopes.roles]) { throw ApprovalsError.signInRenewal(renewal) }
        return DemoApprovalsProvider.samples()
    }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        revoke.wrote()
        return .failed(.consentRequired)
    }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

private final class RevokedHunting: EmailHuntingProviding {
    let revoke: Revoke
    let demo = DemoEmailHuntingProvider(latency: .milliseconds(1))
    init(_ revoke: Revoke) { self.revoke = revoke }

    func run(_ hunt: EmailHunt, value: String?, window: HuntWindow, allowInteractive: Bool) async throws -> HuntResult {
        if let renewal = revoke.read([HuntingScopes.hunting]) { throw HuntError.signInRenewal(renewal) }
        return try await demo.run(hunt, value: value, window: window, allowInteractive: allowInteractive)
    }
}

/// A person's groups. The service hands Graph's own error on, so this does too.
private final class RevokedGroups: GroupWritesProviding {
    let revoke: Revoke
    let demo = DemoGroupWritesProvider(latency: .milliseconds(1))
    init(_ revoke: Revoke) { self.revoke = revoke }

    func groups(of member: GroupMember) async throws -> [DirectoryGroup] {
        if let renewal = revoke.read(GroupWriteScopes.reads) { throw GraphError.signInRenewal(renewal) }
        return try await demo.groups(of: member)
    }
    func search(_ text: String) async throws -> [DirectoryGroup] { try await demo.search(text) }
    func context(administrativeUnit: String) async -> GroupWriteContext { await demo.context(administrativeUnit: administrativeUnit) }
    func facts(for group: DirectoryGroup, in context: GroupWriteContext) async -> GroupFacts { await demo.facts(for: group, in: context) }
    func run(_ action: WriteAction) async -> ActionOutcome {
        revoke.wrote()
        return .failed(.consentRequired)
    }
    func resume(_ action: WriteAction, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        revoke.wrote()
        return .failed(.consentRequired)
    }
    func lastLogEntry(userId: String) async -> ShiftLogEntry? { nil }
}

/// The scope `UserActionsService.devices(of:)` reads a person's devices with.
private let personsDevicesScope = "DeviceManagementManagedDevices.Read.All"

/// A person's devices. The service hands Graph's own error on, so this does too.
private final class RevokedUserActions: UserActionsProviding {
    let revoke: Revoke
    let demo = DemoUserActionsProvider(latency: .milliseconds(1))
    init(_ revoke: Revoke) { self.revoke = revoke }

    func devices(of target: UserActionTarget) async throws -> [UserDevice] {
        if let renewal = revoke.read([personsDevicesScope]) { throw GraphError.signInRenewal(renewal) }
        return [UserDevice(id: "md-1", deviceName: "LT-FIELD-207", operatingSystem: "Windows",
                           managedDeviceOwnerType: "company", azureADDeviceId: "e1")]
    }
    func run(_ kind: UserActionKind, on target: UserActionTarget) async -> ActionOutcome {
        revoke.wrote()
        return .failed(.consentRequired)
    }
    func resume(_ kind: UserActionKind, on target: UserActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        revoke.wrote()
        return .failed(.consentRequired)
    }
    func authenticationWipe(_ target: UserActionTarget, satisfying challenge: ClaimsChallenge?, confirmedAt: Date) async -> AuthenticationWipeResult {
        revoke.wrote()
        return await demo.authenticationWipe(target, satisfying: challenge, confirmedAt: confirmedAt)
    }
    func methods(of target: UserActionTarget) async throws -> [AuthenticationMethodRef] { try await demo.methods(of: target) }
    func checkRoles(_ kind: UserActionKind, on target: UserActionTarget) async -> ActionOutcome? { nil }
    func logOffGate(_ kind: UserActionKind, on target: UserActionTarget, outcome: ActionOutcome) async {}
    func lastLogEntry(userId: String) async -> ShiftLogEntry? { nil }
    func snapshot(of target: UserActionTarget) async -> PersonSnapshot { await demo.snapshot(of: target) }
}

/// The Temporary Access Pass, counted as a change sent.
private struct CountingPassIssuer: TemporaryAccessPassIssuing {
    let revoke: Revoke
    func issue(userId: String, lifetimeMinutes: Int) async throws -> IssuedTemporaryAccessPass {
        revoke.wrote()
        throw CredentialError.notAuthorized
    }
}

/// Review R3-1: every other screen whose read hands its failure to Sign in again, run from its
/// model. The wiring is written by hand in each model, so each has its own test. Each one:
/// - after a revoke, the screen shows the sign-in line and offers Sign in again, not Try again
/// - Sign in again makes one interactive request, with the claims, for that read's scopes
/// - then the read once more, answered, with no error, nothing offered and no change sent
/// - where the screen can read again, a later revoke's challenge is offered afresh, not called
///   a sign-in that failed: the answer was handed on
@MainActor
final class SignInAgainOnEveryScreenTests: XCTestCase {
    private var auth: SessionAuth!
    private var revoke: Revoke!

    override func setUp() {
        super.setUp()
        auth = SessionAuth()
        revoke = Revoke(auth: auth)
    }

    /// The read was refused: the screen shows the sign-in line, offers Sign in again, and has
    /// asked Microsoft for nothing.
    private func assertOffered(_ shown: String?, _ signIn: SignInAgain,
                               file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(shown, SignInRenewal.needsRenewingLine, file: file, line: line)
        XCTAssertTrue(signIn.offer.isOffered, "the screen offers Sign in again, not Try again", file: file, line: line)
        XCTAssertTrue(auth.withClaims.isEmpty, "opening the screen never shows a sign-in", file: file, line: line)
        XCTAssertEqual(revoke.reads, 1, file: file, line: line)
    }

    /// After Sign in again: one interactive request with the claims for the read's scopes,
    /// then the read once more and answered.
    private func assertSignedInOnceAndReadAgain(_ shown: String?, _ signIn: SignInAgain, scopes: [String],
                                                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(auth.withClaims, [.init(scopes: scopes, claims: revokedClaims, interactive: true)], file: file, line: line)
        XCTAssertEqual(revoke.reads, 2, "the read was made once more", file: file, line: line)
        XCTAssertNil(shown, file: file, line: line)
        XCTAssertFalse(signIn.offer.metChallenge, file: file, line: line)
        XCTAssertNil(signIn.note, file: file, line: line)
        XCTAssertEqual(revoke.writes, 0, "a sign-in sends no change", file: file, line: line)
    }

    /// Revoked again after the read was answered, and read again by the screen: the new
    /// challenge is offered, not shown as still refused, and nothing more is asked.
    private func assertOfferedAfresh(_ signIn: SignInAgain, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(revoke.reads, 3, file: file, line: line)
        XCTAssertTrue(signIn.offer.isOffered, "a new challenge, after an answer, is offered afresh", file: file, line: line)
        XCTAssertEqual(auth.withClaims.count, 1, file: file, line: line)
    }

    /// For a screen whose read runs in a task of its own: waits until `done`, or three seconds.
    private func settle(until done: () -> Bool) async {
        let deadline = ContinuousClock.now + .seconds(3)
        while !done(), ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }
    }

    func testSecurityIncidentsOfferSignInAgainAndLoadAfterIt() async {
        let model = SecurityListModel(provider: RevokedSecurity(revoke))
        await model.load()
        assertOffered(model.errorMessage, model.signInAgain)
        XCTAssertFalse(model.lastFailureWasConsent, "a challenge is not a missing permission")

        await model.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(model.errorMessage, model.signInAgain, scopes: SecurityScopes.module)
        XCTAssertTrue(model.hasLoaded)

        revoke.again()
        await model.load()
        assertOfferedAfresh(model.signInAgain)
    }

    func testConditionalAccessPoliciesOfferSignInAgainAndLoadAfterIt() async {
        let model = ConditionalAccessListModel(provider: RevokedConditionalAccess(revoke))
        await model.load()
        assertOffered(model.errorMessage, model.signInAgain)
        XCTAssertFalse(model.lastFailureWasConsent, "a challenge is not a missing permission")

        await model.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(model.errorMessage, model.signInAgain, scopes: ConditionalAccessScopes.module)
        XCTAssertFalse(model.policies.isEmpty)

        revoke.again()
        await model.load()
        assertOfferedAfresh(model.signInAgain)
    }

    func testAPolicysAuditLogOffersSignInAgainAndLoadsAfterIt() async throws {
        let policy = try await DemoConditionalAccessProvider(latency: .milliseconds(1)).policies()[0]
        let model = ConditionalAccessDetailModel(policy: policy, provider: RevokedConditionalAccess(revoke))
        await model.loadChanges()
        assertOffered(model.changesError, model.signInAgain)
        XCTAssertFalse(model.changesNeedConsent, "a challenge is not a missing permission")

        await model.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(model.changesError, model.signInAgain, scopes: ConditionalAccessScopes.changes)
        XCTAssertNotNil(model.changes)

        revoke.again()
        await model.loadChanges()
        assertOfferedAfresh(model.signInAgain)
    }

    /// The directory's read runs in a task of its own, and its read again starts one. A
    /// directory already on screen keeps it and says nothing on a later failure, so there is
    /// no later revoke here.
    func testThePeopleDirectoryOffersSignInAgainAndLoadsAfterIt() async {
        let model = PeopleDirectoryModel(provider: RevokedPeople(revoke))
        model.loadIfNeeded()
        await settle { model.errorMessage != nil }
        assertOffered(model.errorMessage, model.signInAgain)
        XCTAssertFalse(model.lastFailureWasConsent, "a challenge is not a missing permission")

        await model.signInAgain.signIn()
        await settle { model.fill == .complete }
        assertSignedInOnceAndReadAgain(model.errorMessage, model.signInAgain, scopes: [SignInTriageScopes.users])
        XCTAssertEqual(model.entries.map(\.id), [DemoSignInTriageProvider.users[0].id])
    }

    /// A person's sign-ins run in a task of their own, and the read again starts one.
    func testAPersonsSignInsOfferSignInAgainAndLoadAfterIt() async {
        let model = SignInTriageModel(provider: RevokedPeople(revoke))
        model.select(DemoSignInTriageProvider.users[0])
        await settle { model.signInsError != nil }
        assertOffered(model.signInsError, model.signInAgain)
        XCTAssertFalse(model.lastFailureWasConsent, "a challenge is not a missing permission")

        await model.signInAgain.signIn()
        await settle { revoke.reads == 2 && !model.isLoadingSignIns }
        assertSignedInOnceAndReadAgain(model.signInsError, model.signInAgain,
                                       scopes: [SignInTriageScopes.signIns, SignInTriageScopes.policies])
        XCTAssertFalse(model.signIns.isEmpty)

        revoke.again()
        await model.refreshSignIns()
        assertOfferedAfresh(model.signInAgain)
    }

    func testApprovalsOfferSignInAgainAndLoadAfterIt() async {
        let model = ApprovalsModel(provider: RevokedApprovals(revoke))
        await model.load()
        assertOffered(model.errorMessage, model.signInAgain)

        await model.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(model.errorMessage, model.signInAgain, scopes: [ApprovalScopes.roles])
        XCTAssertEqual(model.pending.count, DemoApprovalsProvider.samples().count)

        revoke.again()
        await model.load()
        assertOfferedAfresh(model.signInAgain)
    }

    func testAnEmailQueryOffersSignInAgainAndRunsOnceAfterIt() async {
        let model = EmailHuntModel(hunt: .deliveredThreats, provider: RevokedHunting(revoke), requestConsent: { nil })
        await model.run()
        assertOffered(model.errorMessage, model.signInAgain)
        XCTAssertFalse(model.needsConsent, "a challenge does not offer the permission prompt")

        await model.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(model.errorMessage, model.signInAgain, scopes: [HuntingScopes.hunting])
        XCTAssertNotNil(model.result)

        revoke.again()
        await model.run()
        assertOfferedAfresh(model.signInAgain)
    }

    func testAPersonsGroupsOfferSignInAgainAndLoadAfterIt() async {
        let model = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                      provider: RevokedGroups(revoke), policy: GroupWritePolicy(mode: .tagged))
        await model.load()
        assertOffered(model.loadError, model.signInAgain)

        await model.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(model.loadError, model.signInAgain, scopes: GroupWriteScopes.reads)
        XCTAssertFalse(model.groups.isEmpty)

        revoke.again()
        await model.load()
        assertOfferedAfresh(model.signInAgain)
    }

    /// Privileged Access, what can be activated: its read and its hand-off to Sign in again
    /// lived in the view, where no test reached them (fix 2's last review, R4-1). They are
    /// the form's now, run here as the view runs them.
    func testPrivilegedAccessEligibilityOffersSignInAgainAndLoadsAfterIt() async {
        let state = ActivateFormState()
        let reads = privilegedReads()
        await state.load(reads, defaultJustification: "On-call work")
        assertOffered(state.failure?.explanation, state.signInAgain)
        XCTAssertTrue(state.failure?.isSignInRenewal ?? false)
        XCTAssertFalse(state.failure?.isConsent ?? true, "a challenge is not a missing permission")

        await state.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(state.failure?.explanation, state.signInAgain, scopes: [PrivilegedAccessGraph.roleReadScope])
        XCTAssertEqual(state.eligible.map(\.id), [privilegedRole.id])

        revoke.again()
        await state.load(reads, defaultJustification: "On-call work")
        assertOfferedAfresh(state.signInAgain)
    }

    /// Privileged Access, Check again: the request's status read, likewise (R4-2). The outcome
    /// already known stays while the read is refused.
    func testPrivilegedAccessCheckAgainOffersSignInAgainAndChecksAfterIt() async {
        let state = ActivateFormState()
        state.selected = privilegedRole
        state.outcome = .pendingApproval(requestId: "r1")
        let reads = privilegedReads()
        await state.recheck("r1", for: privilegedRole, reads)
        assertOffered(state.recheckSignInLine, state.recheckSignIn)
        XCTAssertTrue(state.lastCheckFailed)
        XCTAssertEqual(state.outcome, .pendingApproval(requestId: "r1"))

        await state.recheckSignIn.signIn()
        assertSignedInOnceAndReadAgain(state.recheckSignInLine, state.recheckSignIn, scopes: [privilegedRole.activateScope])
        XCTAssertEqual(state.outcome, .activated(until: nil))
        XCTAssertFalse(state.lastCheckFailed)

        revoke.again()
        await state.recheck("r1", for: privilegedRole, reads)
        assertOfferedAfresh(state.recheckSignIn)
    }

    private let privilegedRole = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    /// What the view hands the form, refused after a revoke for the read's own scopes.
    private func privilegedReads() -> ActivateFormReads {
        let revoke = revoke!
        let role = privilegedRole
        return ActivateFormReads(
            eligible: {
                if let renewal = revoke.read([PrivilegedAccessGraph.roleReadScope]) { return .failure(.signInRenewal(renewal)) }
                return .success([role])
            },
            policy: { _ in .unknown },
            recheck: { _, access in
                if let renewal = revoke.read([access.activateScope]) { return .failure(.signInRenewal(renewal)) }
                return .success(.activated(until: nil))
            })
    }

    /// The device list is read once for the sheet. Its read again works only because it
    /// clears that first. There is no later revoke: the sheet does not read it again.
    func testAPersonsDevicesOfferSignInAgainAndLoadAfterIt() async {
        let model = UserActionsModel(target: UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example"),
                                     provider: RevokedUserActions(revoke), tapIssuer: CountingPassIssuer(revoke: revoke))
        await model.loadDevices()
        assertOffered(model.devicesError, model.signInAgain)
        XCTAssertTrue(model.devicesLoaded)

        await model.signInAgain.signIn()
        assertSignedInOnceAndReadAgain(model.devicesError, model.signInAgain, scopes: [personsDevicesScope])
        XCTAssertEqual(model.devices.map(\.id), ["md-1"])
    }
}

// Loop task L13 (L9b's review, R1-2): a silent request after Microsoft's end of the session
// heard elsewhere can be refused as needing a prompt (`interactionRequired`). Every screen's
// `SignInAgain` now reads that as following the end, as it reads nobody signed in and
// consent required: the ended sentence with Sign in when the window heard an end, and what
// it always said when it heard none.

@MainActor
final class InteractionRequiredAfterEndTests: XCTestCase {

    /// The shared model every screen reads its line from (`endedLine`) and its Sign in from
    /// (`endHeard`), by value: the end the window heard, for each place it can be heard.
    func testAPromptNeededAfterAnEndSaysTheEndOnEveryScreensModel() {
        for heard in [SessionEndHeard.home, .customer(nil), .customer("Contoso")] {
            let signIn = SignInAgain()
            signIn.windowEnd = { heard }
            XCTAssertNil(signIn.readFailed(AuthError.interactionRequired), "\(heard): not a claims challenge")
            XCTAssertEqual(signIn.endHeard, heard, "\(heard): Sign in beside it")
            XCTAssertEqual(signIn.endedLine, SessionStanding.endedSentence(heard: heard), "\(heard)")
            XCTAssertEqual(signIn.endHeard(after: AuthError.interactionRequired), heard, "\(heard)")
            XCTAssertTrue(SignInAgain.followsAnEnd(AuthError.interactionRequired))
        }
    }

    /// The other side: with no end heard, a prompt needed is what it always was, with no
    /// ended line and no Sign in. The window is asked whether it heard an end, so the
    /// refusal is read as one that can follow an end, and its answer decides: none heard,
    /// none said. This fails if a prompt needed were not asked about (the rule before L13)
    /// and if it were said as an end with none heard (T3, L13's R1-4). How many times the
    /// window is asked is the model's business: each step only has to ask it at least once.
    func testAPromptNeededWithNoEndHeardSaysNoEnd() {
        let signIn = SignInAgain()
        var asked = 0
        signIn.windowEnd = { asked += 1; return nil }
        XCTAssertNil(signIn.readFailed(AuthError.interactionRequired))
        XCTAssertGreaterThan(asked, 0, "the window was asked")
        XCTAssertNil(signIn.endHeard)
        XCTAssertNil(signIn.endedLine)
        let askedBefore = asked
        XCTAssertNil(signIn.endHeard(after: AuthError.interactionRequired))
        XCTAssertGreaterThan(asked, askedBefore, "the window was asked again")
    }

    /// The watch's glance, which asks the same question of each failed read
    /// (`WatchHandlers.followsAnEnd`): a read refused as needing a prompt after the window
    /// heard an end says the ended line in place of the approvals line, and with no end heard
    /// says the approvals line as before.
    func testTheWatchGlanceSaysTheEndForAPromptNeededAfterIt() {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            XCTAssertEqual(WatchHandlers.glanceProblem(failures: [AuthError.interactionRequired], approvalsRead: false,
                                                       windowEnd: { heard }),
                           WatchHandlers.endedLine(heard, so: nil), "\(heard)")
        }
        XCTAssertEqual(WatchHandlers.glanceProblem(failures: [AuthError.interactionRequired], approvalsRead: false,
                                                   windowEnd: { nil }),
                       "Couldn't read PIM approvals.")
    }
}

/// Nobody can be given a token without a prompt, as a silent request after Microsoft's end
/// can be refused.
private final class PromptNeededAuth: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.interactionRequired }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

@MainActor
final class DeviceListInteractionRequiredAfterEndTests: XCTestCase {

    override func tearDown() {
        GraphStandIn.reset([])
        super.tearDown()
    }

    /// The device list, through its real model and inventory service: a read refused as
    /// needing a prompt after the window heard an end says the ended sentence with Sign in,
    /// and the list's own line and the shared model's Sign in agree. With no end heard it
    /// says the needs-sign-in line, with no Sign in, as before. Nothing is sent.
    func testTheDeviceListSaysTheEndForAPromptNeededAfterIt() async {
        GraphStandIn.reset([])
        for heard in [SessionEndHeard.home, .customer("Contoso"), nil] {
            let model = DeviceListModel(inventory: DeviceInventoryService(auth: PromptNeededAuth(), session: GraphStandIn.session()),
                                        signInAfterEnd: {})
            model.signInAgain.windowEnd = { heard }
            await model.load()
            if let heard {
                XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: heard), "\(heard)")
                XCTAssertTrue(model.offersSignInAfterEnd, "\(heard): Sign in")
                XCTAssertEqual(model.signInAgain.endHeard, heard)
            } else {
                XCTAssertEqual(model.errorMessage, DeviceListModel.needsSignInLine)
                XCTAssertFalse(model.offersSignInAfterEnd)
                XCTAssertNil(model.signInAgain.endHeard)
            }
        }
        XCTAssertEqual(GraphStandIn.sent, 0, "nothing reached Graph")
    }
}
