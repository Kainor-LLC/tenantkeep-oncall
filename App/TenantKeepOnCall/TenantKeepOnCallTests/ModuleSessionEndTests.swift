import XCTest
import AuthKit
import TenantPulseKit
import InventoryKit
import ActionGateKit
import SecurityKit
import ConditionalAccessKit
import SignInTriageKit
import ApprovalsKit
import GroupWritesKit
import UserActionsKit
import DeviceActionsKit
import SavedSearchKit
@testable import TenantKeepOnCall

// M4: the modules that read through GraphClient met Microsoft's end of the session as
// consent required, so their screens said a permission was missing. Each screen's model is
// run here with its module's own error for an end at home, an end in a named customer, and a
// real consent refusal: the first two say `SessionStanding.endedSentence(heard:)` and mark the
// end for the screen's Sign in (`SignInAgain.endHeard`); the third keeps its own words and
// its permission request.

private let contoso = SessionEndHeard.customer("Contoso")
private let homeSentence = SessionStanding.endedSentence
private let contosoSentence = SessionStanding.endedSentence(heard: .customer("Contoso"))

private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

/// What every read below meets.
private final class Failure: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Error?
    var error: Error? {
        get { lock.withLock { stored } }
        set { lock.withLock { stored = newValue } }
    }
    func check() throws { if let error { throw error } }
}

private final class FailingPulse: TenantPulseProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func health() async throws -> ServiceHealthReport { try failure.check(); fatalError("not read") }
    func messages() async throws -> [ServiceMessage] { try failure.check(); return [] }
    func expiringItems() async throws -> [ExpiringItem] { try failure.check(); return [] }
    func secureScore() async throws -> SecureScoreSummary? { try failure.check(); return nil }
}

private final class FailingConditionalAccess: ConditionalAccessProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func policies() async throws -> [ConditionalAccessPolicy] { try failure.check(); return [] }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] { [:] }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] { try failure.check(); return [] }
    func reset() async {}
}

private final class FailingSecurity: SecurityProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func incidents() async throws -> [SecurityIncident] { try failure.check(); return [] }
    func incident(id: String) async throws -> SecurityIncident { try failure.check(); fatalError("not read") }
    func reset() async {}
}

/// Every read of the directory fails, and so do a person's sign-ins and the lookup.
private final class FailingPeople: SignInTriageProviding, @unchecked Sendable {
    let failure: Failure
    /// What the lookup meets, apart from the directory.
    var lookupFailure: Error?
    /// What the directory's second page meets, so the lookup has a directory still filling,
    /// as the lookup's other tests set it up. Nil: the first page is the whole directory.
    var laterPageFailure: Error?
    /// How many name lookups were asked.
    private let lock = NSLock()
    private var asked = 0
    var lookups: Int { lock.withLock { asked } }
    init(_ failure: Failure) { self.failure = failure }
    func searchUsers(prefix: String) async throws -> [DirectoryUser] {
        lock.withLock { asked += 1 }
        if let lookupFailure { throw lookupFailure }
        return []
    }
    private var signInReads = 0
    /// How many times a person's sign-ins were read.
    var signInsRead: Int { lock.withLock { signInReads } }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] {
        lock.withLock { signInReads += 1 }
        try failure.check()
        return []
    }
    func directoryPage(after next: URL?) async throws -> DirectoryPage {
        try failure.check()
        if next != nil, let laterPageFailure { throw laterPageFailure }
        let more = next == nil && laterPageFailure != nil
        return DirectoryPage(users: [DemoSignInTriageProvider.users[0]],
                             next: more ? URL(string: "https://graph.microsoft.com/v1.0/users?$skiptoken=x") : nil)
    }
}

private final class FailingApprovals: ApprovalsProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func pending() async throws -> [PendingApproval] { try failure.check(); return [] }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        .failed(.consentRequired)
    }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

private final class FailingHunting: EmailHuntingProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func run(_ hunt: EmailHunt, value: String?, window: HuntWindow, allowInteractive: Bool) async throws -> HuntResult {
        try failure.check()
        fatalError("not read")
    }
}

/// A person's groups. The service hands Graph's own error on, so this does too.
private final class FailingGroups: GroupWritesProviding, @unchecked Sendable {
    let failure: Failure
    let demo = DemoGroupWritesProvider(latency: .milliseconds(1))
    init(_ failure: Failure) { self.failure = failure }
    func groups(of member: GroupMember) async throws -> [DirectoryGroup] { try failure.check(); return [] }
    func search(_ text: String) async throws -> [DirectoryGroup] { [] }
    func context(administrativeUnit: String) async -> GroupWriteContext { await demo.context(administrativeUnit: administrativeUnit) }
    func facts(for group: DirectoryGroup, in context: GroupWriteContext) async -> GroupFacts { await demo.facts(for: group, in: context) }
    func run(_ action: WriteAction) async -> ActionOutcome { .failed(.consentRequired) }
    func resume(_ action: WriteAction, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome { .failed(.consentRequired) }
    func lastLogEntry(userId: String) async -> ShiftLogEntry? { nil }
}

private actor FailingRecord: DeviceActionsProviding {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func record(managedDeviceId: String) async throws -> DeviceRecord { try failure.check(); fatalError("not read") }
    func run(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome { .failed(.consentRequired) }
    func resume(_ kind: DeviceActionKind, on target: DeviceActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        .failed(.consentRequired)
    }
    func lastLogEntry(managedDeviceId: String) async -> ShiftLogEntry? { nil }
}

/// One token request hears Microsoft's end, the first for `scope`; every other finds nobody
/// signed in, as `SilentRequest` and `dropSession` leave the sign-in (M4's first review,
/// R1-2). Which card's request that is, is fixed here so the test does not hang on the order
/// the cards ask in.
private final class EndsOnceAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let heard: SessionEndHeard
    let scope: String
    init(_ heard: SessionEndHeard, at scope: String) { self.heard = heard; self.scope = scope }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let hears = lock.withLock {
            guard !told, scopes.contains(scope) else { return false }
            told = true
            return true
        }
        throw hears ? AuthError.sessionEnded(heard) : AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Nothing reaches the network in these tests: every token request fails first.
private final class NoNetwork: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet)) }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NoNetwork.self]
        return URLSession(configuration: cfg)
    }
}

/// Answers from the demo until `failure` is set, then fails every card with it.
private final class AnsweringThenFailingPulse: TenantPulseProviding, @unchecked Sendable {
    let failure: Failure
    let demo = DemoTenantPulseProvider(latency: .milliseconds(1))
    init(_ failure: Failure) { self.failure = failure }
    func health() async throws -> ServiceHealthReport { try failure.check(); return try await demo.health() }
    func messages() async throws -> [ServiceMessage] { try failure.check(); return try await demo.messages() }
    func expiringItems() async throws -> [ExpiringItem] { try failure.check(); return try await demo.expiringItems() }
    func secureScore() async throws -> SecureScoreSummary? { try failure.check(); return try await demo.secureScore() }
}

@MainActor
final class ModuleSessionEndTests: XCTestCase {
    private var failure: Failure!

    override func setUp() {
        super.setUp()
        failure = Failure()
    }

    /// The ended sentence, the end marked for Sign in, and Sign in offered over the
    /// permission request and Try again where the window gives it, as the device list does.
    private func assertEnded(_ line: String?, _ signIn: SignInAgain, heard: SessionEndHeard, consent: Bool,
                             file: StaticString = #filePath, line number: UInt = #line) {
        XCTAssertEqual(line, SessionStanding.endedSentence(heard: heard), file: file, line: number)
        XCTAssertEqual(signIn.endHeard, heard, file: file, line: number)
        XCTAssertFalse(consent, "not a missing permission", file: file, line: number)
        XCTAssertFalse(signIn.offer.metChallenge, file: file, line: number)
        XCTAssertEqual(ReadProblemOffer.after(signIn, consentRequired: consent, canRequestPermission: true, canSignInAfterEnd: true),
                       .signInAfterEnd, file: file, line: number)
        XCTAssertEqual(ReadProblemOffer.after(signIn, consentRequired: consent, canRequestPermission: true), .tryAgain,
                       "with no window sign-in (demo), what it offered before", file: file, line: number)
    }

    /// A real consent refusal: its own words, no end marked, the permission request offered.
    private func assertConsent(_ line: String?, expected: String, _ signIn: SignInAgain, consent: Bool,
                               file: StaticString = #filePath, line number: UInt = #line) {
        XCTAssertEqual(line, expected, file: file, line: number)
        XCTAssertNil(signIn.endHeard, file: file, line: number)
        XCTAssertTrue(consent, file: file, line: number)
        XCTAssertEqual(ReadProblemOffer.after(signIn, consentRequired: consent, canRequestPermission: true, canSignInAfterEnd: true),
                       .requestPermission, file: file, line: number)
    }

    // MARK: - Tenant Pulse

    func testTenantPulseCardsSayTheSignInEnded() async {
        for (heard, sentence) in [(SessionEndHeard.home, homeSentence), (contoso, contosoSentence)] {
            failure.error = TenantPulseError.sessionEnded(heard)
            let model = TenantPulseModel(provider: FailingPulse(failure))
            await model.load()
            for card in [model.health.failedMessage, model.messages.failedMessage, model.expiring.failedMessage, model.score.failedMessage] {
                XCTAssertEqual(card, sentence)
            }
            XCTAssertEqual(model.signInAgain.endHeard, heard)
            XCTAssertFalse(model.needsConsent, "no permission section")
            XCTAssertNil(model.signInLine)
        }
    }

    func testTenantPulseARealConsentRefusalStillAsksForThePermission() async {
        failure.error = TenantPulseError.consentRequired
        let model = TenantPulseModel(provider: FailingPulse(failure))
        await model.load()
        XCTAssertEqual(model.health.failedMessage, "Needs a permission this organization hasn't granted yet.")
        XCTAssertTrue(model.needsConsent)
        XCTAssertNil(model.signInAgain.endHeard)
    }

    /// One card answered after an end is not the end any more.
    func testTenantPulseForgetsTheEndOnceTheCardsAnswer() async {
        failure.error = TenantPulseError.sessionEnded(.home)
        let model = TenantPulseModel(provider: FailingPulse(failure))
        await model.load()
        XCTAssertEqual(model.signInAgain.endHeard, .home)
        failure.error = TenantPulseError.throttled(retryAfter: nil)
        await model.load()
        XCTAssertNil(model.signInAgain.endHeard)
    }

    // MARK: - Conditional Access

    func testConditionalAccessPoliciesSayTheSignInEnded() async {
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = ConditionalAccessError.sessionEnded(heard)
            let model = ConditionalAccessListModel(provider: FailingConditionalAccess(failure))
            await model.load()
            assertEnded(model.errorMessage, model.signInAgain, heard: heard, consent: model.lastFailureWasConsent)
        }
        failure.error = ConditionalAccessError.consentRequired
        let model = ConditionalAccessListModel(provider: FailingConditionalAccess(failure))
        await model.load()
        assertConsent(model.errorMessage, expected: "This organization hasn't granted TenantKeep permission to read Conditional Access policies yet.",
                      model.signInAgain, consent: model.lastFailureWasConsent)
    }

    func testConditionalAccessAuditTrailSaysTheSignInEnded() async throws {
        let policy = try await DemoConditionalAccessProvider(latency: .milliseconds(1)).policies()[0]
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = ConditionalAccessError.sessionEnded(heard)
            let model = ConditionalAccessDetailModel(policy: policy, provider: FailingConditionalAccess(failure))
            await model.loadChanges()
            assertEnded(model.changesError, model.signInAgain, heard: heard, consent: model.changesNeedConsent)
        }
        failure.error = ConditionalAccessError.consentRequired
        let model = ConditionalAccessDetailModel(policy: policy, provider: FailingConditionalAccess(failure))
        await model.loadChanges()
        assertConsent(model.changesError, expected: "Reading the audit log needs a permission this organization hasn't granted yet.",
                      model.signInAgain, consent: model.changesNeedConsent)
    }

    // MARK: - Security

    func testSecurityIncidentsSayTheSignInEnded() async {
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = SecurityError.sessionEnded(heard)
            let model = SecurityListModel(provider: FailingSecurity(failure))
            await model.load()
            assertEnded(model.errorMessage, model.signInAgain, heard: heard, consent: model.lastFailureWasConsent)
        }
        failure.error = SecurityError.consentRequired
        let model = SecurityListModel(provider: FailingSecurity(failure))
        await model.load()
        assertConsent(model.errorMessage, expected: "This organization hasn't granted TenantKeep permission to read security incidents yet.",
                      model.signInAgain, consent: model.lastFailureWasConsent)
    }

    func testAHuntingQuerySaysTheSignInEnded() async {
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = HuntError.sessionEnded(heard)
            let model = EmailHuntModel(hunt: .deliveredThreats, provider: FailingHunting(failure), requestConsent: { nil })
            await model.run()
            assertEnded(model.errorMessage, model.signInAgain, heard: heard, consent: model.needsConsent)
        }
        failure.error = HuntError.consentRequired
        let model = EmailHuntModel(hunt: .deliveredThreats, provider: FailingHunting(failure), requestConsent: { nil })
        await model.run()
        assertConsent(model.errorMessage, expected: "This organization hasn't granted TenantKeep permission to run hunting queries yet.",
                      model.signInAgain, consent: model.needsConsent)
    }

    // MARK: - Sign-in Triage

    func testThePeopleDirectorySaysTheSignInEnded() async {
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = SignInTriageError.sessionEnded(heard)
            let model = PeopleDirectoryModel(provider: FailingPeople(failure))
            model.loadIfNeeded()
            await settle { model.errorMessage != nil }
            assertEnded(model.errorMessage, model.signInAgain, heard: heard, consent: model.lastFailureWasConsent)
        }
        failure.error = SignInTriageError.consentRequired
        let model = PeopleDirectoryModel(provider: FailingPeople(failure))
        model.loadIfNeeded()
        await settle { model.errorMessage != nil }
        assertConsent(model.errorMessage, expected: "This organization hasn't granted TenantKeep permission to read its directory yet.",
                      model.signInAgain, consent: model.lastFailureWasConsent)
    }

    func testAPersonsSignInsSayTheSignInEnded() async {
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = SignInTriageError.sessionEnded(heard)
            let model = SignInTriageModel(provider: FailingPeople(failure))
            model.select(DemoSignInTriageProvider.users[0])
            await settle { model.signInsError != nil }
            assertEnded(model.signInsError, model.signInAgain, heard: heard, consent: model.lastFailureWasConsent)
        }
        failure.error = SignInTriageError.consentRequired
        let model = SignInTriageModel(provider: FailingPeople(failure))
        model.select(DemoSignInTriageProvider.users[0])
        await settle { model.signInsError != nil }
        assertConsent(model.signInsError, expected: "This organization hasn't granted TenantKeep permission to read the sign-in log yet.",
                      model.signInAgain, consent: model.lastFailureWasConsent)
    }

    func testThePeopleLookupSaysTheSignInEnded() async {
        let suffix = " People not loaded yet may be missing from these results."
        for heard in [SessionEndHeard.home, contoso] {
            let provider = FailingPeople(failure)
            provider.lookupFailure = SignInTriageError.sessionEnded(heard)
            provider.laterPageFailure = SignInTriageError.throttled(retryAfter: 120)
            let model = PeopleDirectoryModel(provider: provider)
            model.loadIfNeeded()
            await settle { model.fill == .incomplete(loaded: 1) }
            model.query = "Raj"
            await settle { model.lookupProblem != nil }
            XCTAssertEqual(model.lookupProblem, SessionStanding.endedSentence(heard: heard) + suffix)
            XCTAssertEqual(model.lookupSignIn.endHeard, heard)
            XCTAssertFalse(model.lookupFailureWasConsent)
            XCTAssertEqual(model.lookupOffer(canRequestPermission: true, canSignInAfterEnd: true), .signInAfterEnd)
            XCTAssertEqual(model.lookupOffer(canRequestPermission: true), .tryAgain, "the demo: Search again, as before")
        }
        let provider = FailingPeople(failure)
        provider.lookupFailure = SignInTriageError.consentRequired
        provider.laterPageFailure = SignInTriageError.throttled(retryAfter: 120)
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "Raj"
        await settle { model.lookupProblem != nil }
        XCTAssertEqual(model.lookupProblem, "This organization hasn't granted TenantKeep permission to read its directory yet." + suffix)
        XCTAssertNil(model.lookupSignIn.endHeard)
        XCTAssertEqual(model.lookupOffer(canRequestPermission: true, canSignInAfterEnd: true), .requestPermission)
    }

    // MARK: - the rest that read through GraphClient

    func testApprovalsSayTheSignInEnded() async {
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = ApprovalsError.sessionEnded(heard)
            let model = ApprovalsModel(provider: FailingApprovals(failure))
            await model.load()
            XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: heard))
            XCTAssertEqual(model.signInAgain.endHeard, heard)
        }
        failure.error = ApprovalsError.consentRequired
        let model = ApprovalsModel(provider: FailingApprovals(failure))
        await model.load()
        XCTAssertEqual(model.errorMessage, ApprovalsError.consentRequired.message)
        XCTAssertNil(model.signInAgain.endHeard)
    }

    func testADevicesManagementRecordSaysTheSignInEnded() async {
        let device = DemoInventoryProvider.fleet[0]
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = DeviceActionsError.sessionEnded(heard)
            let model = DeviceActionsModel(target: DeviceActionTarget(summary: device), provider: FailingRecord(failure))
            await model.load()
            XCTAssertEqual(model.recordError, SessionStanding.endedSentence(heard: heard))
            XCTAssertEqual(model.signInAgain.endHeard, heard)
        }
        failure.error = DeviceActionsError.consentRequired
        let model = DeviceActionsModel(target: DeviceActionTarget(summary: device), provider: FailingRecord(failure))
        await model.load()
        XCTAssertEqual(model.recordError, "This organization hasn't granted permission to read device management records.")
        XCTAssertNil(model.signInAgain.endHeard)
    }

    func testAPersonsGroupsSayTheSignInEnded() async {
        for heard in [SessionEndHeard.home, contoso] {
            failure.error = GraphError.sessionEnded(heard)
            let model = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                          provider: FailingGroups(failure), policy: GroupWritePolicy(mode: .tagged))
            await model.load()
            XCTAssertEqual(model.loadError, SessionStanding.endedSentence(heard: heard))
            XCTAssertEqual(model.signInAgain.endHeard, heard)
        }
        failure.error = GraphError.consentRequired
        let model = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                      provider: FailingGroups(failure), policy: GroupWritePolicy(mode: .tagged))
        await model.load()
        XCTAssertEqual(model.loadError, "Couldn't list this person's groups.", "as before")
        XCTAssertNil(model.signInAgain.endHeard)
    }

    func testAPersonsDevicesSayTheSignInEnded() {
        XCTAssertEqual(UserActionsModel.describeDevices(GraphError.sessionEnded(.home)), homeSentence)
        XCTAssertEqual(UserActionsModel.describeDevices(GraphError.sessionEnded(contoso)), contosoSentence)
        XCTAssertEqual(UserActionsModel.describeDevices(GraphError.consentRequired), "Couldn't list this person's devices.", "as before")
    }

    // MARK: - after the end: the reads beside it and after it (M4's first review, R1-1, R1-2)

    /// Through the real service and `GraphClient`: one card's token request hears the end,
    /// the other three find nobody signed in. All four say the end and none asks for a
    /// permission; a load after it, which finds nobody signed in throughout, still says it.
    func testTenantPulseEveryCardSaysTheEndWhenOnlyOneReadHeardIt() async {
        // The messages card: its one read hands the refusal on. A card that reads two
        // things at once is tested below, with the end heard by a read beside its own.
        for (heard, sentence) in [(SessionEndHeard.home, homeSentence), (contoso, contosoSentence)] {
            let auth = EndsOnceAuth(heard, at: TenantPulseScopes.messages)
            let graph = GraphClient(auth: auth, session: NoNetwork.session(), retryPolicy: .none)
            let model = TenantPulseModel(provider: TenantPulseService(graph: graph))
            for load in 1...2 {
                await model.load()
                for card in [model.health.failedMessage, model.messages.failedMessage, model.expiring.failedMessage, model.score.failedMessage] {
                    XCTAssertEqual(card, sentence, "load \(load)")
                }
                XCTAssertFalse(model.needsConsent, "no permission section, load \(load)")
                XCTAssertEqual(model.signInAgain.endHeard, heard, "load \(load)")
            }
        }
    }

    /// The same, with the end heard by a read whose failure the card used to drop: an
    /// Intune extra of the expiring card (its failures are quiet), a health read, or the
    /// applications scope's registrations or SAML read (M4, second review R2-1).
    func testTenantPulseEveryCardSaysTheEndWhenAReadBesideTheCardsOwnHeardIt() async {
        for scope in [TenantPulseScopes.deviceConfig, TenantPulseScopes.health, TenantPulseScopes.applications] {
            for (heard, sentence) in [(SessionEndHeard.home, homeSentence), (contoso, contosoSentence)] {
                let auth = EndsOnceAuth(heard, at: scope)
                let graph = GraphClient(auth: auth, session: NoNetwork.session(), retryPolicy: .none)
                let model = TenantPulseModel(provider: TenantPulseService(graph: graph))
                await model.load()
                for card in [model.health.failedMessage, model.messages.failedMessage, model.expiring.failedMessage, model.score.failedMessage] {
                    XCTAssertEqual(card, sentence, scope)
                }
                XCTAssertFalse(model.needsConsent, "no permission section, \(scope)")
                XCTAssertEqual(model.signInAgain.endHeard, heard, scope)
            }
        }
    }

    /// Both approval lists fail and only the group list's request heard the end: the screen
    /// says the end with Sign in, not the line about PIM permissions (second review R2-2).
    func testApprovalsSayTheEndWhenOnlyTheGroupListHeardIt() async {
        for heard in [SessionEndHeard.home, contoso] {
            let auth = EndsOnceAuth(heard, at: ApprovalScopes.groups)
            let graph = GraphClient(auth: auth, session: NoNetwork.session(), retryPolicy: .none)
            let model = ApprovalsModel(provider: ApprovalsService(readingWith: graph))
            await model.load()
            XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: heard))
            XCTAssertEqual(model.signInAgain.endHeard, heard)
        }
    }

    /// Cards on screen, then a refresh that meets the end: the cards keep what they read and
    /// say only that they could not refresh, so the sentence goes above them with Sign in.
    func testTenantPulseARefreshOverLoadedCardsSaysTheEndAboveThem() async {
        let model = TenantPulseModel(provider: AnsweringThenFailingPulse(failure))
        await model.load()
        XCTAssertTrue(model.health.isLoaded)
        XCTAssertNil(model.endedLineAboveCards, "nothing ended yet")
        failure.error = TenantPulseError.sessionEnded(contoso)
        await model.load()
        XCTAssertTrue(model.health.isLoaded, "what was read stays")
        XCTAssertTrue(model.stale.contains(.health))
        XCTAssertEqual(model.endedLineAboveCards, contosoSentence)
        XCTAssertEqual(model.signInAgain.endHeard, contoso)
        // A consent-shaped failure after it (nobody signed in) still says it.
        failure.error = TenantPulseError.consentRequired
        await model.load()
        XCTAssertEqual(model.endedLineAboveCards, contosoSentence)
        XCTAssertFalse(model.needsConsent)
    }

    /// A screen that heard the end keeps saying it for a following consent-shaped failure,
    /// and forgets it for any other failure.
    func testSignInAgainKeepsTheEndOnlyForAFailureThatFollowsIt() {
        let signIn = SignInAgain()
        _ = signIn.readFailed(SecurityError.sessionEnded(contoso))
        XCTAssertEqual(signIn.endHeard, contoso)
        for following in [SecurityError.consentRequired, GraphError.consentRequired, AuthError.noAccount,
                          TenantPulseError.consentRequired, SignInTriageError.consentRequired,
                          ConditionalAccessError.consentRequired, HuntError.consentRequired,
                          ApprovalsError.consentRequired, DeviceActionsError.consentRequired,
                          InventoryError.consentRequired] as [Error] {
            _ = signIn.readFailed(following)
            XCTAssertEqual(signIn.endHeard, contoso, "\(following)")
            XCTAssertEqual(signIn.endedLine, contosoSentence, "\(following)")
        }
        _ = signIn.readFailed(SecurityError.throttled(retryAfter: nil))
        XCTAssertNil(signIn.endHeard, "another failure is not the end")
        _ = signIn.readFailed(SecurityError.consentRequired)
        XCTAssertNil(signIn.endHeard, "a consent refusal with no end before it is a consent refusal")
        _ = signIn.readFailed(SecurityError.sessionEnded(.home))
        signIn.readAnswered()
        _ = signIn.readFailed(SecurityError.consentRequired)
        XCTAssertNil(signIn.endHeard, "an answer in between forgets the end")
    }

    func testConditionalAccessSaysTheEndForTheReadAfterIt() async throws {
        failure.error = ConditionalAccessError.sessionEnded(contoso)
        let list = ConditionalAccessListModel(provider: FailingConditionalAccess(failure))
        await list.load()
        failure.error = ConditionalAccessError.consentRequired
        await list.load()
        assertEnded(list.errorMessage, list.signInAgain, heard: contoso, consent: list.lastFailureWasConsent)

        let policy = try await DemoConditionalAccessProvider(latency: .milliseconds(1)).policies()[0]
        failure.error = ConditionalAccessError.sessionEnded(.home)
        let detail = ConditionalAccessDetailModel(policy: policy, provider: FailingConditionalAccess(failure))
        await detail.loadChanges()
        failure.error = ConditionalAccessError.consentRequired
        await detail.loadChanges()
        assertEnded(detail.changesError, detail.signInAgain, heard: .home, consent: detail.changesNeedConsent)
    }

    func testSecuritySaysTheEndForTheReadAfterIt() async {
        failure.error = SecurityError.sessionEnded(contoso)
        let model = SecurityListModel(provider: FailingSecurity(failure))
        await model.load()
        failure.error = SecurityError.consentRequired
        await model.load()
        assertEnded(model.errorMessage, model.signInAgain, heard: contoso, consent: model.lastFailureWasConsent)

        failure.error = HuntError.sessionEnded(.home)
        let hunt = EmailHuntModel(hunt: .deliveredThreats, provider: FailingHunting(failure), requestConsent: { nil })
        await hunt.run()
        failure.error = HuntError.consentRequired
        await hunt.run()
        assertEnded(hunt.errorMessage, hunt.signInAgain, heard: .home, consent: hunt.needsConsent)
    }

    func testPeopleSayTheEndForTheReadAfterIt() async {
        failure.error = SignInTriageError.sessionEnded(contoso)
        let directory = PeopleDirectoryModel(provider: FailingPeople(failure))
        directory.loadIfNeeded()
        await settle { directory.errorMessage != nil }
        failure.error = SignInTriageError.consentRequired
        directory.retry()
        await settle { directory.errorMessage != nil }
        assertEnded(directory.errorMessage, directory.signInAgain, heard: contoso, consent: directory.lastFailureWasConsent)

        failure.error = SignInTriageError.sessionEnded(.home)
        let people = FailingPeople(failure)
        let person = SignInTriageModel(provider: people)
        person.select(DemoSignInTriageProvider.users[0])
        await settle { person.signInsError != nil }
        failure.error = SignInTriageError.consentRequired
        person.reloadSignIns()
        await settle { people.signInsRead == 2 && person.signInsError != nil && !person.isLoadingSignIns }
        XCTAssertEqual(people.signInsRead, 2, "the sign-ins were read again")
        assertEnded(person.signInsError, person.signInAgain, heard: .home, consent: person.lastFailureWasConsent)
    }

    func testThePeopleLookupSaysTheEndForTheSearchAfterIt() async {
        let provider = FailingPeople(failure)
        provider.lookupFailure = SignInTriageError.sessionEnded(contoso)
        provider.laterPageFailure = SignInTriageError.throttled(retryAfter: 120)
        let model = PeopleDirectoryModel(provider: provider)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "Raj"
        await settle { model.lookupProblem != nil }
        provider.lookupFailure = SignInTriageError.consentRequired
        model.query = "Rajesh"
        await settle { provider.lookups == 2 && model.lookupProblem != nil && !model.isLookingUp }
        XCTAssertEqual(provider.lookups, 2, "the second search was asked")
        XCTAssertEqual(model.lookupProblem, contosoSentence + " People not loaded yet may be missing from these results.")
        XCTAssertFalse(model.lookupFailureWasConsent)
        XCTAssertEqual(model.lookupOffer(canRequestPermission: true, canSignInAfterEnd: true), .signInAfterEnd)
    }

    func testTheOtherScreensSayTheEndForTheReadAfterIt() async {
        failure.error = ApprovalsError.sessionEnded(contoso)
        let approvals = ApprovalsModel(provider: FailingApprovals(failure))
        await approvals.load()
        failure.error = ApprovalsError.consentRequired
        await approvals.load()
        XCTAssertEqual(approvals.errorMessage, contosoSentence)
        XCTAssertEqual(approvals.signInAgain.endHeard, contoso)

        failure.error = DeviceActionsError.sessionEnded(contoso)
        let record = DeviceActionsModel(target: DeviceActionTarget(summary: DemoInventoryProvider.fleet[0]), provider: FailingRecord(failure))
        await record.load()
        failure.error = DeviceActionsError.consentRequired
        await record.load()
        XCTAssertEqual(record.recordError, contosoSentence)
        XCTAssertEqual(record.signInAgain.endHeard, contoso)

        failure.error = GraphError.sessionEnded(contoso)
        let groups = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                       provider: FailingGroups(failure), policy: GroupWritePolicy(mode: .tagged))
        await groups.load()
        failure.error = GraphError.consentRequired
        await groups.load()
        XCTAssertEqual(groups.loadError, contosoSentence)
        XCTAssertEqual(groups.signInAgain.endHeard, contoso)
    }

    /// The search across organizations reads an end as a sign-in needed, as it did when the
    /// end arrived as consent required.
    func testTheSearchAcrossOrganizationsStillReadsAnEndAsSignInNeeded() {
        for error in [SignInTriageError.sessionEnded(contoso), SecurityError.sessionEnded(.home), HuntError.sessionEnded(.home),
                      SignInTriageError.consentRequired] as [Error] {
            XCTAssertEqual(CrossTenantSources.classify(error) as? CrossTenantFailure, .needsSignIn, "\(error)")
        }
    }
}

private extension TenantPulseModel.Card {
    var failedMessage: String? {
        if case .failed(let message, _) = self { return message }
        return nil
    }
}
