import XCTest
import AuthKit
import ActionGateKit
import ApprovalsKit
import ConditionalAccessKit
import GroupWritesKit
import InventoryKit
import PrivilegedAccessKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// W1: M4's leftovers. A screen whose own reads did not hear Microsoft's end said a
// permission was missing when another read in the same window had heard it: a screen opened
// after the end, People's search beside a directory that heard it (M4 R2-3), the Groups
// sheets, the watch glance. The window hands every screen the end it has heard, the process
// record's end of the last session to end, worded where it was heard as the sign-in screen
// words it (Q24), and a new session clears it. Each screen's model is run here with the end
// handed in from a real record and ledger of the test's own, then with no end, where a real
// consent refusal keeps its own words.

private let homeSentence = SessionStanding.endedSentence
private let customerSentence = SessionStanding.endedInCustomerSentence

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

/// A window's process: a session end record and a ledger of the test's own, with the end
/// a screen is handed read from them as the app reads the process's
/// (`SignInAgain.endHeardInProcess`).
private final class TestProcess {
    let ledger = SharedSessionLedger()
    let record: SessionEndRecord
    private let name = "WindowSessionEndTests." + UUID().uuidString

    init() {
        record = SessionEndRecord(defaults: UserDefaults(suiteName: name)!)
        _ = ledger.began(for: "p", holder: UUID())
    }

    deinit { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }

    /// Microsoft ended the session going on, heard by some request in the process: kept
    /// with the session it ended, and the session ended, as `SilentRequest` does.
    func microsoftEnded(_ standing: SessionStanding = .ended) {
        record.keep(standing, endingSession: ledger.ended)
        ledger.endSession()
    }

    /// Someone signed in again.
    func signedInAgain() { _ = ledger.began(for: "p", holder: UUID()) }

    /// What the window hands its screens.
    var windowEnd: @MainActor () -> SessionEndHeard? { { [record, ledger] in record.endHeard(since: ledger) } }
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

private final class FailingSecurity: SecurityProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func incidents() async throws -> [SecurityIncident] { try failure.check(); return [] }
    func incident(id: String) async throws -> SecurityIncident { try failure.check(); fatalError("not read") }
    func reset() async {}
}

private final class FailingConditionalAccess: ConditionalAccessProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func policies() async throws -> [ConditionalAccessPolicy] { try failure.check(); return [] }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] { [:] }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] { try failure.check(); return [] }
    func reset() async {}
}

private final class FailingPulse: TenantPulseProviding, @unchecked Sendable {
    let failure: Failure
    init(_ failure: Failure) { self.failure = failure }
    func health() async throws -> ServiceHealthReport { try failure.check(); fatalError("not read") }
    func messages() async throws -> [ServiceMessage] { try failure.check(); return [] }
    func expiringItems() async throws -> [ExpiringItem] { try failure.check(); return [] }
    func secureScore() async throws -> SecureScoreSummary? { try failure.check(); return nil }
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

/// The directory answers its first page; its later pages and the lookup meet what they are
/// told.
private final class People: SignInTriageProviding, @unchecked Sendable {
    let failure: Failure
    var laterPageFailure: Error?
    var lookupFailure: Error?
    init(_ failure: Failure) { self.failure = failure }
    func searchUsers(prefix: String) async throws -> [DirectoryUser] {
        if let lookupFailure { throw lookupFailure }
        return []
    }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] { try failure.check(); return [] }
    func directoryPage(after next: URL?) async throws -> DirectoryPage {
        try failure.check()
        if next != nil, let laterPageFailure { throw laterPageFailure }
        let more = next == nil && laterPageFailure != nil
        return DirectoryPage(users: [DemoSignInTriageProvider.users[0]],
                             next: more ? URL(string: "https://graph.microsoft.com/v1.0/users?$skiptoken=x") : nil)
    }
}

/// The demo's groups, with every read of the Groups module failing as told.
private final class FailingGroupDirectory: GroupDirectoryProviding, @unchecked Sendable {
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
    func directoryPage(after next: URL?) async throws -> GroupDirectoryPage { try failure.check(); return try await demo.directoryPage(after: next) }
    func searchDirectory(_ text: String) async throws -> [DirectoryGroup] { try failure.check(); return [] }
    func page(for groupId: String, administrativeUnit: String) async throws -> GroupPage {
        try failure.check()
        return try await demo.page(for: groupId, administrativeUnit: administrativeUnit)
    }
    /// What the members' second page and the member search meet. Nil: the members are
    /// read whole, in one page, and the search reads as the rest do.
    var laterMembersFailure: Error?
    var memberSearchFailure: Error?
    func membersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        try failure.check()
        let all = try await demo.membersPage(of: groupId, after: nil)
        guard let laterMembersFailure else { return all }
        if next != nil { throw laterMembersFailure }
        return GroupMemberPage(items: Array(all.items.prefix(1)), next: URL(string: "https://graph.microsoft.com/v1.0/groups/" + groupId + "/members/1"))
    }
    func ownersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        try failure.check()
        return try await demo.ownersPage(of: groupId, after: next)
    }
    func searchMembers(of groupId: String, _ text: String) async throws -> [DirectoryMember] {
        if let memberSearchFailure { throw memberSearchFailure }
        try failure.check()
        return []
    }
    func searchDevices(_ text: String) async throws -> [DirectoryDevice] { try failure.check(); return [] }
    func runEach(_ actions: [WriteAction], while allowed: @escaping @concurrent @Sendable () async -> Bool) async -> GroupChangeRun {
        await GroupChangeRun.sending(actions, while: allowed) { _, _ in .failed(.consentRequired) }
    }
}

/// Every token request finds nobody signed in, as after the end, or, when `heard` is set,
/// hears the end itself.
private final class AfterTheEnd: AuthManaging, @unchecked Sendable {
    let heard: SessionEndHeard?
    init(heard: SessionEndHeard? = nil) { self.heard = heard }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        throw heard.map { AuthError.sessionEnded($0) } ?? AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Nothing reaches the network.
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

@MainActor
final class WindowSessionEndTests: XCTestCase {
    private var failure: Failure!
    private var process: TestProcess!

    override func setUp() async throws {
        await resetManagedConfiguration()
        failure = Failure()
        process = TestProcess()
    }

    // MARK: - the hand-off

    func testAFailureThatFollowsAnEndSaysTheEndTheWindowHeard() {
        let signIn = SignInAgain()
        signIn.windowEnd = process.windowEnd
        _ = signIn.readFailed(SecurityError.consentRequired)
        XCTAssertNil(signIn.endHeard, "no end heard: a real consent refusal")

        process.microsoftEnded()
        for following in [SecurityError.consentRequired, GraphError.consentRequired, AuthError.noAccount,
                          TenantPulseError.consentRequired, SignInTriageError.consentRequired,
                          ConditionalAccessError.consentRequired, ApprovalsError.consentRequired,
                          InventoryError.consentRequired] as [Error] {
            let fresh = SignInAgain()
            fresh.windowEnd = process.windowEnd
            _ = fresh.readFailed(following)
            XCTAssertEqual(fresh.endHeard, .home, "\(following)")
            XCTAssertEqual(fresh.endedLine, homeSentence, "\(following)")
            XCTAssertEqual(ReadProblemOffer.after(fresh, consentRequired: true, canRequestPermission: true, canSignInAfterEnd: true),
                           .signInAfterEnd, "Sign in, not the permission request: \(following)")
        }
        _ = signIn.readFailed(SecurityError.throttled(retryAfter: nil))
        XCTAssertNil(signIn.endHeard, "a failure that is not what follows an end keeps its own words")

        process.signedInAgain()
        _ = signIn.readFailed(SecurityError.consentRequired)
        XCTAssertNil(signIn.endHeard, "a new session clears it")
    }

    func testAnEndHeardInACustomerIsHandedOnAsTheSignInScreenSaysIt() {
        process.microsoftEnded(.endedInCustomer)
        let signIn = SignInAgain()
        signIn.windowEnd = process.windowEnd
        _ = signIn.readFailed(GraphError.consentRequired)
        XCTAssertEqual(signIn.endHeard, .customer(nil))
        XCTAssertEqual(signIn.endedLine, customerSentence)
    }

    /// The screen's own end names where it was heard, which the window's does not.
    func testTheScreensOwnEndOutranksTheWindows() {
        process.microsoftEnded()
        let signIn = SignInAgain()
        signIn.windowEnd = process.windowEnd
        _ = signIn.readFailed(SecurityError.sessionEnded(.customer("Contoso")))
        _ = signIn.readFailed(SecurityError.consentRequired)
        XCTAssertEqual(signIn.endHeard, .customer("Contoso"))
    }

    /// A sign-out is not Microsoft's end.
    func testASignOutHandsNothingOn() {
        process.ledger.endSession()
        let signIn = SignInAgain()
        signIn.windowEnd = process.windowEnd
        _ = signIn.readFailed(SecurityError.consentRequired)
        XCTAssertNil(signIn.endHeard)
    }

    // MARK: - a screen opened after the end

    func testScreensOpenedAfterTheEndSayIt() async throws {
        for ended in [false, true] {
            let process = TestProcess()
            if ended { process.microsoftEnded() }

            failure.error = SecurityError.consentRequired
            let security = SecurityListModel(provider: FailingSecurity(failure))
            security.signInAgain.windowEnd = process.windowEnd
            await security.load()

            failure.error = ConditionalAccessError.consentRequired
            let policies = ConditionalAccessListModel(provider: FailingConditionalAccess(failure))
            policies.signInAgain.windowEnd = process.windowEnd
            await policies.load()

            let policy = try await DemoConditionalAccessProvider(latency: .milliseconds(1)).policies()[0]
            let changes = ConditionalAccessDetailModel(policy: policy, provider: FailingConditionalAccess(failure))
            changes.signInAgain.windowEnd = process.windowEnd
            await changes.loadChanges()

            failure.error = ApprovalsError.consentRequired
            let approvals = ApprovalsModel(provider: FailingApprovals(failure))
            approvals.signInAgain.windowEnd = process.windowEnd
            await approvals.load()

            failure.error = TenantPulseError.consentRequired
            let pulse = TenantPulseModel(provider: FailingPulse(failure))
            pulse.signInAgain.windowEnd = process.windowEnd
            await pulse.load()

            failure.error = GraphError.consentRequired
            let personsGroups = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                                  provider: FailingGroupDirectory(failure), policy: GroupWritePolicy(mode: .tagged))
            personsGroups.signInAgain.windowEnd = process.windowEnd
            await personsGroups.load()

            if ended {
                XCTAssertEqual(security.errorMessage, homeSentence)
                XCTAssertFalse(security.lastFailureWasConsent)
                XCTAssertEqual(policies.errorMessage, homeSentence)
                XCTAssertFalse(policies.lastFailureWasConsent)
                XCTAssertEqual(changes.changesError, homeSentence)
                XCTAssertFalse(changes.changesNeedConsent)
                XCTAssertEqual(approvals.errorMessage, homeSentence)
                XCTAssertEqual(pulse.health.failedMessage, homeSentence)
                XCTAssertFalse(pulse.needsConsent)
                XCTAssertEqual(personsGroups.loadError, homeSentence)
                for signIn in [security.signInAgain, policies.signInAgain, changes.signInAgain, approvals.signInAgain,
                               pulse.signInAgain, personsGroups.signInAgain] {
                    XCTAssertEqual(signIn.endHeard, .home, "Sign in is offered")
                }
            } else {
                XCTAssertEqual(security.errorMessage, "This organization hasn't granted TenantKeep permission to read security incidents yet.")
                XCTAssertTrue(security.lastFailureWasConsent)
                XCTAssertEqual(policies.errorMessage, "This organization hasn't granted TenantKeep permission to read Conditional Access policies yet.")
                XCTAssertTrue(policies.lastFailureWasConsent)
                XCTAssertEqual(changes.changesError, "Reading the audit log needs a permission this organization hasn't granted yet.")
                XCTAssertEqual(approvals.errorMessage, ApprovalsError.consentRequired.message)
                XCTAssertEqual(pulse.health.failedMessage, "Needs a permission this organization hasn't granted yet.")
                XCTAssertTrue(pulse.needsConsent)
                XCTAssertEqual(personsGroups.loadError, "Couldn't list this person's groups.")
            }
        }
    }

    func testThePeopleDirectoryOpenedAfterTheEndSaysIt() async {
        process.microsoftEnded()
        failure.error = SignInTriageError.consentRequired
        let directory = PeopleDirectoryModel(provider: People(failure))
        directory.signInAgain.windowEnd = process.windowEnd
        directory.loadIfNeeded()
        await settle { directory.errorMessage != nil }
        XCTAssertEqual(directory.errorMessage, homeSentence)
        XCTAssertFalse(directory.lastFailureWasConsent)
    }

    /// M4 R2-3: the directory's own read heard the end; the search beside it found nobody
    /// signed in, and said the directory permission was missing.
    func testPeoplesSearchBesideADirectoryThatHeardTheEndSaysIt() async {
        let suffix = " People not loaded yet may be missing from these results."
        for ended in [false, true] {
            let process = TestProcess()
            let people = People(failure)
            people.laterPageFailure = ended ? SignInTriageError.sessionEnded(.home) : SignInTriageError.throttled(retryAfter: 120)
            people.lookupFailure = SignInTriageError.consentRequired
            let model = PeopleDirectoryModel(provider: people)
            model.signInAgain.windowEnd = process.windowEnd
            model.lookupSignIn.windowEnd = process.windowEnd
            model.loadIfNeeded()
            await settle { model.fill == .incomplete(loaded: 1) }
            // Where the directory's later page heard it, the request ended the session and
            // kept Microsoft's answer, as `SilentRequest` does.
            if ended { process.microsoftEnded() }
            model.query = "Raj"
            await settle { model.lookupProblem != nil }
            if ended {
                XCTAssertEqual(model.signInAgain.endHeard, .home, "the directory heard it")
                XCTAssertEqual(model.lookupProblem, homeSentence + suffix)
                XCTAssertFalse(model.lookupFailureWasConsent)
                XCTAssertEqual(model.lookupOffer(canRequestPermission: true, canSignInAfterEnd: true), .signInAfterEnd)
            } else {
                XCTAssertEqual(model.lookupProblem, "This organization hasn't granted TenantKeep permission to read its directory yet." + suffix)
                XCTAssertEqual(model.lookupOffer(canRequestPermission: true, canSignInAfterEnd: true), .requestPermission)
            }
        }
    }

    // MARK: - the Groups module

    func testTheGroupListOpenedAfterTheEndSaysIt() async {
        process.microsoftEnded()
        failure.error = GraphError.consentRequired
        let list = GroupDirectoryModel(provider: FailingGroupDirectory(failure))
        list.signInAgain.windowEnd = process.windowEnd
        list.loadIfNeeded()
        await settle { list.errorMessage != nil }
        XCTAssertEqual(list.errorMessage, homeSentence)
        XCTAssertFalse(list.lastFailureWasConsent)
    }

    func testAGroupsPageAndItsOwnersOpenedAfterTheEndSayIt() async {
        for ended in [false, true] {
            let process = TestProcess()
            if ended { process.microsoftEnded(.endedInCustomer) }
            failure.error = GraphError.consentRequired
            let page = GroupPageModel(groupId: "g-sales", provider: FailingGroupDirectory(failure),
                                      policy: GroupWritePolicy(mode: .tagged), writesAllowed: false,
                                      requestConsent: { nil })
            page.signInAgain.windowEnd = process.windowEnd
            page.membersSignIn.windowEnd = process.windowEnd
            page.start()
            await page.settle()
            if ended {
                XCTAssertEqual(page.pageError, customerSentence)
                XCTAssertFalse(page.offersPermissionRequest)
                XCTAssertEqual(page.ownerError, customerSentence)
                XCTAssertEqual(page.memberError, customerSentence)
            } else {
                XCTAssertEqual(page.pageError, GroupDirectoryModel.describe(.consentRequired))
                XCTAssertTrue(page.offersPermissionRequest)
                XCTAssertEqual(page.ownerError, GroupDirectoryModel.describe(.consentRequired))
            }
        }
    }

    /// The members stop part way, and the search among them meets nobody signed in.
    func testAGroupsMemberSearchAfterTheEndSaysIt() async {
        let suffix = " Members not loaded yet may be missing from these results."
        for ended in [false, true] {
            let process = TestProcess()
            let provider = FailingGroupDirectory(Failure())
            provider.laterMembersFailure = GraphError.throttled(retryAfter: 120)
            provider.memberSearchFailure = GraphError.consentRequired
            let page = GroupPageModel(groupId: "g-salesforce", provider: provider,
                                      policy: GroupWritePolicy(mode: .tagged), writesAllowed: false)
            page.signInAgain.windowEnd = process.windowEnd
            page.membersSignIn.windowEnd = process.windowEnd
            page.start()
            await page.settle()
            XCTAssertTrue(page.membersArePartial)
            if ended { process.microsoftEnded() }
            page.memberQuery = "Sales"
            page.applyMemberQueryNow()
            await page.settle()
            XCTAssertEqual(page.memberLookupProblem,
                           (ended ? homeSentence : GroupDirectoryModel.describe(.consentRequired)) + suffix, "ended: \(ended)")
        }
    }

    func testTheAddSheetsSearchesAfterTheEndSayIt() async {
        for ended in [false, true] {
            let process = TestProcess()
            if ended { process.microsoftEnded() }
            let people = AddMembersModel(search: { _ in throw SignInTriageError.consentRequired }, members: [], requestConsent: { nil })
            people.signInAgain.windowEnd = process.windowEnd
            people.query = "Raj"
            await people.searchNow()
            let devices = AddDevicesModel(search: { _ in throw GraphError.consentRequired }, members: [], requestConsent: { nil })
            devices.signInAgain.windowEnd = process.windowEnd
            devices.query = "LT-"
            await devices.searchNow()
            if ended {
                XCTAssertEqual(people.problem, homeSentence)
                XCTAssertFalse(people.offersPermissionRequest)
                XCTAssertEqual(people.signInAgain.endHeard, .home, "Sign in is offered")
                XCTAssertEqual(devices.problem, homeSentence)
                XCTAssertFalse(devices.offersPermissionRequest)
                XCTAssertEqual(devices.signInAgain.endHeard, .home)
            } else {
                XCTAssertEqual(people.problem, AddMembersModel.consentLine)
                XCTAssertTrue(people.offersPermissionRequest)
                XCTAssertEqual(devices.problem, AddDevicesModel.consentLine)
                XCTAssertTrue(devices.offersPermissionRequest)
            }
        }
    }

    // MARK: - the device list and Privileged Access, which keep their own end

    func testTheDeviceListOpenedAfterTheEndSaysIt() async {
        for ended in [false, true] {
            let process = TestProcess()
            if ended { process.microsoftEnded() }
            let model = DeviceListModel(inventory: DeviceInventoryService(auth: AfterTheEnd(), session: NoNetwork.session()),
                                        signInAfterEnd: {})
            model.signInAgain.windowEnd = process.windowEnd
            await model.load()
            if ended {
                XCTAssertEqual(model.errorMessage, homeSentence)
                XCTAssertTrue(model.offersSignInAfterEnd)
            } else {
                XCTAssertEqual(model.errorMessage, DeviceListModel.signedOutLine)
                XCTAssertFalse(model.offersSignInAfterEnd)
            }
        }
    }

    func testPrivilegedAccessOpenedAfterTheEndSaysIt() async throws {
        for (refusal, ended) in [(PrivilegedAccessError.consentRequired, false), (.consentRequired, true), (.notAuthorized, true)] {
            let process = TestProcess()
            if ended { process.microsoftEnded() }
            let state = ActivateFormState()
            state.signInAgain.windowEnd = process.windowEnd
            let reads = ActivateFormReads(eligible: { .failure(refusal) }, policy: { _ in .unknown })
            await state.load(reads, defaultJustification: "On-call work")
            let shown = try XCTUnwrap(state.failure)
            if ended {
                XCTAssertEqual(shown.title, "Microsoft ended your sign-in", "\(refusal)")
                XCTAssertEqual(shown.explanation, homeSentence)
                XCTAssertFalse(shown.isConsent)
                XCTAssertTrue(state.offersSignInAfterEnd, "Sign in, and Activate disabled")
            } else {
                XCTAssertEqual(shown, PrivilegedFailure(.consentRequired))
                XCTAssertTrue(shown.isConsent)
                XCTAssertFalse(state.offersSignInAfterEnd)
            }
        }
    }

    // MARK: - the watch glance

    private func glance(_ auth: AuthManaging, approvals: any ApprovalsProviding,
                        windowEnd: @escaping @MainActor () -> SessionEndHeard?) async -> WatchGlance {
        let graph = GraphClient(auth: auth, session: NoNetwork.session(), retryPolicy: .none)
        let handlers = WatchHandlers.live(
            graph: graph, privileged: PrivilegedAccessService(auth: auth, session: NoNetwork.session()), tenant: "contoso.com",
            approvals: approvals, tenantPulse: TenantPulseService(graph: graph), security: SecurityService(graph: graph),
            activationEnabled: true, windowEnd: windowEnd)
        return await handlers.glance()
    }

    func testTheGlanceAfterTheEndSaysTheEndedLine() async {
        failure.error = ApprovalsError.consentRequired
        process.microsoftEnded()
        let afterTheEnd = await glance(AfterTheEnd(), approvals: FailingApprovals(failure), windowEnd: process.windowEnd)
        XCTAssertEqual(afterTheEnd.problem, WatchHandlers.endedLine(.home, so: nil))
        XCTAssertEqual(afterTheEnd.problem, "Microsoft ended your sign-in. Open TenantKeep on your iPhone to sign in again.")

        // Approvals answered, the counts did not: still the end, not a count gone missing.
        let countsOnly = await glance(AfterTheEnd(), approvals: FailingApprovals(Failure()), windowEnd: process.windowEnd)
        XCTAssertNil(countsOnly.health.openIncidents)
        XCTAssertEqual(countsOnly.problem, WatchHandlers.endedLine(.home, so: nil))
    }

    func testTheGlanceSaysWhereItsOwnReadHeardTheEnd() async {
        failure.error = ApprovalsError.consentRequired
        let heard = await glance(AfterTheEnd(heard: .customer("Contoso")), approvals: FailingApprovals(failure), windowEnd: { nil })
        XCTAssertEqual(heard.problem, WatchHandlers.endedLine(.customer("Contoso"), so: nil))
    }

    func testTheGlanceWithNoEndKeepsItsOwnWords() async {
        // With no end heard, the glance says what its own reads met. Here the read of what can
        // be activated finds nobody signed in, which Privileged Access refuses as not
        // authorized; since L1 (its review, R1-2) the glance says that refusal rather than
        // nothing, after the approvals line when both apply. Not the ended line.
        let refusedEligible = "Microsoft refused to list what you can activate. The permissions may not be approved for your organization; they need an Entra administrator."
        XCTAssertEqual(WatchHandlers.glanceEligibleFailedLine(PrivilegedAccessError.notAuthorized), refusedEligible)
        failure.error = ApprovalsError.consentRequired
        let refused = await glance(AfterTheEnd(), approvals: FailingApprovals(failure), windowEnd: process.windowEnd)
        XCTAssertEqual(refused.problem, "Couldn't read PIM approvals. " + refusedEligible)
        XCTAssertTrue(refused.eligible.isEmpty, "nothing was read, so nothing is listed")
        let fine = await glance(AfterTheEnd(), approvals: FailingApprovals(Failure()), windowEnd: process.windowEnd)
        XCTAssertNil(fine.health.openIncidents, "as before: a count gone missing with no end heard")
        XCTAssertEqual(fine.problem, refusedEligible, "the counts say nothing; the eligibility read says what it met")
    }

    /// An activation's line is as it was.
    func testTheActivationsEndedLineIsUnchanged() {
        XCTAssertEqual(WatchHandlers.endedLine(.home),
                       "Microsoft ended your sign-in, so nothing was activated. Open TenantKeep on your iPhone to sign in again.")
        XCTAssertEqual(WatchHandlers.endedLine(.customer("Contoso")),
                       "Microsoft ended your sign-in while TenantKeep was working in Contoso, so nothing was activated. That organization's sign-in policy can do this. Open TenantKeep on your iPhone to sign in again.")
    }
}

private extension TenantPulseModel.Card {
    var failedMessage: String? {
        if case .failed(let message, _) = self { return message }
        return nil
    }
}
