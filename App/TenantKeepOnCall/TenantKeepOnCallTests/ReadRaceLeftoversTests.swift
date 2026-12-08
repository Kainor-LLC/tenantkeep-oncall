import XCTest
import AuthKit
import ActionGateKit
import ConditionalAccessKit
import GroupWritesKit
import PlatformSecurity
import SecurityKit
import SignInTriageKit
@testable import TenantKeepOnCall

// Loop task L12, read race leftovers from L9's reviews.
//
// 1 (L9 review R1-4): on a fresh Security screen, a change of filter while the full read is
// out starts no load of its own. When that read answers, its rows are the old filter's, so
// the screen reads the new filter at once instead of leaving them under a footer naming it.
//
// 2 (L9 review R1-2): on the Conditional Access "who changed this" trail, the read after the
// person granted the permission, cut off, does not put back the consent line: it says the
// cancelled line with Try again.
//
// 3 (L9 review R2-1): a group run where an earlier change was requested and a later one
// stopped at the end (heard elsewhere, or met by the change) does not read the page again.

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(4)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

// MARK: - stand-ins

/// Security whose first full read waits until released. The lean list answers at once. Each
/// read answers with the rows that match the filter asked, and the full reads record it.
private final class HeldFullSecurity: SecurityProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var fullFilters: [SecurityFilter] = []
    private let release: AsyncStream<Void>
    private let releaser: AsyncStream<Void>.Continuation

    init() { (release, releaser) = AsyncStream<Void>.makeStream() }

    var fullAsked: [SecurityFilter] { lock.withLock { fullFilters } }
    func letTheFirstFullReadAnswer() { releaser.yield() }

    static let open = SecurityIncident(id: "i-open", displayName: "Suspicious sign-in", severity: .high, status: .active)
    static let resolved = SecurityIncident(id: "i-resolved", displayName: "Malware detected", severity: .medium, status: .resolved)
    static func rows(_ filter: SecurityFilter) -> [SecurityIncident] { filter.openOnly ? [open] : [open, resolved] }

    func incidents() async throws -> [SecurityIncident] { throw SecurityError.cancelled }
    func incidents(matching filter: SecurityFilter) async throws -> IncidentList {
        let first = lock.withLock { () -> Bool in
            fullFilters.append(filter)
            return fullFilters.count == 1
        }
        if first {
            for await _ in release { break }
        }
        return IncidentList(incidents: Self.rows(filter), more: nil)
    }
    func incidentSummaries(matching filter: SecurityFilter) async throws -> IncidentList? {
        IncidentList(incidents: Self.rows(filter).map {
            SecurityIncident(id: $0.id, displayName: $0.displayName, severity: $0.severity, status: $0.status, alertsIncluded: false)
        }, more: nil)
    }
    func incident(id: String) async throws -> SecurityIncident { throw SecurityError.cancelled }
    func reset() async {}
}

/// The audit trail's reads, each answered with the next of `answers`.
private final class ScriptedTrail: ConditionalAccessProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var answers: [Result<[PolicyChange], Error>]
    init(_ answers: [Result<[PolicyChange], Error>]) { self.answers = answers }
    func policies() async throws -> [ConditionalAccessPolicy] { [] }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] { [:] }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] {
        try lock.withLock { answers.removeFirst() }.get()
    }
    func reset() async {}
}

/// The demo's groups, with each change answered as told (requested unless told otherwise),
/// counting the page's reads.
private final class ScriptedGroups: GroupDirectoryProviding, @unchecked Sendable {
    let demo = DemoGroupWritesProvider(latency: .milliseconds(1))
    private let lock = NSLock()
    private var counts: [String: Int] = [:]
    private var answers: [String: ActionOutcome] = [:]
    private var sentIds: [String] = []

    func answer(_ memberId: String, with outcome: ActionOutcome) { lock.withLock { answers[memberId] = outcome } }
    func count(_ key: String) -> Int { lock.withLock { counts[key] ?? 0 } }
    var sent: [String] { lock.withLock { sentIds } }
    private func bump(_ key: String) { lock.withLock { counts[key, default: 0] += 1 } }
    private static func member(_ action: WriteAction) -> String { String(action.target.id.split(separator: "/").last ?? "") }

    func groups(of member: GroupMember) async throws -> [DirectoryGroup] { try await demo.groups(of: member) }
    func search(_ text: String) async throws -> [DirectoryGroup] { try await demo.search(text) }
    func context(administrativeUnit: String) async -> GroupWriteContext { await demo.context(administrativeUnit: administrativeUnit) }
    func facts(for group: DirectoryGroup, in context: GroupWriteContext) async -> GroupFacts { await demo.facts(for: group, in: context) }
    func run(_ action: WriteAction) async -> ActionOutcome { await send(action) }
    func resume(_ action: WriteAction, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        .failed(.confirmationExpired)
    }
    func lastLogEntry(userId: String) async -> ShiftLogEntry? { nil }

    func directoryPage(after next: URL?) async throws -> GroupDirectoryPage { try await demo.directoryPage(after: next) }
    func searchDirectory(_ text: String) async throws -> [DirectoryGroup] { try await demo.searchDirectory(text) }
    func page(for groupId: String, administrativeUnit: String) async throws -> GroupPage {
        bump("page")
        return try await demo.page(for: groupId, administrativeUnit: administrativeUnit)
    }
    func membersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        bump("membersPage")
        return try await demo.membersPage(of: groupId, after: next)
    }
    func ownersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage { try await demo.ownersPage(of: groupId, after: next) }
    func searchMembers(of groupId: String, _ text: String) async throws -> [DirectoryMember] { try await demo.searchMembers(of: groupId, text) }
    func searchDevices(_ text: String) async throws -> [DirectoryDevice] { try await demo.searchDevices(text) }
    func runEach(_ actions: [WriteAction], while allowed: @escaping @concurrent @Sendable () async -> Bool) async -> GroupChangeRun {
        await GroupChangeRun.sending(actions, while: allowed) { action, _ in await self.send(action) }
    }

    private func send(_ action: WriteAction) async -> ActionOutcome {
        let id = Self.member(action)
        lock.withLock { sentIds.append(id) }
        let outcome = lock.withLock { answers[id] } ?? .requested(requestId: "r")
        if outcome.isRequested { _ = await demo.run(action) }
        return outcome
    }
}

/// Two of the demo's colleagues who are in no demo group.
private let colleagueA = DemoSignInTriageProvider.directory[4]
private let colleagueB = DemoSignInTriageProvider.directory[5]
private func nameOf(_ user: DirectoryUser) -> String { user.displayName ?? user.id }

@MainActor
final class ReadRaceLeftoversTests: XCTestCase {

    private var savedOpenOnly: Any?
    private var savedSeverity: Any?

    override func setUp() async throws {
        await resetManagedConfiguration()
        savedOpenOnly = UserDefaults.standard.object(forKey: SecurityListModel.openOnlyKey)
        savedSeverity = UserDefaults.standard.object(forKey: SecurityListModel.severityKey)
    }

    override func tearDown() async throws {
        UserDefaults.standard.set(savedOpenOnly, forKey: SecurityListModel.openOnlyKey)
        UserDefaults.standard.set(savedSeverity, forKey: SecurityListModel.severityKey)
        await resetManagedConfiguration()
    }

    // MARK: - 1: Security, a filter changed while the first full read is out

    /// A fresh screen, "Open only" turned off while the full read is out, and that read then
    /// answered with the open incidents: the screen reads every incident at once, so the rows
    /// it ends with are the new filter's, the filter is settled, and nothing waits for the
    /// next appearance.
    func testAFilterChangedDuringTheFirstFullReadIsReadWhenThatReadAnswers() async {
        let provider = HeldFullSecurity()
        let model = SecurityListModel(provider: provider)
        model.openOnly = true
        model.severity = .all
        XCTAssertFalse(model.hasLoaded)

        let load = Task { await model.load() }
        await settle { provider.fullAsked.count == 1 }
        XCTAssertEqual(model.incidents.map(\.id), ["i-open"], "the lean rows are painted")

        model.openOnly = false
        provider.letTheFirstFullReadAnswer()
        await load.value

        XCTAssertEqual(provider.fullAsked, [SecurityFilter(openOnly: true, severity: .all),
                                            SecurityFilter(openOnly: false, severity: .all)],
                       "the new filter is read after the old one answers")
        XCTAssertEqual(model.incidents.map(\.id), ["i-open", "i-resolved"], "the new filter's rows")
        XCTAssertEqual(model.visible.map(\.id), ["i-open", "i-resolved"])
        XCTAssertFalse(model.needsLoad, "the rows on screen are the filter's")
        XCTAssertFalse(model.isLoading)
        XCTAssertNil(model.errorMessage)
        XCTAssertFalse(model.alertsMissing)
    }

    /// The other side, unchanged: no change of filter, one full read.
    func testAFullReadWithNoFilterChangeIsReadOnce() async {
        let provider = HeldFullSecurity()
        let model = SecurityListModel(provider: provider)
        model.openOnly = true
        model.severity = .all

        let load = Task { await model.load() }
        await settle { provider.fullAsked.count == 1 }
        provider.letTheFirstFullReadAnswer()
        await load.value

        XCTAssertEqual(provider.fullAsked, [SecurityFilter(openOnly: true, severity: .all)])
        XCTAssertEqual(model.incidents.map(\.id), ["i-open"])
        XCTAssertFalse(model.needsLoad)
    }

    // MARK: - 2: Conditional Access, the read after consent cut off

    private func trail(_ answers: [Result<[PolicyChange], Error>]) async throws -> ConditionalAccessDetailModel {
        let policy = try await DemoConditionalAccessProvider(latency: .milliseconds(1)).policies()[0]
        let model = ConditionalAccessDetailModel(policy: policy, provider: ScriptedTrail(answers))
        // No end heard in this window, whatever another test kept in the app's record.
        model.signInAgain.windowEnd = { nil }
        return model
    }

    /// The permission missing, granted, and the read after it cut off: the cancelled line with
    /// Try again, not the consent line and its request.
    func testATrailReadCutOffAfterConsentSaysTheCancelledLine() async throws {
        let model = try await trail([.failure(ConditionalAccessError.consentRequired), .failure(ConditionalAccessError.cancelled)])
        await model.loadChanges()
        XCTAssertTrue(model.changesNeedConsent)
        let consentLine = model.changesError

        await model.loadChangesAfterConsent()

        XCTAssertEqual(model.changesError, ConditionalAccessListModel.describe(ConditionalAccessError.cancelled))
        XCTAssertNotEqual(model.changesError, consentLine)
        XCTAssertFalse(model.changesNeedConsent, "no request for a permission already granted")
        XCTAssertFalse(model.isLoadingChanges)
        XCTAssertNil(model.changes)
    }

    /// The same read answered: the changes, with no line.
    func testATrailReadAnsweredAfterConsentShowsTheChanges() async throws {
        let change = PolicyChange(id: "a-1", activity: "Update conditional access policy", at: nil,
                                  actor: "admin@example.com", result: "success", changedProperties: [])
        let model = try await trail([.failure(ConditionalAccessError.consentRequired), .success([change])])
        await model.loadChanges()

        await model.loadChangesAfterConsent()

        XCTAssertEqual(model.changes, [change])
        XCTAssertNil(model.changesError)
        XCTAssertFalse(model.changesNeedConsent)
    }

    // MARK: - 3: the group page, an earlier change requested and the run stopped at the end

    private func openPage(_ groups: ScriptedGroups) async -> GroupPageModel {
        let page = GroupPageModel(groupId: "g-hd-vpn", provider: groups, policy: GroupWritePolicy(mode: .all, prefix: "HD-"),
                                  writesAllowed: true,
                                  searchPeople: { try await DemoSignInTriageProvider(latency: .milliseconds(1)).searchUsers(prefix: $0) },
                                  strict: { false },
                                  authenticate: { _ in .authenticated },
                                  countdownSleep: { _ in try await Task.sleep(for: .milliseconds(1)) })
        page.start()
        await page.settle()
        return page
    }

    private func add(_ people: [DirectoryUser], on page: GroupPageModel) async throws {
        page.review(adding: people)
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.lastRun != nil && !page.working }
        await page.settle()
    }

    /// The first change requested, then the end heard elsewhere, so the second's token finds
    /// nobody signed in and the run stops at consent required: the first is shown as added,
    /// the line is the end with Sign in, and the page is not read again.
    func testARequestedChangeThenConsentAfterAnEndHeardElsewhereDoesNotReadThePageAgain() async throws {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let groups = ScriptedGroups()
            groups.answer(colleagueB.id, with: .failed(.consentRequired))
            let page = await openPage(groups)
            page.signInAgain.windowEnd = { heard }
            XCTAssertEqual(groups.count("page"), 1)

            try await add([colleagueA, colleagueB], on: page)

            XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id], "\(heard)")
            XCTAssertTrue(page.members.contains { $0.id == colleagueA.id }, "\(heard): the requested change is shown")
            XCTAssertNotNil(page.note, "\(heard): the requested change is said")
            XCTAssertEqual(page.errorMessage, SessionStanding.endedSentence(heard: heard), "\(heard)")
            XCTAssertEqual(page.writeEndHeard, heard, "\(heard): Sign in beside it")
            XCTAssertEqual(groups.count("page"), 1, "\(heard): not read again")
            XCTAssertEqual(groups.count("membersPage"), 1, "\(heard): members not read again")
        }
    }

    /// The first change requested, then Microsoft's end met at the second change's token
    /// (item 18g's stop): not read again either.
    func testARequestedChangeThenTheEndDoesNotReadThePageAgain() async throws {
        let groups = ScriptedGroups()
        groups.answer(colleagueB.id, with: .failed(.sessionEnded(.home)))
        let page = await openPage(groups)
        page.signInAgain.windowEnd = { nil }

        try await add([colleagueA, colleagueB], on: page)

        XCTAssertTrue(page.members.contains { $0.id == colleagueA.id })
        XCTAssertEqual(page.errorMessage, SessionStanding.endedSentence(heard: .home))
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB)])
        XCTAssertEqual(groups.count("page"), 1, "not read again")
        XCTAssertEqual(groups.count("membersPage"), 1)
    }

    /// The other side, unchanged: the first requested and the second refused for consent with
    /// no end heard, so the person is still signed in and the page is read again.
    func testARequestedChangeThenARealConsentRefusalStillReadsThePageAgain() async throws {
        let groups = ScriptedGroups()
        groups.answer(colleagueB.id, with: .failed(.consentRequired))
        let page = await openPage(groups)
        page.signInAgain.windowEnd = { nil }

        try await add([colleagueA, colleagueB], on: page)

        XCTAssertEqual(page.errorMessage, nameOf(colleagueB) + ": " + ActionFailure.consentRequired.description)
        XCTAssertNil(page.writeEndHeard)
        XCTAssertEqual(groups.count("page"), 2, "read again")
        XCTAssertEqual(groups.count("membersPage"), 2)
    }
}
