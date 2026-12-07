import XCTest
import AuthKit
import ActionGateKit
import GroupWritesKit
import ManagedConfigKit
import PlatformSecurity
import PrivilegedAccessKit
import SignInTriageKit
@testable import TenantKeepOnCall

// The Groups module's app half (GROUPS-MODULE-PLAN.md, loop G2): the list, a group's page,
// adding several people after one review, removing one, and what the module asks Microsoft
// for. These run the screens' models, in demo data and with stand-ins for Graph, Face ID,
// the clock and the sign-in manager. Nothing here reaches Microsoft.

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(4)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

private let claims = ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#)!

/// A clock a test moves.
private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current = Date(timeIntervalSince1970: 1_800_000_000)
    var now: Date { lock.withLock { current } }
    func advance(_ seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
}

/// Face ID, stood in for: every prompt is recorded and answered as told.
private final class FaceID: @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [BiometricPurpose] = []
    var answer: BiometricGateOutcome = .authenticated
    var prompts: [BiometricPurpose] { lock.withLock { asked } }
    func ask(_ purpose: BiometricPurpose) -> BiometricGateOutcome {
        lock.withLock { asked.append(purpose) }
        return answer
    }
}

/// The demo's groups, with the writes scripted. Each change is recorded by the member it is
/// for and answered with `outcomes[memberId]`, `.requested` when not given, and a requested
/// change lands in the demo so the lists show it. A resume is answered as the gate's runner
/// answers it, by `ResumeWindow` on the test's clock, unless `resumeAnswer` says otherwise.
/// The directory's and the members' first pages can be held until cancelled.
private final class StandInGroups: GroupDirectoryProviding, @unchecked Sendable {
    let demo = DemoGroupWritesProvider(latency: .milliseconds(1))
    let clock: TestClock
    private let lock = NSLock()
    var outcomes: [String: ActionOutcome] = [:]
    var resumeAnswer: ActionOutcome?
    /// Moved on while a resume is out, as a slow sign-in moves it.
    var resumeTakes: TimeInterval = 0
    /// How long a resume is out in real time, so a test can act during the sign-in step.
    var resumeDelay: Duration = .zero
    var roleCheck: ActionOutcome?
    var holdDirectory = false
    var holdMembers = false
    var holdOwners = false
    /// The page's Conditional Access or PIM read found its permission not granted, as
    /// `GroupWritesService.page` says it (R1-1).
    var pageNeedsConsent = false
    /// Before each change is sent, so a test can act while a run is out.
    var sendDelay: Duration = .zero
    /// Members a page, so a small cap stops the fill with pages left.
    var memberPageSize = 999
    private var counts: [String: Int] = [:]
    private var sentIds: [String] = []
    private var startedIds: [String] = []
    private var resumedIds: [String] = []

    init(clock: TestClock) { self.clock = clock }

    func count(_ key: String) -> Int { lock.withLock { counts[key] ?? 0 } }
    private func bump(_ key: String) { lock.withLock { counts[key, default: 0] += 1 } }
    var sent: [String] { lock.withLock { sentIds } }
    /// Changes whose send has begun, so a test can act while one is out.
    var started: [String] { lock.withLock { startedIds } }
    var resumed: [String] { lock.withLock { resumedIds } }

    private static func member(_ action: WriteAction) -> String { String(action.target.id.split(separator: "/").last ?? "") }

    private func hold(_ key: String) async throws {
        do {
            try await Task.sleep(for: .seconds(30))
        } catch {
            bump(key + ".cancelled")
            throw error
        }
    }

    // GroupWritesProviding
    func groups(of member: GroupMember) async throws -> [DirectoryGroup] { try await demo.groups(of: member) }
    func search(_ text: String) async throws -> [DirectoryGroup] { try await demo.search(text) }
    func context(administrativeUnit: String) async -> GroupWriteContext { await demo.context(administrativeUnit: administrativeUnit) }
    func facts(for group: DirectoryGroup, in context: GroupWriteContext) async -> GroupFacts { await demo.facts(for: group, in: context) }
    func run(_ action: WriteAction) async -> ActionOutcome { await send(action) }
    func resume(_ action: WriteAction, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        lock.withLock { resumedIds.append(Self.member(action)) }
        if resumeDelay > .zero { try? await Task.sleep(for: resumeDelay) }
        let answer: ActionOutcome
        if let resumeAnswer {
            answer = resumeAnswer
        } else if ResumeWindow.isOpen(confirmedAt: confirmedAt, now: clock.now) {
            answer = .requested(requestId: "resumed")
        } else {
            answer = .failed(.confirmationExpired)
        }
        clock.advance(resumeTakes)
        if answer.isRequested { _ = await demo.run(action) }
        return answer
    }
    func lastLogEntry(userId: String) async -> ShiftLogEntry? { nil }
    func checkRoles(_ action: WriteAction) async -> ActionOutcome? { roleCheck }

    // GroupDirectoryProviding
    func directoryPage(after next: URL?) async throws -> GroupDirectoryPage {
        bump("directoryPage")
        if holdDirectory { try await hold("directoryPage") }
        return try await demo.directoryPage(after: next)
    }
    func searchDirectory(_ text: String) async throws -> [DirectoryGroup] {
        bump("searchDirectory")
        return try await demo.searchDirectory(text)
    }
    func page(for groupId: String, administrativeUnit: String) async throws -> GroupPage {
        bump("page")
        let found = try await demo.page(for: groupId, administrativeUnit: administrativeUnit)
        guard lock.withLock({ pageNeedsConsent }) else { return found }
        var facts = found.facts
        facts.pim = .unknown
        return GroupPage(group: found.group, facts: facts, ownerCount: found.ownerCount, readsNeedingConsent: true)
    }
    func membersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        bump(next == nil ? "membersFirstPage" : "membersLaterPage")
        if holdMembers { try await hold("membersPage") }
        let all = try await demo.membersPage(of: groupId, after: nil).items
        let start = next.flatMap { Int($0.lastPathComponent) } ?? 0
        let end = min(start + memberPageSize, all.count)
        let more = end < all.count ? URL(string: "https://graph.microsoft.com/v1.0/groups/" + groupId + "/members/" + String(end)) : nil
        return GroupMemberPage(items: Array(all[start..<end]), next: more)
    }
    func ownersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        bump("ownersPage")
        if holdOwners { try await hold("ownersPage") }
        return try await demo.ownersPage(of: groupId, after: next)
    }
    func searchMembers(of groupId: String, _ text: String) async throws -> [DirectoryMember] {
        bump("searchMembers")
        return try await demo.searchMembers(of: groupId, text)
    }
    func searchDevices(_ text: String) async throws -> [DirectoryDevice] {
        bump("searchDevices")
        return try await demo.searchDevices(text)
    }
    /// As `GroupWritesService.runEach` does: each change in a task of its own, so
    /// cancelling the run stops it before the next change and does not cut off the one out.
    /// The kit's own test (`testCancellingTheServicesRunLetsTheChangeInFlightFinishAndSendsNoMore`)
    /// proves the service does this over a URL stub.
    func runEach(_ actions: [WriteAction], while allowed: @escaping @concurrent @Sendable () async -> Bool) async -> GroupChangeRun {
        bump("runEach")
        return await GroupChangeRun.sending(actions, while: allowed) { action, _ in await Task { await self.send(action) }.value }
    }

    /// A send cancelled while it waits is cut off, as `GraphClient` cuts off a write.
    private func send(_ action: WriteAction) async -> ActionOutcome {
        lock.withLock { startedIds.append(Self.member(action)) }
        if sendDelay > .zero {
            do { try await Task.sleep(for: sendDelay) } catch { return .failed(.transport(status: 0)) }
        }
        let id = Self.member(action)
        lock.withLock { sentIds.append(id) }
        let outcome = lock.withLock { outcomes[id] } ?? .requested(requestId: "r")
        if outcome.isRequested { _ = await demo.run(action) }
        return outcome
    }
}

/// Two of the demo's colleagues who are in no demo group, and Jane, who is in the helpdesk one.
private let colleagueA = DemoSignInTriageProvider.directory[4]
private let colleagueB = DemoSignInTriageProvider.directory[5]
private let jane = DemoSignInTriageProvider.users[0]
private let raj = DemoSignInTriageProvider.users[1]

private func nameOf(_ user: DirectoryUser) -> String { user.displayName ?? user.id }

@MainActor
class GroupsModuleTestCase: XCTestCase {
    fileprivate var clock = TestClock()
    fileprivate var groups: StandInGroups!
    fileprivate var faceID = FaceID()
    /// Group changes on, as the page reads it each time; a test turns them off part way (S2).
    fileprivate var writesOn = true

    override func setUp() async throws {
        clock = TestClock()
        groups = StandInGroups(clock: clock)
        faceID = FaceID()
        writesOn = true
    }

    override func tearDown() async throws {
        UserDefaults.standard.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
    }

    /// A group's page over the stand-in, read. The demo's helpdesk group by default, whose
    /// changes the confirm tier covers.
    fileprivate func openPage(_ id: String = "g-hd-vpn", writes: Bool = true, mode: GroupWriteMode = .all, strict: Bool = false,
                              maxMembers: Int = GroupListFill.defaultMaxItems,
                              countdownStep: Duration = .milliseconds(1)) async -> GroupPageModel {
        let faceID = faceID
        let page = GroupPageModel(groupId: id, provider: groups, policy: GroupWritePolicy(mode: mode, prefix: "HD-"),
                                  writesAllowed: writes && self.writesOn,
                                  searchPeople: { try await DemoSignInTriageProvider(latency: .milliseconds(1)).searchUsers(prefix: $0) },
                                  strict: { strict },
                                  authenticate: { faceID.ask($0) },
                                  countdownSleep: { _ in try await Task.sleep(for: countdownStep) },
                                  now: { [clock] in clock.now },
                                  maxMembers: maxMembers)
        page.start()
        await page.settle()
        return page
    }

    fileprivate func memberIds(_ page: GroupPageModel) -> Set<String> { Set(page.members.map(\.id)) }
}

// MARK: - the list

@MainActor
final class GroupListTests: GroupsModuleTestCase {

    func testTheListShowsEveryDemoGroupInNameOrderAndFiltersByTypeAndSearch() async {
        let list = GroupDirectoryModel(provider: groups)
        list.loadIfNeeded()
        await settle { list.fill == .complete }
        XCTAssertEqual(list.fill, .complete)
        XCTAssertEqual(Set(list.entries.map(\.id)), Set(DemoGroupWritesProvider.groups.map(\.id)))
        XCTAssertEqual(list.entries.map(\.sortKey), list.entries.map(\.sortKey).sorted())
        XCTAssertEqual(list.note, "\(DemoGroupWritesProvider.groups.count) groups")

        list.kind = .distribution
        XCTAssertEqual(list.visible.map(\.id), ["g-dl"])
        list.kind = .mailEnabledSecurity
        XCTAssertEqual(list.visible.map(\.id), ["g-finance-approvers"])
        list.kind = nil
        list.query = "sales"
        list.applyQueryNow()
        XCTAssertEqual(Set(list.visible.map(\.id)), ["g-sales", "g-salesforce"])
        XCTAssertEqual(groups.count("searchDirectory"), 0, "a complete list asks Graph nothing")
        list.query = "no such group"
        list.applyQueryNow()
        XCTAssertEqual(list.searchNote, .noMatch)
    }

    /// The badges a row shows come from the group's own properties, in words.
    func testARowsBadgesAreDynamicSyncedRoleAssignableAndTeams() {
        let dynamic = DemoGroupWritesProvider.groups.first { $0.id == "g-all-staff" }!
        XCTAssertEqual(dynamic.listBadges, [.dynamic])
        XCTAssertEqual(DemoGroupWritesProvider.groups.first { $0.id == "g-sales" }!.listBadges, [.teams])
        XCTAssertEqual(DemoGroupWritesProvider.groups.first { $0.id == "g-ad-finance" }!.listBadges, [.synced])
        XCTAssertEqual(DemoGroupWritesProvider.groups.first { $0.id == "g-helpdesk-admins" }!.listBadges, [.roleAssignable])
    }

    /// Capped, as People is: the list says so, Load the rest carries on from where it
    /// stopped, and a search asks Graph for what is not loaded, saying a mail address finds
    /// only what is loaded (G1 R3-3).
    func testACappedListSaysSoSearchesGraphAndLoadsTheRest() async throws {
        let list = GroupDirectoryModel(provider: groups, maxGroups: 5)
        list.loadIfNeeded()
        await settle { if case .incomplete = list.fill { return true }; return false }
        XCTAssertEqual(list.entries.count, 5)
        XCTAssertTrue(list.canLoadTheRest)
        XCTAssertTrue(list.note?.contains("A mail address finds only the groups already loaded.") == true, list.note ?? "")

        let unloaded = DemoGroupWritesProvider.groups.map(\.id).filter { list.entry($0) == nil }
        let target = try XCTUnwrap(DemoGroupWritesProvider.groups.first { unloaded.contains($0.id) })
        list.query = target.name
        list.applyQueryNow()
        await settle { list.visible.contains { $0.id == target.id } }
        XCTAssertTrue(list.visible.contains { $0.id == target.id }, "Graph found a group the list had not reached")
        XCTAssertEqual(groups.count("searchDirectory"), 1)

        list.query = ""
        list.applyQueryNow()
        for _ in 0..<5 where list.fill != .complete { await list.loadTheRest() }
        XCTAssertEqual(list.fill, .complete)
        XCTAssertEqual(Set(list.entries.map(\.id)), Set(DemoGroupWritesProvider.groups.map(\.id)))
        XCTAssertEqual(groups.count("directoryPage"), (DemoGroupWritesProvider.groups.count + 4) / 5,
                       "each page read once: the rest carried on from where the cap stopped, not from the first page")
    }

    /// G2 (d) and (h): the list's fill is cancelled when its shell goes, on sign-out and on a
    /// change of organization, and a cancelled fill reports cancelled and asks for nothing more.
    func testACancelledListFillReportsCancelledAndAsksForNothingMore() async {
        groups.holdDirectory = true
        let list = GroupDirectoryModel(provider: groups)
        list.loadIfNeeded()
        await settle { self.groups.count("directoryPage") == 1 }
        list.cancelReads()
        await list.settle()
        XCTAssertEqual(list.lastOutcome, .cancelled)
        XCTAssertEqual(groups.count("directoryPage.cancelled"), 1)
        XCTAssertEqual(groups.count("directoryPage"), 1)
        XCTAssertTrue(list.entries.isEmpty)
        XCTAssertNil(list.errorMessage, "a cancelled fill says nothing")
    }

    /// The shell going (sign-out, a change of organization) takes the list with it, and
    /// its read in flight is cancelled rather than finishing into nothing.
    func testTheListsReadStopsWhenItsShellGoes() async {
        groups.holdDirectory = true
        var list: GroupDirectoryModel? = GroupDirectoryModel(provider: groups)
        list?.loadIfNeeded()
        await settle { self.groups.count("directoryPage") == 1 }
        weak var gone = list
        list = nil
        await settle { self.groups.count("directoryPage.cancelled") == 1 }
        XCTAssertNil(gone)
        XCTAssertEqual(groups.count("directoryPage.cancelled"), 1)
    }
}

// MARK: - a group's page

@MainActor
final class GroupPageTests: GroupsModuleTestCase {

    func testThePageShowsWhatTheGroupIsItsOwnersAndItsMembers() async {
        let page = await openPage()
        XCTAssertEqual(page.group?.name, "HD-VPN Users")
        XCTAssertEqual(page.page?.memberCount, 5)
        XCTAssertEqual(page.memberFill, .complete)
        XCTAssertEqual(memberIds(page), ["u-jane", "u-raj", "u-svc", "u-mei", "g-hd-printers"])
        XCTAssertEqual(page.members.first { $0.id == "g-hd-printers" }?.member.kind, .group)
        XCTAssertEqual(page.owners.map(\.id), ["u-raj"])
        XCTAssertEqual(page.adminCenterURL?.absoluteString.hasSuffix("/groupId/g-hd-vpn"), true)
        XCTAssertTrue(page.canAdd)
        XCTAssertTrue(page.canRemove)
        XCTAssertEqual(page.membersNote, "5 members")
    }

    /// Searching members filters what is loaded, and while they are not all loaded asks
    /// Graph too.
    func testMemberSearchFiltersAndAsksGraphOnlyWhileTheListIsPartial() async {
        let full = await openPage()
        full.memberQuery = "mei"
        full.applyMemberQueryNow()
        XCTAssertEqual(full.visibleMembers.map(\.id), ["u-mei"])
        XCTAssertEqual(groups.count("searchMembers"), 0)

        groups.memberPageSize = 2
        let capped = await openPage(maxMembers: 2)
        XCTAssertEqual(capped.memberFill, .incomplete(loaded: 2))
        XCTAssertTrue(capped.membersNote?.hasPrefix("Not every member is loaded (2 so far).") == true)
        capped.memberQuery = "tanaka"
        capped.applyMemberQueryNow()
        await settle { capped.visibleMembers.contains { $0.id == "u-mei" } }
        XCTAssertEqual(capped.visibleMembers.map(\.id), ["u-mei"])
        XCTAssertEqual(groups.count("searchMembers"), 1)
    }

    /// Group changes off in Settings, or turned off by the organization (`groupWrites` in
    /// `modules.disabled`, or `groupWrite.scope` none): the page is read-only, offers no
    /// change and sends none.
    func testWithGroupChangesOffThePageIsReadOnly() async {
        let off = await openPage(writes: false)
        XCTAssertFalse(off.canAdd)
        XCTAssertFalse(off.canRemove)
        off.beginAdding()
        off.tappedRemove(off.members[0].member)
        off.review(adding: [colleagueA])
        XCTAssertNil(off.sheet)
        XCTAssertTrue(off.changesFooter.hasPrefix("Read-only."), off.changesFooter)

        let none = await openPage(writes: true, mode: .none)
        XCTAssertFalse(none.writesAllowed, "scope none is read-only whatever the switch says")
        XCTAssertFalse(none.canAdd)
        XCTAssertTrue(none.changesFooter.contains("Your organization has turned off group changes"), none.changesFooter)
        XCTAssertTrue(groups.sent.isEmpty)
    }

    /// The organization's settings reach the module as the app reads them.
    func testTheOrganizationsSettingsHideTheModuleOrKeepItReadOnly() async {
        let settings = AppSettings.shared
        let before = settings.groupWritesEnabled
        defer { settings.groupWritesEnabled = before }
        settings.groupWritesEnabled = true

        UserDefaults.standard.set(["modules.disabled": ["groups"]], forKey: ManagedConfiguration.userDefaultsKey)
        await settle { ManagedConfigStore.shared.config.isDisabled("groups") }
        XCTAssertFalse(AppModule.groups.isEnabled)
        XCTAssertFalse(AppModule.enabled.contains(.groups))
        XCTAssertTrue(AppModule.people.isEnabled)

        UserDefaults.standard.set(["modules.disabled": ["groupWrites"]], forKey: ManagedConfiguration.userDefaultsKey)
        await settle { ManagedConfigStore.shared.config.isDisabled("groupWrites") }
        XCTAssertTrue(AppModule.groups.isEnabled, "group changes off leaves the module")
        XCTAssertFalse(settings.groupWritesEffective)

        UserDefaults.standard.set(["groupWrite.scope": "none"], forKey: ManagedConfiguration.userDefaultsKey)
        await settle { ManagedConfigStore.shared.config.groupWriteScope == .none }
        XCTAssertFalse(settings.groupWritesEffective)
        let page = await openPage(writes: true, mode: settings.groupWritePolicy.mode)
        XCTAssertFalse(page.writesAllowed)

        UserDefaults.standard.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        await settle { !ManagedConfigStore.shared.config.isManaged }
        XCTAssertTrue(AppModule.groups.isEnabled)
        XCTAssertTrue(settings.groupWritesEffective)
    }

    /// G2 (d) and (h): a page's member fill is cancelled with it, and reports cancelled.
    func testACancelledMemberFillReportsCancelled() async {
        groups.holdMembers = true
        let page = GroupPageModel(groupId: "g-hd-vpn", provider: groups, policy: GroupWritePolicy(mode: .all), writesAllowed: true)
        page.start()
        await settle { self.groups.count("membersFirstPage") == 1 }
        page.cancelReads()
        await page.settle()
        XCTAssertEqual(page.lastMemberOutcome, .cancelled)
        XCTAssertEqual(groups.count("membersPage.cancelled"), 1)
        XCTAssertNil(page.memberError)
    }

    /// G2 (g): every person in a demo group is someone the first demo customer's People
    /// has, by the address a member row opens them with, so a member row opens the right
    /// person page.
    ///
    /// Decided in G2 R1-6, and pinned here so a change to it is seen: the second demo
    /// customer (Fabrikam, `quiet`) is left as it is. Its People holds six people of its own,
    /// none in any demo group, and its Groups shows the first customer's groups and people,
    /// as its people's own Groups pages already did before G2: one `DemoGroupWritesProvider`
    /// serves both customers, on both sides. Following the customer would take a second demo
    /// group directory with its own members, wired per customer on both sides, which is more
    /// than this change. So in Fabrikam a member row fills People's search and finds nobody,
    /// and Add members searches Fabrikam's six. Screenshots use the first customer.
    func testEveryPersonInADemoGroupIsInTheFirstCustomersPeopleAndTheSecondIsLeftAsItIs() async throws {
        let addresses = Set(DemoSignInTriageProvider.directory.compactMap(\.userPrincipalName))
        let secondCustomer = Set(DemoSignInTriageProvider.quietDirectory.compactMap(\.userPrincipalName))
        let demo = DemoGroupWritesProvider(latency: .milliseconds(1))
        for group in DemoGroupWritesProvider.groups {
            let members = try await demo.membersPage(of: group.id, after: nil).items + (try await demo.ownersPage(of: group.id, after: nil).items)
            for person in members where person.isPerson {
                XCTAssertTrue(addresses.contains(person.userPrincipalName ?? ""), group.id + ": " + person.title)
                XCTAssertEqual(DemoSignInTriageProvider.directory.first { $0.userPrincipalName == person.userPrincipalName }?.displayName,
                               person.displayName, "the same name on both pages")
                XCTAssertFalse(secondCustomer.contains(person.userPrincipalName ?? ""),
                               "the second customer's Groups is the first's, as decided in R1-6; if this fails, the decision changed and its comment should too")
            }
        }
    }

    /// R1-7: the page going (another group opened, the shell rebuilt on sign-out or a change
    /// of organization) takes its member and owner fills with it, cancelled rather than
    /// finishing into nothing.
    func testThePagesMemberAndOwnerReadsStopWhenThePageGoes() async {
        groups.holdMembers = true
        groups.holdOwners = true
        var page: GroupPageModel? = GroupPageModel(groupId: "g-hd-vpn", provider: groups, policy: GroupWritePolicy(mode: .all), writesAllowed: true)
        page?.start()
        await settle { self.groups.count("membersFirstPage") == 1 && self.groups.count("ownersPage") == 1 }
        weak var gone = page
        page = nil
        await settle { self.groups.count("membersPage.cancelled") == 1 && self.groups.count("ownersPage.cancelled") == 1 }
        XCTAssertNil(gone)
        XCTAssertEqual(groups.count("membersPage.cancelled"), 1)
        XCTAssertEqual(groups.count("ownersPage.cancelled"), 1)
    }
}

// MARK: - adding several

@MainActor
final class GroupAddMembersTests: GroupsModuleTestCase {

    /// One review names everyone chosen, says who will not be added and why, and the
    /// warnings once.
    func testTheReviewNamesEachPersonAndWhichAreRefused() async throws {
        let page = await openPage()
        page.beginAdding()
        let adding = try XCTUnwrap(page.addingModel)
        adding.query = "ja"
        await adding.searchNow()
        XCTAssertFalse(adding.results.isEmpty, "the people search answers")
        page.review(adding: [colleagueA, colleagueB, jane])
        let review = try XCTUnwrap(page.reviewing).review
        XCTAssertEqual(review.changes.map(\.member.userId), [colleagueA.id, colleagueB.id, jane.id])
        XCTAssertEqual(review.toSend.map(\.member.userId), [colleagueA.id, colleagueB.id])
        XCTAssertEqual(review.refused.first?.reviewLine, "Jane Okafor will not be added. Already a member of HD-VPN Users.")
        XCTAssertEqual(review.changes[0].reviewLine, nameOf(colleagueA) + " will be added.")
        XCTAssertEqual(review.tier, .confirm)
    }

    /// A group the policy refuses offers no add, and says why.
    func testAGroupThePolicyRefusesOffersNoAdd() async {
        let dynamic = await openPage("g-all-staff")
        XCTAssertFalse(dynamic.canAdd)
        XCTAssertEqual(dynamic.addDecision?.blockedReason, "Dynamic group: its rule decides the members.")
        dynamic.beginAdding()
        XCTAssertNil(dynamic.sheet)
    }

    /// Several at once: one confirmation, one Face ID, one undo for all of them, then each
    /// sent and logged on its own, and the page shows them.
    func testAddingSeveralTakesOneFaceIDAndOneUndoAndSendsEach() async throws {
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB, jane])
        let item = try XCTUnwrap(page.reviewing)
        page.reviewed(item)
        page.reviewed(item)
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(faceID.prompts, [.groupChange(adding: true, member: "2 people", group: "HD-VPN Users")])
        XCTAssertEqual(groups.count("runEach"), 1, "one confirmation, one run")
        XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id], "each sent once, Jane not at all")
        XCTAssertEqual(page.note, nameOf(colleagueA) + " added to HD-VPN Users. " + nameOf(colleagueB) + " added to HD-VPN Users. Access can take a few minutes to follow.")
        XCTAssertTrue(page.notSentNames.isEmpty)
        XCTAssertNil(page.errorMessage)
        XCTAssertTrue(memberIds(page).isSuperset(of: [colleagueA.id, colleagueB.id]))
    }

    /// Undo in the countdown sends nobody.
    func testUndoSendsNobody() async throws {
        let page = await openPage(countdownStep: .milliseconds(20))
        page.review(adding: [colleagueA, colleagueB])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.undoing != nil }
        XCTAssertNotNil(page.undoing)
        page.undo()
        await settle { page.undoing == nil }
        XCTAssertTrue(groups.sent.isEmpty)
        XCTAssertEqual(page.note, "Add members cancelled. Nothing was sent.")
    }

    /// Face ID not passed: nothing is sent.
    func testWithoutFaceIDNothingIsSent() async throws {
        faceID.answer = .cancelledByUser
        let page = await openPage()
        page.review(adding: [colleagueA])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.errorMessage != nil }
        XCTAssertEqual(page.errorMessage, "Not confirmed. Nothing was sent.")
        XCTAssertTrue(groups.sent.isEmpty)
    }

    /// The destructive tier, here under the organization's strict confirmation, asks for
    /// the group's name typed back before Face ID.
    func testAStrictAddAsksForTheTypedNameFirst() async throws {
        let page = await openPage(strict: true)
        page.review(adding: [colleagueA])
        let item = try XCTUnwrap(page.reviewing)
        page.reviewed(item)
        XCTAssertEqual(page.typing?.id, item.id)
        XCTAssertTrue(faceID.prompts.isEmpty)
        page.typedName = "hd-vpn users"
        await page.typedConfirmed(item)
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(faceID.prompts.count, 1)
        XCTAssertEqual(groups.sent, [colleagueA.id])
    }

    /// G2 (b): a run that stops for a role to activate names everyone not sent.
    func testARunStoppedForARoleNamesEveryoneNotSent() async throws {
        groups.outcomes[colleagueA.id] = .needsActivation(eligible: [])
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(groups.sent, [colleagueA.id])
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueA), nameOf(colleagueB)])
        XCTAssertTrue(page.errorMessage?.contains("Your groups role isn't active.") == true, page.errorMessage ?? "")
        XCTAssertNil(page.note)
        XCTAssertEqual(groups.count("page"), 1, "nothing changed and nothing failed: the page is not read again")
    }

    /// G2 (b): a run the app leaving the screen stops names who was not sent.
    func testARunStoppedByLeavingTheAppNamesWhoWasNotSent() async throws {
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB])
        let item = try XCTUnwrap(page.reviewing)
        groups.sendDelay = .milliseconds(300)
        page.reviewed(item)
        // The first change is out.
        await settle { self.groups.started.count == 1 }
        page.abandonChallenge()
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(groups.sent, [colleagueA.id], "the change in flight finishes; the next is not sent")
        XCTAssertEqual(page.lastRun?.sent.map(\.outcome), [.requested(requestId: "r")], "answered, not cut off")
        XCTAssertEqual(page.lastRun?.notSent.count, 1)
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB)])
        XCTAssertTrue(page.errorMessage?.contains("Stopped when TenantKeep left the screen.") == true, page.errorMessage ?? "")
    }

    /// G2 (b) and (c): a sign-in step part way names who is not sent yet; Continue sign-in
    /// sends the one that met it and then the rest, while the five minutes from the
    /// confirmation are open.
    func testAfterASignInStepTheRestAreSentWhileTheConfirmationStands() async throws {
        let colleagueC = DemoSignInTriageProvider.directory[6]
        groups.outcomes[colleagueB.id] = .challenged(claims)
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB, colleagueC])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }
        XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id])
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB), nameOf(colleagueC)])
        XCTAssertEqual(page.pendingChallenge?.rest.count, 1)
        XCTAssertTrue(page.errorMessage?.contains("Microsoft wants a fresh sign-in step") == true)

        groups.outcomes[colleagueB.id] = nil
        clock.advance(60)
        await page.continueSignIn()
        XCTAssertEqual(groups.resumed, [colleagueB.id])
        XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id, colleagueC.id], "the rest sent after the resume, each once")
        XCTAssertNil(page.pendingChallenge)
        XCTAssertTrue(page.notSentNames.isEmpty)
        XCTAssertTrue(page.toConfirmAgain.isEmpty)
        XCTAssertTrue(page.note?.contains(nameOf(colleagueC) + " added") == true, page.note ?? "")
    }

    /// G2 (c): once the five minutes from the confirmation have passed, the rest are not
    /// sent: they are offered for review again, and a review is a new confirmation.
    func testAfterFiveMinutesTheRestWaitForANewConfirmation() async throws {
        let colleagueC = DemoSignInTriageProvider.directory[6]
        groups.outcomes[colleagueA.id] = .challenged(claims)
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB, colleagueC])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }
        XCTAssertEqual(groups.sent, [colleagueA.id])

        // The resume is sent at four minutes and the sign-in takes two more.
        clock.advance(4 * 60)
        groups.resumeTakes = 2 * 60
        await page.continueSignIn()
        XCTAssertEqual(groups.resumed, [colleagueA.id])
        XCTAssertEqual(groups.sent, [colleagueA.id], "nothing after the resume: the confirmation ran out")
        XCTAssertEqual(page.toConfirmAgain.map(\.userId), [colleagueB.id, colleagueC.id])
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB), nameOf(colleagueC)])
        XCTAssertTrue(page.errorMessage?.hasPrefix("More than five minutes passed since you confirmed") == true, page.errorMessage ?? "")

        page.reviewTheRestAgain()
        let again = try XCTUnwrap(page.reviewing).review
        XCTAssertEqual(again.toSend.map(\.member.userId), [colleagueB.id, colleagueC.id])
        XCTAssertEqual(groups.sent, [colleagueA.id], "a review sends nothing by itself")
    }

    /// G2 (c): a resume past the five minutes sends nothing, and everyone waits for a new
    /// confirmation.
    func testAResumePastFiveMinutesSendsNothing() async throws {
        groups.outcomes[colleagueA.id] = .challenged(claims)
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }
        clock.advance(6 * 60)
        await page.continueSignIn()
        XCTAssertEqual(groups.sent, [colleagueA.id])
        XCTAssertEqual(page.toConfirmAgain.map(\.userId), [colleagueA.id, colleagueB.id])
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueA), nameOf(colleagueB)],
                       "the person whose change met the sign-in step is named too (R1-5)")
        XCTAssertTrue(page.errorMessage?.hasPrefix("More than five minutes passed since you confirmed, so these people were") == true, page.errorMessage ?? "")
    }

    /// S1 (Connor, "Send the rest"): the sign-in step can itself send TenantKeep to the
    /// background, so going there while the resume is out is not leaving the app. The rest
    /// are sent once it answers, and a sign-in step met later in the rest still offers
    /// Continue sign-in.
    func testGoingToTheBackgroundDuringTheSignInStepStillSendsTheRest() async throws {
        let colleagueC = DemoSignInTriageProvider.directory[6]
        groups.outcomes[colleagueA.id] = .challenged(claims)
        groups.outcomes[colleagueC.id] = .challenged(claims)
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB, colleagueC])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }
        XCTAssertEqual(groups.sent, [colleagueA.id])

        groups.resumeDelay = .milliseconds(300)
        let resuming = Task { await page.continueSignIn() }
        await settle { !self.groups.resumed.isEmpty }
        XCTAssertTrue(page.working, "the resume is out")
        page.abandonChallenge()
        await resuming.value
        XCTAssertEqual(groups.resumed, [colleagueA.id])
        XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id, colleagueC.id], "the rest sent once the resume answered")
        XCTAssertNotNil(page.pendingChallenge, "the later sign-in step offers Continue sign-in")
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueC)])
        XCTAssertTrue(page.errorMessage?.contains("Microsoft wants a fresh sign-in step") == true, page.errorMessage ?? "")
        XCTAssertFalse(page.errorMessage?.contains(PersonGroupsModel.notSentLine) == true, page.errorMessage ?? "")
    }

    /// S1: leaving the app once the rest are being sent stops the run before its next change.
    func testLeavingTheAppWhileTheRestAreSentStopsTheRun() async throws {
        let colleagueC = DemoSignInTriageProvider.directory[6]
        groups.outcomes[colleagueA.id] = .challenged(claims)
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB, colleagueC])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }

        groups.sendDelay = .milliseconds(400)
        let resuming = Task { await page.continueSignIn() }
        // The rest's first change is out.
        await settle { self.groups.started == [colleagueA.id, colleagueB.id] }
        page.abandonChallenge()
        await resuming.value
        XCTAssertEqual(groups.resumed, [colleagueA.id])
        XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id], "the change in flight finishes; the next is not sent")
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueC)])
        XCTAssertTrue(page.errorMessage?.contains("Stopped when TenantKeep left the screen.") == true, page.errorMessage ?? "")
    }

    /// S2: group changes turned off while the sign-in step is out. Microsoft's answer to the
    /// resumed change is kept; nobody after it is sent.
    func testGroupChangesTurnedOffDuringTheSignInStepSendNoMore() async throws {
        let colleagueC = DemoSignInTriageProvider.directory[6]
        groups.outcomes[colleagueA.id] = .challenged(claims)
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB, colleagueC])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }

        groups.resumeDelay = .milliseconds(300)
        let resuming = Task { await page.continueSignIn() }
        await settle { !self.groups.resumed.isEmpty }
        writesOn = false
        await resuming.value
        XCTAssertEqual(groups.resumed, [colleagueA.id])
        XCTAssertEqual(groups.sent, [colleagueA.id], "nobody after the resume")
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB), nameOf(colleagueC)])
        XCTAssertEqual(page.errorMessage, GroupPageModel.turnedOffPartWayLine)
        XCTAssertTrue(page.note?.contains(nameOf(colleagueA) + " added") == true, page.note ?? "")
    }

    /// S2: turned off during a sign-in step that also ran past the five minutes. Group
    /// changes being off is what is said, and nobody is offered for review again.
    func testGroupChangesTurnedOffDuringALongSignInStepOfferNoReviewAgain() async throws {
        groups.outcomes[colleagueA.id] = .challenged(claims)
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }

        clock.advance(4 * 60)
        groups.resumeTakes = 2 * 60
        groups.resumeDelay = .milliseconds(300)
        let resuming = Task { await page.continueSignIn() }
        await settle { !self.groups.resumed.isEmpty }
        writesOn = false
        await resuming.value
        XCTAssertEqual(groups.sent, [colleagueA.id])
        XCTAssertTrue(page.toConfirmAgain.isEmpty, "nothing to review while group changes are off")
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB)])
        XCTAssertEqual(page.errorMessage, GroupPageModel.turnedOffPartWayLine)
    }

    /// S2: group changes turned off between members of a run. The change out is answered;
    /// the next is not sent.
    func testGroupChangesTurnedOffPartWayThroughARunSendNoMore() async throws {
        let colleagueC = DemoSignInTriageProvider.directory[6]
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB, colleagueC])
        groups.sendDelay = .milliseconds(300)
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { self.groups.started.count == 1 }
        writesOn = false
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(groups.sent, [colleagueA.id], "the change out finishes; nobody after it is sent")
        XCTAssertEqual(page.lastRun?.notSent.count, 2)
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB), nameOf(colleagueC)])
        XCTAssertEqual(page.errorMessage, GroupPageModel.turnedOffPartWayLine)
    }

    /// G2 (e): after a change the page and its members are read again; and when every change
    /// failed, since a group deleted or changed since the page loaded refuses each alike.
    func testThePageIsReadAgainAfterAChangeAndWhenEveryChangeFailed() async throws {
        let page = await openPage()
        XCTAssertEqual(groups.count("page"), 1)
        XCTAssertEqual(groups.count("membersFirstPage"), 1)
        page.review(adding: [colleagueA])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { self.groups.count("page") == 2 && self.groups.count("membersFirstPage") == 2 }
        XCTAssertEqual(groups.count("page"), 2)
        XCTAssertEqual(groups.count("membersFirstPage"), 2)

        await settle { !page.working && page.memberFill == .complete }
        groups.outcomes[colleagueB.id] = .failed(.notFound)
        let colleagueC = DemoSignInTriageProvider.directory[6]
        groups.outcomes[colleagueC.id] = .failed(.badRequest(code: nil))
        page.review(adding: [colleagueB, colleagueC])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { self.groups.count("page") == 3 }
        XCTAssertEqual(groups.count("page"), 3, "every change failed: read again")
        XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id, colleagueC.id], "one person's refusal does not stop the rest")
        XCTAssertTrue(page.errorMessage?.hasPrefix("Not added. ") == true, page.errorMessage ?? "")
    }
}

// MARK: - removing one

@MainActor
final class GroupRemoveMemberTests: GroupsModuleTestCase {

    /// Remove from the row: the review, and in the confirm tier, as from a person's page,
    /// the change is sent on the confirmation with no Face ID; the member leaves the list.
    func testRemovingAMemberIsReviewedSentOnceAndLeavesTheList() async throws {
        let page = await openPage()
        let mei = try XCTUnwrap(page.members.first { $0.id == "u-mei" }?.member)
        page.tappedRemove(mei)
        let item = try XCTUnwrap(page.reviewing)
        XCTAssertEqual(item.review.changes.map(\.reviewLine), ["Mei Tanaka will be removed."])
        page.reviewed(item)
        page.reviewed(item)
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(groups.sent, ["u-mei"])
        XCTAssertTrue(faceID.prompts.isEmpty, "the confirm tier, as from a person's page")
        XCTAssertFalse(memberIds(page).contains("u-mei"))
        XCTAssertEqual(page.note, "Mei Tanaka removed from HD-VPN Users.")
    }

    /// Strict: the typed name, Face ID and the undo, as from a person's page.
    func testAStrictRemovalAsksForTheTypedNameFaceIDAndTheUndo() async throws {
        let page = await openPage(strict: true, countdownStep: .milliseconds(20))
        let raj = try XCTUnwrap(page.members.first { $0.id == "u-raj" }?.member)
        page.tappedRemove(raj)
        let item = try XCTUnwrap(page.reviewing)
        page.reviewed(item)
        XCTAssertNotNil(page.typing)
        page.typedName = "HD-VPN Users"
        let confirming = Task { await page.typedConfirmed(item) }
        await settle { page.undoing != nil }
        XCTAssertEqual(faceID.prompts, [.groupChange(adding: false, member: "Raj Patel", group: "HD-VPN Users")])
        page.undo()
        await confirming.value
        XCTAssertTrue(groups.sent.isEmpty)
        XCTAssertEqual(page.note, "Remove member cancelled. Nothing was sent.")
    }

    /// Removing a nested group stays refused (G3: a device is removed, a group, an app or a
    /// contact is changed in Entra).
    func testAMemberWhoIsNeitherAPersonNorADeviceIsRefused() async throws {
        let page = await openPage()
        let printers = try XCTUnwrap(page.members.first { $0.id == "g-hd-printers" }?.member)
        page.tappedRemove(printers)
        let item = try XCTUnwrap(page.reviewing)
        XCTAssertTrue(item.review.toSend.isEmpty)
        XCTAssertEqual(item.review.refused.first?.refusal, GroupChangeReview.onlyPeopleAndDevices)
        XCTAssertEqual(item.review.refused.first?.refusal, "Only people and devices are changed here. Change other members in Entra.")
        page.reviewed(item)
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertFalse(page.working)
        XCTAssertTrue(groups.sent.isEmpty)
    }

    /// G2 (e): a removal is judged against the members only when they were read to the end;
    /// otherwise Graph decides.
    func testARemovalIsJudgedAgainstTheMembersOnlyWhenTheyAreAllLoaded() async throws {
        let stranger = DirectoryMember(id: colleagueA.id, displayName: nameOf(colleagueA), userPrincipalName: colleagueA.userPrincipalName)
        let full = await openPage()
        XCTAssertEqual(full.knownMembersForRemoval, memberIds(full))
        full.tappedRemove(stranger)
        XCTAssertEqual(full.reviewing?.review.refused.first?.refusal, GroupChangeReview.notAMember(full.page!.group))

        groups.memberPageSize = 2
        let capped = await openPage(maxMembers: 2)
        XCTAssertNil(capped.knownMembersForRemoval)
        capped.tappedRemove(stranger)
        XCTAssertEqual(capped.reviewing?.review.toSend.count, 1, "not all loaded: Graph decides")
    }

    /// A removal met by a sign-in step offers Continue sign-in, which sends it once.
    func testARemovalMetByASignInStepIsSentOnceOnContinue() async throws {
        groups.outcomes["u-raj"] = .challenged(claims)
        let page = await openPage()
        page.tappedRemove(try XCTUnwrap(page.members.first { $0.id == "u-raj" }?.member))
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }
        XCTAssertEqual(page.notSentNames, ["Raj Patel"])
        await page.continueSignIn()
        await page.continueSignIn()
        XCTAssertEqual(groups.resumed, ["u-raj"])
        XCTAssertEqual(page.note, "Raj Patel removed from HD-VPN Users.")
        XCTAssertFalse(memberIds(page).contains("u-raj"))
    }
}

// MARK: - what the module asks Microsoft for

/// The sign-in manager, stood in for: signed in as one person, every token given, each
/// request kept.
private actor AskingSignIn: AppSignIn {
    struct Ask: Equatable { let scopes: [String]; let interactive: Bool }
    private(set) var asks: [Ask] = []
    /// The answer to a request for these scopes, when it is refused.
    private let refusing: @Sendable ([String]) -> AuthError?
    /// The organization worked in, when it is not the person's own (a customer's).
    private let operating: String?
    init(refusing: @escaping @Sendable ([String]) -> AuthError? = { _ in nil }, operating: String? = nil) {
        self.refusing = refusing
        self.operating = operating
    }
    private let person = AdminAccount(id: "a.t", tenantId: "11111111-1111-4111-8111-111111111111", username: "admin@contoso.com")

    var currentAccount: AdminAccount? { person }
    var operatingTenantId: String? { operating ?? person.tenantId }
    var currentSession: (account: AdminAccount, session: Int)? { (person, 0) }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var lastSessionStanding: SessionStanding? { nil }
    var grantedReadScopes: [String]? { nil }
    var pendingReadUpdate: ReadUpdate? { nil }
    func restoreSession() async -> AdminAccount? { nil }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        throw AuthError.userCancelled
    }
    func refuseSignIn(account: AdminAccount) async throws {}
    func refuseRestore(account: AdminAccount) async throws {}
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async {}
    func forgetEveryone() async -> Bool { true }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        asks.append(Ask(scopes: scopes, interactive: allowInteractive))
        if let refusal = refusing(scopes) { throw refusal }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { nil }
}

@MainActor
final class GroupsConsentTests: XCTestCase {

    /// G2 (a), the BitLocker pattern: the Groups module asks for its reads, through the
    /// read-only registration, with Microsoft's prompt, and never for the write, with group
    /// changes on or off. The three of the brief, and `User.ReadBasic.All` for the people
    /// search Add members makes (R1-2), which the read-only registration already holds.
    func testTheModuleAsksForItsReadsAndNeverTheWrite() async throws {
        let settings = AppSettings.shared
        let before = settings.groupWritesEnabled
        defer { settings.groupWritesEnabled = before }
        for writesOn in [false, true] {
            settings.groupWritesEnabled = writesOn
            let signIn = AskingSignIn()
            let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: .shared, signIn: signIn)
            let refusal = await root.requestGroupsConsent()
            XCTAssertNil(refusal)
            let asks = await signIn.asks
            XCTAssertEqual(asks.count, 1, "\(asks)")
            let asked = Set(asks.flatMap(\.scopes))
            XCTAssertEqual(asked, ["Directory.Read.All", "Policy.Read.All", "PrivilegedEligibilitySchedule.Read.AzureADGroup", "User.ReadBasic.All"])
            XCTAssertFalse(asked.contains(GroupWriteScopes.write), "writes on: \(writesOn)")
            XCTAssertTrue(asks.allSatisfy(\.interactive))
            XCTAssertEqual(try ScopeRouter.registration(for: Array(asked)), .read)
        }
    }
}

// MARK: - a permission not granted (R1-1, R1-2)

/// The module's permission request, stood in for: every ask counted and answered as told.
@MainActor
private final class ConsentAsks {
    var count = 0
    var refusal: String?
    var granted: (() -> Void)?
    func ask() async -> String? {
        count += 1
        if refusal == nil { granted?() }
        return refusal
    }
}

/// A people search that answers as the organization has it: no permission until granted.
private final class PeopleSearch: @unchecked Sendable {
    private let lock = NSLock()
    private var allowed = false
    private var asked = 0
    var calls: Int { lock.withLock { asked } }
    func grant() { lock.withLock { allowed = true } }
    func search(_ text: String) async throws -> [DirectoryUser] {
        let ok = lock.withLock { asked += 1; return allowed }
        guard ok else { throw SignInTriageError.consentRequired }
        return try await DemoSignInTriageProvider(latency: .milliseconds(1)).searchUsers(prefix: text)
    }
}

@MainActor
final class GroupsPermissionTests: GroupsModuleTestCase {

    /// R1-1: the organization granted the directory read and not PIM for groups (or the
    /// policies). The list loads and asks for nothing; the group's page says what it could
    /// not check and offers the module's permission request, which reads the page again.
    /// The same page model opens from a person's groups, with the same request.
    func testAPageWhosePIMOrPolicyReadNeedsPermissionOffersTheRequest() async {
        let list = GroupDirectoryModel(provider: groups)
        list.loadIfNeeded()
        await settle { list.fill == .complete }
        XCTAssertEqual(list.fill, .complete)
        XCTAssertFalse(list.lastFailureWasConsent, "the list's own read needs nothing more")

        groups.pageNeedsConsent = true
        let asks = ConsentAsks()
        let stand: StandInGroups = groups
        asks.granted = { stand.pageNeedsConsent = false }
        let page = GroupPageModel(groupId: "g-hd-vpn", provider: groups, policy: GroupWritePolicy(mode: .all), writesAllowed: false,
                                  requestConsent: { await asks.ask() })
        page.start()
        await page.settle()
        XCTAssertEqual(page.page?.facts.pim, .unknown)
        XCTAssertNil(page.pageError)
        XCTAssertTrue(page.offersPermissionRequest, "offered with group changes off too")

        asks.refusal = "Not approved."
        await page.requestPermission()
        XCTAssertEqual(page.permissionRefusal, "Not approved.")
        XCTAssertTrue(page.offersPermissionRequest)
        XCTAssertEqual(groups.count("page"), 1, "a refusal reads nothing again")

        asks.refusal = nil
        await page.requestPermission()
        XCTAssertEqual(asks.count, 2)
        XCTAssertEqual(groups.count("page"), 2, "read again once granted")
        XCTAssertFalse(page.offersPermissionRequest)
        XCTAssertNotEqual(page.page?.facts.pim, .unknown)
    }

    /// In demo there is no request to make, and nothing is offered.
    func testWithoutARequestToMakeNothingIsOffered() async {
        groups.pageNeedsConsent = true
        let page = await openPage()
        XCTAssertTrue(page.page?.readsNeedingConsent == true)
        XCTAssertFalse(page.offersPermissionRequest)
    }

    /// R1-2: Add members searches people with `User.ReadBasic.All`. Where the organization
    /// never approved it, the sheet says so and offers the module's request, which holds it,
    /// then searches again; it never says only "hasn't granted permission" with no way on.
    func testAPeopleSearchWithoutPermissionOffersTheRequestAndSearchesAgain() async throws {
        let people = PeopleSearch()
        let asks = ConsentAsks()
        asks.granted = { people.grant() }
        let page = GroupPageModel(groupId: "g-hd-vpn", provider: groups, policy: GroupWritePolicy(mode: .all, prefix: "HD-"), writesAllowed: true,
                                  searchPeople: { try await people.search($0) }, requestConsent: { await asks.ask() })
        page.start()
        await page.settle()
        page.beginAdding()
        let adding = try XCTUnwrap(page.addingModel)
        adding.query = "ja"
        await adding.searchNow()
        XCTAssertEqual(adding.problem, AddMembersModel.consentLine)
        XCTAssertTrue(adding.offersPermissionRequest)
        XCTAssertTrue(adding.results.isEmpty)
        XCTAssertFalse(adding.foundNobody, "a search refused for a permission has not found that nobody matches")

        await adding.requestPermission()
        XCTAssertEqual(asks.count, 1)
        XCTAssertEqual(people.calls, 2, "searched again once granted")
        XCTAssertNil(adding.problem)
        XCTAssertFalse(adding.offersPermissionRequest)
        XCTAssertFalse(adding.results.isEmpty)

        // In demo, with no request to make, the line stays and no button is offered.
        let demoSheet = AddMembersModel(search: { _ in throw SignInTriageError.consentRequired }, members: [])
        demoSheet.query = "ja"
        await demoSheet.searchNow()
        XCTAssertEqual(demoSheet.problem, AddMembersModel.consentLine)
        XCTAssertFalse(demoSheet.offersPermissionRequest)
    }

    /// G2 R2-1: the sheet says nobody matches only when the search for the text on screen
    /// answered with nobody. Not while a search is out, not when one failed, not for text
    /// typed since. A search cut short by shortening the text no longer leaves "Searching".
    func testNobodyMatchesIsSaidOnlyWhenTheSearchAnsweredWithNobody() async throws {
        let nobody = AddMembersModel(search: { _ in [] }, members: [])
        nobody.query = "zz"
        XCTAssertFalse(nobody.foundNobody, "not searched yet")
        await nobody.searchNow()
        XCTAssertTrue(nobody.foundNobody)
        nobody.query = "zzq"
        XCTAssertFalse(nobody.foundNobody, "the text on screen has not been searched")

        let offline = AddMembersModel(search: { _ in throw SignInTriageError.transport(status: 0) }, members: [])
        offline.query = "ja"
        await offline.searchNow()
        XCTAssertNotNil(offline.problem)
        XCTAssertFalse(offline.foundNobody, "a failed search has not found that nobody matches")

        let held = AddMembersModel(search: { _ in try await Task.sleep(for: .seconds(5)); return [] }, members: [])
        held.query = "ja"
        let out = Task { await held.searchNow() }
        let deadline = Date().addingTimeInterval(2)
        while !held.searching, Date() < deadline { try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertTrue(held.searching)
        XCTAssertFalse(held.foundNobody, "a search still out has not found that nobody matches")
        held.query = "j"
        await held.searchNow()
        await out.value
        XCTAssertFalse(held.searching, "shortening the text ends the search on screen")
    }
}

// MARK: - Settings or the organization changing while a page is open (R1-3)

@MainActor
final class GroupSettingsWhileOpenTests: GroupsModuleTestCase {

    /// The page reads the switch and the policy when it decides and when it sends, so
    /// turning group changes off while a page is open (Settings, or the organization's
    /// `groupWrite.scope` none) stops what it offers and what was confirmed before, and
    /// turning them on reaches the page without opening it again.
    func testTurningGroupChangesOffOrOnReachesAnOpenPage() async throws {
        let settings = AppSettings.shared
        let (enabledBefore, modeBefore) = (settings.groupWritesEnabled, settings.groupWriteMode)
        defer {
            settings.groupWritesEnabled = enabledBefore
            settings.groupWriteMode = modeBefore
            // Also here, so a failed assertion below cannot leave the managed scope set.
            UserDefaults.standard.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        }
        settings.groupWritesEnabled = true
        settings.groupWriteMode = .all
        let faceID = faceID
        let page = GroupPageModel(groupId: "g-hd-vpn", provider: groups, policy: settings.groupWritePolicy,
                                  writesAllowed: settings.groupWritesEffective,
                                  searchPeople: { try await DemoSignInTriageProvider(latency: .milliseconds(1)).searchUsers(prefix: $0) },
                                  strict: { false }, authenticate: { faceID.ask($0) },
                                  countdownSleep: { _ in try await Task.sleep(for: .milliseconds(1)) })
        page.start()
        await page.settle()
        XCTAssertTrue(page.canAdd)
        XCTAssertTrue(page.canRemove)

        // A review open, then Settings turns group changes off, then the confirmation.
        page.review(adding: [colleagueA])
        let item = try XCTUnwrap(page.reviewing)
        settings.groupWritesEnabled = false
        XCTAssertFalse(page.canAdd)
        XCTAssertFalse(page.canRemove)
        XCTAssertTrue(page.changesFooter.hasPrefix("Read-only."), page.changesFooter)
        page.reviewed(item)
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertTrue(faceID.prompts.isEmpty, "no Face ID for a change that will not be sent")
        XCTAssertTrue(groups.sent.isEmpty)
        XCTAssertEqual(page.errorMessage, GroupPageModel.turnedOffLine)
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueA)])
        page.tappedRemove(try XCTUnwrap(page.members.first { $0.id == "u-mei" }?.member))
        XCTAssertNil(page.sheet)

        // On again: the same page offers changes, with nothing reopened.
        settings.groupWritesEnabled = true
        XCTAssertTrue(page.canAdd)
        XCTAssertTrue(page.canRemove)

        // A removal confirmed in the confirm tier, then the organization sets the scope to none.
        page.tappedRemove(try XCTUnwrap(page.members.first { $0.id == "u-mei" }?.member))
        let removal = try XCTUnwrap(page.reviewing)
        UserDefaults.standard.set(["groupWrite.scope": "none"], forKey: ManagedConfiguration.userDefaultsKey)
        await settle { ManagedConfigStore.shared.config.groupWriteScope == .none }
        XCTAssertFalse(page.writesAllowed)
        XCTAssertFalse(page.canRemove)
        XCTAssertTrue(page.changesFooter.contains("Your organization has turned off group changes"), page.changesFooter)
        page.reviewed(removal)
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertTrue(groups.sent.isEmpty, "nothing sent after the organization turned group changes off")
        UserDefaults.standard.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        await settle { !ManagedConfigStore.shared.config.isManaged }
    }
}

// MARK: - devices in a group (G3)

@MainActor
final class GroupDevicesTests: GroupsModuleTestCase {

    private let front01 = DemoGroupWritesProvider.devices.first { $0.id == "d-desktop-front01" }!
    private let front02 = DemoGroupWritesProvider.devices.first { $0.id == "d-desktop-front02" }!
    private let printer = DemoGroupWritesProvider.devices.first { $0.id == "d-prn-301" }!

    /// The group's page lists its device members as devices.
    func testThePageListsDeviceMembersWithTheirKind() async {
        let page = await openPage("g-hd-printers")
        let devices = page.members.filter { $0.member.kind == .device }
        XCTAssertEqual(Set(devices.map(\.id)), ["d-prn-301", "d-ws-lab-009"])
        XCTAssertTrue(devices.allSatisfy { $0.member.kindLabel == "Device" })
        XCTAssertTrue(page.canRemove)
        XCTAssertTrue(page.canAddDevices)
    }

    /// A device member is removed as a person is: the review, the confirm tier, sent once,
    /// gone from the list, and asked for with the membership write alone.
    func testRemovingADeviceIsReviewedSentOnceWithTheWriteAlone() async throws {
        let page = await openPage("g-hd-printers")
        let member = try XCTUnwrap(page.members.first { $0.id == "d-prn-301" }?.member)
        page.tappedRemove(member)
        let item = try XCTUnwrap(page.reviewing)
        XCTAssertEqual(item.review.changes.map(\.reviewLine), ["PRN-FLOOR3-01 will be removed."])
        XCTAssertEqual(item.review.actions.first?.request.scopes, [GroupWriteScopes.write])
        page.reviewed(item)
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(groups.sent, ["d-prn-301"])
        XCTAssertEqual(page.lastRun?.sent.map(\.action.request.scopes), [["GroupMember.ReadWrite.All"]])
        XCTAssertFalse(memberIds(page).contains("d-prn-301"))
        XCTAssertEqual(page.note, "PRN-FLOOR3-01 removed from HD-Floor 3 Printers.")
    }

    /// Add devices: search the organization's devices, pick several, one review naming each
    /// and the one already a member, one Face ID and one undo, each sent with the write and
    /// Device.Read.All, and the page lists them as devices.
    func testAddingSeveralDevicesTakesOneReviewAndOneFaceIDAndSendsEachWithTheDeviceRead() async throws {
        let page = await openPage("g-hd-printers")
        page.beginAddingDevices()
        let adding = try XCTUnwrap(page.addingDevicesModel)
        adding.query = "desktop"
        await adding.searchNow()
        XCTAssertEqual(adding.results.map(\.name), ["DESKTOP-FRONT01", "DESKTOP-FRONT02"])
        XCTAssertEqual(groups.count("searchDevices"), 1)
        page.review(addingDevices: [front01, front02, printer])
        let item = try XCTUnwrap(page.reviewing)
        XCTAssertTrue(item.review.isDevicesOnly)
        XCTAssertEqual(item.review.changes.map(\.reviewLine), [
            "DESKTOP-FRONT01 will be added.", "DESKTOP-FRONT02 will be added.",
            "PRN-FLOOR3-01 will not be added. Already a member of HD-Floor 3 Printers."
        ])
        XCTAssertEqual(GroupPageModel.title(item.review), "Add devices")
        page.reviewed(item)
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(faceID.prompts, [.groupChange(adding: true, member: "2 devices", group: "HD-Floor 3 Printers")])
        XCTAssertEqual(groups.count("runEach"), 1)
        XCTAssertEqual(groups.sent, ["d-desktop-front01", "d-desktop-front02"])
        XCTAssertEqual(page.lastRun?.sent.map(\.action.request.scopes),
                       [["GroupMember.ReadWrite.All", "Device.Read.All"], ["GroupMember.ReadWrite.All", "Device.Read.All"]])
        XCTAssertEqual(page.note, "DESKTOP-FRONT01 added to HD-Floor 3 Printers. DESKTOP-FRONT02 added to HD-Floor 3 Printers. Access can take a few minutes to follow.")
        await settle { page.memberFill == .complete }
        let added = page.members.filter { ["d-desktop-front01", "d-desktop-front02"].contains($0.id) }
        XCTAssertEqual(added.count, 2)
        XCTAssertTrue(added.allSatisfy { $0.member.kind == .device }, "listed as devices, not people")
    }

    /// A Microsoft 365 group takes people, never devices: the page offers no device add and
    /// says why, and nothing can be reviewed or sent.
    func testAMicrosoft365GroupOffersNoDeviceAddAndSaysWhy() async {
        let page = await openPage("g-sales")
        XCTAssertTrue(page.canAdd, "people may still be added")
        XCTAssertFalse(page.canAddDevices)
        XCTAssertEqual(page.addDeviceDecision?.blockedReason, "Devices can only be in security groups.")
        page.beginAddingDevices()
        XCTAssertNil(page.sheet)
        page.review(addingDevices: [front01])
        XCTAssertNil(page.sheet)
        XCTAssertTrue(groups.sent.isEmpty)
    }

    /// A device add met without Device.Read.All approved on Group Membership says the
    /// organization must approve the new permission, and names the device not sent after it.
    /// A person's add met the same way keeps the general line.
    func testADeviceAddWithoutThePermissionSaysTheOrganizationMustApproveIt() async throws {
        groups.outcomes[front01.id] = .failed(.consentRequired)
        let page = await openPage("g-hd-printers")
        page.review(addingDevices: [front01, front02])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(groups.sent, [front01.id])
        XCTAssertEqual(page.errorMessage, "DESKTOP-FRONT01: " + GroupPageModel.deviceConsentLine)
        XCTAssertTrue(GroupPageModel.deviceConsentLine.contains("Device.Read.All"))
        XCTAssertTrue(GroupPageModel.deviceConsentLine.contains("tenantkeep.app/consent"))
        // R1-1: Group Membership approved before Device.Read.All was added, TenantKeep
        // Actions approved in full, route Automatic. The probe chooses Group Membership, so
        // the line must not say Actions lacks the permission, and names only approving it
        // again at the consent page: the route choice in Settings does not work as written
        // without a sign-in on Actions (R2-1).
        let preG3: [AppRegistration: Set<String>] = [.groupMembership: [GroupWriteScopes.write.lowercased()],
                                                     .actions: Set(AppRegistration.actions.scopes.map { $0.lowercased() })]
        XCTAssertEqual(ApprovalProbe.choose(for: .groupMembership, approved: preG3), .groupMembership)
        XCTAssertFalse(GroupPageModel.deviceConsentLine.contains("on TenantKeep Group Membership or TenantKeep Actions"))
        XCTAssertFalse(GroupPageModel.deviceConsentLine.contains("TenantKeep Actions"))
        XCTAssertFalse(GroupPageModel.deviceConsentLine.contains("Settings"))
        XCTAssertFalse(GroupPageModel.deviceConsentLine.contains(WriteRouteChoice.combined.label))
        XCTAssertTrue(GroupPageModel.deviceConsentLine.contains("An Entra administrator can approve it at tenantkeep.app/consent."))
        XCTAssertEqual(page.notSentNames, ["DESKTOP-FRONT02"])

        groups.outcomes[colleagueA.id] = .failed(.consentRequired)
        let people = await openPage()
        people.review(adding: [colleagueA])
        people.reviewed(try XCTUnwrap(people.reviewing))
        await settle { people.lastRun != nil && !people.working }
        XCTAssertEqual(people.errorMessage, nameOf(colleagueA) + ": " + ActionFailure.consentRequired.description)
    }

    /// Past the five minutes after a sign-in step, the devices not sent wait for a new
    /// review, said as devices, and the review again is a device review.
    func testDevicesPastTheFiveMinutesWaitForANewReview() async throws {
        groups.outcomes[front01.id] = .challenged(claims)
        let page = await openPage("g-hd-printers")
        page.review(addingDevices: [front01, front02])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.pendingChallenge != nil }
        clock.advance(6 * 60)
        await page.continueSignIn()
        XCTAssertEqual(page.toConfirmAgain.map(\.userId), [front01.id, front02.id])
        XCTAssertTrue(page.toConfirmAgain.allSatisfy { $0.kind == .device })
        XCTAssertTrue(page.errorMessage?.hasPrefix("More than five minutes passed since you confirmed, so these devices were") == true, page.errorMessage ?? "")
        page.reviewTheRestAgain()
        let again = try XCTUnwrap(page.reviewing).review
        XCTAssertTrue(again.isDevicesOnly)
        XCTAssertTrue(again.actions.allSatisfy { $0.request.scopes == [GroupWriteScopes.write, GroupWriteScopes.device] })
        XCTAssertEqual(groups.sent, [front01.id], "a review sends nothing by itself")
    }

    /// The device search without its permission says so and offers the module's request,
    /// which holds Directory.Read.All; in demo there is no request and no button.
    func testADeviceSearchWithoutPermissionOffersTheRequest() async {
        let asks = ConsentAsks()
        let refusing = AddDevicesModel(search: { _ in throw GraphError.consentRequired }, members: [], requestConsent: { await asks.ask() })
        refusing.query = "desk"
        await refusing.searchNow()
        XCTAssertEqual(refusing.problem, AddDevicesModel.consentLine)
        XCTAssertTrue(refusing.offersPermissionRequest)
        XCTAssertFalse(refusing.foundNobody)
        let demo = AddDevicesModel(search: { _ in throw GraphError.consentRequired }, members: [])
        demo.query = "desk"
        await demo.searchNow()
        XCTAssertFalse(demo.offersPermissionRequest)
        let nothing = AddDevicesModel(search: { _ in [] }, members: [])
        nothing.query = "zz"
        await nothing.searchNow()
        XCTAssertTrue(nothing.foundNobody)
    }
}

@MainActor
final class GroupWritesSwitchConsentTests: XCTestCase {

    /// G3: turning on group changes asks the read-only registration for its reads and
    /// TenantKeep Group Membership for the membership write and Device.Read.All together.
    /// S3: the write is asked for on its own first, so an approval from before G3 still
    /// turns changes to people on. Never Group.ReadWrite.All.
    func testTheSwitchAsksForTheWriteAndTheDeviceReadTogether() async throws {
        let signIn = AskingSignIn()
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: .shared, signIn: signIn)
        let refusal = await root.requestGroupWritesConsent()
        XCTAssertNil(refusal)
        let asks = await signIn.asks
        XCTAssertEqual(asks.count, 3, "\(asks)")
        XCTAssertEqual(try ScopeRouter.registration(for: asks[0].scopes), .read)
        XCTAssertEqual(Set(asks[0].scopes), ["Directory.Read.All", "Policy.Read.All", "PrivilegedEligibilitySchedule.Read.AzureADGroup", "Device.Read.All"])
        XCTAssertEqual(asks[1].scopes, ["GroupMember.ReadWrite.All"])
        XCTAssertEqual(try ScopeRouter.registration(for: asks[1].scopes), .groupMembership)
        XCTAssertEqual(asks[2].scopes, ["GroupMember.ReadWrite.All", "Device.Read.All"])
        XCTAssertEqual(try ScopeRouter.registration(for: asks[2].scopes), .groupMembership)
        XCTAssertTrue(asks.allSatisfy(\.interactive))
        // Nothing more than these exact lists, so nothing that changes the group itself.
        XCTAssertEqual(Set(asks.flatMap(\.scopes)), Set(GroupWriteScopes.module))
        XCTAssertEqual(GroupWriteScopes.device, ApprovalProbe.onlyToAddDevices, "the probe sets aside the permission the switch may be refused")
    }

    /// S3: an organization that approved Group Membership before Device.Read.All was added
    /// refuses only the request with it. Group changes still turn on, and nothing says the
    /// app is not approved; a device add says what to approve (`deviceConsentLine`).
    func testARefusalOfTheDeviceReadAloneStillTurnsGroupChangesOn() async throws {
        for refusal in [AuthError.consentRequired, .userCancelled] {
            let signIn = AskingSignIn(refusing: { scopes in
                scopes.contains(GroupWriteScopes.write) && scopes.contains(GroupWriteScopes.device) ? refusal : nil
            })
            let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: .shared, signIn: signIn)
            let answer = await root.requestGroupWritesConsent()
            XCTAssertNil(answer, "\(refusal): \(answer ?? "")")
            let asks = await signIn.asks
            XCTAssertEqual(asks.last?.scopes, ["GroupMember.ReadWrite.All", "Device.Read.All"], "Device.Read.All is still asked for")
        }
    }

    // R1b: the request with Device.Read.All is left out only when it can only be refused.

    private static let preG3: [AppRegistration: Set<String>] = [.groupMembership: ["groupmember.readwrite.all"], .actions: []]
    private static let approvedInFull: [AppRegistration: Set<String>] = [
        .groupMembership: ["groupmember.readwrite.all", "device.read.all"], .actions: []]
    private static let helpdeskAdministrator: Set<String> = ["729827e3-9c14-49f7-bb1b-9608f156bbb8"]
    private static let cloudApplicationAdministrator = "158c047a-c907-4556-b7ef-446551a6b5f7"

    private func switchOn(approved: [AppRegistration: Set<String>]?, roles: Set<String>?, operating: String? = nil) async -> (answer: String?, asks: [[String]]) {
        let signIn = AskingSignIn(operating: operating)
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: .shared, signIn: signIn)
        root.approvalsStandIn = { approved }
        root.activeRolesStandIn = { roles }
        let answer = await root.requestGroupWritesConsent()
        return (answer, await signIn.asks.map(\.scopes))
    }

    /// Not approved on Group Membership and no role that can approve it: the switch turns
    /// on after the write alone, and Device.Read.All is never asked for.
    func testTheDeviceReadIsNotAskedOfSomeoneWhoCanOnlyBeRefused() async {
        let (answer, asks) = await switchOn(approved: Self.preG3, roles: Self.helpdeskAdministrator)
        XCTAssertNil(answer, "group changes turn on")
        XCTAssertEqual(asks.count, 2, "\(asks)")
        XCTAssertEqual(asks.last, ["GroupMember.ReadWrite.All"])
        XCTAssertFalse(asks.contains { $0.contains(GroupWriteScopes.write) && $0.contains(GroupWriteScopes.device) })
    }

    /// R1-1: an administrator whose role the reading may not show is still asked. No active
    /// role read at all (a role carried by a group may not be listed), and any reading while
    /// working in a customer organization (a partner's roles come through its groups).
    func testTheDeviceReadIsAskedWhenTheRolesMayNotShowAnAdministrator() async {
        let customer = "22222222-2222-4222-8222-222222222222"
        for (roles, operating) in [([], nil), (Self.helpdeskAdministrator, customer)] as [(Set<String>, String?)] {
            let (answer, asks) = await switchOn(approved: Self.preG3, roles: roles, operating: operating)
            XCTAssertNil(answer)
            XCTAssertEqual(asks.count, 3, "roles: \(roles), operating: \(operating ?? "own"), \(asks)")
            XCTAssertEqual(asks.last, ["GroupMember.ReadWrite.All", "Device.Read.All"])
        }
    }

    /// An administrator who can approve it is asked, so one tap approves it.
    func testTheDeviceReadIsAskedOfAnAdministrator() async {
        let (answer, asks) = await switchOn(approved: Self.preG3, roles: Self.helpdeskAdministrator.union([Self.cloudApplicationAdministrator]))
        XCTAssertNil(answer)
        XCTAssertEqual(asks.count, 3, "\(asks)")
        XCTAssertEqual(asks.last, ["GroupMember.ReadWrite.All", "Device.Read.All"])
    }

    /// Approvals that cannot be read, or roles that cannot be read: asked, as before R1b.
    func testTheDeviceReadIsAskedWhenTheApprovalsOrRolesCannotBeRead() async {
        for (approved, roles) in [(nil, Self.helpdeskAdministrator), (Self.preG3, nil)] as [([AppRegistration: Set<String>]?, Set<String>?)] {
            let (answer, asks) = await switchOn(approved: approved, roles: roles)
            XCTAssertNil(answer)
            XCTAssertEqual(asks.last, ["GroupMember.ReadWrite.All", "Device.Read.All"], "approvals read: \(approved != nil)")
        }
    }

    /// Approved on Group Membership: asked, whatever the roles. Microsoft answers it from the
    /// approval without a prompt, since the write's sign-in on this device came just before.
    func testTheDeviceReadIsAskedWhenItIsApproved() async {
        let (answer, asks) = await switchOn(approved: Self.approvedInFull, roles: Self.helpdeskAdministrator)
        XCTAssertNil(answer)
        XCTAssertEqual(asks.count, 3, "\(asks)")
        XCTAssertEqual(asks.last, ["GroupMember.ReadWrite.All", "Device.Read.All"])
    }

    /// The membership write refused is still a refusal, said as the app not approved, and
    /// nothing more is asked for.
    func testARefusalOfTheWriteKeepsGroupChangesOff() async throws {
        let signIn = AskingSignIn(refusing: { $0.contains(GroupWriteScopes.write) ? .consentRequired : nil })
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: .shared, signIn: signIn)
        let answer = await root.requestGroupWritesConsent()
        XCTAssertEqual(answer, AppRootModel.approvalNeeded(.groupMembership))
        let asks = await signIn.asks
        XCTAssertEqual(asks.last?.scopes, ["GroupMember.ReadWrite.All"])
        XCTAssertEqual(asks.count, 2)
    }

    /// Microsoft signing in somebody else at the device read is never "on".
    func testADifferentAccountAtTheDeviceReadKeepsGroupChangesOff() async throws {
        let signIn = AskingSignIn(refusing: { $0.contains(GroupWriteScopes.device) && $0.contains(GroupWriteScopes.write) ? .differentAccount : nil })
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: .shared, signIn: signIn)
        let answer = await root.requestGroupWritesConsent()
        XCTAssertEqual(answer, AppRootModel.differentAccountMessage)
    }

    /// A session Microsoft ended, or nobody signed in, at the device read is never "on"
    /// either: the switch says something and stays off (R1-2).
    func testASessionEndedAtTheDeviceReadKeepsGroupChangesOff() async throws {
        for refusal in [AuthError.sessionEnded(.home), .noAccount] {
            let signIn = AskingSignIn(refusing: { $0.contains(GroupWriteScopes.device) && $0.contains(GroupWriteScopes.write) ? refusal : nil })
            let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger(), relay: .shared, signIn: signIn)
            let answer = await root.requestGroupWritesConsent()
            XCTAssertNotNil(answer, "\(refusal) turned group changes on")
            let asks = await signIn.asks
            XCTAssertEqual(asks.last?.scopes, ["GroupMember.ReadWrite.All", "Device.Read.All"])
        }
    }
}

// MARK: - Microsoft's end of the session, met by a change (loop task 42c, review R1-3)

@MainActor
final class GroupWriteSessionEndedTests: GroupsModuleTestCase {

    /// A run stopped at its first change's token by Microsoft's end: the read's sentence on
    /// its own (not after the member's name), the stopped change named first with the rest
    /// as not sent, and Sign in beside the line. A later run's own outcome takes it away.
    func testTheGroupPageSaysTheSignInEndedAndNamesEveryoneNotSent() async throws {
        let heard = SessionEndHeard.customer("Contoso")
        groups.outcomes[colleagueA.id] = .failed(.sessionEnded(heard))
        let page = await openPage()
        page.review(adding: [colleagueA, colleagueB])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.lastRun != nil && !page.working }

        XCTAssertEqual(groups.sent, [colleagueA.id], "the rest are not sent after the end")
        XCTAssertEqual(page.errorMessage, SessionStanding.endedSentence(heard: heard))
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueA), nameOf(colleagueB)])
        XCTAssertEqual(page.writeEndHeard, heard)
        XCTAssertNil(page.pendingChallenge, "nothing to resume")

        groups.outcomes[colleagueA.id] = .needsActivation(eligible: [])
        page.review(adding: [colleagueA])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.lastRun?.stoppedBy == .needsActivation(eligible: []) && !page.working }
        XCTAssertTrue(page.errorMessage?.contains("Your groups role isn't active.") == true, page.errorMessage ?? "")
        XCTAssertNil(page.writeEndHeard, "the later line takes Sign in away")
    }

    /// A real consent refusal of a person's change keeps its own line and offers no sign-in.
    func testTheGroupPageOffersNoSignInForOtherRefusals() async throws {
        groups.outcomes[colleagueA.id] = .failed(.consentRequired)
        let page = await openPage()
        page.review(adding: [colleagueA])
        page.reviewed(try XCTUnwrap(page.reviewing))
        await settle { page.lastRun != nil && !page.working }
        XCTAssertEqual(page.errorMessage, nameOf(colleagueA) + ": " + ActionFailure.consentRequired.description)
        XCTAssertNil(page.writeEndHeard)
    }

    /// A person's groups: a change that met the end says the read's sentence, with Sign in
    /// beside it, and the next change's line takes it away.
    func testAPersonsGroupsSayTheSignInEnded() async throws {
        let model = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                      provider: groups, policy: GroupWritePolicy(mode: .all))
        await model.load()
        var chosen: PersonGroupsModel.Pending?
        for group in model.groups {
            model.wantFacts(group)
            await settle { model.decision(group, adding: false) != nil }
            guard model.decision(group, adding: false)?.isAllowed == true else { continue }
            model.tapped(.remove, group)
            if let pending = model.reviewing, model.tier(pending) != .destructive { chosen = pending; break }
            model.reviewing = nil
        }
        let pending = try XCTUnwrap(chosen, "a group the confirm tier covers")
        groups.outcomes["u-jane"] = .failed(.sessionEnded(.home))
        model.reviewed(pending)
        await settle { model.errorMessage != nil && model.working == nil }
        XCTAssertEqual(groups.sent, ["u-jane"])
        XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence(heard: .home))
        XCTAssertEqual(model.writeEndHeard, .home)
        XCTAssertNil(model.pendingChallenge)

        groups.outcomes["u-jane"] = .needsActivation(eligible: [])
        model.tapped(.remove, pending.group)
        let again = try XCTUnwrap(model.reviewing)
        model.reviewed(again)
        await settle { model.errorMessage?.contains("isn't active") == true && model.working == nil }
        XCTAssertNil(model.writeEndHeard, "the later line takes Sign in away")
    }
}
