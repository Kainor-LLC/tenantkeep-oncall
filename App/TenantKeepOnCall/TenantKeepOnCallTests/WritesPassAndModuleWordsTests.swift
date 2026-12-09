import XCTest
import AuthKit
import ActionGateKit
import CredentialKit
import GroupWritesKit
import PlatformSecurity
import PrivilegedAccessKit
import SignInTriageKit
import UserActionsKit
@testable import TenantKeepOnCall

// Loop task C6 (the 2.2 plan, items 18d, 18g and 19b of MASTER-TODO "After 2.1").
//
// 18d: a Temporary Access Pass whose token request the sign-in refused for a reason other than
// Microsoft's end or a different account (a closed prompt, no consent, nobody signed in, a
// tenant mismatch, anything else) sent nothing, so the screen says nothing was issued and the
// shift log says what it was, where both said a pass may exist. These run the real pass
// service over a sign-in that refuses as told, so nothing can reach Microsoft.
//
// 18g: a group page run where every change failed and the run stopped at Microsoft's end of
// the session does not read the page again, which would meet the end too.
//
// 19b: the group page's different-account branch: the line every module says for it, the
// change and the rest named as not sent, and no sign-in beside it.

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(4)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

// MARK: - stand-ins

/// Every token request is refused with `error`. Counts them.
private final class RefusingSignIn: AuthManaging, @unchecked Sendable {
    let error: AuthError
    private let lock = NSLock()
    private var asked = 0
    init(_ error: AuthError) { self.error = error }
    var requests: Int { lock.withLock { asked } }
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { asked += 1 }
        throw error
    }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Counts every request that reaches it, and answers each with a 500.
private final class CountingGraph: URLProtocol {
    nonisolated(unsafe) static var count = 0
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.count += 1 }
        let response = HTTPURLResponse(url: request.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountingGraph.self]
        return URLSession(configuration: cfg)
    }
    static var sent: Int { lock.withLock { count } }
}

/// No role is active and none is eligible: the gate lets Graph decide.
private struct NoRolesKnown: RoleGateChecking {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

/// The demo's groups, each change answered with `outcomes[memberId]` (requested when not
/// given), counting the page's reads.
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
final class WritesPassAndModuleWordsTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let person = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example")

    override func setUp() async throws {
        await resetManagedConfiguration()
        CountingGraph.lock.withLock { CountingGraph.count = 0 }
    }

    override func tearDown() async throws {
        await resetManagedConfiguration()
    }

    // MARK: - 18d: the pass's other refusals before sending

    /// Each refusal the sign-in can give the pass's token request, other than the end and a
    /// different account, through the real pass service: the screen's line by value, never
    /// the line saying a pass may exist; the shift log's word for what it was, with no
    /// request ID; the token asked for once; and nothing sent.
    func testAPassRefusedAtItsSignInSaysNothingWasIssued() async {
        let consentLine = "This organization hasn't granted permission to issue a Temporary Access Pass. Nothing was issued."
        let failedLine = "Couldn't issue a pass: the sign-in failed before anything was sent. Nothing was issued."
        let cases: [(AuthError, String, String)] = [
            (.userCancelled, "Cancelled. Nothing was issued.", "cancelled"),
            (.consentRequired, consentLine, "failed: consent required"),
            (.interactionRequired, consentLine, "failed: consent required"),
            (.noAccount, consentLine, "failed: consent required"),
            (.tenantMismatch, failedLine, "refused"),
            (.underlying("MSAL said no"), failedLine, "refused"),
        ]
        for (error, line, word) in cases {
            CountingGraph.lock.withLock { CountingGraph.count = 0 }
            let auth = RefusingSignIn(error)
            let graph = GraphClient(auth: auth, session: CountingGraph.session(), ledger: SharedSessionLedger(),
                                    sessionEnds: SessionEndRecord(defaults: nil))
            let log = InMemoryShiftLog()
            let runner = ActionRunner(graph: graph, gate: NoRolesKnown(), log: log, tenantId: { [tenant] in tenant })
            let service = UserActionsService(graph: graph, runner: runner, log: log, tenantId: { [tenant] in tenant })
            let model = UserActionsModel(target: person, provider: service, tapIssuer: TemporaryAccessPassService(auth: auth),
                                         authenticate: { _ in .authenticated })
            // No end heard, by this test's own say: the process's session record is shared
            // with every test, and one that ended a session there would turn the refusals
            // that follow an end into the ended line (L13, L9b's R1-1).
            model.signInAgain.windowEnd = { nil }

            model.confirmed(.issueTemporaryAccessPass)
            await settle { model.lastEntry != nil }

            XCTAssertEqual(model.errorMessage, line, "\(error)")
            XCTAssertNotEqual(model.errorMessage, UserActionsModel.passNotKnown, "\(error)")
            XCTAssertNil(model.writeEndHeard, "\(error): not the end, so no sign-in beside it")
            XCTAssertNil(model.note, "\(error)")
            XCTAssertEqual(model.lastEntry?.outcome, word, "\(error)")
            XCTAssertEqual(model.lastEntry?.actionId, UserActionKind.issueTemporaryAccessPass.actionId, "\(error)")
            XCTAssertNil(model.lastEntry?.requestId, "\(error)")
            let entries = await log.entries(tenantId: tenant)
            XCTAssertEqual(entries.map(\.outcome), [word], "\(error): one line for one pass")
            XCTAssertEqual(auth.requests, 1, "\(error): the pass's token asked for once")
            XCTAssertEqual(CountingGraph.sent, 0, "\(error): nothing reached Graph")
        }
    }

    /// The table on its own, by value, for every case, including the two caught before it.
    func testThePassRefusalTableByValue() {
        XCTAssertEqual(UserActionsModel.passRefusedAtSignIn(.userCancelled).failure, .cancelled)
        XCTAssertEqual(UserActionsModel.passRefusedAtSignIn(.consentRequired).failure, .consentRequired)
        XCTAssertEqual(UserActionsModel.passRefusedAtSignIn(.noAccount).failure, .consentRequired)
        XCTAssertEqual(UserActionsModel.passRefusedAtSignIn(.interactionRequired).failure, .consentRequired)
        for error in [AuthError.tenantMismatch, .underlying("x"), .sessionEnded(.home), .differentAccount] {
            let failure = UserActionsModel.passRefusedAtSignIn(error).failure
            XCTAssertFalse(failure.mayHaveHappened, "\(error)")
            XCTAssertEqual(failure, .refused(reason: "The sign-in for the pass failed before anything was sent."), "\(error)")
        }
    }

    // MARK: - the group page

    private func openPage(_ groups: ScriptedGroups, groupId: String = "g-hd-vpn") async -> GroupPageModel {
        let page = GroupPageModel(groupId: groupId, provider: groups, policy: GroupWritePolicy(mode: .all, prefix: "HD-"),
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

    /// 18g: every change failed and the run stopped at Microsoft's end: the ended sentence
    /// with Sign in beside it, everyone named as not sent, and the page not read again.
    func testARunThatEveryChangeFailedAtTheEndDoesNotReadThePageAgain() async throws {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let groups = ScriptedGroups()
            groups.answer(colleagueA.id, with: .failed(.sessionEnded(heard)))
            let page = await openPage(groups)
            XCTAssertEqual(groups.count("page"), 1)
            XCTAssertEqual(groups.count("membersPage"), 1)

            try await add([colleagueA, colleagueB], on: page)

            XCTAssertEqual(groups.sent, [colleagueA.id], "\(heard): the run stopped at the first")
            XCTAssertEqual(page.errorMessage, SessionStanding.endedSentence(heard: heard))
            XCTAssertEqual(page.writeEndHeard, heard)
            XCTAssertEqual(page.notSentNames, [nameOf(colleagueA), nameOf(colleagueB)])
            XCTAssertEqual(groups.count("page"), 1, "\(heard): not read again")
            XCTAssertEqual(groups.count("membersPage"), 1, "\(heard): members not read again")
        }
    }

    /// 18g: one person's own refusal, then the end at the next: every change failed, and
    /// still not read again.
    func testARefusalThenTheEndDoesNotReadThePageAgain() async throws {
        let groups = ScriptedGroups()
        groups.answer(colleagueA.id, with: .failed(.notFound))
        groups.answer(colleagueB.id, with: .failed(.sessionEnded(.home)))
        let page = await openPage(groups)

        try await add([colleagueA, colleagueB], on: page)

        XCTAssertEqual(groups.sent, [colleagueA.id, colleagueB.id])
        XCTAssertEqual(page.errorMessage, "Not added. " + nameOf(colleagueA) + ": " + ActionFailure.notFound.description
                       + " " + SessionStanding.endedSentence)
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueB)])
        XCTAssertEqual(groups.count("page"), 1, "not read again")
        XCTAssertEqual(groups.count("membersPage"), 1)
    }

    /// L9 item 2 (C6 review R1-4, L9 R1-1): the end heard elsewhere first, so the first
    /// change's token finds nobody signed in and the run stops at consent required. The page
    /// says the end the window heard with Sign in beside it, not that a permission is missing,
    /// and is not read again, as for a run that met the end itself. The stopped change is not
    /// named as not sent (a 401 that was sent is consent required too); the one after it is.
    func testARunStoppedByConsentAfterAnEndHeardElsewhereSaysTheEndAndDoesNotReadThePageAgain() async throws {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let groups = ScriptedGroups()
            groups.answer(colleagueA.id, with: .failed(.consentRequired))
            let page = await openPage(groups)
            page.signInAgain.windowEnd = { heard }

            try await add([colleagueA, colleagueB], on: page)

            XCTAssertEqual(groups.sent, [colleagueA.id], "\(heard): the run stopped at the first")
            XCTAssertEqual(page.errorMessage, SessionStanding.endedSentence(heard: heard), "\(heard)")
            XCTAssertEqual(page.writeEndHeard, heard, "\(heard): Sign in beside it")
            XCTAssertEqual(page.notSentNames, [nameOf(colleagueB)], "\(heard)")
            XCTAssertEqual(groups.count("page"), 1, "\(heard): not read again")
            XCTAssertEqual(groups.count("membersPage"), 1, "\(heard): members not read again")
        }
    }

    /// The same for a device add, which with no end heard says Device.Read.All must be
    /// approved: after an end heard elsewhere it says the end with Sign in instead.
    func testADeviceRunStoppedByConsentAfterAnEndHeardElsewhereSaysTheEnd() async throws {
        let front01 = try XCTUnwrap(DemoGroupWritesProvider.devices.first { $0.id == "d-desktop-front01" })
        let front02 = try XCTUnwrap(DemoGroupWritesProvider.devices.first { $0.id == "d-desktop-front02" })
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let groups = ScriptedGroups()
            groups.answer(front01.id, with: .failed(.consentRequired))
            let page = await openPage(groups, groupId: "g-hd-printers")
            page.signInAgain.windowEnd = { heard }

            page.review(addingDevices: [front01, front02])
            page.reviewed(try XCTUnwrap(page.reviewing))
            await settle { page.lastRun != nil && !page.working }
            await page.settle()

            XCTAssertEqual(groups.sent, [front01.id], "\(heard)")
            XCTAssertEqual(page.errorMessage, SessionStanding.endedSentence(heard: heard), "\(heard)")
            XCTAssertEqual(page.writeEndHeard, heard, "\(heard)")
            XCTAssertEqual(page.notSentNames, ["DESKTOP-FRONT02"], "\(heard)")
            XCTAssertEqual(groups.count("page"), 1, "\(heard): not read again")
            XCTAssertEqual(groups.count("membersPage"), 1, "\(heard)")
        }
    }

    /// The other side of that: consent required with no end heard is a real refusal, the
    /// person still signed in, so the permission line with no Sign in, and the page is read
    /// again as before (G2 e).
    func testARunStoppedByConsentWithNoEndHeardStillReadsThePageAgain() async throws {
        let groups = ScriptedGroups()
        groups.answer(colleagueA.id, with: .failed(.consentRequired))
        let page = await openPage(groups)
        page.signInAgain.windowEnd = { nil }

        try await add([colleagueA, colleagueB], on: page)

        XCTAssertEqual(groups.sent, [colleagueA.id])
        XCTAssertEqual(page.errorMessage, nameOf(colleagueA) + ": " + ActionFailure.consentRequired.description)
        XCTAssertNil(page.writeEndHeard)
        XCTAssertEqual(groups.count("page"), 2, "read again")
        XCTAssertEqual(groups.count("membersPage"), 2)
    }

    /// The other side of 18g, unchanged: every change failed for its own reason, so the
    /// page is read again (G2 e).
    func testEveryChangeRefusedOnItsOwnStillReadsThePageAgain() async throws {
        let groups = ScriptedGroups()
        groups.answer(colleagueA.id, with: .failed(.notFound))
        let page = await openPage(groups)

        try await add([colleagueA], on: page)

        XCTAssertEqual(groups.count("page"), 2, "read again")
        XCTAssertEqual(groups.count("membersPage"), 2)
    }

    /// 19b: the first change's sign-in answered for another account: the line every module
    /// says for it, that change and the rest named as not sent, no Sign in beside it, nothing
    /// to continue, and nothing after it sent. The person is still signed in, so the page is
    /// read again, as for any run where every change failed.
    func testARunStoppedByADifferentAccountSaysSoAndNamesEveryoneNotSent() async throws {
        let groups = ScriptedGroups()
        groups.answer(colleagueA.id, with: .failed(.differentAccount))
        let page = await openPage(groups)

        try await add([colleagueA, colleagueB], on: page)

        XCTAssertEqual(groups.sent, [colleagueA.id], "nothing after it sent")
        XCTAssertEqual(page.errorMessage, GraphError.differentAccountLine)
        XCTAssertNotEqual(page.errorMessage, ActionFailure.cancelled.description)
        XCTAssertEqual(page.notSentNames, [nameOf(colleagueA), nameOf(colleagueB)])
        XCTAssertNil(page.writeEndHeard, "still signed in: no Sign in beside it")
        XCTAssertNil(page.pendingChallenge, "nothing to continue")
        XCTAssertNil(page.note)
        XCTAssertEqual(groups.count("page"), 2)
    }
}
