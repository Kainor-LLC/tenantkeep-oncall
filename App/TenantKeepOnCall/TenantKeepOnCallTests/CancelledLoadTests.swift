import XCTest
import ActionGateKit
import ApprovalsKit
import AuthKit
import ConditionalAccessKit
import PrivilegedAccessKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
import ThreatDigestKit
@testable import TenantKeepOnCall

// Finding D1: on the open iPhone Duo the shell is built again during a first load, which
// cancels the first view's load while the second view's runs. The cancelled one ended last
// and left "Couldn't load Conditional Access policies" over the policies the other had read.
// A load that was cancelled, or that a newer one overtook, shows nothing, on every list that
// loads from `.task` or `.refreshable`. These run the screens' models against reads a test
// holds and answers one at a time.

/// A read held until the test answers it, each ask by its 0-based number. A cancelled ask
/// ends with `CancellationError`, as the demo's and the live reads do, or with what
/// `whenCancelled` gives.
private final class Held<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var waiting: [Int: CheckedContinuation<Value, Error>] = [:]
    private var early: Set<Int> = []
    private var begun = 0
    private let whenCancelled: Result<Value, Error>

    init(whenCancelled: Result<Value, Error> = .failure(CancellationError())) { self.whenCancelled = whenCancelled }

    var asks: Int { lock.withLock { waiting.count + answered } }
    private var answered = 0

    func ask() async throws -> Value {
        let number = lock.withLock { begun += 1; return begun - 1 }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let cancelled = lock.withLock {
                    if early.contains(number) { answered += 1; return true }
                    waiting[number] = continuation
                    return false
                }
                if cancelled { continuation.resume(with: whenCancelled) }
            }
        } onCancel: {
            let pending = lock.withLock {
                let pending = waiting.removeValue(forKey: number)
                if pending == nil { early.insert(number) } else { answered += 1 }
                return pending
            }
            pending?.resume(with: whenCancelled)
        }
    }

    func answer(_ number: Int, _ result: Result<Value, Error>) {
        let pending = lock.withLock {
            let pending = waiting.removeValue(forKey: number)
            if pending != nil { answered += 1 }
            return pending
        }
        pending?.resume(with: result)
    }

    func answer(_ number: Int, _ value: Value) { answer(number, .success(value)) }
    func fail(_ number: Int, _ error: Error) { answer(number, .failure(error)) }
}

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

private struct HeldPolicies: ConditionalAccessProviding {
    let held = Held<[ConditionalAccessPolicy]>()
    func policies() async throws -> [ConditionalAccessPolicy] { try await held.ask() }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] { [:] }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] { [] }
    func reset() async {}
}

private struct HeldIncidents: SecurityProviding {
    let held = Held<IncidentList>()
    var lean: IncidentList?
    func incidents() async throws -> [SecurityIncident] { [] }
    func incidents(matching filter: SecurityFilter) async throws -> IncidentList { try await held.ask() }
    func incidentSummaries(matching filter: SecurityFilter) async throws -> IncidentList? { lean }
    func incident(id: String) async throws -> SecurityIncident { throw SecurityError.cancelled }
    func reset() async {}
}

/// The live service answers a cancelled read with its feeds as unavailable, so this does too.
private struct HeldDigest: ThreatDigestProviding {
    static let nothingAnswered = DigestSnapshot(
        items: [], statuses: DigestSource.feeds.map { DigestSourceStatus(source: $0, state: .unavailable(reason: "The feed did not answer.")) },
        fetchedAt: Date())
    let held = Held<DigestSnapshot>(whenCancelled: .success(HeldDigest.nothingAnswered))
    var kept: DigestSnapshot?
    func digest() async throws -> DigestSnapshot { try await held.ask() }
    func lastDigest() async -> DigestSnapshot? { kept }
}

/// The live service has no cancelled error: a cancelled read is "unavailable", or an answer
/// with one of its two lists missing.
private struct HeldApprovals: ApprovalsProviding {
    let held: Held<[PendingApproval]>
    init(whenCancelled: Result<[PendingApproval], Error> = .failure(ApprovalsError.unavailable)) { held = Held(whenCancelled: whenCancelled) }
    func pending() async throws -> [PendingApproval] { try await held.ask() }
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome { .failed(.consentRequired) }
    func lastLogEntry(requestId: String) async -> ShiftLogEntry? { nil }
}

/// One list model, as the scenarios below drive it: one read for each load.
@MainActor
private struct Screen {
    let name: String
    let load: () async -> Void
    let asks: () -> Int
    /// Answers a load with rows: the whole set, or with `older` a different one.
    let answer: (_ load: Int, _ older: Bool) -> Void
    let answerEmpty: (_ load: Int) -> Void
    let fail: (_ load: Int, Error) -> Void
    /// A failure Microsoft gave, the same as the model words it, and one that ends the session.
    let failure: Error
    let line: String
    let ended: Error
    let rows: () -> [String]
    let full: [String]
    let error: () -> String?
    let consent: () -> Bool
    let isLoading: () -> Bool
    /// The view starts a load when it appears, as its `.task` asks.
    let needsLoad: () -> Bool
    /// The view shows its loading state, not an empty or an error one.
    let showsLoading: () -> Bool
    let signIn: SignInAgain?

    func start() async -> Task<Void, Never> {
        let before = asks()
        let load = load
        let task = Task { await load() }
        await settle { asks() > before }
        return task
    }

    static func conditionalAccess() -> Screen {
        let provider = HeldPolicies()
        let model = ConditionalAccessListModel(provider: provider)
        model.signInAgain.windowEnd = { nil }
        let all = DemoConditionalAccessProvider.policies(now: Date())
        return Screen(
            name: "Conditional Access", load: { await model.load() }, asks: { provider.held.asks },
            answer: { provider.held.answer($0, $1 ? [all[0]] : all) }, answerEmpty: { provider.held.answer($0, []) },
            fail: { provider.held.fail($0, $1) },
            failure: ConditionalAccessError.consentRequired, line: ConditionalAccessListModel.describe(ConditionalAccessError.consentRequired),
            ended: ConditionalAccessError.sessionEnded(.home),
            rows: { model.policies.map(\.id) }, full: all.map(\.id),
            error: { model.errorMessage }, consent: { model.lastFailureWasConsent }, isLoading: { model.isLoading },
            needsLoad: { model.policies.isEmpty }, showsLoading: { model.showsLoading }, signIn: model.signInAgain)
    }

    static func security() -> Screen {
        let provider = HeldIncidents()
        let model = SecurityListModel(provider: provider)
        model.signInAgain.windowEnd = { nil }
        let all = DemoSecurityProvider.incidents(now: Date())
        return Screen(
            name: "Security", load: { await model.load() }, asks: { provider.held.asks },
            answer: { provider.held.answer($0, IncidentList(incidents: $1 ? [all[0]] : all, more: nil)) },
            answerEmpty: { provider.held.answer($0, IncidentList(incidents: [], more: nil)) },
            fail: { provider.held.fail($0, $1) },
            failure: SecurityError.consentRequired, line: SecurityListModel.describe(SecurityError.consentRequired),
            ended: SecurityError.sessionEnded(.home),
            rows: { model.incidents.map(\.id) }, full: all.map(\.id),
            error: { model.errorMessage }, consent: { model.lastFailureWasConsent }, isLoading: { model.isLoading },
            needsLoad: { model.needsLoad }, showsLoading: { model.showsLoading }, signIn: model.signInAgain)
    }

    static func digest() -> Screen {
        let provider = HeldDigest()
        let model = ThreatDigestModel(provider: provider)
        let all = DemoThreatDigestProvider.snapshot(now: Date())
        let older = DigestSnapshot(items: [all.items[0]], statuses: all.statuses, fetchedAt: all.fetchedAt)
        let empty = DigestSnapshot(items: [], statuses: all.statuses, fetchedAt: all.fetchedAt)
        return Screen(
            name: "Threat Digest", load: { await model.load(refresh: true) }, asks: { provider.held.asks },
            answer: { provider.held.answer($0, $1 ? older : all) }, answerEmpty: { provider.held.answer($0, empty) },
            fail: { provider.held.fail($0, $1) },
            failure: DigestError.offline, line: "Couldn't load the digest. Check your connection and try again.",
            ended: DigestError.offline,
            rows: { (model.snapshot?.items ?? []).map(\.id) }, full: all.items.map(\.id),
            error: { model.errorMessage }, consent: { false }, isLoading: { model.isLoading },
            needsLoad: { model.needsLoad },
            // As the view orders its states.
            showsLoading: { model.snapshot == nil && (model.isLoading || model.errorMessage == nil) }, signIn: nil)
    }

    static func approvals(whenCancelled: Result<[PendingApproval], Error> = .failure(ApprovalsError.unavailable)) -> Screen {
        let provider = HeldApprovals(whenCancelled: whenCancelled)
        let model = ApprovalsModel(provider: provider)
        model.signInAgain.windowEnd = { nil }
        let all = DemoApprovalsProvider.samples()
        return Screen(
            name: "Approvals", load: { await model.load() }, asks: { provider.held.asks },
            answer: { provider.held.answer($0, $1 ? [all[0]] : all) }, answerEmpty: { provider.held.answer($0, []) },
            fail: { provider.held.fail($0, $1) },
            failure: ApprovalsError.consentRequired, line: ApprovalsError.consentRequired.message,
            ended: ApprovalsError.sessionEnded(.home),
            rows: { model.pending.map(\.id) }, full: all.map(\.id),
            error: { model.errorMessage }, consent: { false }, isLoading: { model.isLoading },
            needsLoad: { !model.loaded }, showsLoading: { !model.loaded }, signIn: model.signInAgain)
    }

    static func all() -> [Screen] { [conditionalAccess(), security(), digest(), approvals()] }
}

@MainActor
final class CancelledLoadTests: XCTestCase {

    private func assertShowsTheRows(_ screen: Screen, _ what: String, line: UInt = #line) {
        XCTAssertEqual(screen.rows(), screen.full, screen.name + ": " + what, line: line)
        XCTAssertNil(screen.error(), screen.name + ": " + what, line: line)
        XCTAssertFalse(screen.consent(), screen.name + ": " + what, line: line)
        XCTAssertNil(screen.signIn?.endHeard, screen.name + ": " + what, line: line)
        XCTAssertFalse(screen.isLoading(), screen.name + ": " + what, line: line)
        XCTAssertFalse(screen.showsLoading(), screen.name + ": " + what, line: line)
        XCTAssertFalse(screen.needsLoad(), screen.name + ": " + what, line: line)
    }

    /// D1 as it happened: the rebuilt view's load begins, then the first view's is cancelled,
    /// then the second is answered.
    func testAFirstLoadCancelledWhileASecondRunsLeavesNoLineOverTheRows() async {
        for screen in Screen.all() {
            let first = await screen.start()
            XCTAssertTrue(screen.needsLoad(), screen.name + ": the rebuilt view loads")
            let second = await screen.start()
            first.cancel()
            await first.value
            XCTAssertNil(screen.error(), screen.name)
            XCTAssertTrue(screen.isLoading(), screen.name + ": the second is still out")
            XCTAssertTrue(screen.showsLoading(), screen.name)
            screen.answer(1, false)
            await second.value
            assertShowsTheRows(screen, "after the second load")
        }
    }

    /// A load overtaken by a newer one, answered or refused while it runs and after it.
    func testAnOvertakenLoadWritesNothingBeforeOrAfterTheNewerOnesAnswer() async {
        for late in [true, false] {
            for (outcome, how) in [(0, "older rows"), (1, "a refusal"), (2, "the session's end")] {
                for screen in Screen.all() {
                    let older = await screen.start()
                    let newer = await screen.start()
                    if late {
                        screen.answer(1, false)
                        await newer.value
                    }
                    switch outcome {
                    case 0:  screen.answer(0, true)
                    case 1:  screen.fail(0, screen.failure)
                    default: screen.fail(0, screen.ended)
                    }
                    await older.value
                    if !late {
                        XCTAssertTrue(screen.isLoading(), screen.name + ": the newer is still out, after " + how)
                        XCTAssertTrue(screen.showsLoading(), screen.name)
                        XCTAssertEqual(screen.rows(), [], screen.name + ": " + how)
                        XCTAssertNil(screen.error(), screen.name + ": " + how)
                        XCTAssertNil(screen.signIn?.endHeard, screen.name + ": " + how)
                        screen.answer(1, false)
                        await newer.value
                    }
                    assertShowsTheRows(screen, how + (late ? ", after the answer" : ", before it"))
                }
            }
        }
    }

    /// A first load cancelled with none other out is not an empty list, and the next visit's
    /// load reads it.
    func testACancelledFirstLoadIsNotAnEmptyListAndTheNextVisitLoads() async {
        for screen in Screen.all() {
            let first = await screen.start()
            first.cancel()
            await first.value
            XCTAssertNil(screen.error(), screen.name)
            XCTAssertFalse(screen.isLoading(), screen.name)
            XCTAssertTrue(screen.showsLoading(), screen.name + ": not the empty state")
            XCTAssertTrue(screen.needsLoad(), screen.name)
            let second = await screen.start()
            screen.answer(1, false)
            await second.value
            assertShowsTheRows(screen, "the next visit")
        }
    }

    /// An answer with no rows is the empty state, as before.
    func testAnEmptyAnswerIsTheEmptyState() async {
        for screen in Screen.all() {
            let load = await screen.start()
            screen.answerEmpty(0)
            await load.value
            XCTAssertFalse(screen.showsLoading(), screen.name)
            XCTAssertNil(screen.error(), screen.name)
        }
    }

    /// A pull to refresh that was cancelled, over rows, over rows with a failure said above
    /// them, and over a first load's error state.
    func testACancelledRefreshLeavesWhatWasOnScreen() async {
        for screen in Screen.all() {
            let first = await screen.start()
            screen.answer(0, false)
            await first.value
            let cancelled = await screen.start()
            cancelled.cancel()
            await cancelled.value
            assertShowsTheRows(screen, "a cancelled refresh")

            let refused = await screen.start()
            screen.fail(2, screen.ended)
            await refused.value
            let said = screen.error()
            XCTAssertNotNil(said, screen.name)
            let again = await screen.start()
            again.cancel()
            await again.value
            XCTAssertEqual(screen.rows(), screen.full, screen.name)
            XCTAssertEqual(screen.error(), said, screen.name + ": the line that was there")
            if let signIn = screen.signIn { XCTAssertEqual(signIn.endHeard, .home, screen.name + ": and its Sign in") }
        }
        for screen in Screen.all() {
            let first = await screen.start()
            screen.fail(0, screen.failure)
            await first.value
            XCTAssertEqual(screen.error(), screen.line, screen.name)
            let consent = screen.consent()
            let cancelled = await screen.start()
            cancelled.cancel()
            await cancelled.value
            XCTAssertEqual(screen.error(), screen.line, screen.name)
            XCTAssertEqual(screen.consent(), consent, screen.name)
            XCTAssertFalse(screen.showsLoading(), screen.name + ": the error state it was")
        }
    }

    /// A newer load that was cancelled hands the screen back to the one still out.
    func testACancelledNewerLoadLeavesTheOneStillOutToAnswer() async {
        for screen in Screen.all() {
            let older = await screen.start()
            let newer = await screen.start()
            newer.cancel()
            await newer.value
            XCTAssertTrue(screen.isLoading(), screen.name)
            XCTAssertTrue(screen.showsLoading(), screen.name)
            screen.answer(0, false)
            await older.value
            assertShowsTheRows(screen, "the older load's answer")
        }
    }

    /// A real failure says what it did, over rows too, and a load that succeeds clears it.
    func testARealFailureIsSaidAndASuccessClearsIt() async {
        for screen in Screen.all() {
            let first = await screen.start()
            screen.answer(0, false)
            await first.value
            let refused = await screen.start()
            screen.fail(1, screen.failure)
            await refused.value
            XCTAssertEqual(screen.error(), screen.line, screen.name)
            XCTAssertEqual(screen.rows(), screen.full, screen.name)
            if ["Conditional Access", "Security"].contains(screen.name) { XCTAssertTrue(screen.consent(), screen.name) }
            let answered = await screen.start()
            screen.answer(2, false)
            await answered.value
            assertShowsTheRows(screen, "after a success")
        }
    }

    /// A cancelled approvals read can answer with one of its two lists missing.
    func testACancelledApprovalsReadsPartialAnswerIsNotShown() async {
        let screen = Screen.approvals(whenCancelled: .success([]))
        let first = await screen.start()
        screen.answer(0, false)
        await first.value
        let cancelled = await screen.start()
        cancelled.cancel()
        await cancelled.value
        assertShowsTheRows(screen, "a cancelled refresh")
    }

    /// Security paints a lean list first. Cancelled after it, the incidents on screen have no
    /// alerts and nothing says so, so the next visit reads them in full.
    func testSecurityALeanListLeftByACancelledLoadIsReadInFullOnTheNextVisit() async {
        let all = DemoSecurityProvider.incidents(now: Date())
        let provider = HeldIncidents(lean: IncidentList(incidents: [all[0]], more: nil))
        let model = SecurityListModel(provider: provider)
        let first = Task { await model.load() }
        await settle { provider.held.asks == 1 }
        XCTAssertEqual(model.incidents.count, 1, "the lean list")
        first.cancel()
        await first.value
        XCTAssertNil(model.errorMessage)
        XCTAssertTrue(model.needsLoad)
        let second = Task { await model.load() }
        await settle { provider.held.asks == 2 }
        provider.held.answer(1, IncidentList(incidents: all, more: nil))
        await second.value
        XCTAssertEqual(model.incidents.map(\.id), all.map(\.id))
        XCTAssertFalse(model.needsLoad)
    }

    /// A full read that failed after the lean list is how that load ended: the next visit
    /// shows what it said, as before.
    func testSecurityARealFailureAfterTheLeanListIsNotReadAgainByAVisit() async {
        let all = DemoSecurityProvider.incidents(now: Date())
        let provider = HeldIncidents(lean: IncidentList(incidents: [all[0]], more: nil))
        let model = SecurityListModel(provider: provider)
        let first = Task { await model.load() }
        await settle { provider.held.asks == 1 }
        provider.held.fail(0, SecurityError.throttled(retryAfter: nil))
        await first.value
        XCTAssertEqual(model.problemOverRows, SecurityListModel.describe(SecurityError.throttled(retryAfter: nil)))
        XCTAssertFalse(model.needsLoad)
    }

    /// The digest paints the copy kept on the phone first. Cancelled after it, the next visit
    /// asks the feeds.
    func testDigestAKeptCopyLeftByACancelledLoadIsReadAgainOnTheNextVisit() async {
        let all = DemoThreatDigestProvider.snapshot(now: Date())
        let provider = HeldDigest(kept: DigestSnapshot(items: [all.items[0]], statuses: all.statuses, fetchedAt: all.fetchedAt))
        let model = ThreatDigestModel(provider: provider)
        let first = Task { await model.load() }
        await settle { provider.held.asks == 1 }
        first.cancel()
        await first.value
        XCTAssertEqual(model.snapshot?.items.count, 1, "the kept copy")
        XCTAssertNil(model.errorMessage)
        XCTAssertTrue(model.needsLoad)
        let second = Task { await model.load() }
        await settle { provider.held.asks == 2 }
        provider.held.answer(1, all)
        await second.value
        XCTAssertEqual(model.snapshot, all)
        XCTAssertFalse(model.needsLoad)
    }
}

// MARK: - Tenant Pulse

private struct HeldPulse: TenantPulseProviding {
    let healthRead = Held<Void>()
    let others = Held<Void>()
    let demo = DemoTenantPulseProvider(latency: .milliseconds(1))
    func health() async throws -> ServiceHealthReport { try await healthRead.ask(); return DemoTenantPulseProvider.quietHealth }
    func messages() async throws -> [ServiceMessage] { [] }
    func expiringItems() async throws -> [ExpiringItem] { try await others.ask(); return [] }
    func secureScore() async throws -> SecureScoreSummary? { nil }
}

@MainActor
final class CancelledPulseLoadTests: XCTestCase {
    private let provider = HeldPulse()
    private lazy var model = {
        let model = TenantPulseModel(provider: provider)
        model.signInAgain.windowEnd = { nil }
        return model
    }()

    /// Each load's health and expiring reads are held; the other two answer at once.
    private func start() async -> Task<Void, Never> {
        let health = provider.healthRead.asks, others = provider.others.asks
        let model = model
        let task = Task { await model.load() }
        await settle { provider.healthRead.asks > health && provider.others.asks > others && model.messages.isLoaded && model.score.isLoaded }
        return task
    }

    private func answer(_ load: Int) {
        provider.healthRead.answer(load, ())
        provider.others.answer(load, ())
    }

    private func assertEveryCard(_ what: String, line: UInt = #line) {
        XCTAssertEqual(model.health, .loaded(DemoTenantPulseProvider.quietHealth), what, line: line)
        XCTAssertEqual(model.expiring, .loaded([]), what, line: line)
        XCTAssertEqual(model.stale, [], what, line: line)
        XCTAssertNil(model.signInAgain.endHeard, what, line: line)
        XCTAssertFalse(model.isLoading, what, line: line)
        XCTAssertFalse(model.needsLoad, what, line: line)
    }

    func testAFirstLoadCancelledWhileASecondRunsLeavesNoFailedCard() async {
        let first = await start()
        let second = await start()
        first.cancel()
        await first.value
        XCTAssertEqual(model.health, .loading)
        XCTAssertTrue(model.isLoading, "the second is still out")
        answer(1)
        await second.value
        assertEveryCard("after the second load")
    }

    func testAnOvertakenLoadWritesNothingBeforeOrAfterTheNewerOnesAnswer() async {
        let older = await start()
        let newer = await start()
        provider.healthRead.fail(0, TenantPulseError.sessionEnded(.home))
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(model.health, .loading, "the newer is still out")
        answer(1)
        await newer.value
        assertEveryCard("the newer load")
        provider.others.fail(0, TenantPulseError.consentRequired)
        await older.value
        assertEveryCard("the older load ended after it")
    }

    /// The cards a cancelled first load answered stay, the others are still to be read, and
    /// the next visit reads them though some loaded.
    func testACancelledFirstLoadsUnreadCardsAreReadOnTheNextVisit() async {
        let first = await start()
        first.cancel()
        await first.value
        XCTAssertTrue(model.hasLoadedAnything)
        XCTAssertTrue(model.health.isUnread)
        XCTAssertTrue(model.needsLoad)
        XCTAssertFalse(model.isLoading)
        let second = await start()
        answer(1)
        await second.value
        assertEveryCard("the next visit")
    }

    func testACancelledRefreshLeavesTheCardsAsTheyWere() async {
        let first = await start()
        answer(0)
        await first.value
        let cancelled = await start()
        // One card is refused before the pull is cancelled.
        provider.healthRead.fail(1, TenantPulseError.transport(status: 500))
        await settle { model.stale.contains(.health) }
        cancelled.cancel()
        await cancelled.value
        assertEveryCard("a cancelled refresh")

        // A card that failed goes back to what it said.
        let refused = await start()
        provider.others.answer(2, ())
        provider.healthRead.fail(2, TenantPulseError.notAuthorized)
        await refused.value
        XCTAssertEqual(model.stale, [.health])
        let again = await start()
        again.cancel()
        await again.value
        XCTAssertEqual(model.stale, [.health])
    }

    func testACancelledLoadOverAFailedCardBringsItBack() async {
        let first = await start()
        provider.others.answer(0, ())
        provider.healthRead.fail(0, TenantPulseError.consentRequired)
        await first.value
        let failed = model.health
        XCTAssertTrue(failed.needsConsent)
        let cancelled = await start()
        XCTAssertEqual(model.health, .loading)
        cancelled.cancel()
        await cancelled.value
        XCTAssertEqual(model.health, failed)
        XCTAssertFalse(model.needsLoad, "that card's read ended by itself")
    }

    /// A newer load that was cancelled hands the cards back to the one still out.
    func testACancelledNewerLoadLeavesTheOneStillOutToAnswer() async {
        let older = await start()
        let newer = await start()
        newer.cancel()
        await newer.value
        XCTAssertEqual(model.health, .loading)
        XCTAssertTrue(model.isLoading)
        answer(0)
        await older.value
        assertEveryCard("the older load's answer")
    }
}

// MARK: - Activate Access

@MainActor
final class CancelledActivateLoadTests: XCTestCase {
    private typealias Read = Result<[EligibleAccess], PrivilegedAccessError>
    /// The live service reports a cancelled read as a failed connection.
    private let held = Held<[EligibleAccess]>(whenCancelled: .failure(PrivilegedAccessError.transport))
    private let policyRead = Held<ActivationPolicy>(whenCancelled: .success(.unknown))
    private let state = ActivateFormState()
    private let role = EligibleAccess(
        id: "e1", kind: .directoryRole(roleDefinitionId: "r1", directoryScopeId: "/"), displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)
    private let other = EligibleAccess(
        id: "e2", kind: .directoryRole(roleDefinitionId: "r2", directoryScopeId: "/"), displayName: "Helpdesk Administrator", eligibilityEndsAt: nil)

    override func setUp() async throws {
        state.signInAgain.windowEnd = { nil }
    }

    private func reads(holdingPolicy: Bool = false) -> ActivateFormReads {
        let held = held, policyRead = policyRead
        return ActivateFormReads(
            eligible: {
                do { return .success(try await held.ask()) } catch { return .failure(error as? PrivilegedAccessError ?? .transport) }
            },
            policy: { _ in holdingPolicy ? (try? await policyRead.ask()) ?? .unknown : .unknown })
    }

    private func start(holdingPolicy: Bool = false) async -> Task<Void, Never> {
        let before = held.asks
        let state = state, reads = reads(holdingPolicy: holdingPolicy)
        let task = Task { await state.load(reads, defaultJustification: "On-call work") }
        await settle { held.asks > before }
        return task
    }

    func testAFirstLoadCancelledWhileASecondRunsLeavesNoFailure() async {
        let first = await start()
        XCTAssertFalse(state.hasLoaded, "the rebuilt view loads")
        let second = await start()
        first.cancel()
        await first.value
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.phase, .loading, "the second is still out")
        held.answer(1, [role])
        await second.value
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.phase, .ready)
        XCTAssertEqual(state.eligible, [role])
        XCTAssertTrue(state.hasLoaded)
    }

    func testAnOvertakenLoadWritesNothingOverTheNewerOnesAnswer() async {
        let older = await start()
        let newer = await start()
        held.answer(1, [role, other])
        await newer.value
        state.selected = other
        state.justification = "Ticket 42"
        held.answer(0, [role])
        await older.value
        XCTAssertEqual(state.eligible, [role, other])
        XCTAssertEqual(state.selected, other)
        XCTAssertEqual(state.justification, "Ticket 42")

        let olderAgain = await start()
        let newerAgain = await start()
        held.fail(2, PrivilegedAccessError.sessionEnded(scopes: ["x"], heard: .home))
        await olderAgain.value
        XCTAssertEqual(state.phase, .loading)
        XCTAssertNil(state.failure)
        held.answer(3, [role, other])
        await newerAgain.value
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.phase, .ready)
        XCTAssertFalse(state.offersSignInAfterEnd)
    }

    func testACancelledFirstLoadIsReadOnTheNextVisit() async {
        let first = await start()
        first.cancel()
        await first.value
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.phase, .loading)
        XCTAssertFalse(state.hasLoaded)
    }

    /// What the form said stays, the ended sentence with its disabled Activate among it.
    func testACancelledRefreshLeavesTheFormAsItWas() async {
        let first = await start()
        held.answer(0, [role])
        await first.value
        state.justification = "Ticket 42"
        XCTAssertTrue(state.canActivate)
        let cancelled = await start()
        cancelled.cancel()
        await cancelled.value
        XCTAssertEqual(state.phase, .ready)
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.justification, "Ticket 42")
        XCTAssertTrue(state.canActivate)
        XCTAssertTrue(state.hasLoaded)

        let refused = await start()
        held.fail(2, PrivilegedAccessError.sessionEnded(scopes: ["x"], heard: .home))
        await refused.value
        XCTAssertTrue(state.offersSignInAfterEnd)
        let said = state.failure
        let again = await start()
        let later = await start()
        again.cancel()
        await again.value
        later.cancel()
        await later.value
        XCTAssertEqual(state.failure, said)
        XCTAssertEqual(state.phase, .ready)
        XCTAssertTrue(state.offersSignInAfterEnd)
        XCTAssertFalse(state.canActivate, "never beside the ended sentence")

        // A load that overtook one which began over the ended sentence keeps it too.
        let overtaken = await start()
        let newest = await start()
        held.fail(6, PrivilegedAccessError.consentRequired)
        await newest.value
        held.fail(5, PrivilegedAccessError.consentRequired)
        await overtaken.value
        XCTAssertTrue(state.offersSignInAfterEnd, "nobody is signed in: the end, not a permission")
        XCTAssertFalse(state.canActivate)
    }

    /// An activation's answer, come while a reload was out, is not taken back by that reload
    /// being cancelled.
    func testACancelledReloadDoesNotTakeBackWhatActivateSaid() async {
        let first = await start()
        held.answer(0, [role])
        await first.value
        state.phase = .activating
        let reload = await start()
        state.outcome = .activated(until: nil)
        state.phase = .finished
        reload.cancel()
        await reload.value
        XCTAssertEqual(state.phase, .finished)
        XCTAssertEqual(state.outcome, .activated(until: nil))
    }

    /// The role's rules cut off with the view are not known, so the next visit reads again
    /// rather than offering Activate without them.
    func testALoadCutOffWhileItReadsTheRulesIsReadAgain() async {
        let first = await start(holdingPolicy: true)
        held.answer(0, [role])
        await settle { policyRead.asks == 1 }
        first.cancel()
        await first.value
        XCTAssertFalse(state.hasLoaded)
        XCTAssertNil(state.failure)
    }
}

// MARK: - a person's sign-ins

private struct HeldSignIns: SignInTriageProviding {
    var held = Held<[SignInEvent]>()
    func searchUsers(prefix: String) async throws -> [DirectoryUser] { [] }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] { try await held.ask() }
    func directoryPage(after next: URL?) async throws -> DirectoryPage { DirectoryPage(users: [], next: nil) }
}

@MainActor
final class OvertakenSignInsTests: XCTestCase {
    /// A reload stopped by a newer one ended the newer one's indicator, so a person whose
    /// sign-ins were still being read was said to have none.
    func testAReloadStoppedByANewerOneLeavesItsIndicator() async {
        let provider = HeldSignIns()
        let model = SignInTriageModel(provider: provider)
        model.select(DemoSignInTriageProvider.users[0])
        await settle { provider.held.asks == 1 }
        model.failuresOnly = true
        await settle { provider.held.asks == 2 }
        // The stopped one has ended by now, and has had its turn to say so.
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertTrue(model.isLoadingSignIns)
        XCTAssertNil(model.signInsError)
        provider.held.answer(1, DemoSignInTriageProvider.signIns(now: Date()))
        await settle { !model.isLoadingSignIns }
        XCTAssertFalse(model.signIns.isEmpty)
        XCTAssertFalse(model.isLoadingSignIns)
        XCTAssertNil(model.signInsError)
    }

    private let noAddress = DirectoryUser(id: "u-none", displayName: "No Address", userPrincipalName: nil)

    private func assertNothingShown(_ model: SignInTriageModel, _ when: String, line: UInt = #line) {
        XCTAssertTrue(model.signIns.isEmpty, when, line: line)
        XCTAssertFalse(model.isLoadingSignIns, when, line: line)
        XCTAssertNil(model.signInsError, when, line: line)
        XCTAssertFalse(model.lastFailureWasConsent, when, line: line)
    }

    /// The read for the person before went on, and their sign-ins showed on the page of
    /// someone who has no address to read any by.
    func testAPersonWithNoAddressShowsNothingOfThePersonBefore() async {
        for address in [nil, ""] as [String?] {
            // A provider that answers even when stopped, as a reply already on its way does.
            let provider = HeldSignIns(held: Held(whenCancelled: .success(DemoSignInTriageProvider.signIns(now: Date()))))
            let model = SignInTriageModel(provider: provider)
            model.select(DemoSignInTriageProvider.users[0])
            await settle { provider.held.asks == 1 }
            model.select(DirectoryUser(id: "u-none", displayName: nil, userPrincipalName: address))
            assertNothingShown(model, "as soon as they are chosen")
            XCTAssertTrue(model.hasNoSignInAddress)
            provider.held.answer(0, DemoSignInTriageProvider.signIns(now: Date()))
            try? await Task.sleep(for: .milliseconds(50))
            assertNothingShown(model, "after the read before had its turn")
            model.failuresOnly = true
            model.reloadSignIns()
            try? await Task.sleep(for: .milliseconds(50))
            assertNothingShown(model, "after a filter and a reload")
            XCTAssertEqual(provider.held.asks, 1)
        }
    }

    /// Chosen before the first read had begun, which then said it was loading for good.
    func testAReadStoppedBeforeItBeganLeavesNoIndicator() async {
        let provider = HeldSignIns()
        let model = SignInTriageModel(provider: provider)
        model.select(DemoSignInTriageProvider.users[0])
        model.select(noAddress)
        try? await Task.sleep(for: .milliseconds(50))
        assertNothingShown(model, "two people in one turn")
        XCTAssertEqual(provider.held.asks, 0)
    }

    func testChoosingNoneStopsTheReadAndForgetsThem() async {
        let provider = HeldSignIns(held: Held(whenCancelled: .success(DemoSignInTriageProvider.signIns(now: Date()))))
        let model = SignInTriageModel(provider: provider)
        model.select(DemoSignInTriageProvider.users[0])
        await settle { provider.held.asks == 1 }
        model.select(nil)
        try? await Task.sleep(for: .milliseconds(50))
        assertNothingShown(model, "none chosen")
        XCTAssertNil(model.selectedUser)
        XCTAssertFalse(model.hasNoSignInAddress)
    }

    private struct RefusedSignIns: SignInTriageProviding {
        func searchUsers(prefix: String) async throws -> [DirectoryUser] { [] }
        func signIns(_ query: SignInQuery) async throws -> [SignInEvent] { throw SignInTriageError.consentRequired }
        func directoryPage(after next: URL?) async throws -> DirectoryPage { DirectoryPage(users: [], next: nil) }
    }

    /// A failure and its consent flag go with the person they were about, at once.
    func testAFailureIsNotTheNextPersons() async {
        for next in [noAddress, DemoSignInTriageProvider.users[1], nil] as [DirectoryUser?] {
            let model = SignInTriageModel(provider: RefusedSignIns())
            model.select(DemoSignInTriageProvider.users[0])
            await settle { model.lastFailureWasConsent }
            XCTAssertNotNil(model.signInsError)
            model.select(next)
            XCTAssertNil(model.signInsError)
            XCTAssertFalse(model.lastFailureWasConsent)
            XCTAssertEqual(model.isLoadingSignIns, next?.userPrincipalName != nil, "read or not, said at once")
        }
    }
}
