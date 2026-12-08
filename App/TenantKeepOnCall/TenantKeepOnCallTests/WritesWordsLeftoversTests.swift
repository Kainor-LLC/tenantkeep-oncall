import XCTest
import AuthKit
import ConditionalAccessKit
import SecurityKit
@testable import TenantKeepOnCall

// Loop task L9, leftovers from C6 (items 3 and 4; item 2 is with the group page's other tests
// in WritesPassAndModuleWordsTests, item 6 in GraphReadOneOutcomeTests).
//
// 3 (C6 review R4-1): on a fresh Security screen, a change of filter while the lean list is
// out starts no load of its own, so the lean rows are read under the old filter and the full
// read asks with the new one. When that full read is cut off, the old filter's rows are not
// kept silently under a footer naming the new filter: the screen says the cancelled line,
// with Try again, as it does for rows read under another filter (review R2-1).
//
// 4: the Conditional Access "who changed this" trail says nothing for a cancelled read when
// what it shows is still true (the changes read, or its earlier line), as the policies list
// does (item 18e).

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(4)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

// MARK: - stand-ins

/// Security whose lean list waits until released and answers with lean rows, and whose full
/// list is cut off. Records the filter each read asked with.
private final class HeldLeanSecurity: SecurityProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var leanFilters: [SecurityFilter] = []
    private var fullFilters: [SecurityFilter] = []
    private let release: AsyncStream<Void>
    private let releaser: AsyncStream<Void>.Continuation
    let held: Bool

    init(held: Bool) {
        self.held = held
        (release, releaser) = AsyncStream<Void>.makeStream()
    }

    var leanAsked: [SecurityFilter] { lock.withLock { leanFilters } }
    var fullAsked: [SecurityFilter] { lock.withLock { fullFilters } }
    func letTheLeanListAnswer() { releaser.yield() }

    static let rows = [
        SecurityIncident(id: "i-1", displayName: "Suspicious sign-in", severity: .high, status: .active, alertsIncluded: false),
        SecurityIncident(id: "i-2", displayName: "Malware detected", severity: .medium, status: .active, alertsIncluded: false),
    ]

    func incidents() async throws -> [SecurityIncident] { throw SecurityError.cancelled }
    func incidents(matching filter: SecurityFilter) async throws -> IncidentList {
        lock.withLock { fullFilters.append(filter) }
        throw SecurityError.cancelled
    }
    func incidentSummaries(matching filter: SecurityFilter) async throws -> IncidentList? {
        lock.withLock { leanFilters.append(filter) }
        if held {
            for await _ in release { break }
        }
        return IncidentList(incidents: Self.rows, more: nil)
    }
    func incident(id: String) async throws -> SecurityIncident { throw SecurityError.cancelled }
    func reset() async {}
}

/// The audit trail's reads, each answered with the next of `answers`: changes, or a failure.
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

@MainActor
final class WritesWordsLeftoversTests: XCTestCase {

    private var savedOpenOnly: Any?
    private var savedSeverity: Any?

    override func setUp() async throws {
        savedOpenOnly = UserDefaults.standard.object(forKey: SecurityListModel.openOnlyKey)
        savedSeverity = UserDefaults.standard.object(forKey: SecurityListModel.severityKey)
    }

    override func tearDown() async throws {
        UserDefaults.standard.set(savedOpenOnly, forKey: SecurityListModel.openOnlyKey)
        UserDefaults.standard.set(savedSeverity, forKey: SecurityListModel.severityKey)
    }

    // MARK: - 3: Security, a filter changed while the first lean read is out

    /// A fresh screen, "Open only" turned off while the lean list is out, and the full read
    /// cut off: the open-only rows are not the answer for every incident, so the screen says
    /// the cancelled line (above the rows, with Try again) instead of keeping them silently
    /// under a footer that names the new filter.
    func testAFilterChangedDuringTheFirstLeanReadIsNotKeptSilentlyWhenTheFullReadIsCutOff() async {
        let provider = HeldLeanSecurity(held: true)
        let model = SecurityListModel(provider: provider)
        model.openOnly = true
        model.severity = .all
        XCTAssertFalse(model.hasLoaded)

        let load = Task { await model.load() }
        await settle { provider.leanAsked.count == 1 }
        XCTAssertEqual(provider.leanAsked, [SecurityFilter(openOnly: true, severity: .all)], "the lean read is out")

        model.openOnly = false
        provider.letTheLeanListAnswer()
        await load.value

        XCTAssertEqual(provider.fullAsked, [SecurityFilter(openOnly: false, severity: .all)], "the full read asked with the new filter")
        XCTAssertEqual(model.incidents.map(\.id), HeldLeanSecurity.rows.map(\.id), "the lean rows were painted")
        XCTAssertFalse(model.isLoading)
        XCTAssertEqual(model.errorMessage, SecurityListModel.describe(SecurityError.cancelled))
        XCTAssertEqual(model.problemOverRows, SecurityListModel.describe(SecurityError.cancelled), "said above the rows")
        XCTAssertTrue(model.alertsMissing)
        XCTAssertFalse(model.showsLoading)
    }

    /// The other side, unchanged: the same fresh screen with no change of filter keeps this
    /// load's own lean rows, which are true of the filter asked for, and says nothing, with
    /// the missing alerts in the footer and the list read again at the next appearance.
    func testLeanRowsReadUnderTheFilterAskedStaySilentWhenTheFullReadIsCutOff() async {
        let provider = HeldLeanSecurity(held: false)
        let model = SecurityListModel(provider: provider)
        model.openOnly = true
        model.severity = .all

        await model.load()

        XCTAssertEqual(provider.leanAsked, provider.fullAsked)
        XCTAssertEqual(model.incidents.map(\.id), HeldLeanSecurity.rows.map(\.id))
        XCTAssertNil(model.errorMessage, "the rows are true of the filter asked")
        XCTAssertTrue(model.alertsMissing)
        XCTAssertTrue(model.needsLoad)
    }

    // MARK: - 4: Conditional Access, who changed this

    private func trail(_ answers: [Result<[PolicyChange], Error>]) async throws -> ConditionalAccessDetailModel {
        let policy = try await DemoConditionalAccessProvider(latency: .milliseconds(1)).policies()[0]
        let model = ConditionalAccessDetailModel(policy: policy, provider: ScriptedTrail(answers))
        // No end heard in this window, whatever another test kept in the app's record.
        model.signInAgain.windowEnd = { nil }
        return model
    }

    private let cancelledLine = ConditionalAccessListModel.describe(ConditionalAccessError.cancelled)

    /// The audit log refused, then Try again cut off: the refusal's line stays.
    func testATrailCutOffAfterARefusalKeepsTheRefusal() async throws {
        let model = try await trail([.failure(ConditionalAccessError.notAuthorized), .failure(ConditionalAccessError.cancelled)])
        await model.loadChanges()
        XCTAssertEqual(model.changesError, ConditionalAccessDetailModel.auditLogNotAuthorizedLine)

        await model.loadChanges()
        XCTAssertEqual(model.changesError, ConditionalAccessDetailModel.auditLogNotAuthorizedLine, "what it said before, not Cancelled.")
        XCTAssertFalse(model.changesNeedConsent)
        XCTAssertFalse(model.isLoadingChanges)
        XCTAssertNil(model.changes)
    }

    /// The permission missing, then the read after it cut off: the permission line stays, and
    /// so does the request for it.
    func testATrailCutOffAfterAConsentRefusalKeepsTheRequest() async throws {
        let model = try await trail([.failure(ConditionalAccessError.consentRequired), .failure(ConditionalAccessError.cancelled)])
        await model.loadChanges()
        let consentLine = model.changesError
        XCTAssertNotNil(consentLine)
        XCTAssertTrue(model.changesNeedConsent)

        await model.loadChanges()
        XCTAssertEqual(model.changesError, consentLine)
        XCTAssertNotEqual(model.changesError, cancelledLine)
        XCTAssertTrue(model.changesNeedConsent, "the request for the permission stays")
    }

    /// The trail read, then a read cut off: the changes stay with no line.
    func testATrailCutOffAfterAnAnswerKeepsTheChanges() async throws {
        let change = PolicyChange(id: "a-1", activity: "Update conditional access policy", at: nil,
                                  actor: "admin@example.com", result: "success", changedProperties: [])
        let model = try await trail([.success([change]), .failure(ConditionalAccessError.cancelled)])
        await model.loadChanges()
        XCTAssertEqual(model.changes, [change])

        await model.loadChanges()
        XCTAssertEqual(model.changes, [change])
        XCTAssertNil(model.changesError)
    }

    /// Nothing read and no line yet: the cancelled line, with Try again, as before.
    func testATrailCutOffWithNothingShownSaysTheCancelledLine() async throws {
        let model = try await trail([.failure(ConditionalAccessError.cancelled)])
        await model.loadChanges()
        XCTAssertEqual(model.changesError, cancelledLine)
        XCTAssertFalse(model.isLoadingChanges)
    }
}
