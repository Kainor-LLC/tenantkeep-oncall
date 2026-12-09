import XCTest
import SwiftUI
import AuthKit
import ConditionalAccessKit
import DiagnosticsKit
import SecurityKit
@testable import TenantKeepOnCall

// Loop task L14, Conditional Access consent and cancel leftovers from L12.
//
// 1: the policies list's own permission request, granted, and the read after it cut off: the
// consent line is not put back. On an empty screen the cancelled line with Try again; with
// policies on screen, the policies and no line over them. Through the real list view, its
// button tapped as VoiceOver would.
//
// 2 (L12 review R1-4): a cancellation that arrives as the URL system's or a task's error says
// "Cancelled.", on the trail and on the list, not the connection line.
//
// 3 (L12 review R1-3): the trail's permission button, tapped in the real detail view, reads
// through loadChangesAfterConsent(): a read cut off after it says the cancelled line.
//
// 4 (L12 review R1-1): on Security, a change of filter during the recorder's await after the
// first full read answers starts its own load, and that answer starts no second one.
//
// Loop task L15, from L14's review: R1-1, the row's permission request granted while another
// load is still out reads after the grant all the same; R1-2, item 4's order comes from the
// recorder having answered, not from a timed hold of the main thread.
//
// Loop task L2b, from L15's review: R1-1, every wait here has a time limit and fails with a
// reason at it; R1-2, item 4's order comes from a stand-in for the recorder that the test
// holds (`SecurityListModel.recordLoad`), not from the recorder actor's ordering.
//
// Loop task T4, from L2b's review R1-1: the two waits that had no limit now have one. The
// stand-in's held read gives up after ten seconds and says so (`heldReadRanOut`), and the
// test waits for the other load through `settle`, five seconds, not on the task's value.

// MARK: - stand-ins

/// Conditional Access whose policy reads and trail reads each answer with the next scripted
/// answer, counting the reads. The policy read numbered `heldPolicyRead`, if any, takes its
/// answer when it starts and gives it only once released, or after ten seconds, saying so in
/// `heldReadRanOut`, or at once when its own task is cancelled, which is not running out.
private final class ScriptedConditionalAccess: ConditionalAccessProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var policyAnswers: [Result<[ConditionalAccessPolicy], Error>]
    private var changeAnswers: [Result<[PolicyChange], Error>]
    private var policyReads = 0
    private var changeReads = 0
    private var heldReadGaveUp = false
    private let heldPolicyRead: Int?
    private let release: AsyncStream<Void>
    private let releaser: AsyncStream<Void>.Continuation

    init(policies: [Result<[ConditionalAccessPolicy], Error>] = [],
         changes: [Result<[PolicyChange], Error>] = [],
         holdingPolicyRead heldPolicyRead: Int? = nil) {
        policyAnswers = policies
        changeAnswers = changes
        self.heldPolicyRead = heldPolicyRead
        (release, releaser) = AsyncStream<Void>.makeStream()
    }

    var policiesRead: Int { lock.withLock { policyReads } }
    var changesRead: Int { lock.withLock { changeReads } }
    /// The held read waited ten seconds without being released and answered anyway. Not set
    /// when the held read's task was cancelled (T5, from T4's review, R1-3).
    var heldReadRanOut: Bool { lock.withLock { heldReadGaveUp } }
    func letTheHeldReadAnswer() { releaser.yield() }

    func policies() async throws -> [ConditionalAccessPolicy] {
        let (number, answer) = lock.withLock { () -> (Int, Result<[ConditionalAccessPolicy], Error>) in
            policyReads += 1
            return (policyReads, policyAnswers.removeFirst())
        }
        if number == heldPolicyRead {
            let release = release
            let ended = await withTaskGroup(of: HeldReadEnd.self) { group in
                group.addTask {
                    for await _ in release { return .released }
                    return .cancelled
                }
                group.addTask {
                    do {
                        try await Task.sleep(for: .seconds(10))
                        return .ranOut
                    } catch {
                        return .cancelled
                    }
                }
                let first = await group.next() ?? .cancelled
                group.cancelAll()
                return first
            }
            if ended == .ranOut { lock.withLock { heldReadGaveUp = true } }
        }
        return try answer.get()
    }
    private enum HeldReadEnd: Sendable { case released, ranOut, cancelled }

    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] { [:] }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] {
        try lock.withLock { () -> Result<[PolicyChange], Error> in
            changeReads += 1
            return changeAnswers.removeFirst()
        }.get()
    }
    func reset() async {}
}

/// Set once a load the test started in a task of its own has answered, so the test can wait
/// for it with a time limit rather than on the task's value, which has none.
@MainActor
private final class LoadEnd {
    var done = false
}

/// Security whose reads each answer with the rows that match the filter asked. The full reads
/// record it.
private final class FilteredSecurity: SecurityProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var fullFilters: [SecurityFilter] = []

    var fullAsked: [SecurityFilter] { lock.withLock { fullFilters } }

    static let open = SecurityIncident(id: "i-open", displayName: "Suspicious sign-in", severity: .high, status: .active)
    static let resolved = SecurityIncident(id: "i-resolved", displayName: "Malware detected", severity: .medium, status: .resolved)
    static func rows(_ filter: SecurityFilter) -> [SecurityIncident] { filter.openOnly ? [open] : [open, resolved] }

    func incidents() async throws -> [SecurityIncident] { throw SecurityError.cancelled }
    func incidents(matching filter: SecurityFilter) async throws -> IncidentList {
        lock.withLock { fullFilters.append(filter) }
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

@MainActor
final class ConsentAndCancelLeftoversTests: XCTestCase {
    private var windows: [UIWindow] = []
    private var savedOpenOnly: Any?
    private var savedSeverity: Any?

    override func setUp() async throws {
        await resetManagedConfiguration()
        savedOpenOnly = UserDefaults.standard.object(forKey: SecurityListModel.openOnlyKey)
        savedSeverity = UserDefaults.standard.object(forKey: SecurityListModel.severityKey)
    }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        UserDefaults.standard.set(savedOpenOnly, forKey: SecurityListModel.openOnlyKey)
        UserDefaults.standard.set(savedSeverity, forKey: SecurityListModel.severityKey)
        await resetManagedConfiguration()
    }

    // MARK: - helpers

    private static let cancelledLine = ConditionalAccessListModel.describe(ConditionalAccessError.cancelled)
    private static let connectionLine = "Couldn't load Conditional Access policies. Check your connection and try again."

    private func withAccessibility(_ body: () async throws -> Void) async throws {
        let library = try XCTUnwrap(dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW), "libAccessibility")
        typealias Enabled = @convention(c) () -> Bool
        typealias SetEnabled = @convention(c) (Bool) -> Void
        let enabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilityEnabled")), to: Enabled.self)
        let setEnabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilitySetEnabled")), to: SetEnabled.self)
        let wasEnabled = enabled()
        setEnabled(true)
        defer { setEnabled(wasEnabled) }
        try await body()
    }

    /// `view` in a window as wide as this simulator's screen and tall enough that every
    /// section of a policy's detail is laid out.
    private func host(_ view: some View) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: scene.screen.bounds.width, height: 4000)
        window.rootViewController = UIHostingController(rootView: view.dynamicTypeSize(.large))
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return window
    }

    private func elements(_ object: NSObject, labelled label: String) -> [NSObject] {
        var all: [NSObject] = []
        if object.accessibilityLabel == label { all.append(object) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += elements(element, labelled: label) }
        if let view = object as? UIView { for subview in view.subviews { all += elements(subview, labelled: label) } }
        return all
    }

    private func labels(_ object: NSObject) -> [String] {
        var all: [String] = []
        if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
        if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
        return all
    }

    /// Waits, a little at a time, until `done` holds, letting the window lay out meanwhile.
    /// Fails the test at the line that waited when five seconds pass first.
    private func settle(_ done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(40), file: file, line: line,
                      meanwhile: { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }, done)
    }

    /// Taps the one control labelled `label` in `window`, as VoiceOver would.
    private func tap(_ label: String, in window: UIWindow, file: StaticString = #filePath, line: UInt = #line) async throws {
        let root = try XCTUnwrap(window.rootViewController?.view, file: file, line: line)
        await settle({ !elements(root, labelled: label).isEmpty }, file: file, line: line)
        let control = try XCTUnwrap(elements(root, labelled: label).first, "\(label) is on screen: \(labels(root))",
                                    file: file, line: line)
        XCTAssertTrue(control.accessibilityActivate(), "\(label) takes the tap", file: file, line: line)
    }

    private func policies() async throws -> [ConditionalAccessPolicy] {
        try await DemoConditionalAccessProvider(latency: .milliseconds(1)).policies()
    }

    private func listModel(_ provider: ScriptedConditionalAccess) -> ConditionalAccessListModel {
        let model = ConditionalAccessListModel(provider: provider)
        // No end heard in this window, whatever another test kept in the app's record.
        model.signInAgain.windowEnd = { nil }
        return model
    }

    private func trailModel(_ provider: ScriptedConditionalAccess) async throws -> ConditionalAccessDetailModel {
        let model = ConditionalAccessDetailModel(policy: try await policies()[0], provider: provider)
        model.signInAgain.windowEnd = { nil }
        return model
    }

    private func listView(_ model: ConditionalAccessListModel, granted: @escaping () -> Void) -> some View {
        NavigationStack {
            ConditionalAccessListView(model: model, isDemo: false, selection: .constant(nil),
                                      requestConsent: { granted(); return nil })
        }
    }

    // MARK: - 1: the policies list's permission request, then a read cut off

    /// The list's first read refused for the permission, the permission requested from the
    /// error state and granted, and the read after it cut off: the cancelled line with Try
    /// again, not the consent line and its request.
    func testTheListsRequestGrantedThenACutOffReadSaysTheCancelledLine() async throws {
        try await withAccessibility {
            let provider = ScriptedConditionalAccess(policies: [.failure(ConditionalAccessError.consentRequired),
                                                                .failure(ConditionalAccessError.cancelled)])
            let model = listModel(provider)
            var granted = 0
            let window = try host(listView(model) { granted += 1 })
            await settle { provider.policiesRead == 1 && model.lastFailureWasConsent }
            XCTAssertTrue(model.lastFailureWasConsent, "the screen's own first read is refused for the permission")
            let consentLine = model.errorMessage

            try await tap("Request permission", in: window)
            await settle { provider.policiesRead == 2 && !model.isLoading }

            XCTAssertEqual(granted, 1)
            XCTAssertEqual(model.errorMessage, Self.cancelledLine)
            XCTAssertNotEqual(model.errorMessage, consentLine)
            XCTAssertFalse(model.lastFailureWasConsent, "no request for a permission already granted")
            XCTAssertFalse(model.showsLoading, "not left loading with nothing in flight")
            XCTAssertTrue(model.policies.isEmpty)
        }
    }

    /// Policies on screen, a refresh refused for the permission, the permission requested from
    /// the line over the rows and granted, and the read after it cut off: the policies stay,
    /// with no line over them.
    func testTheRowsRequestGrantedThenACutOffReadLeavesThePoliciesWithNoLine() async throws {
        try await withAccessibility {
            let read = try await policies()
            let provider = ScriptedConditionalAccess(policies: [.success(read),
                                                                .failure(ConditionalAccessError.consentRequired),
                                                                .failure(ConditionalAccessError.cancelled)])
            let model = listModel(provider)
            await model.load()
            await model.load()
            XCTAssertNotNil(model.problemOverRows)
            XCTAssertTrue(model.lastFailureWasConsent)
            var granted = 0
            let window = try host(listView(model) { granted += 1 })

            try await tap("Request permission", in: window)
            await settle { provider.policiesRead == 3 && !model.isLoading }

            XCTAssertEqual(granted, 1)
            XCTAssertEqual(provider.policiesRead, 3, "the appearance read nothing: policies were on screen")
            XCTAssertNil(model.problemOverRows, "the consent line is not put back over the rows")
            XCTAssertNil(model.errorMessage)
            XCTAssertFalse(model.lastFailureWasConsent)
            XCTAssertEqual(model.policies.map(\.id), read.map(\.id))
        }
    }

    /// The same, with another load started while Microsoft's prompt is up (a pull to refresh)
    /// and still out when the prompt returns, held there by the stand-in. The read after the
    /// grant is cut off: the policies stay with no line over them, before and after the other
    /// load answers. Asking the model after the prompt returned found the consent failure
    /// hidden by the load still out, read plainly, and put the consent line back (L14 review
    /// R1-1).
    func testTheRowsRequestGrantedWithAnotherLoadOutLeavesThePoliciesWithNoLine() async throws {
        try await withAccessibility {
            let read = try await policies()
            let provider = ScriptedConditionalAccess(policies: [.success(read),
                                                                .failure(ConditionalAccessError.consentRequired),
                                                                .failure(ConditionalAccessError.consentRequired),
                                                                .failure(ConditionalAccessError.cancelled)],
                                                     holdingPolicyRead: 3)
            let model = listModel(provider)
            await model.load()
            await model.load()
            XCTAssertNotNil(model.problemOverRows)
            XCTAssertTrue(model.lastFailureWasConsent)
            var other: Task<Void, Never>?
            let otherEnded = LoadEnd()
            let window = try host(NavigationStack {
                ConditionalAccessListView(model: model, isDemo: false, selection: .constant(nil),
                                          requestConsent: {
                    other = Task {
                        await model.load()
                        otherEnded.done = true
                    }
                    let deadline = ContinuousClock.now + .seconds(5)
                    while provider.policiesRead < 3, ContinuousClock.now < deadline {
                        try? await Task.sleep(for: .milliseconds(10))
                    }
                    XCTAssertEqual(provider.policiesRead, 3, "the other load's read began within five seconds of the prompt")
                    return nil
                })
            })

            try await tap("Request permission", in: window)
            await settle { provider.policiesRead == 4 && !model.isLoading }

            XCTAssertNotNil(other, "the other load started while the prompt was up")
            XCTAssertEqual(provider.policiesRead, 4, "the held read, then the read after the grant")
            XCTAssertNil(model.problemOverRows, "the consent line is not put back over the rows")
            XCTAssertFalse(model.lastFailureWasConsent)

            provider.letTheHeldReadAnswer()
            await settle { otherEnded.done }
            XCTAssertFalse(provider.heldReadRanOut, "the held read answered because it was released, not at its own limit")

            XCTAssertNil(model.problemOverRows, "the overtaken load's answer shows nothing")
            XCTAssertNil(model.errorMessage)
            XCTAssertFalse(model.lastFailureWasConsent)
            XCTAssertFalse(model.isLoading)
            XCTAssertEqual(model.policies.map(\.id), read.map(\.id))
        }
    }

    /// The stand-in itself (T5, from T4's review, R1-3): a held read whose own task is
    /// cancelled ends at once and is not said to have run out, which is kept for a held read
    /// that waited its ten seconds.
    func testAHeldReadThatIsCancelledIsNotSaidToHaveRunOut() async {
        let provider = ScriptedConditionalAccess(policies: [.success([])], holdingPolicyRead: 1)
        let read = Task { _ = try? await provider.policies() }
        await waitFor(within: .seconds(3)) { provider.policiesRead == 1 }
        let cancelledAt = ContinuousClock.now
        read.cancel()
        await read.value
        XCTAssertLessThan(ContinuousClock.now - cancelledAt, .seconds(5), "the cancelled read did not wait out its limit")
        XCTAssertFalse(provider.heldReadRanOut, "a cancelled held read did not run out")
    }

    /// The model's side, unchanged: a plain load cut off after a consent refusal keeps the
    /// consent line, since nothing said the permission was granted.
    func testAPlainLoadCutOffAfterAConsentRefusalKeepsTheConsentLine() async throws {
        let provider = ScriptedConditionalAccess(policies: [.failure(ConditionalAccessError.consentRequired),
                                                            .failure(ConditionalAccessError.cancelled)])
        let model = listModel(provider)
        await model.load()
        let consentLine = model.errorMessage

        await model.load()

        XCTAssertEqual(model.errorMessage, consentLine)
        XCTAssertTrue(model.lastFailureWasConsent)
    }

    /// The same read answered after the permission: the policies, with no line.
    func testTheListsReadAnsweredAfterConsentShowsThePolicies() async throws {
        let read = try await policies()
        let provider = ScriptedConditionalAccess(policies: [.failure(ConditionalAccessError.consentRequired), .success(read)])
        let model = listModel(provider)
        await model.load()

        await model.loadAfterConsent()

        XCTAssertEqual(model.policies.map(\.id), read.map(\.id))
        XCTAssertNil(model.errorMessage)
        XCTAssertFalse(model.lastFailureWasConsent)
    }

    // MARK: - 2: a cancellation of another error type

    /// The trail's first read cut off by the URL system, nothing read and no line yet: the
    /// cancelled line, not the connection line.
    func testATrailReadCutOffByTheURLSystemSaysCancelled() async throws {
        let model = try await trailModel(ScriptedConditionalAccess(changes: [.failure(URLError(.cancelled))]))
        await model.loadChanges()
        XCTAssertEqual(model.changesError, Self.cancelledLine)
        XCTAssertNotEqual(model.changesError, Self.connectionLine)
        XCTAssertFalse(model.changesNeedConsent)
        XCTAssertNil(model.changes)
    }

    /// The same for a cancelled task.
    func testATrailReadCutOffAsATaskSaysCancelled() async throws {
        let model = try await trailModel(ScriptedConditionalAccess(changes: [.failure(CancellationError())]))
        await model.loadChanges()
        XCTAssertEqual(model.changesError, Self.cancelledLine)
    }

    /// The list's first read cut off by the URL system says the same.
    func testAListReadCutOffByTheURLSystemSaysCancelled() async throws {
        let model = listModel(ScriptedConditionalAccess(policies: [.failure(URLError(.cancelled))]))
        await model.load()
        XCTAssertEqual(model.errorMessage, Self.cancelledLine)
    }

    /// A real connection failure still says the connection line.
    func testATrailReadThatLostTheConnectionSaysTheConnectionLine() async throws {
        let model = try await trailModel(ScriptedConditionalAccess(changes: [.failure(URLError(.notConnectedToInternet))]))
        await model.loadChanges()
        XCTAssertEqual(model.changesError, Self.connectionLine)
    }

    // MARK: - 3: the trail's permission button, tapped

    /// The trail refused for the permission, its button tapped in the real detail view and the
    /// permission granted, and the read after it cut off: the cancelled line with no request,
    /// which only loadChangesAfterConsent() gives (loadChanges() puts the consent line back).
    func testTheTrailsRequestButtonReadsAfterConsent() async throws {
        try await withAccessibility {
            let provider = ScriptedConditionalAccess(changes: [.failure(ConditionalAccessError.consentRequired),
                                                               .failure(ConditionalAccessError.cancelled)])
            let model = try await trailModel(provider)
            await model.loadChanges()
            XCTAssertTrue(model.changesNeedConsent)
            var granted = 0
            let window = try host(NavigationStack {
                ConditionalAccessDetailView(model: model, name: { $0.id }, isDemo: false,
                                            requestChangesConsent: { granted += 1; return nil })
            })

            try await tap("Request permission", in: window)
            await settle { provider.changesRead == 2 && !model.isLoadingChanges }

            XCTAssertEqual(granted, 1)
            XCTAssertEqual(provider.changesRead, 2)
            XCTAssertEqual(model.changesError, Self.cancelledLine)
            XCTAssertFalse(model.changesNeedConsent)
        }
    }

    // MARK: - 4: Security, a filter changed during the recorder's await

    /// A fresh screen's full read answers; while its success is being recorded, "Open only" is
    /// turned off, which starts a load of its own. That load reads the new filter once, and
    /// the answered load does not read it again.
    ///
    /// The change is made by a stand-in for the recorder, inside the answered load's call to
    /// record its success, so it comes after the load took its count of filter changes. The
    /// stand-in returns without suspending, so the answered load goes on at once, before the
    /// change's own load has begun: the order in which it used to read the new filter a
    /// second time (L14 item 4, and L15 review R1-2 for the stand-in).
    func testAFilterChangedWhileTheAnswerIsRecordedIsReadOnce() async {
        let provider = FilteredSecurity()
        let model = SecurityListModel(provider: provider)
        model.openOnly = true
        model.severity = .all
        var recorded: [DiagnosticOutcome] = []
        model.recordLoad = { [weak model] outcome, _, _, _ in
            recorded.append(outcome)
            if recorded.count == 1 { model?.openOnly = false }
        }

        await model.load()
        await settle { provider.fullAsked.count >= 2 && !model.isLoading }
        // Room for a third read, if one were coming.
        try? await Task.sleep(for: .milliseconds(300))
        await settle { !model.isLoading }

        XCTAssertEqual(recorded.first, .success, "the filter changed while the answer was recorded")
        XCTAssertEqual(provider.fullAsked, [SecurityFilter(openOnly: true, severity: .all),
                                            SecurityFilter(openOnly: false, severity: .all)],
                       "the new filter is read once")
        XCTAssertEqual(model.incidents.map(\.id), ["i-open", "i-resolved"])
        XCTAssertFalse(model.needsLoad)
        XCTAssertNil(model.errorMessage)
    }
}
