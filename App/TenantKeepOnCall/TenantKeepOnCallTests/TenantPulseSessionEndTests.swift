import XCTest
import AuthKit
import DiagnosticsKit
import TenantPulseKit
@testable import TenantKeepOnCall

// L7, from L6's review (R1-1). Once Microsoft has ended the session, Tenant Pulse's load is one
// session end in the diagnostics report, whichever card's read heard it and on a load after
// it: one line, not authorized and not sent, naming every call of the cards that say the end,
// and no line saying consent required. Before, the load's line was the first card's in the
// screen's order, consent required when another card heard the end first or when no read
// heard it on that load, and each other card's calls kept lines of their own saying consent
// required, while every card said the sign-in ended. The real service over a real GraphClient,
// its records turned into report lines as the signed-in session's are, and the report's text
// compared by value.

/// Sends nothing: every read here is refused at its token.
private final class NoGraph: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet)) }
    override func stopLoading() {}

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NoGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// The first token request for `scope` hears Microsoft's end; every other request, before it
/// or after it, finds nobody signed in, as the sign-in is left once the end is heard. Nil
/// `scope`: no request hears it, as on a load after the end.
private final class EndHeardAt: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let scope: String?
    init(_ scope: String?) { self.scope = scope }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let hears = lock.withLock {
            guard !told, let scope, scopes.contains(scope) else { return false }
            told = true
            return true
        }
        throw hears ? AuthError.sessionEnded(.home) : AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// How many calls the client recorded.
private final class Count: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    var current: Int { lock.withLock { value } }
    func add() { lock.withLock { value += 1 } }
}

/// The demo's cards until `live` is set, then the real service's.
private final class DemoThenLive: TenantPulseProviding, @unchecked Sendable {
    let demo = DemoTenantPulseProvider(latency: .milliseconds(1))
    let live: TenantPulseService
    private let lock = NSLock()
    private var isLive = false
    init(_ live: TenantPulseService) { self.live = live }
    func goLive() { lock.withLock { isLive = true } }
    private var reading: TenantPulseProviding { lock.withLock { isLive } ? live : demo }
    func health() async throws -> ServiceHealthReport { try await reading.health() }
    func messages() async throws -> [ServiceMessage] { try await reading.messages() }
    func expiringItems() async throws -> [ExpiringItem] { try await reading.expiringItems() }
    func secureScore() async throws -> SecureScoreSummary? { try await reading.secureScore() }
}

@MainActor
final class TenantPulseSessionEndTests: XCTestCase {

    private static let pulse = "/v1.0/admin/serviceAnnouncement"
    private var sessionEndsSuite: String!

    override func setUp() async throws {
        try await super.setUp()
        sessionEndsSuite = "TenantPulseSessionEndTests." + UUID().uuidString
        await DiagnosticsRecorder.shared.clear()
    }

    override func tearDown() async throws {
        UserDefaults().removePersistentDomain(forName: sessionEndsSuite)
        await DiagnosticsRecorder.shared.clear()
        try await super.tearDown()
    }

    /// A client whose records go to the shared recorder as the signed-in session's do, each
    /// counted.
    private func graph(_ auth: AuthManaging, counting count: Count) -> GraphClient {
        let sessionEnds = SessionEndRecord(defaults: UserDefaults(suiteName: sessionEndsSuite)!)
        return GraphClient(auth: auth, connection: SessionConnection(NoGraph.session()),
                           observer: { record in
                               count.add()
                               Task { await DiagnosticsRecorder.shared.record(GraphDiagnostics.event(for: record)) }
                           },
                           sleep: { _ in }, jitter: { _ in 0 }, ledger: SharedSessionLedger(), sessionEnds: sessionEnds)
    }

    private func time(_ event: DiagnosticEvent) -> String {
        ISO8601DateFormatter().string(from: event.timestamp)
    }

    /// The report from the failure summary to its end, once every one of the load's `calls`
    /// client lines has reached the recorder, from a task of its own: the one end, its line
    /// (the one that names a call) and the calls under it.
    private func report(calls: Int, file: StaticString = #filePath, line: UInt = #line)
        async -> (lines: [String], screen: DiagnosticEvent?, under: [DiagnosticEvent]) {
        var screen: DiagnosticEvent?
        var under: [DiagnosticEvent] = []
        await waitFor(within: .seconds(3), every: .milliseconds(10), file: file, line: line) {
            let events = await DiagnosticsRecorder.shared.recentEvents()
            screen = events.first { $0.endpointTemplate == Self.pulse }
            if let screen { under = await DiagnosticsRecorder.shared.calls(under: screen.id) }
            return screen != nil && under.count == calls
        }
        let text = await DiagnosticsRecorder.shared.buildReport(environment: DiagnosticsExport.environment(tenantId: nil),
                                                                includeTenantId: false)
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let start = lines.firstIndex { $0.hasPrefix("== Failure summary") } ?? lines.count
        return (Array(lines[start...]), screen, under)
    }

    /// One session end: one failure, the load's line not authorized and not sent, every call
    /// the client recorded listed under it, and none of them a failure of its own.
    private func assertOneEnd(calls: Int, heardOnThisLoad: Bool, _ name: String,
                              file: StaticString = #filePath, line: UInt = #line) async {
        let (lines, screen, under) = await report(calls: calls, file: file, line: line)
        guard let screen else { return XCTFail(name + "\n" + lines.joined(separator: "\n"), file: file, line: line) }
        XCTAssertGreaterThan(calls, 4, name, file: file, line: line)
        XCTAssertEqual(under.count, calls, name, file: file, line: line)
        XCTAssertEqual(under.filter { $0.outcome == .notAuthorized }.count, heardOnThisLoad ? 1 : 0,
                       name + ": the read that heard the end", file: file, line: line)
        XCTAssertEqual(under.filter { $0.outcome == .consentRequired }.count, calls - (heardOnThisLoad ? 1 : 0),
                       name + ": the reads that found nobody signed in", file: file, line: line)
        XCTAssertEqual(lines, [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  notAuthorized  sent=no  endpoint=" + Self.pulse + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  notAuthorized  sent=no  endpoint=" + Self.pulse
                + "  ms=" + String(screen.durationMs ?? -1),
        ] + under.map {
            "[>F1] " + time($0) + "  graphRead  call-for=F1  sent=no  endpoint=" + ($0.endpointTemplate ?? "")
                + "  ms=" + String($0.durationMs ?? -1)
        }, name, file: file, line: line)
    }

    private func assertEveryCardSaysTheEnd(_ model: TenantPulseModel, _ name: String,
                                           file: StaticString = #filePath, line: UInt = #line) {
        let sentence = SessionStanding.endedSentence(heard: .home)
        XCTAssertEqual(model.health, .failed(message: sentence, needsConsent: false), name, file: file, line: line)
        XCTAssertEqual(model.expiring, .failed(message: sentence, needsConsent: false), name, file: file, line: line)
        XCTAssertEqual(model.messages, .failed(message: sentence, needsConsent: false), name, file: file, line: line)
        XCTAssertEqual(model.score, .failed(message: sentence, needsConsent: false), name, file: file, line: line)
        XCTAssertFalse(model.needsConsent, name, file: file, line: line)
    }

    /// Another card's read heard the end, not the Service Health card's, which comes first in
    /// the screen's order and found nobody signed in: the load's line said consent required.
    /// Each card in turn, and Service Health itself.
    func testTheEndHeardByAnyCardIsOneEnd() async {
        let scopes = [TenantPulseScopes.messages, TenantPulseScopes.security, TenantPulseScopes.applications,
                      TenantPulseScopes.deviceConfig, TenantPulseScopes.health]
        for scope in scopes {
            await DiagnosticsRecorder.shared.clear()
            let count = Count()
            let model = TenantPulseModel(provider: TenantPulseService(graph: graph(EndHeardAt(scope), counting: count)))
            await model.load()
            assertEveryCardSaysTheEnd(model, scope)
            await assertOneEnd(calls: count.current, heardOnThisLoad: true, scope)
        }
    }

    /// A load after the end was heard, by this screen's last load or anywhere in the window:
    /// no read hears it, every one finds nobody signed in, and the screen says the end. The
    /// load's line said consent required, and so did every call's.
    func testALoadAfterTheEndIsOneEnd() async {
        let count = Count()
        let model = TenantPulseModel(provider: TenantPulseService(graph: graph(EndHeardAt(TenantPulseScopes.messages), counting: count)))
        await model.load()
        _ = await report(calls: count.current)
        await DiagnosticsRecorder.shared.clear()
        let before = count.current
        await model.load()
        assertEveryCardSaysTheEnd(model, "this screen's last load heard it")
        await assertOneEnd(calls: count.current - before, heardOnThisLoad: false, "this screen's last load heard it")

        await DiagnosticsRecorder.shared.clear()
        let fresh = Count()
        let opened = TenantPulseModel(provider: TenantPulseService(graph: graph(EndHeardAt(nil), counting: fresh)))
        opened.signInAgain.windowEnd = { .home }
        await opened.load()
        assertEveryCardSaysTheEnd(opened, "the window heard it")
        await assertOneEnd(calls: fresh.current, heardOnThisLoad: false, "the window heard it")
    }

    /// A refresh over cards already on screen that meets the end: the cards keep what they
    /// read and the end goes above them. The load's line said success, and each card's calls
    /// were failures of their own, consent required but for the one that heard the end.
    func testARefreshOverLoadedCardsThatMeetsTheEndIsOneEnd() async {
        let count = Count()
        let provider = DemoThenLive(TenantPulseService(graph: graph(EndHeardAt(TenantPulseScopes.messages), counting: count)))
        let model = TenantPulseModel(provider: provider)
        await model.load()
        XCTAssertTrue(model.health.isLoaded)
        await DiagnosticsRecorder.shared.clear()
        provider.goLive()
        await model.load()
        XCTAssertTrue(model.health.isLoaded, "what was read stays")
        XCTAssertEqual(model.endedLineAboveCards, SessionStanding.endedSentence(heard: .home))
        await assertOneEnd(calls: count.current, heardOnThisLoad: true, "a refresh")
    }
}
