import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// The demo eligible access: what Activate lists in demo data, the policies that exercise the
// form's branches, an activation that ends active for the duration asked for, and no request
// to anyone (V2.1-PLAN.md, item 14).

/// Fails the test for any request a URLSession tries to send while it is registered.
private final class NoRequestProtocol: URLProtocol {
    nonisolated(unsafe) static var seen: [URL] = []
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool {
        lock.withLock { seen.append(request.url ?? URL(fileURLWithPath: "/")) }
        return true
    }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet)) }
    override func stopLoading() {}
}

private final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Date
    init(_ value: Date) { self.value = value }
    var now: Date { lock.withLock { value } }
    func advance(_ seconds: TimeInterval) { lock.withLock { value = value.addingTimeInterval(seconds) } }
}

final class DemoPrivilegedAccessProviderTests: XCTestCase {

    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func provider(quiet: Bool = false, clock: Clock? = nil) -> (DemoPrivilegedAccessProvider, Clock) {
        let clock = clock ?? Clock(start)
        return (DemoPrivilegedAccessProvider(latency: .zero, quiet: quiet, now: { clock.now }), clock)
    }

    override func setUp() {
        super.setUp()
        NoRequestProtocol.lock.withLock { NoRequestProtocol.seen = [] }
        URLProtocol.registerClass(NoRequestProtocol.self)
    }

    override func tearDown() {
        URLProtocol.unregisterClass(NoRequestProtocol.self)
        XCTAssertEqual(NoRequestProtocol.lock.withLock { NoRequestProtocol.seen }, [], "the demo sent a request")
        super.tearDown()
    }

    // MARK: - what is listed

    func testListsThreeDirectoryRolesAndOneGroupMembership() async throws {
        let (demo, _) = provider()
        let eligible = try await demo.eligibleAccess()
        XCTAssertEqual(eligible.map(\.label),
                       ["Cloud Device Administrator", "Global Administrator", "Intune Administrator", "Ops On-Call (PIM)"])
        let roles = eligible.filter { if case .directoryRole = $0.kind { return true } else { return false } }
        let groups = eligible.filter { if case .group(_, .member) = $0.kind { return true } else { return false } }
        XCTAssertEqual(roles.count, 3)
        XCTAssertEqual(groups.count, 1)
        // The well-known ids, so the rows are promoted as the live list promotes them.
        XCTAssertTrue(roles.allSatisfy(\.canReadLocalCredentials))
        XCTAssertFalse(groups[0].canReadLocalCredentials)
        XCTAssertTrue(eligible.allSatisfy { $0.id.hasPrefix("demo-") })
    }

    func testTheSecondCustomerHasOneRole() async throws {
        let (demo, _) = provider(quiet: true)
        let eligible = try await demo.eligibleAccess()
        XCTAssertEqual(eligible.map(\.label), ["Helpdesk Administrator"])
        let active = await demo.activeAccess()
        XCTAssertEqual(active, [])
    }

    func testPoliciesExerciseTheFormsBranches() async throws {
        let (demo, _) = provider()
        let byName = Dictionary(uniqueKeysWithValues: try await demo.eligibleAccess().map { ($0.label, $0) })
        let cda = await demo.policy(for: byName["Cloud Device Administrator"]!)
        let intune = await demo.policy(for: byName["Intune Administrator"]!)
        let global = await demo.policy(for: byName["Global Administrator"]!)
        let group = await demo.policy(for: byName["Ops On-Call (PIM)"]!)

        XCTAssertEqual(cda.offeredDurations.map(\.iso), ["PT1H", "PT2H", "PT4H", "PT8H"])
        XCTAssertFalse(cda.ticketRequired)
        XCTAssertTrue(intune.ticketRequired)
        XCTAssertEqual(intune.offeredDurations.map(\.iso), ["PT1H", "PT2H", "PT4H"])
        XCTAssertNotNil(global.authenticationContextClaim, "the step-up branch")
        XCTAssertEqual(global.offeredDurations.map(\.iso), ["PT1H"])
        // A maximum that is not standard is added to the picker.
        XCTAssertEqual(group.offeredDurations.map(\.iso), ["PT1H", "PT2H", "PT3H"])
        XCTAssertFalse(group.justificationRequired)
    }

    // MARK: - activating

    func testActivationIsActiveForTheDurationChosenAndShowsAsActive() async throws {
        let (demo, clock) = provider()
        let cda = try await demo.eligibleAccess().first { $0.label == "Cloud Device Administrator" }!
        let outcome = try await demo.activate(cda, justification: "On-call work", ticketNumber: nil,
                                              duration: "PT4H", policy: nil)
        XCTAssertEqual(outcome, .activated(until: start.addingTimeInterval(4 * 3600)))
        XCTAssertNil(outcome.recheckableRequestId)

        let active = await demo.activeAccess()
        XCTAssertEqual(active.map(\.name), ["Intune Administrator", "Privileged Authentication Administrator",
                                            "Security Administrator", "Cloud Device Administrator"])
        XCTAssertEqual(active.last?.endsAt, start.addingTimeInterval(4 * 3600))

        // Once it ends it is no longer shown, and can be activated again.
        clock.advance(4 * 3600 + 1)
        let later = await demo.activeAccess()
        XCTAssertFalse(later.map(\.name).contains("Cloud Device Administrator"))
        let again = try await demo.activate(cda, justification: "Again", ticketNumber: nil, duration: "PT1H", policy: nil)
        XCTAssertEqual(again, .activated(until: clock.now.addingTimeInterval(3600)))
    }

    func testAccessAlreadyActiveIsReportedAsAlreadyActive() async throws {
        let (demo, _) = provider()
        let intune = try await demo.eligibleAccess().first { $0.label == "Intune Administrator" }!
        do {
            _ = try await demo.activate(intune, justification: "Why", ticketNumber: "CHG-1", duration: "PT1H", policy: nil)
            XCTFail("expected already active")
        } catch let error as PrivilegedAccessError {
            XCTAssertEqual(error, .alreadyActive)
        }
    }

    func testRefusesWhatThePolicyWouldRefuse() async throws {
        let (demo, _) = provider()
        let eligible = try await demo.eligibleAccess()
        let global = eligible.first { $0.label == "Global Administrator" }!
        let group = eligible.first { $0.label == "Ops On-Call (PIM)" }!
        let refused = PrivilegedAccessError.serviceError(status: 400, code: nil)

        await assertThrows(refused) { try await demo.activate(global, justification: "Why", ticketNumber: nil, duration: "PT1H", policy: nil) }
        await assertThrows(refused) { try await demo.activate(global, justification: "  ", ticketNumber: "T-1", duration: "PT1H", policy: nil) }
        await assertThrows(refused) { try await demo.activate(global, justification: "Why", ticketNumber: "T-1", duration: "PT2H", policy: nil) }
        await assertThrows(refused) { try await demo.activate(group, justification: "", ticketNumber: nil, duration: "PT4H", policy: nil) }

        // Within its policy, the group activates with no reason, which its policy allows.
        let ok = try await demo.activate(group, justification: "", ticketNumber: nil, duration: "PT3H", policy: nil)
        XCTAssertEqual(ok, .activated(until: start.addingTimeInterval(3 * 3600)))
        let global1h = try await demo.activate(global, justification: "Why", ticketNumber: "T-1", duration: "PT1H", policy: nil)
        XCTAssertEqual(global1h, .activated(until: start.addingTimeInterval(3600)))
    }

    func testAccessThatIsNotASampleIsRefused() async {
        let (demo, _) = provider(quiet: true)
        await assertThrows(.serviceError(status: 400, code: nil)) {
            try await demo.activate(DemoPrivilegedAccessProvider.cloudDeviceAdministrator, justification: "Why",
                                    ticketNumber: nil, duration: "PT1H", policy: nil)
        }
    }

    // MARK: - nothing sent

    /// The provider holds nothing that can send: no auth, no session, no live service. The
    /// stand-in protocol registered in setUp watches URLSession.shared only, not a session
    /// built from its own configuration; the Mirror check below is what covers that case.
    func testHoldsNothingThatCanReachMicrosoft() async throws {
        let (demo, _) = provider()
        for child in Mirror(reflecting: demo).children {
            XCTAssertFalse(child.value is any AuthManaging, "\(child.label ?? "?") is an auth manager")
            XCTAssertFalse(child.value is URLSession, "\(child.label ?? "?") is a URL session")
            XCTAssertFalse(child.value is PrivilegedAccessService, "\(child.label ?? "?") is the live service")
        }
        XCTAssertTrue(demo.isDemo)
        for access in try await demo.eligibleAccess() {
            let policy = await demo.policy(for: access)
            _ = try? await demo.activate(access, justification: "Why", ticketNumber: "T-1",
                                         duration: policy.offeredDurations[0].iso, policy: policy)
            _ = try? await demo.status(ofRequest: "demo", for: access)
        }
    }

    /// The Mac menu bar app's demo activates through `MenuBarActivation` with no sign-in and
    /// no session check, and says what a real activation says.
    @MainActor
    func testTheMenuBarActivationWordsForADemoActivation() async throws {
        let (demo, _) = provider()
        let eligible = try await demo.eligibleAccess()
        let cda = eligible.first { $0.label == "Cloud Device Administrator" }!
        let intune = eligible.first { $0.label == "Intune Administrator" }!
        let done = await MenuBarActivation.activate(cda, justification: "On call", duration: "PT2H", through: demo,
                                                    signIn: {}, check: { .go })
        XCTAssertEqual(done, "Cloud Device Administrator is active.")
        // No ticket field on the Mac: a policy that requires one is refused, as live.
        let refused = await MenuBarActivation.activate(intune, justification: "On call", duration: "PT1H", through: demo,
                                                       signIn: {}, check: { .go })
        XCTAssertEqual(refused, MenuBarActivation.ticketNumberLine)
    }

    func testSecondsReadsThePimDurations() {
        XCTAssertEqual(DemoPrivilegedAccessProvider.seconds("PT30M"), 1800)
        XCTAssertEqual(DemoPrivilegedAccessProvider.seconds("PT3H"), 10800)
        XCTAssertEqual(DemoPrivilegedAccessProvider.seconds("P1D"), 86400)
        XCTAssertNil(DemoPrivilegedAccessProvider.seconds("soon"))
    }

    private func assertThrows(_ expected: PrivilegedAccessError, _ body: () async throws -> ActivationOutcome,
                              file: StaticString = #filePath, line: UInt = #line) async {
        do {
            let outcome = try await body()
            XCTFail("expected \(expected), got \(outcome)", file: file, line: line)
        } catch let error as PrivilegedAccessError {
            XCTAssertEqual(error, expected, file: file, line: line)
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
        }
    }
}
