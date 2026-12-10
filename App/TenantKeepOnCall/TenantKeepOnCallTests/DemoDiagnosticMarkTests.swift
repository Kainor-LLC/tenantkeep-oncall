import XCTest
import AuthKit
import ConditionalAccessKit
import CredentialKit
import DiagnosticsKit
import InventoryKit
import PlatformSecurity
import SecurityKit
import SignInTriageKit
import TenantPulseKit
@testable import TenantKeepOnCall

// W2 item 2 (C10c item 3, phone side; W2's first review, R1-1): a read the phone makes on demo
// data is recorded marked as demo, so the support report says `demo=yes` and a demo read never
// folds into a live one. Each screen's own model runs its own load, once over the demo provider
// the demo shell hands it, and once over a stand-in that answers with the same demo data but is
// not the demo provider, as a live provider is not. The only difference between the two runs is
// the provider, so the mark is what tells them apart.
//
// The device page's reveal is marked from the model's `isDemo`, which the demo shell passes
// true and the live shell false.
//
// The activation half needs no mark on the phone: the only activation the phone records is
// `AppRootModel.recordActivationFailure`, which runs only for the live session's activation.

/// The ids recorded so far, so a test reads only what it made.
private func recordedSoFar() async -> Set<UUID> {
    Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
}

private func recorded(after before: Set<UUID>, endpoint: String) async -> [DiagnosticEvent] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.endpointTemplate == endpoint }
}

// MARK: - stand-ins that answer with the demo data but are not the demo providers

private struct NotDemoInventory: DeviceInventoryProviding {
    let inner = DemoInventoryProvider(latency: .zero)
    func loadFirstPage() async throws -> DevicePage { try await inner.loadFirstPage() }
    func loadNextPage() async throws -> DevicePage? { try await inner.loadNextPage() }
    func cachedDevices() async throws -> [ManagedDeviceSummary] { try await inner.cachedDevices() }
    func hasMore() async throws -> Bool { try await inner.hasMore() }
    func reset() async { await inner.reset() }
}

private struct NotDemoPulse: TenantPulseProviding {
    let inner = DemoTenantPulseProvider(latency: .zero)
    func health() async throws -> ServiceHealthReport { try await inner.health() }
    func messages() async throws -> [ServiceMessage] { try await inner.messages() }
    func expiringItems() async throws -> [ExpiringItem] { try await inner.expiringItems() }
    func secureScore() async throws -> SecureScoreSummary? { try await inner.secureScore() }
}

private struct NotDemoPolicies: ConditionalAccessProviding {
    let inner = DemoConditionalAccessProvider(latency: .zero)
    func policies() async throws -> [ConditionalAccessPolicy] { try await inner.policies() }
    func names(for references: Set<DirectoryReference>) async throws -> [DirectoryReference: String] {
        try await inner.names(for: references)
    }
    func changes(forPolicyId policyId: String) async throws -> [PolicyChange] { try await inner.changes(forPolicyId: policyId) }
    func reset() async { await inner.reset() }
}

private struct NotDemoIncidents: SecurityProviding {
    let inner = DemoSecurityProvider(latency: .zero)
    func incidents() async throws -> [SecurityIncident] { try await inner.incidents() }
    func incidents(matching filter: SecurityFilter) async throws -> IncidentList { try await inner.incidents(matching: filter) }
    func incidentSummaries(matching filter: SecurityFilter) async throws -> IncidentList? {
        try await inner.incidentSummaries(matching: filter)
    }
    func incident(id: String) async throws -> SecurityIncident { try await inner.incident(id: id) }
    func reset() async { await inner.reset() }
}

private struct NotDemoPeople: SignInTriageProviding {
    let inner = DemoSignInTriageProvider(latency: .zero)
    func searchUsers(prefix: String) async throws -> [DirectoryUser] { try await inner.searchUsers(prefix: prefix) }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] { try await inner.signIns(query) }
    func directoryPage(after next: URL?) async throws -> DirectoryPage { try await inner.directoryPage(after: next) }
}

@MainActor
final class DemoDiagnosticMarkTests: XCTestCase {

    /// Every event `run` recorded at `endpoint`: at least one, and each marked as `demo` says.
    private func assertMarked(_ demo: Bool, endpoint: String, file: StaticString = #filePath, line: UInt = #line,
                              _ run: () async -> Void) async {
        let before = await recordedSoFar()
        await run()
        let events = await recorded(after: before, endpoint: endpoint)
        XCTAssertFalse(events.isEmpty, "the read recorded nothing", file: file, line: line)
        XCTAssertEqual(events.map(\.demo), Array(repeating: demo ? true : nil, count: events.count),
                       demo ? "a demo read is marked as demo" : "a live read is never marked", file: file, line: line)
    }

    func testTheDeviceListMarksADemoReadAndNotALiveOne() async {
        let demo = DeviceListModel(inventory: DemoInventoryProvider(latency: .zero))
        XCTAssertTrue(demo.isDemo)
        await assertMarked(true, endpoint: DiagnosticEndpoint.managedDevicesList) {
            await demo.load()
            await demo.loadTheRest()
        }
        let live = DeviceListModel(inventory: NotDemoInventory())
        XCTAssertFalse(live.isDemo)
        await assertMarked(false, endpoint: DiagnosticEndpoint.managedDevicesList) {
            await live.load()
            await live.loadTheRest()
        }
    }

    func testTheDevicePageMarksADemoRevealAndNotALiveOne() async throws {
        let device = try XCTUnwrap(DemoInventoryProvider.fleet.first { $0.platform == .windows && $0.revealBlockedReason == nil })
        func model(isDemo: Bool) -> DeviceDetailModel {
            DeviceDetailModel(device: device, provider: DemoLapsProvider(platform: .windows, latency: .zero),
                              bitLocker: DemoBitLockerService(latency: .zero), isDemo: isDemo, isPro: true,
                              gateAvailability: { .biometricsAvailable(kind: .faceID) },
                              authenticate: { _ in .authenticated })
        }
        let demo = model(isDemo: true)
        await assertMarked(true, endpoint: DiagnosticEndpoint.deviceLocalCredentials) { await demo.reveal() }
        XCTAssertNil(demo.errorMessage)
        let live = model(isDemo: false)
        await assertMarked(false, endpoint: DiagnosticEndpoint.deviceLocalCredentials) { await live.reveal() }
    }

    func testTenantPulseMarksADemoLoadAndNotALiveOne() async {
        let endpoint = "/v1.0/admin/serviceAnnouncement"
        let demo = TenantPulseModel(provider: DemoTenantPulseProvider(latency: .zero))
        await assertMarked(true, endpoint: endpoint) { await demo.load() }
        let live = TenantPulseModel(provider: NotDemoPulse())
        await assertMarked(false, endpoint: endpoint) { await live.load() }
    }

    func testConditionalAccessMarksADemoReadAndNotALiveOne() async {
        let endpoint = "/v1.0" + ConditionalAccessService.policiesPath
        let demo = ConditionalAccessListModel(provider: DemoConditionalAccessProvider(latency: .zero))
        await assertMarked(true, endpoint: endpoint) { await demo.load() }
        let live = ConditionalAccessListModel(provider: NotDemoPolicies())
        await assertMarked(false, endpoint: endpoint) { await live.load() }
    }

    func testSecurityMarksADemoLoadAndNotALiveOne() async {
        let endpoint = "/v1.0" + SecurityService.incidentsPath
        let demo = SecurityListModel(provider: DemoSecurityProvider(latency: .zero))
        await assertMarked(true, endpoint: endpoint) { await demo.load() }
        let live = SecurityListModel(provider: NotDemoIncidents())
        await assertMarked(false, endpoint: endpoint) { await live.load() }
    }

    func testPeopleMarksADemoDirectoryAndSignInLogAndNotLiveOnes() async {
        let directory = "/v1.0" + SignInTriageService.usersPath + "?directory"
        let signIns = "/v1.0" + SignInTriageService.signInsPath

        let demoDirectory = PeopleDirectoryModel(provider: DemoSignInTriageProvider(latency: .zero))
        await assertMarked(true, endpoint: directory) { await demoDirectory.refresh() }
        let liveDirectory = PeopleDirectoryModel(provider: NotDemoPeople())
        await assertMarked(false, endpoint: directory) { await liveDirectory.refresh() }

        let demoLog = SignInTriageModel(provider: DemoSignInTriageProvider(latency: .zero))
        demoLog.select(DemoSignInTriageProvider.users[0])
        await assertMarked(true, endpoint: signIns) { await demoLog.refreshSignIns() }
        let liveLog = SignInTriageModel(provider: NotDemoPeople())
        liveLog.select(DemoSignInTriageProvider.users[0])
        await assertMarked(false, endpoint: signIns) { await liveLog.refreshSignIns() }
    }
}
