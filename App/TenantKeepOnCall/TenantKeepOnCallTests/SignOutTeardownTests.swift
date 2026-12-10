import XCTest
import SwiftUI
import CryptoKit
import AuthKit
import ApprovalsKit
import ConditionalAccessKit
import GroupWritesKit
import InventoryKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
import ThreatDigestKit
import NotificationsKit
import RelayKit
@testable import TenantKeepOnCall

// C7, from MASTER-TODO "After 2.1" item 17: sign-out ends the session's connection at once,
// then waits for Instant alerts (up to 8 seconds) and the Intune App SDK (up to 10) to be
// told the account is leaving. Before C7 the module shell stayed on screen all that while,
// and its device list, whose read the ended connection had cut off, sat on "Loading
// devices…" until the sign-in screen came.
//
// The live shell is hosted here as the root view hosts it (`LiveShellHost`), on a root with
// a stand-in sign-in manager, with the module shell the app builds and a device list reading
// through the session. Instant alerts are on, and the alert service's answer to the phone's
// removal is held, so the sign-out stops where it waits in the app. Nothing here reaches
// Microsoft or Kainor's alert service: Graph and the service are stood in for.
//
// AppRootView itself is not hosted: it builds its own root (`@State`), whose `prepare()`
// makes the sign-in library's manager, so no test can give it a stand-in. Its `.live`
// branch hands the shell to `LiveShellHost` whenever the root has a session, and the root
// keeps its session until sign-out has finished, so the host is where the shell leaves.

private let home = "11111111-1111-4111-8111-111111111111"
private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                  username: "admin@contoso.com")

/// A stand-in for a Microsoft token issued in `tenant`. Nothing here checks its signature.
private func standInToken(issuedIn tenant: String) -> String {
    func part(_ object: [String: Any]) -> String {
        ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    return part(["alg": "RS256", "typ": "JWT"]) + "." + part(["tid": tenant]) + "." + part(["stand-in": true])
}

/// The sign-in manager, stood in for: it restores `person`, gives a token for anything while
/// someone is signed in, and signs out when asked.
private actor TeardownSignIn: AppSignIn {
    private let ledger: SharedSessionLedger
    private var signedIn: AdminAccount?
    private(set) var signOuts = 0
    init(ledger: SharedSessionLedger) { self.ledger = ledger }

    var currentAccount: AdminAccount? { signedIn }
    var operatingTenantId: String? { signedIn?.tenantId.lowercased() }
    var currentSession: (account: AdminAccount, session: Int)? { signedIn.map { ($0, ledger.ended) } }
    var registrationRoute: RegistrationRoute { RegistrationRoute() }
    var customersWaitingToMove: Set<String> { [] }
    var lastAuthFailure: AuthFailureDetail? { nil }
    var lastSessionStanding: SessionStanding? { nil }
    var grantedReadScopes: [String]? { nil }
    var pendingReadUpdate: ReadUpdate? { nil }
    func restoreSession() async -> AdminAccount? { signedIn = person; return person }
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?) async throws -> (account: AdminAccount, earlierToken: String?) {
        throw AuthError.userCancelled
    }
    func refuseSignIn(account: AdminAccount) async throws { signedIn = nil }
    func refuseRestore(account: AdminAccount) async throws { signedIn = nil }
    func setActiveTenant(_ tenantId: String?) async throws {}
    func checkSession() async -> SessionStanding { .current }
    func dropSession() async { signedIn = nil }
    func forgetEveryone() async -> Bool { signedIn = nil; return true }
    func forgetReadRoute(for tenantId: String) async {}
    func moveReadsToReadRegistration(customers: [String]) async throws {}
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async {}
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard let signedIn else { throw AuthError.noAccount }
        return standInToken(issuedIn: signedIn.tenantId)
    }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        try await token(scopes: scopes, allowInteractive: false)
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {
        signOuts += 1
        signedIn = nil
    }
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard let signedIn else { throw AuthError.noAccount }
        return standInToken(issuedIn: signedIn.tenantId)
    }
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool? { true }
}

/// Kainor's alert service, stood in for. Every request is answered with success at once,
/// except the phone's removal (DELETE), which is held until the test lets it go: that is
/// where sign-out waits on Instant alerts.
private final class HeldAlertService: @unchecked Sendable {
    private let lock = NSLock()
    private var held: CheckedContinuation<Void, Never>?
    private var removals = 0
    private let senderKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    func send(_ request: URLRequest) async -> (Data, URLResponse) {
        if request.httpMethod == "DELETE" {
            await withCheckedContinuation { continuation in
                lock.withLock {
                    removals += 1
                    held = continuation
                }
            }
        }
        let body: [String: Any] = ["tenantId": home, "label": "Contoso", "senderKey": senderKey,
                                   "breakGlassAccounts": 0, "canConfigure": true]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        return (data, HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }

    var isHoldingRemoval: Bool { lock.withLock { held != nil } }
    var removalsAsked: Int { lock.withLock { removals } }

    func release() {
        let continuation: CheckedContinuation<Void, Never>? = lock.withLock {
            defer { held = nil }
            return held
        }
        continuation?.resume()
    }
}

/// Microsoft Graph, stood in for: every device page is held and never answered, so the list
/// is still loading when sign-out begins. A held request is let go when the session's
/// connection ends and cancels it.
private final class UnansweredGraph: URLProtocol {
    nonisolated(unsafe) static var held: [ObjectIdentifier] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        if request.url?.path.contains("/deviceManagement/managedDevices") == true {
            Self.lock.withLock { Self.held.append(ObjectIdentifier(self)) }
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"value":[]}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {
        let me = ObjectIdentifier(self)
        Self.lock.withLock { Self.held.removeAll { $0 == me } }
    }

    static func reset() { lock.withLock { held = [] } }
    static var heldCount: Int { lock.withLock { held.count } }

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [UnansweredGraph.self]
        return URLSession(configuration: configuration)
    }
}

@MainActor
final class SignOutTeardownTests: XCTestCase {

    private var connectionBefore: (() -> URLSession)?
    private var lastUsedBefore: AppModule?
    private var preferencesBefore: (any NotificationPreferencesStoring)?
    private var windows: [UIWindow] = []
    private var root: AppRootModel?

    override func setUp() async throws {
        try await super.setUp()
        connectionBefore = AppRootModel.LiveSession.makeConnectionSession
        AppRootModel.LiveSession.makeConnectionSession = { UnansweredGraph.session() }
        UnansweredGraph.reset()
        lastUsedBefore = AppModule.lastUsed
        preferencesBefore = AlertsRunner.preferencesStore
        AlertsRunner.preferencesStore = InMemoryNotificationPreferencesStore()
    }

    override func tearDown() async throws {
        root?.wentToBackground()
        root = nil
        windows.forEach { $0.isHidden = true }
        windows = []
        AppModule.lastUsed = lastUsedBefore
        if let preferencesBefore { AlertsRunner.preferencesStore = preferencesBefore }
        if let connectionBefore { AppRootModel.LiveSession.makeConnectionSession = connectionBefore }
        UnansweredGraph.reset()
        try await super.tearDown()
    }

    /// What the hosted shell built and whether it is on screen.
    @MainActor
    private final class Seen {
        var lists: [DeviceListModel] = []
        var shellAppeared = 0
        var shellDisappeared = 0
    }

    @Observable
    final class Route { var route: AlertRoute? }

    /// The live shell as the root view hosts it, with the module shell the app builds and a
    /// device list reading through the session.
    private struct Hosted: View {
        let root: AppRootModel
        let seen: Seen
        @Bindable var route: Route

        var body: some View {
            LiveShellHost(root: root) { session in
                ModuleShell(
                    isDemo: false, isPro: true,
                    credentials: CredentialsColumns(
                        makeListModel: {
                            let model = DeviceListModel(inventory: session.inventory, retryWait: { _ in })
                            seen.lists.append(model)
                            return model
                        },
                        detailBuilder: { _ in fatalError("no device is opened here") }),
                    conditionalAccess: ConditionalAccessColumns(
                        makeListModel: { ConditionalAccessListModel(provider: DemoConditionalAccessProvider()) },
                        makeDetailModel: { ConditionalAccessDetailModel(policy: $0, provider: DemoConditionalAccessProvider()) }),
                    signInTriage: PeopleColumns(
                        makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1))) },
                        makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1))) }),
                    groups: GroupsColumns(
                        makeDirectory: { GroupDirectoryModel(provider: DemoGroupWritesProvider()) },
                        makePage: { id, _ in GroupPageModel(groupId: id, provider: DemoGroupWritesProvider(), policy: GroupWritePolicy(mode: .all), writesAllowed: false) }),
                    tenantPulse: TenantPulseColumns(makeModel: { TenantPulseModel(provider: DemoTenantPulseProvider()) }),
                    security: SecurityColumns(
                        makeModel: { SecurityListModel(provider: DemoSecurityProvider()) },
                        makeDigestModel: { ThreatDigestModel(provider: DemoThreatDigestProvider()) }),
                    settingsBuilder: { fatalError("Settings is not opened here") },
                    privilegedColumn: nil,
                    makeApprovals: { ApprovalsModel(provider: DemoApprovalsProvider(latency: .zero)) },
                    openRoute: $route.route,
                    savedSearches: nil)
                .onAppear { seen.shellAppeared += 1 }
                .onDisappear { seen.shellDisappeared += 1 }
            }
        }
    }

    /// A root restored as `person`, with Instant alerts on and turned on by that person, so
    /// sign-out tells the alert service to remove the phone.
    private func restoredRoot(service: HeldAlertService) async throws -> AppRootModel {
        let suite = "TenantKeepOnCallTests.signOutTeardown." + UUID().uuidString
        let relayDefaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { relayDefaults.removePersistentDomain(forName: suite) }
        let state = RelayState(keyReference: P256.KeyAgreement.PrivateKey().rawRepresentation, enclave: false,
                               deviceToken: String(repeating: "ab", count: 32), environment: "sandbox", pins: [home: "pinned"])
        let saved = RelayCoordinator.Saved(label: "Contoso", accounts: 1, canConfigure: true, tenantId: home)
        relayDefaults.set(try JSONEncoder().encode(saved), forKey: RelayCoordinator.stateKey)
        relayDefaults.set(RelayCoordinator.digest(person.id), forKey: RelayCoordinator.personKey)
        var dependencies = RelayDependencies(
            phone: RelayPhone(store: MemoryRelayStateStore(state)), defaults: relayDefaults,
            preferences: InMemoryNotificationPreferencesStore(),
            send: { await service.send($0) },
            push: { _ in },
            reminder: { _ in })
        dependencies.turnedOffByOrganization = { false }
        dependencies.withholdAlertContent = { _ in }
        dependencies.notificationSettings = { .authorized }
        dependencies.askToNotify = { true }
        let alerts = RelayCoordinator(dependencies)

        let ledger = SharedSessionLedger()
        let signIn = TeardownSignIn(ledger: ledger)
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger, relay: alerts, signIn: signIn)
        root.eraseStandIn = { true }
        root.inFrontStandIn = { true }
        root.tenantStoreStandIn = InMemoryTenantStore()
        self.root = root
        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person), "restored")
        XCTAssertTrue(alerts.phone.isOn, "Instant alerts are on, so sign-out has the service to tell")
        return root
    }

    /// The live shell on screen in a regular-width window the size of an iPad's split view,
    /// not an iPhone's, opened at the device list.
    private func host(_ root: AppRootModel) throws -> Seen {
        let seen = Seen()
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 1300, height: 900)
        window.traitOverrides.horizontalSizeClass = .regular
        window.rootViewController = UIHostingController(rootView: Hosted(root: root, seen: seen, route: Route()))
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return seen
    }

    /// Waits until `condition` holds, failing at the line that waited after 5 seconds.
    private func waitUntil(file: StaticString = #filePath, line: UInt = #line, _ condition: () -> Bool) async throws {
        await waitFor(within: .seconds(5), every: .milliseconds(10), file: file, line: line, condition)
    }

    /// Item 17: from the moment sign-out ends the connection, while the alert service is
    /// still being told, the shell is gone and no device list is left loading on screen.
    /// The root is still live meanwhile, and goes to the sign-in screen when sign-out is done.
    func testTheShellLeavesWhenSignOutEndsTheConnectionNotWhenSignOutFinishes() async throws {
        try await withAccessibility { try await shellLeavesAtTheEnd() }
    }

    private func shellLeavesAtTheEnd() async throws {
        let service = HeldAlertService()
        let root = try await restoredRoot(service: service)
        AppModule.lastUsed = .credentials
        let seen = try host(root)

        // The device list on screen is loading: its first page is out and unanswered.
        try await waitUntil { UnansweredGraph.heldCount == 1 && seen.shellAppeared > 0 }
        XCTAssertEqual(UnansweredGraph.heldCount, 1, "the first page is out")
        XCTAssertEqual(seen.lists.count, 1)
        let list = try XCTUnwrap(seen.lists.first)
        XCTAssertEqual(list.screen, .loading)
        XCTAssertGreaterThan(seen.shellAppeared, 0, "the shell is on screen")
        XCTAssertEqual(seen.shellDisappeared, 0)
        XCTAssertFalse(root.isSigningOut)
        // What the window says is read from its accessibility tree: the loading line is there.
        try await waitUntil { onScreen("Loading devices…") }
        XCTAssertTrue(onScreen("Loading devices…"), "the list says it is loading: \(labels())")

        let session = try XCTUnwrap(root.liveSession)
        let signingOut = Task { await root.signOut() }
        try await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(service.isHoldingRemoval, "sign-out is waiting on the alert service")

        // The connection has ended and the root is still live, with its session.
        XCTAssertTrue(session.connection.hasEnded, "sign-out ended the connection first")
        XCTAssertEqual(root.mode, .live(person), "sign-out has not finished")
        XCTAssertTrue(root.liveSession?.connection === session.connection, "the session is kept until sign-out finishes")
        XCTAssertTrue(root.isSigningOut)

        // The read the ended connection cut off leaves the list loading, which before C7
        // stayed on screen for as long as the alert service and the Intune App SDK took.
        try await waitUntil { UnansweredGraph.heldCount == 0 && !list.isLoading }
        XCTAssertEqual(UnansweredGraph.heldCount, 0, "the ended connection cancelled the page")
        XCTAssertEqual(list.screen, .loading, "a list nothing will answer")

        // The shell left as the connection ended, before sign-out has finished.
        window().layoutIfNeeded()
        try await waitUntil { seen.shellDisappeared > 0 }
        XCTAssertEqual(seen.shellDisappeared, 1, "the shell is gone while the alert service is still being told")
        XCTAssertEqual(root.mode, .live(person), "still signing out")
        XCTAssertTrue(service.isHoldingRemoval)
        try await waitUntil { onScreen("Signing out…") }
        XCTAssertTrue(onScreen("Signing out…"), "the window says it is signing out: \(labels())")
        XCTAssertFalse(onScreen("Loading devices…"), "no device list is left loading: \(labels())")

        // The alert service answers: sign-out finishes and the root is signed out.
        service.release()
        await signingOut.value
        XCTAssertEqual(service.removalsAsked, 1)
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertNil(root.liveSession)
        XCTAssertFalse(root.isSigningOut, "nothing is left saying it is signing out")
        XCTAssertEqual(seen.shellAppeared, 1, "the shell was never built again on the ended session")
    }

    /// A signed-out root's next session shows its shell: the signing-out state does not
    /// outlive the sign-out it was for.
    func testTheNextSessionShowsTheShellAgain() async throws {
        let service = HeldAlertService()
        let root = try await restoredRoot(service: service)
        let signingOut = Task { await root.signOut() }
        try await waitUntil { service.isHoldingRemoval }
        XCTAssertTrue(root.isSigningOut)
        service.release()
        await signingOut.value
        XCTAssertFalse(root.isSigningOut)

        await root.restoreSession()
        XCTAssertEqual(root.mode, .live(person), "restored again")
        XCTAssertFalse(root.isSigningOut)
        AppModule.lastUsed = .credentials
        let seen = try host(root)
        try await waitUntil { seen.shellAppeared > 0 }
        XCTAssertEqual(seen.shellAppeared, 1, "the shell is on screen for the new session")
    }

    // MARK: - what the window shows

    private func window() -> UIWindow { windows[windows.count - 1] }

    /// The app's accessibility on for `body`, as VoiceOver turns it on, so SwiftUI builds the
    /// tree the window is read from (as `ActivationEntryTests` does).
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

    /// Every label in the window's accessibility tree, as VoiceOver would read the window.
    private func labels() -> [String] {
        func labels(_ object: NSObject) -> [String] {
            var all: [String] = []
            if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
            for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
            if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
            return all
        }
        window().layoutIfNeeded()
        return labels(window())
    }

    /// Whether a label with `text` is in the window's accessibility tree.
    private func onScreen(_ text: String) -> Bool {
        labels().contains { $0.contains(text) }
    }
}
