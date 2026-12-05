import XCTest
import SwiftUI
import AuthKit
import ApprovalsKit
import ConditionalAccessKit
import GroupWritesKit
import InventoryKit
import ManagedConfigKit
import SavedSearchKit
import SecurityKit
import SignInTriageKit
import TenantPulseKit
import ThreatDigestKit
import Vision
@testable import TenantKeepOnCall

// A module the organization turned off is never opened by a launch, a window becoming wide or
// the modules menu, whatever was used last. The shell itself is hosted here; the keyboard's
// Cmd-K, the menu and an incident's buttons are not pressed.

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(4)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

@MainActor
final class ModulesOffTests: XCTestCase {
    private var windows: [UIWindow] = []
    private var kept: AppModule?

    override func setUp() async throws { kept = AppModule.lastUsed }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        UserDefaults.standard.removeObject(forKey: ManagedConfiguration.userDefaultsKey)
        await settle { !ManagedConfigStore.shared.config.isManaged }
        AppModule.lastUsed = kept
    }

    private func turnOff(_ modules: [AppModule]) async {
        UserDefaults.standard.set(["modules.disabled": modules.map(\.rawValue)], forKey: ManagedConfiguration.userDefaultsKey)
        await settle { AppModule.allCases.allSatisfy { $0.isEnabled != modules.contains($0) } }
        XCTAssertEqual(AppModule.enabled, AppModule.allCases.filter { !modules.contains($0) })
    }

    // MARK: - which module opens

    func testLAPSlockOffIsNotWhatOpensWhenNothingIsRemembered() async {
        await turnOff([.credentials])
        AppModule.lastUsed = nil
        XCTAssertEqual(AppModule.lastUsed, .privilegedAccess)
        XCTAssertEqual(AppModule.toOpen(selected: nil, wide: true, active: true), .privilegedAccess)
    }

    func testARememberedModuleThatIsOffIsNotWhatOpens() async {
        for remembered in AppModule.allCases {
            await turnOff([remembered])
            AppModule.lastUsed = remembered
            let first = AppModule.allCases.first { $0 != remembered }
            XCTAssertEqual(AppModule.lastUsed, first, remembered.rawValue)
            XCTAssertEqual(AppModule.toOpen(selected: nil, wide: true, active: true), first, remembered.rawValue)
        }
        // The one before and LAPSlock both off: the fallback was LAPSlock all the same.
        await turnOff([.credentials, .groups])
        AppModule.lastUsed = .groups
        XCTAssertEqual(AppModule.lastUsed, .privilegedAccess)
    }

    func testARememberedModuleThatIsOnStillOpens() async {
        await turnOff([.credentials])
        AppModule.lastUsed = .security
        XCTAssertEqual(AppModule.lastUsed, .security)
        XCTAssertEqual(AppModule.toOpen(selected: nil, wide: true, active: true), .security)
    }

    func testWithEveryModuleOffNothingOpens() async {
        await turnOff(AppModule.allCases)
        AppModule.lastUsed = .credentials
        XCTAssertNil(AppModule.lastUsed)
        XCTAssertNil(AppModule.toOpen(selected: nil, wide: true, active: true))
    }

    // MARK: - the shell

    /// What the hosted shell holds: the models its modules read into.
    @MainActor
    private final class Shell {
        let devices = DeviceListModel(inventory: DemoInventoryProvider(latency: .milliseconds(1)), meter: RevealMeters.demo)
        let people = PeopleDirectoryModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1)))
        let person = SignInTriageModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1)))
        let pending = Pending()
        /// The columns the split view keeps are in its controllers.
        var controller: UIViewController?
    }

    @Observable
    final class Pending { var search: SavedSearch? }

    private struct Host: View {
        @Bindable var pending: Pending
        let make: (Binding<SavedSearch?>) -> ModuleShell
        var body: some View { make($pending.search) }
    }

    private func open(_ width: UIUserInterfaceSizeClass) throws -> Shell {
        let shell = Shell()
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = width == .regular ? CGRect(x: 0, y: 0, width: 1300, height: 900) : CGRect(x: 0, y: 0, width: 400, height: 800)
        window.traitOverrides.horizontalSizeClass = width
        window.overrideUserInterfaceStyle = .light
        let controller = UIHostingController(rootView: Host(pending: shell.pending) { search in
            ModuleShell(
                isDemo: true, isPro: true,
                credentials: CredentialsColumns(makeListModel: { shell.devices }, detailBuilder: { _ in fatalError("no device is opened here") }),
                conditionalAccess: ConditionalAccessColumns(
                    makeListModel: { ConditionalAccessListModel(provider: DemoConditionalAccessProvider()) },
                    makeDetailModel: { ConditionalAccessDetailModel(policy: $0, provider: DemoConditionalAccessProvider()) }),
                signInTriage: PeopleColumns(makeModel: { shell.person }, makeDirectory: { shell.people }),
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
                openRoute: .constant(nil),
                savedSearches: nil,
                pendingSearch: search)
        })
        window.rootViewController = controller
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        shell.controller = controller
        return shell
    }

    /// What a launch shows, by which module has read its list.
    private func opened(_ shell: Shell) async -> [AppModule] {
        await settle { !shell.devices.visibleDevices.isEmpty || !shell.people.entries.isEmpty }
        return [AppModule.credentials, .people].filter {
            $0 == .credentials ? !shell.devices.visibleDevices.isEmpty : !shell.people.entries.isEmpty
        }
    }

    func testAWideLaunchOpensTheRememberedModule() async throws {
        AppModule.lastUsed = .credentials
        let shell = try open(.regular)
        let modules = await opened(shell)
        XCTAssertEqual(modules, [.credentials])
    }

    /// LAPSlock was the fallback whether it was off or not, and its devices were read.
    func testAWideLaunchOpensAModuleThatIsOn() async throws {
        await turnOff([.credentials, .privilegedAccess, .groups])
        for remembered in [AppModule.credentials, .groups, nil] as [AppModule?] {
            AppModule.lastUsed = remembered
            let shell = try open(.regular)
            let modules = await opened(shell)
            XCTAssertEqual(modules, [.people], remembered?.rawValue ?? "nothing")
        }
    }

    /// The words drawn on screen, read back from the drawing.
    private func words(in shell: Shell) async throws -> String {
        // A split view puts its columns in over a few frames.
        try await Task.sleep(for: .seconds(1))
        let view = try XCTUnwrap(shell.controller?.view)
        let image = UIGraphicsImageRenderer(bounds: view.bounds).image { _ in
            view.drawHierarchy(in: view.bounds, afterScreenUpdates: true)
        }
        let picture = XCTAttachment(image: image)
        picture.lifetime = .keepAlways
        add(picture)
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        try VNImageRequestHandler(cgImage: try XCTUnwrap(image.cgImage)).perform([request])
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: " ")
    }

    func testWithEveryModuleOffTheShellSaysSo() async throws {
        await turnOff(AppModule.allCases)
        AppModule.lastUsed = .credentials
        for width in [UIUserInterfaceSizeClass.compact, .regular] {
            let shell = try open(width)
            let drawn = try await words(in: shell)
            XCTAssertTrue(drawn.contains("No Modules"), "width \(width.rawValue): " + drawn)
            XCTAssertFalse(drawn.contains("Choose a module"), "width \(width.rawValue): " + drawn)
            XCTAssertTrue(shell.devices.visibleDevices.isEmpty)
            XCTAssertTrue(shell.people.entries.isEmpty)
        }
    }

    /// Turned off while the app runs, from a module that is open.
    func testTurningEveryModuleOffWhileOneIsOpenSaysSo() async throws {
        AppModule.lastUsed = .credentials
        let shell = try open(.regular)
        _ = await opened(shell)
        await turnOff(AppModule.allCases)
        let drawn = try await words(in: shell)
        XCTAssertTrue(drawn.contains("No Modules"), drawn)
    }

    /// A saved search recalled after an organization switch is a new shell's launch.
    func testAPendingSearchDoesNotOpenAModuleThatIsOff() async throws {
        await turnOff([.credentials])
        AppModule.lastUsed = .people
        let shell = try open(.regular)
        _ = await opened(shell)
        shell.pending.search = SavedSearch(name: "x", scope: .devices, query: "PC")
        await settle { shell.pending.search == nil }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertNil(shell.pending.search, "it is not kept for later")
        XCTAssertTrue(shell.devices.visibleDevices.isEmpty)
        XCTAssertEqual(UserDefaults.standard.string(forKey: "settings.lastModule"), "people")
    }

    // MARK: - a person's page closing

    func testClosingAPersonsPageForgetsTheirSignIns() async throws {
        AppModule.lastUsed = .people
        let shell = try open(.regular)
        _ = await opened(shell)
        let address = try XCTUnwrap(DemoSignInTriageProvider.users[0].userPrincipalName)
        shell.pending.search = SavedSearch(name: "x", scope: .people, query: address)
        await settle { !shell.person.signIns.isEmpty }
        XCTAssertFalse(shell.person.signIns.isEmpty)
        // Another module closes the page.
        shell.pending.search = SavedSearch(name: "y", scope: .devices, query: "PC")
        await settle { shell.person.selectedUser == nil }
        XCTAssertNil(shell.person.selectedUser)
        XCTAssertTrue(shell.person.signIns.isEmpty)
    }
}
