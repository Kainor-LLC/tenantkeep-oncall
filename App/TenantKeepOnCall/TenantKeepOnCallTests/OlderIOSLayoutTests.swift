import XCTest
import SwiftUI
import Combine
import AuthKit
import InventoryKit
import SecurityKit
import SignInTriageKit
import GroupWritesKit
import ConditionalAccessKit
import ThreatDigestKit
import TenantPulseKit
import ApprovalsKit
@testable import TenantKeepOnCall

// The shell's columns on an iPad before iOS 26, and a person's page in a stack. The layout rule runs on every simulator. The shell itself on
// an older iPad runs only on one (`ShellColumns.tilesEverything`), and is skipped elsewhere:
//
//   APP_TEST_DESTINATION='platform=iOS Simulator,id=<an iOS 18 iPad>' ./scripts/app-test-check.sh

@MainActor
final class OlderIOSLayoutTests: XCTestCase {
    private var windows: [UIWindow] = []
    private var keptModule: AppModule?
    private var keptPreset: String?

    override func setUp() async throws {
        await resetManagedConfiguration()
        keptModule = AppModule.lastUsed
        keptPreset = UserDefaults.standard.string(forKey: ListWidthPreset.key)
        AppModule.lastUsed = .tenantPulse
    }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        AppModule.lastUsed = keptModule
        UserDefaults.standard.set(keptPreset, forKey: ListWidthPreset.key)
    }

    // MARK: - the rule

    /// Every regular width an iPad window has, from the narrowest, and past the widest.
    private let widths = stride(from: CGFloat(570), through: 1400, by: 1)

    func testADetailThatIsShownHasAReadableWidth() {
        for preset in ListWidthPreset.allCases {
            for width in widths {
                let columns = ShellColumns(width: width, list: preset.tiledIdeal)
                let beside = (columns.sidebarFits ? columns.sidebar : 0) + columns.list
                XCTAssertGreaterThanOrEqual(width - beside, 320, "\(preset) at \(width)")
                XCTAssertGreaterThanOrEqual(columns.list, 250, "\(preset) at \(width)")
                // iOS shows no column that leaves the list no room.
                if !columns.sidebarFits { XCTAssertGreaterThan(columns.sidebar + columns.list, width, "\(preset) at \(width)") }
            }
        }
    }

    func testThreeColumnsThatFitAreAsTheyWere() {
        for preset in ListWidthPreset.allCases {
            for width in [260 + preset.tiledIdeal + 320, 1400, .infinity] {
                XCTAssertEqual(ShellColumns(width: width, list: preset.tiledIdeal).sidebarFits, true, "\(preset) at \(width)")
                XCTAssertEqual(ShellColumns(width: width, list: preset.tiledIdeal).sidebar, 260, "\(preset) at \(width)")
                XCTAssertEqual(ShellColumns(width: width, list: preset.tiledIdeal).list, preset.tiledIdeal, "\(preset) at \(width)")
            }
            XCTAssertFalse(ShellColumns(width: 260 + preset.tiledIdeal + 319, list: preset.tiledIdeal).sidebarFits, "\(preset)")
            // The measurement stops here, so nothing may depend on a wider one.
            XCTAssertTrue(ShellColumns(width: ShellColumns.everythingFits, list: preset.tiledIdeal).sidebarFits, "\(preset)")
        }
    }

    // MARK: - the shell

    private final class Alert: ObservableObject { @Published var route: AlertRoute? }

    private struct Harness: View {
        @ObservedObject var alert: Alert
        let shell: (Binding<AlertRoute?>) -> ModuleShell
        var body: some View { shell($alert.route) }
    }

    private func shell(_ route: Binding<AlertRoute?>, directory: PeopleDirectoryModel) -> ModuleShell {
        ModuleShell(
            isDemo: true, isPro: true,
            credentials: CredentialsColumns(makeListModel: { DeviceListModel(inventory: DemoInventoryProvider(latency: .zero)) },
                                            detailBuilder: { _ in fatalError("opened") }),
            conditionalAccess: ConditionalAccessColumns(
                makeListModel: { ConditionalAccessListModel(provider: DemoConditionalAccessProvider()) },
                makeDetailModel: { ConditionalAccessDetailModel(policy: $0, provider: DemoConditionalAccessProvider()) }),
            signInTriage: PeopleColumns(makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider()) },
                                        makeDirectory: { directory }),
            groups: GroupsColumns(
                makeDirectory: { GroupDirectoryModel(provider: DemoGroupWritesProvider()) },
                makePage: { id, _ in GroupPageModel(groupId: id, provider: DemoGroupWritesProvider(), policy: GroupWritePolicy(mode: .all), writesAllowed: false) }),
            tenantPulse: TenantPulseColumns(makeModel: { TenantPulseModel(provider: DemoTenantPulseProvider(latency: .zero)) }),
            security: SecurityColumns(
                makeModel: { SecurityListModel(provider: DemoSecurityProvider()) },
                makeDigestModel: { ThreatDigestModel(provider: DemoThreatDigestProvider()) }),
            settingsBuilder: { fatalError("opened") },
            privilegedColumn: nil,
            makeApprovals: { ApprovalsModel(provider: DemoApprovalsProvider(latency: .zero)) },
            openRoute: route,
            savedSearches: nil)
    }

    private func wait(_ seconds: TimeInterval) { RunLoop.main.run(until: Date().addingTimeInterval(seconds)) }

    private func all<T>(_ controller: UIViewController, as type: T.Type) -> [T] {
        ((controller as? T).map { [$0] } ?? []) + controller.children.flatMap { all($0, as: type) }
    }

    private func views<T: UIView>(_ view: UIView, as type: T.Type) -> [T] {
        ((view as? T).map { [$0] } ?? []) + view.subviews.flatMap { views($0, as: type) }
    }

    private func host(_ alert: Alert, directory: PeopleDirectoryModel, wide: CGFloat?) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        if let wide { window.frame = CGRect(x: 0, y: 0, width: wide, height: 900) }
        window.traitOverrides.horizontalSizeClass = wide == nil ? .compact : .regular
        window.rootViewController = UIHostingController(rootView: Harness(alert: alert) { self.shell($0, directory: directory) })
        window.isHidden = false
        windows.append(window)
        return window
    }

    private func directory() -> PeopleDirectoryModel { PeopleDirectoryModel(provider: DemoSignInTriageProvider()) }

    // MARK: - an older iPad

    private func width(_ column: UISplitViewController.Column, in split: UISplitViewController) -> CGFloat {
        guard let view = split.viewController(for: column)?.viewIfLoaded, view.window != nil else { return 0 }
        let frame = view.convert(view.bounds, to: split.view).intersection(split.view.bounds)
        return frame.isNull ? 0 : frame.width
    }

    /// The menus in the list's bar that a finger would reach. SwiftUI builds no accessibility
    /// labels in a unit test, so the Modules menu is known by what it shows once open.
    private func menus(in split: UISplitViewController) -> [UIButton] {
        let bars = split.viewController(for: .supplementary).map { all($0, as: UINavigationController.self) } ?? []
        return bars.flatMap { views($0.navigationBar, as: UIButton.self) }.filter { button in
            guard button.showsMenuAsPrimaryAction, button.isEnabled, let window = button.window else { return false }
            return window.hitTest(button.convert(CGPoint(x: button.bounds.midX, y: button.bounds.midY), to: window), with: nil)?
                .isDescendant(of: button) ?? false
        }
    }

    /// The words on screen that opening the menu added, in order.
    private func rows(opening menu: UIButton) -> [String] {
        func words() -> [String] {
            (menu.window?.windowScene?.windows ?? []).filter { !$0.isHidden }.flatMap { views($0, as: UILabel.self) }.compactMap(\.text)
        }
        let before = words()
        menu.performPrimaryAction()
        wait(0.8)
        var rows = words()
        for word in before {
            if let index = rows.firstIndex(of: word) { rows.remove(at: index) }
        }
        menu.contextMenuInteraction?.dismissMenu()
        wait(0.8)
        return rows
    }

    /// What a person could see or do at any width an older iPad has: launch, ask for the
    /// module list, turn to the widest screen and back.
    func testAnOlderIPadsDetailIsReadableAndItsListStays() throws {
        try XCTSkipUnless(ShellColumns.tilesEverything, "an iPad before iOS 26")
        for preset in ListWidthPreset.allCases {
            preset.store()
            for wide: CGFloat in [600, 678, 744, 834, 1032, 1133, 1210, 1376] {
                let window = try host(Alert(), directory: directory(), wide: wide)
                wait(0.8)
                let split = try XCTUnwrap(all(XCTUnwrap(window.rootViewController), as: UISplitViewController.self).first)
                func check(_ step: String, at width: CGFloat, sidebar: Bool) {
                    let at = "\(preset), \(wide), \(step)"
                    XCTAssertGreaterThanOrEqual(self.width(.secondary, in: split), 320, at)
                    XCTAssertGreaterThanOrEqual(self.width(.supplementary, in: split), 250, at)
                    XCTAssertEqual(self.width(.primary, in: split), sidebar ? 260 : 0, accuracy: 1, at)
                    XCTAssertEqual(self.width(.primary, in: split) + self.width(.supplementary, in: split) + self.width(.secondary, in: split),
                                   width, accuracy: 3, at)
                    // Without its column, the module list is the menu in the list's bar.
                    let menus = self.menus(in: split)
                    XCTAssertEqual(menus.count, sidebar ? 0 : 1, at)
                    for menu in menus {
                        XCTAssertEqual(rows(opening: menu), AppModule.enabled.map(\.title) + ["List Width", "Settings"], at)
                    }
                }
                let fits = wide >= 260 + preset.tiledIdeal + 320
                check("launch", at: wide, sidebar: fits)
                split.show(.primary)
                wait(0.6)
                check("the module list asked for", at: wide, sidebar: fits)
                window.frame.size.width = 1376
                wait(0.8)
                check("turned wide", at: 1376, sidebar: true)
                window.frame.size.width = wide
                wait(0.8)
                check("turned back", at: wide, sidebar: fits)
                window.isHidden = true
                windows.removeAll()
            }
        }
    }

    // MARK: - search

    /// Where a list asks for its search field to stay on screen.
    func testOnlyAnOlderStackAsksForItsSearchField() {
        var older = true
        if #available(iOS 26, *) { older = false }
        XCTAssertEqual(ListSearch.staysOnScreen(besideDetail: false), older)
        XCTAssertEqual(ListSearch.staysOnScreen(besideDetail: true), older && UIDevice.current.userInterfaceIdiom == .phone)
    }

    /// The search field a finger would reach, or nil with none on screen.
    private func searchField(_ window: UIWindow) -> UISearchTextField? {
        views(window, as: UISearchTextField.self).first { field in
            let frame = field.convert(field.bounds, to: window)
            guard field.window != nil, frame.height > 20, window.bounds.contains(frame) else { return false }
            return window.hitTest(CGPoint(x: frame.midX, y: frame.midY), with: nil)?.isDescendant(of: field) ?? false
        }
    }

    private func list(in window: UIWindow) throws -> UICollectionView {
        try XCTUnwrap(views(window, as: UICollectionView.self).filter { $0.window != nil }.max { rows($0) < rows($1) })
    }

    /// Scrolls to the end in steps, as a finger does: a field that hides does so on the way.
    private func scrollToEnd(_ list: UICollectionView) {
        for _ in 0..<12 {
            let end = max(-list.adjustedContentInset.top, list.contentSize.height - list.bounds.height + list.adjustedContentInset.bottom)
            list.contentOffset.y = min(list.contentOffset.y + 60, end)
            wait(0.03)
        }
        wait(0.3)
    }

    /// The five searchable lists, loaded, in a stack: the field is there when the list opens and
    /// at its end, at the largest text size too, and what is typed reaches the model.
    func testASearchableListShowsItsFieldInAStack() async throws {
        if #available(iOS 26, *) { throw XCTSkip("iOS 18 to 25") }
        let devices = DeviceListModel(inventory: DemoInventoryProvider(latency: .zero))
        let policies = ConditionalAccessListModel(provider: DemoConditionalAccessProvider(latency: .zero))
        let incidents = SecurityListModel(provider: DemoSecurityProvider())
        let people = directory()
        let groups = GroupDirectoryModel(provider: DemoGroupWritesProvider(latency: .zero))
        await devices.load()
        await policies.load()
        await incidents.load()
        people.loadIfNeeded()
        groups.loadIfNeeded()
        for _ in 0..<50 where people.entries.isEmpty || groups.visible.isEmpty { try await Task.sleep(for: .milliseconds(100)) }
        let lists: [(name: String, typed: String, query: () -> String, shown: () -> Int, view: AnyView)] = [
            ("Devices", "KIOSK", { devices.query }, { devices.visibleDevices.count },
             AnyView(DeviceListView(model: devices, isDemo: true, selection: .constant(nil), searchPresented: .constant(false)))),
            ("People", "Bea", { people.query }, { people.visible.count },
             AnyView(PeopleView(directory: people, isDemo: true, selection: .constant(nil)))),
            ("Groups", "vpn", { groups.query }, { groups.visible.count },
             AnyView(GroupsView(directory: groups, isDemo: true, selection: .constant(nil)))),
            ("Conditional Access", "legacy", { policies.query }, { policies.visible.count },
             AnyView(ConditionalAccessListView(model: policies, isDemo: true, selection: .constant(nil)))),
            ("Incidents", "OAuth", { incidents.query }, { incidents.visible.count },
             AnyView(SecurityListView(model: incidents, isDemo: true, selection: .constant(nil)))),
        ]
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        for (name, typed, query, shown, view) in lists {
            for size in [DynamicTypeSize.large, .accessibility5] {
                let at = "\(name), \(size)"
                let window = UIWindow(windowScene: scene)
                window.frame = CGRect(x: 0, y: 0, width: 393, height: 700)
                window.traitOverrides.horizontalSizeClass = .compact
                window.rootViewController = UIHostingController(rootView: NavigationSplitView(
                    columnVisibility: .constant(.doubleColumn), preferredCompactColumn: .constant(.content)) {
                        Text("Modules")
                    } content: { view } detail: { Text("Detail") }.dynamicTypeSize(size))
                window.isHidden = false
                windows.append(window)
                try await Task.sleep(for: .seconds(1.5))
                XCTAssertNotNil(searchField(window), "\(at), opened")
                let list = try list(in: window)
                XCTAssertGreaterThan(rows(list), 3, at)
                scrollToEnd(list)
                let field = try XCTUnwrap(searchField(window), "\(at), scrolled")
                let all = shown()
                field.text = typed
                field.sendActions(for: .editingChanged)
                try await Task.sleep(for: .seconds(0.8))
                XCTAssertEqual(query(), typed, at)
                XCTAssertEqual(shown(), 1, at)
                XCTAssertGreaterThan(all, 1, at)
                field.text = ""
                field.sendActions(for: .editingChanged)
                try await Task.sleep(for: .seconds(0.5))
                XCTAssertEqual(query(), "", at)
                window.isHidden = true
            }
        }
    }

    /// An older iPad's window made narrow becomes a stack, and wide again: the field is there
    /// while narrow, scrolled or not, and what was typed stays.
    func testANarrowedIPadWindowShowsItsSearchField() throws {
        try XCTSkipUnless(ShellColumns.tilesEverything, "an iPad before iOS 26")
        AppModule.lastUsed = .people
        let people = directory()
        let window = try host(Alert(), directory: people, wide: 1376)
        wait(1.5)
        XCTAssertNotNil(searchField(window), "wide")
        people.query = "a"
        window.traitOverrides.horizontalSizeClass = .compact
        window.frame.size.width = 400
        wait(1.5)
        let field = try XCTUnwrap(searchField(window), "narrow")
        XCTAssertEqual(field.text, "a")
        scrollToEnd(try list(in: window))
        XCTAssertNotNil(searchField(window), "narrow, scrolled")
        window.traitOverrides.horizontalSizeClass = .regular
        window.frame.size.width = 1376
        wait(1.5)
        XCTAssertEqual(people.query, "a")
        // Beside a detail the field scrolls away with the list, as the system has it.
        XCTAssertEqual(views(window, as: UISearchTextField.self).map(\.text), ["a"], "wide again")
    }

    // MARK: - a person's page in a stack

    /// The titles of the stack's screens. An empty page has none.
    private func stack(_ window: UIWindow) throws -> [String] {
        let stacks = try all(XCTUnwrap(window.rootViewController), as: UINavigationController.self).map { $0.viewControllers.map { $0.navigationItem.title ?? "" } }
        return try XCTUnwrap(stacks.max { $0.count < $1.count })
    }

    private func rows(_ list: UICollectionView) -> Int { (0..<list.numberOfSections).map { list.numberOfItems(inSection: $0) }.reduce(0, +) }

    /// Another module asked for over an open person, by an alert or the keyboard, takes the
    /// page with it. On iOS 18 it stayed on top with nobody on it, and the next person's
    /// screen was the same empty one. From iOS 26 it always went.
    func testAPersonsPageGoesWhenAnotherModuleOpens() throws {
        let alert = Alert()
        let window = try host(alert, directory: directory(), wide: nil)
        wait(1)
        for _ in 0..<2 {
            alert.route = AlertRoute(["link": "tenantkeep://people?upn=jane.okafor@demo.example"])
            wait(3)
            XCTAssertEqual(try stack(window), ["TenantKeep", "People", "Jane Okafor"])
            alert.route = AlertRoute(["link": "tenantkeep://security"])
            wait(2)
            XCTAssertEqual(try stack(window), ["TenantKeep", "Security"])
        }
    }

    /// A row tapped in the directory opens that person, and a second one opens over the first
    /// in the same way.
    func testATappedPersonsPageOpens() throws {
        let alert = Alert(), directory = directory()
        let window = try host(alert, directory: directory, wide: nil)
        wait(1)
        alert.route = AlertRoute(["link": "tenantkeep://people"])
        wait(3)
        for person in directory.visible.prefix(2) {
            let screens = try all(XCTUnwrap(window.rootViewController), as: UINavigationController.self).flatMap(\.viewControllers)
            let list = try XCTUnwrap(screens.flatMap { views($0.view, as: UICollectionView.self) }.max { rows($0) < rows($1) })
            // The note is the first row.
            let row = IndexPath(item: 1 + (directory.visible.firstIndex { $0.id == person.id } ?? 0), section: 0)
            list.selectItem(at: row, animated: false, scrollPosition: [])
            list.delegate?.collectionView?(list, didSelectItemAt: row)
            wait(2)
            XCTAssertEqual(try stack(window), ["TenantKeep", "People", person.user.displayName])
        }
    }
}
