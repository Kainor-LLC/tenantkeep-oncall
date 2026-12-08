import XCTest
import SwiftUI
import AuthKit
import InventoryKit
import SecurityKit
import SignInTriageKit
import GroupWritesKit
import ConditionalAccessKit
import ThreatDigestKit
import TenantPulseKit
import ApprovalsKit
import UserActionsKit
@testable import TenantKeepOnCall

// Notes and headers over a list's rows (C1), a Threat Digest row wider than its screen (C2),
// and the page of a person with no sign-in address. Each list is run inside a split view of the
// shell's shape, which is what makes it plain, and scrolled from end to end. The shell's own
// bars and the iPhone Duo's displays are seen in captures, not run here.

@MainActor
final class ListNotesTests: XCTestCase {
    private var windows: [UIWindow] = []

    override func setUp() async throws { await resetManagedConfiguration() }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    private func host(_ view: AnyView, width: CGFloat, height: CGFloat, wide: Bool = false) throws -> UIView {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: width, height: height)
        window.traitOverrides.horizontalSizeClass = wide ? .regular : .compact
        window.rootViewController = UIHostingController(rootView: view)
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(0.4))
        return try XCTUnwrap(window.rootViewController?.view)
    }

    private func lists(_ view: UIView) -> [UICollectionView] {
        ((view as? UICollectionView).map { [$0] } ?? []) + view.subviews.flatMap(lists)
    }

    /// The shell's two shapes: modules, list and detail, which is a stack in a compact width,
    /// and list and detail, which is the iPhone Duo open.
    private enum Shape: CaseIterable { case stack, columns, open }

    private func shell(_ content: some View, _ shape: Shape) -> AnyView {
        switch shape {
        case .stack, .columns:
            return AnyView(NavigationSplitView(columnVisibility: .constant(.doubleColumn), preferredCompactColumn: .constant(.content)) {
                Text("Modules")
            } content: { content } detail: { Text("Detail") }.navigationSplitViewStyle(.balanced))
        case .open:
            return AnyView(NavigationSplitView(columnVisibility: .constant(.all)) { content } detail: { Text("Detail") }
                .navigationSplitViewStyle(.balanced))
        }
    }

    /// Scrolls a list from its top to its end. How many headers and notes it met, and the
    /// worst a row was covered by one, in points.
    private func scrolled(_ list: UICollectionView) -> (met: Set<String>, covered: CGFloat) {
        var met: Set<String> = [], covered: CGFloat = 0
        var y = -list.adjustedContentInset.top
        // Read again at each step: the rows still to come are only estimated.
        func end() -> CGFloat { list.contentSize.height - list.bounds.height + list.adjustedContentInset.bottom }
        var last = false
        while !last {
            last = y >= end()
            list.contentOffset.y = y
            list.layoutIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.005))
            for kind in [UICollectionView.elementKindSectionHeader, UICollectionView.elementKindSectionFooter] {
                for path in list.indexPathsForVisibleSupplementaryElements(ofKind: kind) {
                    guard let view = list.supplementaryView(forElementKind: kind, at: path), view.bounds.height > 4 else { continue }
                    met.insert(kind + String(path.section))
                    for cell in list.visibleCells { covered = max(covered, cell.frame.intersection(view.frame).height) }
                }
            }
            y = min(y + 90, max(y, end()))
        }
        return (met, covered)
    }

    /// What a list draws, in grey, one byte for each point.
    private func pixels(_ view: UIView) -> [UInt8] {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let image = UIGraphicsImageRenderer(bounds: view.bounds, format: format).image { _ in
            view.drawHierarchy(in: view.bounds, afterScreenUpdates: true)
        }
        guard let cg = image.cgImage else { return [] }
        var bytes = [UInt8](repeating: 0, count: cg.width * cg.height)
        let context = CGContext(data: &bytes, width: cg.width, height: cg.height, bitsPerComponent: 8, bytesPerRow: cg.width,
                                space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue)
        context?.draw(cg, in: CGRect(x: 0, y: 0, width: cg.width, height: cg.height))
        return bytes
    }

    // MARK: - C1

    private struct MoreIncidents: SecurityProviding {
        func incidents() async throws -> [SecurityIncident] { DemoSecurityProvider.incidents(now: Date()) }
        func incidents(matching filter: SecurityFilter) async throws -> IncidentList {
            IncidentList(incidents: try await incidents(), more: URL(string: "https://graph.example/more"))
        }
        func incidentSummaries(matching filter: SecurityFilter) async throws -> IncidentList? { nil }
        func incident(id: String) async throws -> SecurityIncident { throw SecurityError.cancelled }
        func reset() async {}
    }

    /// Waits until a device list has read the whole tenant, for up to three seconds.
    private func filled(_ list: DeviceListModel) async {
        let deadline = ContinuousClock.now + .seconds(3)
        while list.fill != .complete, ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertEqual(list.fill, .complete)
    }

    private func devicesWithShortcuts() async throws -> DeviceListModel {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: "ListNotesTests"))
        defaults.removePersistentDomain(forName: "ListNotesTests")
        let store = DeviceShortcutStore(defaults: defaults)
        let inventory = DemoInventoryProvider(latency: .zero)
        let devices = DeviceListModel(inventory: inventory, shortcutStore: store, tenantId: "t")
        // A load returns at its first page and the rest pages in behind it, over the one
        // inventory both lists share. Each list is waited for to the end, so the devices pinned
        // are the same on every run and the second list holds them all when it is read: before,
        // the first list's fill sometimes merged a later page before the pins were picked, and
        // the second list was read with only its first page.
        await devices.load()
        await filled(devices)
        for device in devices.devices.prefix(2) { devices.toggleFavourite(device) }
        for device in devices.devices.dropFirst(2).prefix(2) { store.recordVisit(device.id, tenantId: "t") }
        let again = DeviceListModel(inventory: inventory, shortcutStore: store, tenantId: "t")
        await again.load()
        await filled(again)
        XCTAssertEqual(again.favouriteDevices.count, 2)
        XCTAssertEqual(again.recentDevices.count, 2)
        return again
    }

    /// Every list a module column shows that has a header or a note, loaded, with how many of
    /// them it has apart from its rows. Before iOS 26 a note is a row.
    private func moduleLists() async throws -> [(name: String, count: Int, view: AnyView)] {
        let policies = ConditionalAccessListModel(provider: DemoConditionalAccessProvider(latency: .zero))
        await policies.load()
        let approvals = ApprovalsModel(provider: DemoApprovalsProvider(latency: .zero))
        await approvals.load()
        let incidents = SecurityListModel(provider: MoreIncidents())
        await incidents.load()
        let pulse = TenantPulseModel(provider: DemoTenantPulseProvider(latency: .zero))
        await pulse.load()
        let digest = ThreatDigestModel(provider: DemoThreatDigestProvider(latency: .zero))
        await digest.load()
        let again = try await devicesWithShortcuts()
        let people = PeopleDirectoryModel(provider: DemoSignInTriageProvider(latency: .zero))
        let groups = GroupDirectoryModel(provider: DemoGroupWritesProvider(latency: .zero))
        people.loadIfNeeded()
        groups.loadIfNeeded()
        for _ in 0..<50 where people.entries.isEmpty || groups.visible.isEmpty { try await Task.sleep(for: .milliseconds(100)) }
        var note = 0
        if #available(iOS 26, *) { note = 1 }
        return [
            ("Conditional Access", note, AnyView(ConditionalAccessListView(model: policies, isDemo: false, selection: .constant(nil)))),
            ("Approvals", 1 + note, AnyView(ApprovalsListView(model: approvals, isDemo: false, selection: .constant(nil)))),
            ("Incidents", note, AnyView(SecurityListView(model: incidents, isDemo: false, selection: .constant(nil)))),
            ("Tenant Pulse", 4 + note, AnyView(TenantPulseView(model: pulse, isDemo: false, selection: .constant(nil)))),
            ("Threat Digest", 2, AnyView(ThreatDigestListView(model: digest, isDemo: false, selection: .constant(nil)))),
            ("Email", 2, AnyView(EmailHuntListView(isDemo: false, selection: .constant(nil)))),
            ("Devices", 3, AnyView(DeviceListView(model: again, isDemo: false, selection: .constant(nil), searchPresented: .constant(false)))),
            ("People", 0, AnyView(PeopleView(directory: people, isDemo: false, selection: .constant(nil)))),
            ("Groups", 0, AnyView(GroupsView(directory: groups, isDemo: false, selection: .constant(nil)))),
        ]
    }

    func testNoHeaderOrNoteCoversARowInAnyModulesList() async throws {
        for (name, count, view) in try await moduleLists() {
            for shape in Shape.allCases {
                for size in [DynamicTypeSize.large, .accessibility1, .accessibility5] where shape == .stack || size != .accessibility1 {
                    let at = "\(name), \(shape), \(size)"
                    let wide = shape != .stack
                    let root = try host(AnyView(shell(view, shape).dynamicTypeSize(size)),
                                        width: wide ? 956 : 400, height: wide ? 440 : 660, wide: wide)
                    let list = try XCTUnwrap(lists(root).first { $0.window != nil && $0.numberOfSections > 0 }, at)
                    let (met, covered) = scrolled(list)
                    XCTAssertGreaterThanOrEqual(met.count, count, at)
                    if name == "People" || name == "Groups" { XCTAssertGreaterThan(list.numberOfItems(inSection: 0), 5, at) }
                    XCTAssertLessThan(covered, 1, "\(at): \(met)")
                    windows.removeLast().isHidden = true
                }
            }
        }
    }

    /// The lists in the detail column and the Activate form do not pin: iOS gives them a style
    /// whose headers and footers scroll.
    func testADetailListAndAFormDoNotPin() throws {
        let rows = Section { ForEach(0..<30, id: \.self) { Text("Row \($0)") } } header: { Text("Header") } footer: { Text("Note") }
        let more = Section { ForEach(0..<30, id: \.self) { Text("Row \($0)") } } header: { Text("Second") } footer: { Text("Note") }
        for wide in [false, true] {
            let detail = NavigationSplitView(columnVisibility: .constant(.doubleColumn), preferredCompactColumn: .constant(.detail)) {
                Text("Modules")
            } content: { Text("Content") } detail: { NavigationStack { List { rows; more } } }
            let views = [AnyView(detail), shell(Form { rows; more }, wide ? .columns : .stack)]
            for (index, view) in views.enumerated() {
                let root = try host(view, width: wide ? 956 : 400, height: wide ? 440 : 660, wide: wide)
                let list = try XCTUnwrap(lists(root).first { $0.numberOfSections > 0 })
                let (met, covered) = scrolled(list)
                XCTAssertEqual(met.count, 4, "\(index) \(wide)")
                XCTAssertLessThan(covered, 1, "\(index) \(wide)")
            }
        }
    }

    /// Sections whose rows are followed by a header, by a note, and by neither.
    private func sections(_ type: DynamicTypeSize, plainStyle: Bool, scrolling: Bool) -> AnyView {
        let note = "A note that is long enough to go over two lines on a narrow screen, as these are."
        func rows(_ name: String) -> some View { ForEach(0..<2, id: \.self) { Text(name + String($0)) } }
        let list = List {
            if scrolling {
                ScrollingSection(note: note) { rows("A") } header: { Text("First") }
                ScrollingSection { rows("B") } header: { Text("Second") }
                ScrollingSection { rows("C") } header: { Text("Third") }
                Section { rows("D") }
                ScrollingSection(note: "A note") { rows("E") }
            } else {
                Section { rows("A") } header: { Text("First") } footer: { Text(note) }
                Section { rows("B") } header: { Text("Second") }
                Section { rows("C") } header: { Text("Third") }
                Section { rows("D") }
                Section { rows("E") } footer: { Text("A note") }
            }
        }.dynamicTypeSize(type)
        return plainStyle ? AnyView(list.listStyle(.plain)) : AnyView(list)
    }

    /// At rest nothing moved: the header, the rows and the note are where one section puts them,
    /// in each of the shell's shapes and in a list that asks for the plain style, as Devices does.
    func testAScrollingSectionLooksLikeASection() throws {
        for (shape, plainStyle) in Shape.allCases.flatMap({ [($0, false), ($0, true)] }) {
            for type in DynamicTypeSize.allCases where !type.isAccessibilitySize {
                let at = "\(shape), plain style \(plainStyle), \(type)"
                var pictures: [[UInt8]] = [], ends: [CGFloat] = []
                func frames(scrolling: Bool) throws -> [CGRect] {
                    let content = shell(sections(type, plainStyle: plainStyle, scrolling: scrolling)
                        .environment(\.listIsBesideDetail, shape == .columns && !plainStyle), shape)
                    let root = try host(content, width: shape == .stack ? 400 : 956, height: 1300, wide: shape != .stack)
                    defer { windows.removeLast().isHidden = true }
                    let list = try XCTUnwrap(lists(root).first { $0.numberOfSections > 0 })
                    pictures.append(pixels(list))
                    ends.append(list.contentSize.height)
                    let heads = [UICollectionView.elementKindSectionHeader, UICollectionView.elementKindSectionFooter]
                        .flatMap { list.visibleSupplementaryViews(ofKind: $0) }.map(\.frame)
                    return (list.visibleCells.map(\.frame) + heads).filter { $0.height > 4 }.sorted { $0.minY < $1.minY }
                }
                let one = try frames(scrolling: false)
                let scrolling = try frames(scrolling: true)
                XCTAssertEqual(one.count, 15, at)
                XCTAssertEqual(one.count, scrolling.count, at)
                XCTAssertEqual(ends[0], ends[1], accuracy: 1, at)
                for (a, b) in zip(one, scrolling) {
                    XCTAssertEqual(a.minY, b.minY, accuracy: 1, at)
                    XCTAssertEqual(a.height, b.height, accuracy: 1, at)
                }
                // The same picture, give or take the end of the line above each of the two notes:
                // no line drawn or lost between rows.
                XCTAssertEqual(pictures[0].count, pictures[1].count, at)
                XCTAssertLessThan(zip(pictures[0], pictures[1]).filter { abs(Int($0) - Int($1)) > 12 }.count, 20, at)
            }
        }
    }

    /// Before iOS 26 a note below a list's rows and a note that is a row, as the incidents' is, are
    /// drawn alike: the same lines, and no more ink in one than in the other. From iOS 26 the system
    /// spaces the lines of a footer a little closer.
    func testANoteBelowTheRowsLooksLikeANoteThatIsARow() throws {
        if #available(iOS 26, *) { throw XCTSkip("iOS 18 to 25") }
        let note = "Read-only. Sorted by last change, newest first; anything changed in the last 7 days carries a badge."
        for shape in [Shape.stack, .columns] {
            for type in [DynamicTypeSize.large, .accessibility2] {
                let at = "\(shape), \(type)"
                let notes = List {
                    ScrollingSection(note: note) { Text("A") }
                    Section { Text(note).font(.footnote).foregroundStyle(.secondary).listRowSeparator(.hidden).listRowBackground(Color.clear) }
                }.dynamicTypeSize(type).environment(\.listIsBesideDetail, shape == .columns)
                let root = try host(shell(notes, shape), width: shape == .stack ? 400 : 956, height: 900, wide: shape != .stack)
                let list = try XCTUnwrap(lists(root).first { $0.numberOfSections > 0 }, at)
                let bytes = pixels(list), width = Int(list.bounds.width)
                /// How tall the words in a part of the list are, and how much ink they take.
                func words(_ frame: CGRect) -> (height: Int, ink: Double) {
                    let top = Int(frame.minY - list.bounds.minY) + 2, bottom = Int(frame.maxY - list.bounds.minY) - 2
                    var ink = 0.0, lines: [Int] = []
                    for y in top..<bottom {
                        // Clear of the edges, and of the line between sections.
                        let row = bytes[(y * width + 12)..<((y + 1) * width - 12)]
                        let paper = Int(row.max() ?? 255), marks = row.map { Double(paper - Int($0)) / Double(max(paper, 1)) }
                        guard let most = marks.max(), most > 0.1, marks.filter({ $0 > 0.1 }).count < row.count * 4 / 5 else { continue }
                        lines.append(y)
                        ink += marks.reduce(0, +)
                    }
                    return ((lines.max() ?? 0) - (lines.min() ?? 0), ink)
                }
                let last = list.numberOfSections - 1
                // The note is a row of the section, or a footer of its own.
                let below = try XCTUnwrap((0..<last).compactMap {
                    list.layoutAttributesForSupplementaryElement(ofKind: UICollectionView.elementKindSectionFooter, at: IndexPath(item: 0, section: $0))
                }.map(\.frame).first { $0.height > 8 }
                    ?? (list.numberOfItems(inSection: 0) > 1 ? list.layoutAttributesForItem(at: IndexPath(item: 1, section: 0))?.frame : nil), at)
                let row = try XCTUnwrap(list.layoutAttributesForItem(at: IndexPath(item: 0, section: last)), at).frame
                let a = words(below), b = words(row)
                XCTAssertGreaterThan(b.ink, 0, at)
                XCTAssertEqual(Double(a.height), Double(b.height), accuracy: 3, at)
                XCTAssertEqual(a.ink / b.ink, 1, accuracy: 0.15, at)
                windows.removeLast().isHidden = true
            }
        }
    }

    /// The space from the last row above a header to that header, at each such place in a list.
    private func gaps(_ list: UICollectionView) -> [CGFloat] {
        (1..<list.numberOfSections).compactMap { section in
            let rows = list.numberOfItems(inSection: section - 1)
            guard rows > 0,
                  let header = list.layoutAttributesForSupplementaryElement(ofKind: UICollectionView.elementKindSectionHeader, at: IndexPath(item: 0, section: section)),
                  let row = list.layoutAttributesForItem(at: IndexPath(item: rows - 1, section: section - 1)) else { return nil }
            return header.frame.minY - row.frame.maxY
        }
    }

    /// The shell itself, three columns wide and then folded into a stack, as a window made
    /// narrow is: its lists keep the spacing of plain sections in the same shape.
    func testTheShellsListsKeepTheirSpacing() async throws {
        let kept = AppModule.lastUsed
        defer { AppModule.lastUsed = kept }
        let devices = try await devicesWithShortcuts()
        for (module, plainStyle) in [(AppModule.tenantPulse, false), (.credentials, true)] {
            AppModule.lastUsed = module
            let root = try host(AnyView(moduleShell(devices)), width: 1300, height: 1300, wide: true)
            let window = windows.removeLast()
            defer { window.isHidden = true }
            for wide in [true, false] {
                let at = "\(module), wide \(wide)"
                let reference = List {
                    Section { Text("A") } header: { Text("First") }
                    Section { Text("B") } header: { Text("Second") }
                }
                let shape = shell(plainStyle ? AnyView(reference.listStyle(.plain)) : AnyView(reference), wide ? .columns : .stack)
                let plain = try host(shape, width: wide ? 1300 : 400, height: 1300, wide: wide)
                let expected = try XCTUnwrap(gaps(XCTUnwrap(lists(plain).first { $0.numberOfSections > 0 })).first, at)
                windows.removeLast().isHidden = true

                if !wide {
                    window.traitOverrides.horizontalSizeClass = .compact
                    window.frame.size.width = 400
                }
                try await Task.sleep(for: .seconds(1))
                // The sidebar's list has fewer rows.
                let list = try XCTUnwrap(lists(root).filter { $0.window != nil }.max { count($0) < count($1) }, at)
                let found = gaps(list)
                XCTAssertFalse(found.isEmpty, at)
                for gap in found { XCTAssertEqual(gap, expected, accuracy: 1, at) }
            }
        }
    }

    /// A device list with this many pinned and recently opened devices, loaded again from the
    /// store as a launch does.
    private func devices(pinned: Int, recent: Int) async throws -> DeviceListModel {
        let suite = "ListNotesTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = DeviceShortcutStore(defaults: defaults)
        let inventory = DemoInventoryProvider(latency: .zero)
        let first = DeviceListModel(inventory: inventory, shortcutStore: store, tenantId: "t")
        // Each list read to the end, as in `devicesWithShortcuts`.
        await first.load()
        await filled(first)
        for device in first.devices.prefix(pinned) { first.toggleFavourite(device) }
        for device in first.devices.dropFirst(pinned).prefix(recent) { store.recordVisit(device.id, tenantId: "t") }
        let model = DeviceListModel(inventory: inventory, shortcutStore: store, tenantId: "t")
        await model.load()
        await filled(model)
        XCTAssertEqual(model.favouriteDevices.count, pinned)
        XCTAssertEqual(model.recentDevices.count, recent)
        return model
    }

    /// The words of every header a list has, by section, met by scrolling it from end to end,
    /// and whether each is a header to VoiceOver.
    private func headers(_ list: UICollectionView) -> [Int: (words: String, isHeader: Bool)] {
        var found: [Int: (words: String, isHeader: Bool)] = [:]
        func labels(_ object: NSObject) -> [(String, UIAccessibilityTraits)] {
            var all: [(String, UIAccessibilityTraits)] = []
            if let label = object.accessibilityLabel, !label.isEmpty { all.append((label, object.accessibilityTraits)) }
            for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
            if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
            return all
        }
        var y = -list.adjustedContentInset.top
        func end() -> CGFloat { list.contentSize.height - list.bounds.height + list.adjustedContentInset.bottom }
        var last = false
        while !last {
            last = y >= end()
            list.contentOffset.y = y
            list.layoutIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.005))
            for path in list.indexPathsForVisibleSupplementaryElements(ofKind: UICollectionView.elementKindSectionHeader) {
                guard found[path.section] == nil,
                      let view = list.supplementaryView(forElementKind: UICollectionView.elementKindSectionHeader, at: path),
                      view.bounds.height > 4 else { continue }
                let read = labels(view)
                guard !read.isEmpty else { continue }
                found[path.section] = (read.map(\.0).joined(separator: " "), read.contains { $0.1.contains(.header) })
            }
            y = min(y + 90, max(y, end()))
        }
        return found
    }

    /// Whenever a pinned or recent device is shown above it, the full list starts under a header
    /// of its own, All Devices, read as a header, in every shape of the shell and at the default
    /// and the largest text size. With nothing above it, or while searching, there is none.
    func testTheFullListHasAHeaderWheneverAShortcutIsAboveIt() async throws {
        // SwiftUI builds the elements VoiceOver reads only while accessibility is on, so it is
        // turned on for this test, as an assistive app turns it on, and back as it was after.
        let library = try XCTUnwrap(dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW), "libAccessibility")
        typealias Enabled = @convention(c) () -> Bool
        typealias SetEnabled = @convention(c) (Bool) -> Void
        let enabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilityEnabled")), to: Enabled.self)
        let setEnabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilitySetEnabled")), to: SetEnabled.self)
        let wasEnabled = enabled()
        setEnabled(true)
        defer { setEnabled(wasEnabled) }
        let cases: [(pinned: Int, recent: Int, query: String, expected: [String])] = [
            (2, 2, "", ["Favourites", "Recent", "All Devices"]),
            (0, 2, "", ["Recent", "All Devices"]),
            (2, 0, "", ["Favourites", "All Devices"]),
            (0, 0, "", []),
            (2, 2, "KIOSK", []),
        ]
        for (pinned, recent, query, expected) in cases {
            let model = try await devices(pinned: pinned, recent: recent)
            model.query = query
            try await Task.sleep(for: .milliseconds(600))
            let view = AnyView(DeviceListView(model: model, isDemo: false, selection: .constant(nil), searchPresented: .constant(false)))
            for shape in Shape.allCases {
                for size in [DynamicTypeSize.large, .accessibility5] {
                    let at = "pinned \(pinned), recent \(recent), query \(query), \(shape), \(size)"
                    let wide = shape != .stack
                    let root = try host(AnyView(shell(view, shape).dynamicTypeSize(size)),
                                        width: wide ? 956 : 400, height: wide ? 440 : 660, wide: wide)
                    defer { windows.removeLast().isHidden = true }
                    let list = try XCTUnwrap(lists(root).first { $0.window != nil && $0.numberOfSections > 0 }, at)
                    let found = headers(list)
                    let order = found.keys.sorted()
                    XCTAssertEqual(order.map { found[$0]!.words }, expected, at)
                    for section in order { XCTAssertTrue(found[section]!.isHeader, "\(at): \(found[section]!.words)") }
                    // The devices are the rows straight after the header, every one of them.
                    if let all = order.last, found[all]?.words == "All Devices" {
                        XCTAssertEqual(list.numberOfItems(inSection: all), 0, at)
                        XCTAssertGreaterThanOrEqual(list.numberOfItems(inSection: all + 1), model.visibleDevices.count, at)
                    }
                }
            }
        }
    }

    private func count(_ list: UICollectionView) -> Int {
        (0..<list.numberOfSections).map { list.numberOfItems(inSection: $0) }.reduce(0, +)
    }

    private func moduleShell(_ devices: DeviceListModel) -> ModuleShell {
        ModuleShell(
            isDemo: true, isPro: true,
            credentials: CredentialsColumns(makeListModel: { devices }, detailBuilder: { _ in fatalError("opened") }),
            conditionalAccess: ConditionalAccessColumns(
                makeListModel: { ConditionalAccessListModel(provider: DemoConditionalAccessProvider()) },
                makeDetailModel: { ConditionalAccessDetailModel(policy: $0, provider: DemoConditionalAccessProvider()) }),
            signInTriage: PeopleColumns(makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider()) },
                                        makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider()) }),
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
            openRoute: .constant(nil),
            savedSearches: nil)
    }

    // MARK: - C2

    private func size(_ view: some View, width: CGFloat, _ type: DynamicTypeSize) -> CGSize {
        UIHostingController(rootView: view.dynamicTypeSize(type)).sizeThatFits(in: CGSize(width: width, height: 10_000))
    }

    private func digestRow(title: String, isNew: Bool, compact: Bool = false) -> DigestCardRow {
        let item = DigestItem(id: "CVE-2026-0001", kind: .vulnerability, title: title, summary: "Summary", sources: [.kev, .msrc], published: Date())
        let all = DigestRanking(signals: DigestSignal.allCases, score: 1)
        return DigestCardRow(item: item, ranking: all, isNew: isNew, compact: compact)
    }

    private let longTitle = "Microsoft SharePoint Server Deserialization of Untrusted Data Vulnerability"

    /// A row wider than the screen is centered on it and cut at both edges.
    func testADigestRowIsNoWiderThanItsScreen() {
        for type in DynamicTypeSize.allCases {
            for width: CGFloat in [230, 320, 400] {
                for compact in [false, true] {
                    XCTAssertLessThanOrEqual(size(digestRow(title: longTitle, isNew: true, compact: compact), width: width, type).width, width + 0.5,
                                             "\(type) in \(width)")
                }
            }
        }
    }

    func testADigestRowsTitleAndBadgeAreWholeAtTheAccessibilitySizes() {
        let width: CGFloat = 320
        for type in DynamicTypeSize.allCases where type.isAccessibilitySize {
            func title(_ text: String) -> CGFloat { size(Text(text).font(.body.weight(.medium)), width: width, type).height }
            let badge = size(Text("New").font(.caption2.weight(.semibold)).padding(.vertical, 2), width: 1000, type).height
            for compact in [false, true] {
                let long = size(digestRow(title: longTitle, isNew: true, compact: compact), width: width, type).height
                let short = size(digestRow(title: "A", isNew: true, compact: compact), width: width, type).height
                let seen = size(digestRow(title: "A", isNew: false, compact: compact), width: width, type).height
                XCTAssertEqual(long - short, title(longTitle) - title("A"), accuracy: 1, "\(type): the whole title")
                XCTAssertEqual(short - seen, badge + 4, accuracy: 1, "\(type): the badge, on one line of its own")
            }
        }
    }

    /// At the ordinary sizes the badge is beside the title, which keeps to its lines.
    func testADigestRowIsAsItWasAtTheOrdinarySizes() {
        for type in DynamicTypeSize.allCases where !type.isAccessibilitySize {
            let seen = size(digestRow(title: "A", isNew: false), width: 400, type).height
            let badge = size(Text("New").font(.caption2.weight(.semibold)), width: 400, type).height
            XCTAssertLessThan(size(digestRow(title: "A", isNew: true), width: 400, type).height - seen, badge / 2, "\(type): beside")
            let line = size(Text("A").font(.body.weight(.medium)), width: 400, type).height
            for (compact, lines) in [(false, 3.0), (true, 2.0)] {
                let short = size(digestRow(title: "A", isNew: false, compact: compact), width: 400, type).height
                let long = size(digestRow(title: String(repeating: longTitle + " ", count: 4), isNew: false, compact: compact), width: 400, type).height
                XCTAssertEqual(long - short, line * (lines - 1), accuracy: 4, "\(type)")
            }
        }
    }

    /// A chip that fits keeps its own width, on one line. One that does not wraps inside it.
    func testAChipIsNeverWiderThanItsLine() {
        for type in DynamicTypeSize.allCases {
            let chip = size(FlowChips(values: ["Exploitation more likely"]), width: 5_000, type)
            let alone = size(Text("Exploitation more likely").font(.caption).padding(.horizontal, 8).padding(.vertical, 4).fixedSize(), width: 5_000, type)
            XCTAssertEqual(chip.width, alone.width, accuracy: 1, "\(type)")
            XCTAssertEqual(chip.height, alone.height, accuracy: 1, "\(type)")
            let narrow = size(FlowChips(values: ["Exploitation more likely"]), width: chip.width * 0.7, type)
            XCTAssertLessThanOrEqual(narrow.width, chip.width * 0.7 + 0.5, "\(type)")
            XCTAssertGreaterThan(narrow.height, chip.height * 1.4, "\(type)")
        }
    }

    // MARK: - a person with no sign-in address

    func testAPersonWithNoAddressHasNoActionsOrLeaverRows() throws {
        func rows(_ user: DirectoryUser) throws -> Int {
            let provider = DemoSignInTriageProvider(latency: .zero)
            let model = SignInTriageModel(provider: provider)
            model.select(user)
            let people = PeopleColumns(makeModel: { model }, makeDirectory: { PeopleDirectoryModel(provider: provider) },
                                       makeUserActions: { _ in fatalError("opened") }, makeGroups: { _ in fatalError("opened") })
            let root = try host(AnyView(PersonColumn(user: user, model: model, people: people, isDemo: false)), width: 400, height: 800)
            defer { windows.removeLast().isHidden = true }
            return try XCTUnwrap(lists(root).first).numberOfItems(inSection: 0)
        }
        func person(_ address: String?) -> DirectoryUser { DirectoryUser(id: "u", displayName: "Ada", userPrincipalName: address) }
        XCTAssertEqual(try rows(person("ada@demo.example")), 4, "the address, Actions, Leaver Checklist and Groups")
        XCTAssertEqual(try rows(person(nil)), 2, "who they are and Groups")
        XCTAssertEqual(try rows(person("")), 2, "who they are and Groups")
    }

    /// Nothing of an empty address is asked of the account either: its state is not read.
    func testAnEmptyAddressIsNoAddressToThePageAndItsModel() async throws {
        for address in [nil, "", "ada@demo.example"] {
            let user = DirectoryUser(id: "u", displayName: "Ada", userPrincipalName: address)
            let has = address?.isEmpty == false
            let provider = DemoSignInTriageProvider(latency: .zero)
            let model = SignInTriageModel(provider: provider)
            model.select(user)
            XCTAssertEqual(model.hasNoSignInAddress, !has)
            var asked = 0
            let people = PeopleColumns(makeModel: { model }, makeDirectory: { PeopleDirectoryModel(provider: provider) },
                                       snapshot: { _ in asked += 1; return PersonSnapshot() })
            _ = try host(AnyView(PersonColumn(user: user, model: model, people: people, isDemo: false)), width: 400, height: 800)
            try await Task.sleep(for: .milliseconds(300))
            XCTAssertEqual(asked, has ? 1 : 0, "\(address ?? "nil")")
        }
    }
}
