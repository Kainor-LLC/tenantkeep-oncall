import XCTest
import SwiftUI
import TenantPulseKit
@testable import TenantKeepOnCall

// Tenant Pulse as it is drawn (Connor's iPhone, 2026-12-01). Expiring sits above Message
// Center, which a long list of posts had pushed it below, off the screen. A post whose action
// date has passed says "Overdue" in words, which VoiceOver reads. The screen is hosted in a
// window and read through the elements VoiceOver is given, at the default and the largest
// text size.

@MainActor
final class TenantPulseOrderTests: XCTestCase {
    private var windows: [UIWindow] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    /// SwiftUI builds the elements VoiceOver reads only while accessibility is on, so it is
    /// turned on for the test, as ListNotesTests does, and back as it was after.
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

    private func loadedScreen() async -> TenantPulseModel {
        let model = TenantPulseModel(provider: DemoTenantPulseProvider(latency: .zero))
        await model.load()
        return model
    }

    private func host(_ model: TenantPulseModel, size: DynamicTypeSize, selected: String? = nil) throws -> UICollectionView {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 400, height: 800)
        window.traitOverrides.horizontalSizeClass = .compact
        let screen = NavigationStack {
            TenantPulseView(model: model, isDemo: true, selection: .constant(selected))
        }.dynamicTypeSize(size)
        window.rootViewController = UIHostingController(rootView: screen)
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(0.4))
        let root = try XCTUnwrap(window.rootViewController?.view)
        return try XCTUnwrap(lists(root).first { $0.window != nil && $0.numberOfSections > 0 })
    }

    private func lists(_ view: UIView) -> [UICollectionView] {
        ((view as? UICollectionView).map { [$0] } ?? []) + view.subviews.flatMap(lists)
    }

    private func labels(_ object: NSObject) -> [String] {
        var all: [String] = []
        if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
        if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
        return all
    }

    /// Scrolls the list from its top to its end, calling `visit` at each step.
    private func scroll(_ list: UICollectionView, _ visit: () -> Void) {
        var y = -list.adjustedContentInset.top
        func end() -> CGFloat { list.contentSize.height - list.bounds.height + list.adjustedContentInset.bottom }
        var last = false
        while !last {
            last = y >= end()
            list.contentOffset.y = y
            list.layoutIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.005))
            visit()
            y = min(y + 90, max(y, end()))
        }
    }

    /// The words of every section header, in the order the list draws them.
    private func headers(_ list: UICollectionView) -> [String] {
        var found: [Int: String] = [:]
        scroll(list) {
            for path in list.indexPathsForVisibleSupplementaryElements(ofKind: UICollectionView.elementKindSectionHeader) {
                guard found[path.section] == nil,
                      let view = list.supplementaryView(forElementKind: UICollectionView.elementKindSectionHeader, at: path),
                      view.bounds.height > 4 else { continue }
                let read = labels(view)
                if !read.isEmpty { found[path.section] = read.joined(separator: " ") }
            }
        }
        return found.keys.sorted().map { found[$0]! }
    }

    /// What VoiceOver is given for every row, from the top of the list to its end.
    private func rows(_ list: UICollectionView) -> Set<String> {
        var found: Set<String> = []
        scroll(list) {
            for cell in list.visibleCells { found.insert(labels(cell).joined(separator: " ")) }
        }
        return found
    }

    /// A picture of the selected overdue row, kept with the result, to look at legibility.
    private func attachOverdueRow(_ list: UICollectionView, _ size: DynamicTypeSize) {
        for section in 0..<list.numberOfSections {
            for item in 0..<list.numberOfItems(inSection: section) {
                let path = IndexPath(item: item, section: section)
                list.scrollToItem(at: path, at: .centeredVertically, animated: false)
                list.layoutIfNeeded()
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
                guard let cell = list.cellForItem(at: path), labels(cell).joined().contains("Overdue") else { continue }
                let image = UIGraphicsImageRenderer(bounds: list.bounds).image { _ in
                    list.drawHierarchy(in: list.bounds, afterScreenUpdates: true)
                }
                let picture = XCTAttachment(image: image)
                picture.name = "pulse-overdue-selected-\(size)-iOS" + UIDevice.current.systemVersion
                picture.lifetime = .keepAlways
                add(picture)
                return
            }
        }
    }

    func testTheSectionsAreHealthExpiringMessageCenterSecureScore() async throws {
        XCTAssertEqual(TenantPulseModel.cardOrder, [.health, .expiring, .messages, .score])
        try await withAccessibility {
            let model = await loadedScreen()
            for size in [DynamicTypeSize.large, .accessibility5] {
                let list = try host(model, size: size)
                defer { windows.removeLast().isHidden = true }
                // Before iOS 26 a plain list's headers are read in capitals.
                XCTAssertEqual(headers(list).map { $0.uppercased() },
                               ["SERVICE HEALTH", "EXPIRING", "MESSAGE CENTER", "SECURE SCORE"], "\(size)")
            }
        }
    }

    /// The demo's post six days past its action date reads "Overdue, due" and its date; a post
    /// due later reads "Due" and its date, as before.
    func testAPostPastItsDateSaysOverdueAndAFutureOneDoesNot() async throws {
        let posts = DemoTenantPulseProvider.messages(now: Date())
        let past = try XCTUnwrap(posts.first { $0.id == "MC900106" }?.actionRequiredByDateTime)
        let future = try XCTUnwrap(posts.first { $0.id == "MC900101" }?.actionRequiredByDateTime)
        let pastDay = past.formatted(date: .abbreviated, time: .omitted)
        let futureDay = future.formatted(date: .abbreviated, time: .omitted)
        try await withAccessibility {
            let model = await loadedScreen()
            for size in [DynamicTypeSize.large, .accessibility5] {
                // The overdue row selected, as the iPad shows it beside its detail.
                let list = try host(model, size: size, selected: TenantPulseSelection.message("MC900106"))
                defer { windows.removeLast().isHidden = true }
                let read = rows(list)
                attachOverdueRow(list, size)
                XCTAssertTrue(read.contains { $0.contains("Overdue, due " + pastDay) }, "\(size): \(read.sorted())")
                XCTAssertFalse(read.contains { $0.contains("Due " + pastDay) && !$0.contains("Overdue") }, "\(size)")
                let futureRow = read.first { $0.contains(futureDay) && $0.contains("Retirement of legacy MFA") }
                XCTAssertNotNil(futureRow, "\(size): \(read.sorted())")
                XCTAssertTrue(futureRow?.contains("Due " + futureDay) == true, "\(size)")
                XCTAssertFalse(futureRow?.contains("Overdue") == true, "\(size)")
            }
        }
    }
}
