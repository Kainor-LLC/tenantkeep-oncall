import XCTest
import SwiftUI
import AuthKit
import InventoryKit
import SecurityKit
import SignInTriageKit
import GroupWritesKit
import ConditionalAccessKit
import ThreatDigestKit
import UserActionsKit
@testable import TenantKeepOnCall

// The demo walkthrough's layout findings (W1, W2, W4 to W8, D2 to D5). Each test lays out or
// draws the real view in a window and measures it. What these do not reach is the split view
// itself: how iOS fills a selected row on iPad, where it puts columns on a rotation, and the
// open iPhone Duo are seen in captures, not run here.

@MainActor
final class WalkthroughLayoutTests: XCTestCase {
    private var windows: [UIWindow] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    // MARK: - drawing

    /// A drawn view's pixels, one for each point.
    private struct Drawing {
        let width: Int
        let height: Int
        let bytes: [UInt8]

        func rgb(_ x: Int, _ y: Int) -> (r: Int, g: Int, b: Int) {
            let i = (y * width + x) * 4
            return (Int(bytes[i]), Int(bytes[i + 1]), Int(bytes[i + 2]))
        }

        /// The darkest pixel right of `left` in the rows from `top` down, 0 to 255.
        func darkest(from top: Int, left: Int) -> Int {
            var low = 255
            for y in max(0, top)..<height { for x in left..<width { let p = rgb(x, y); low = min(low, (p.r + p.g + p.b) / 3) } }
            return low
        }
    }

    private func host<V: View>(_ view: V, width: CGFloat, height: CGFloat, style: UIUserInterfaceStyle = .light,
                               insets: UIEdgeInsets = .zero, safeArea: Bool = true) throws -> UIHostingController<AnyView> {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: width, height: height)
        window.overrideUserInterfaceStyle = style
        let controller = UIHostingController(rootView: AnyView(view))
        controller.additionalSafeAreaInsets = insets
        if !safeArea { controller.safeAreaRegions = [] }
        window.rootViewController = controller
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return controller
    }

    private func draw(_ controller: UIViewController) throws -> Drawing {
        let view = try XCTUnwrap(controller.view)
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let image = UIGraphicsImageRenderer(bounds: view.bounds, format: format).image { _ in
            view.drawHierarchy(in: view.bounds, afterScreenUpdates: true)
        }
        let cg = try XCTUnwrap(image.cgImage)
        var bytes = [UInt8](repeating: 0, count: cg.width * cg.height * 4)
        let context = try XCTUnwrap(CGContext(data: &bytes, width: cg.width, height: cg.height, bitsPerComponent: 8,
                                              bytesPerRow: cg.width * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        context.draw(cg, in: CGRect(x: 0, y: 0, width: cg.width, height: cg.height))
        return Drawing(width: cg.width, height: cg.height, bytes: bytes)
    }

    private func height<V: View>(_ view: V, width: CGFloat, size: DynamicTypeSize) -> CGFloat {
        UIHostingController(rootView: view.dynamicTypeSize(size)).sizeThatFits(in: CGSize(width: width, height: 10_000)).height
    }

    // MARK: - contrast

    private func components(_ color: Color, _ style: UIUserInterfaceStyle) -> [Double] {
        var (r, g, b, a): (CGFloat, CGFloat, CGFloat, CGFloat) = (0, 0, 0, 0)
        UIColor(color).resolvedColor(with: UITraitCollection(userInterfaceStyle: style)).getRed(&r, green: &g, blue: &b, alpha: &a)
        return [Double(r), Double(g), Double(b), Double(a)]
    }

    /// `top` at `opacity` over an opaque `under`.
    private func over(_ top: [Double], _ opacity: Double, _ under: [Double]) -> [Double] {
        let alpha = top[3] * opacity
        return (0..<3).map { top[$0] * alpha + under[$0] * (1 - alpha) } + [1]
    }

    private func contrast(_ a: [Double], _ b: [Double]) -> Double {
        func luminance(_ c: [Double]) -> Double {
            let l = c.prefix(3).map { $0 <= 0.03928 ? $0 / 12.92 : pow(($0 + 0.055) / 1.055, 2.4) }
            return 0.2126 * l[0] + 0.7152 * l[1] + 0.0722 * l[2]
        }
        let (x, y) = (luminance(a), luminance(b))
        return (max(x, y) + 0.05) / (min(x, y) + 0.05)
    }

    // MARK: - W1

    private func device(_ name: String) -> ManagedDeviceSummary {
        ManagedDeviceSummary(id: name, entraDeviceId: nil, deviceName: name, platform: .windows, userPrincipalName: "a@b.example")
    }

    func testADeviceNameWrapsOnlyAtTheAccessibilitySizes() {
        let long = DeviceRow(device: device("DESKTOP-FRONT01-BUILDING-TWO-FLOOR-THREE"))
        let short = DeviceRow(device: device("PC1"))
        for size in [DynamicTypeSize.accessibility1, .accessibility5] {
            XCTAssertGreaterThan(height(long, width: 360, size: size), height(short, width: 360, size: size) * 1.2, "\(size)")
        }
        for size in [DynamicTypeSize.large, .xxxLarge] {
            XCTAssertEqual(height(long, width: 360, size: size), height(short, width: 360, size: size), accuracy: 0.5, "\(size)")
        }
    }

    // MARK: - W2

    /// No part of the Email list is a section's footer, which a plain list pins over its rows.
    func testTheEmailQueriesHaveNoFooterToCoverThem() throws {
        let controller = try host(
            EmailHuntListView(isDemo: true, selection: .constant(nil)).dynamicTypeSize(.accessibility5),
            width: 400, height: 4000)
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        func lists(_ view: UIView) -> [UICollectionView] {
            ((view as? UICollectionView).map { [$0] } ?? []) + view.subviews.flatMap(lists)
        }
        let list = try XCTUnwrap(lists(controller.view).first)
        let footers = list.visibleSupplementaryViews(ofKind: UICollectionView.elementKindSectionFooter)
            .filter { $0.bounds.height > 60 }
        XCTAssertEqual(footers.count, 0)
        // The first section is the header's own.
        XCTAssertEqual(list.numberOfItems(inSection: 1), EmailHunt.allCases.count + 1, "the queries, then the note")
    }

    // MARK: - W4

    /// The icon and the word are both white: the white drawn in the button is wider than the
    /// word alone.
    func testTheCopyIconIsVisibleInBothAppearances() throws {
        let word = UIHostingController(rootView: Text("Copy").font(.subheadline.weight(.semibold))).sizeThatFits(in: CGSize(width: 400, height: 100)).width
        for style in [UIUserInterfaceStyle.light, .dark] {
            let drawing = try draw(host(
                List { RevealButtons(onCopy: {}, onHide: {}).padding(18).background(Brand.field) }.tint(Brand.accent),
                width: 400, height: 300, style: style))
            // Columns with white inside the button's own fill, which is the lifted steel.
            func isFill(_ p: (r: Int, g: Int, b: Int)) -> Bool { abs(p.r - 0x6E) < 12 && abs(p.g - 0x96) < 12 && abs(p.b - 0xC2) < 12 }
            var left = Int.max, right = -1
            for y in 0..<drawing.height {
                let fill = (0..<drawing.width).filter { isFill(drawing.rgb($0, y)) }
                guard fill.count > 40, let first = fill.first, let last = fill.last else { continue }
                for x in first...last {
                    let p = drawing.rgb(x, y)
                    if min(p.r, p.g, p.b) > 225 { left = min(left, x); right = max(right, x) }
                }
            }
            XCTAssertGreaterThan(Double(right - left), Double(word) + 12, "the icon is not white, style \(style.rawValue)")
        }
    }

    // MARK: - W5

    func testWhiteMeetsContrastOnASelectedRowAndItsPills() {
        for style in [UIUserInterfaceStyle.light, .dark] {
            let white = [1.0, 1, 1, 1], fill = components(Brand.selection, style)
            XCTAssertGreaterThanOrEqual(contrast(white, fill), 4.5)
            // Every pill a row carries: severity, policy state, device status, badges.
            let pills: [(Color, Double)] = [(.red, 0.28), (.orange, 0.28), (.yellow, 0.28), (.blue, 0.28), (.secondary, 0.28),
                                            (.green, 0.14), (.orange, 0.16), (.secondary, 0.16), (Brand.accent, 0.22)]
            for (color, opacity) in pills {
                XCTAssertGreaterThanOrEqual(contrast(white, over(components(color, style), opacity, fill)), 4.5, "\(color) at \(opacity), style \(style.rawValue)")
            }
        }
    }

    /// The last line of each row, its secondary text, is full strength on the selected row and
    /// as it was on the others.
    func testARowsSecondaryTextIsFullStrengthWhenSelected() throws {
        let now = Date()
        let incident = try XCTUnwrap(DemoSecurityProvider.incidents(now: now).first { $0.assignedTo?.isEmpty == false })
        let policy = try XCTUnwrap(DemoConditionalAccessProvider.policies(now: now).first { !$0.changed(withinDays: ConditionalAccessListModel.recentWindowDays) })
        let item = DigestItem(id: "CVE-2026-0001", kind: .vulnerability, title: "Title", summary: "Summary", sources: [.kev], published: now)
        let rows: [(String, AnyView)] = [
            ("device", AnyView(DeviceRow(device: device("PC1")))),
            ("noncompliant device", AnyView(DeviceRow(device: ManagedDeviceSummary(
                id: "x", entraDeviceId: nil, deviceName: "PC2", platform: .windows, complianceState: "noncompliant")))),
            ("group", AnyView(GroupListRow(group: DirectoryGroup(id: "g", displayName: "Sales", mail: "sales@demo.example")))),
            ("dynamic group", AnyView(GroupListRow(group: DirectoryGroup(id: "g", displayName: "All", groupTypes: ["DynamicMembership"])))),
            ("person", AnyView(PersonRow(entry: DirectoryEntry(DemoSignInTriageProvider.users[0])))),
            ("incident", AnyView(SecurityIncidentRow(incident: incident))),
            ("policy", AnyView(ConditionalAccessRow(policy: policy))),
            ("digest", AnyView(DigestCardRow(item: item, ranking: DigestRanking(signals: [], score: 0), isNew: false))),
        ]
        for (name, row) in rows {
            let width: CGFloat = 340
            let tall = UIHostingController(rootView: row).sizeThatFits(in: CGSize(width: width, height: 1000)).height
            func lastLine(selected: Bool) throws -> Int {
                let drawing = try draw(host(row.frame(width: width, height: tall).background(Color.white)
                    .legibleWhenSelected(selected), width: width, height: tall, safeArea: false))
                // Past the device row's icon.
                return drawing.darkest(from: Int(tall) - 16, left: 42)
            }
            let plain = try lastLine(selected: false), selected = try lastLine(selected: true)
            XCTAssertGreaterThan(plain, 70, name)
            XCTAssertLessThan(selected, plain - 40, name)
        }
    }

    // MARK: - W6

    /// The current page is a bar and the rest are dots, each of them 3:1 on its background.
    func testTheToursCurrentPageIsABarAmongDots() throws {
        for style in [UIUserInterfaceStyle.light, .dark] {
            let drawing = try draw(host(
                TourPageIndicator(page: .constant(1), count: 4).frame(width: 200, height: 40).background(Color(.systemBackground)),
                width: 200, height: 40, style: style, safeArea: false))
            let background = drawing.rgb(1, 20)
            var runs: [Int] = [], run = 0
            for x in 0..<drawing.width {
                let p = drawing.rgb(x, 20)
                let differs = contrast([p.r, p.g, p.b, 255].map { Double($0) / 255 }, [background.r, background.g, background.b, 255].map { Double($0) / 255 }) >= 3
                if differs { run += 1 } else if run > 0 { runs.append(run); run = 0 }
            }
            XCTAssertEqual(runs.count, 4, "style \(style.rawValue): \(runs)")
            guard runs.count == 4 else { continue }
            for (index, width) in runs.enumerated() {
                XCTAssertEqual(Double(width), index == 1 ? 24 : 8, accuracy: 2, "page \(index), style \(style.rawValue)")
            }
        }
    }

    // MARK: - W7

    func testOnlyAWideShellOnScreenWithNoModuleOpensOne() {
        let kept = AppModule.lastUsed
        defer { AppModule.lastUsed = kept }
        AppModule.lastUsed = .groups
        XCTAssertEqual(AppModule.toOpen(selected: nil, wide: true, active: true), .groups)
        XCTAssertNil(AppModule.toOpen(selected: .people, wide: true, active: true))
        XCTAssertNil(AppModule.toOpen(selected: nil, wide: false, active: true), "a compact stack keeps its module list")
        XCTAssertNil(AppModule.toOpen(selected: nil, wide: true, active: false), "a snapshot on the way to the background")
    }

    @Observable
    final class Shell {
        var selected: AppModule?
        var width: UserInterfaceSizeClass = .compact
        var phase: ScenePhase = .active
    }

    private struct ShellHarness: View {
        @Bindable var shell: Shell
        var body: some View {
            Color.clear
                .modifier(OpensModuleWhenWide(selected: $shell.selected))
                .environment(\.horizontalSizeClass, shell.width)
                .environment(\.scenePhase, shell.phase)
        }
    }

    private func pump() { RunLoop.main.run(until: Date().addingTimeInterval(0.3)) }

    /// A phone turned wide on its module list, then the turns iOS makes for its snapshots.
    func testTurningWideOpensTheLastModuleButNotInTheBackground() throws {
        let kept = AppModule.lastUsed
        defer { AppModule.lastUsed = kept }
        AppModule.lastUsed = .groups
        let shell = Shell()
        _ = try host(ShellHarness(shell: shell), width: 100, height: 100)
        pump()
        XCTAssertNil(shell.selected)

        shell.phase = .background; pump()
        shell.width = .regular; pump()
        shell.width = .compact; pump()
        shell.phase = .active; pump()
        XCTAssertNil(shell.selected, "the snapshots opened a module")

        shell.width = .regular; pump()
        XCTAssertEqual(shell.selected, .groups)

        // Turned while away: it opens once it is on screen.
        shell.selected = nil; shell.width = .compact; shell.phase = .background; pump()
        shell.width = .regular; pump()
        XCTAssertNil(shell.selected)
        shell.phase = .active; pump()
        XCTAssertEqual(shell.selected, .groups)
    }

    // MARK: - W8, D5, D2

    private func isBanner(_ p: (r: Int, g: Int, b: Int)) -> Bool {
        // The accent, 16 percent over white.
        abs(p.r - 226) < 5 && abs(p.g - 232) < 5 && abs(p.b - 238) < 5
    }

    func testTheDemoBannerReachesBothEdgesOfTheScreen() throws {
        let drawing = try draw(host(
            List { Text("Row") }.demoBanner(true), width: 400, height: 300,
            insets: UIEdgeInsets(top: 0, left: 60, bottom: 0, right: 60)))
        let edges = (0..<drawing.height).filter { isBanner(drawing.rgb(2, $0)) && isBanner(drawing.rgb(drawing.width - 3, $0)) }
        XCTAssertGreaterThan(edges.count, 15)
    }

    /// In a sidebar column iOS makes the `.background` style clear. The banner hides what is
    /// under it there too.
    func testNothingShowsThroughTheDemoBanner() throws {
        let drawing = try draw(host(
            DemoBanner().background(Color.black).backgroundStyle(Color.clear), width: 400, height: 300))
        let opaque = (0..<drawing.height).filter { isBanner(drawing.rgb(2, $0)) }
        XCTAssertGreaterThan(opaque.count, 15)
    }

    /// The live organization's banner, at home and away, and the one that says an update waits.
    private var liveBanners: [(name: String, view: AnyView)] {
        [("home", AnyView(TenantBanner(label: "contoso.com", isAwayFromHome: false))),
         ("away", AnyView(TenantBanner(label: "contoso.com", isAwayFromHome: true))),
         ("update", AnyView(Button {} label: { ReadUpgradeBanner() }.buttonStyle(.plain)))]
    }

    /// Rows of a solid red list that the banner covers, at `x`.
    private func covered(_ drawing: Drawing, _ x: Int) -> Int {
        (0..<drawing.height).filter { let p = drawing.rgb(x, $0); return p.g > 200 && p.b > 200 }.count
    }

    func testTheLiveBannersReachBothEdgesOfTheScreen() throws {
        for banner in liveBanners {
            let drawing = try draw(host(
                Color.red.ignoresSafeArea().safeAreaInset(edge: .top) { banner.view }, width: 400, height: 300,
                insets: UIEdgeInsets(top: 0, left: 60, bottom: 0, right: 60)))
            let inside = covered(drawing, 62)
            XCTAssertGreaterThan(inside, 15, banner.name)
            XCTAssertEqual(covered(drawing, 2), inside, accuracy: 1, banner.name)
            XCTAssertEqual(covered(drawing, drawing.width - 3), inside, accuracy: 1, banner.name)
        }
    }

    func testNothingShowsThroughTheLiveBanners() throws {
        for banner in liveBanners {
            let drawing = try draw(host(
                banner.view.background(Color.red).backgroundStyle(Color.clear), width: 400, height: 300))
            // A red under the banner that came through would leave less green and blue than red.
            let opaque = (0..<drawing.height).filter { let p = drawing.rgb(2, $0); return p.g > 225 && p.b > 225 }
            XCTAssertGreaterThan(opaque.count, 15, banner.name)
            let through = (0..<drawing.height).filter { let p = drawing.rgb(2, $0); return p.r > 200 && p.g < 200 }
            XCTAssertEqual(through.count, 0, banner.name)
        }
    }

    // MARK: - a person with no sign-in address

    /// Nothing is asked, so nothing is awaited: no spinner in the account or the sign-ins.
    func testAPersonWithNoAddressShowsNoSpinner() throws {
        func spinners(in view: UIView) -> Int {
            (view is UIActivityIndicatorView ? 1 : 0) + view.subviews.map(spinners).reduce(0, +)
        }
        func page(_ user: DirectoryUser) throws -> Int {
            let provider = DemoSignInTriageProvider(latency: .seconds(30))
            let model = SignInTriageModel(provider: provider)
            model.select(user)
            let controller = try host(
                PersonColumn(user: user, model: model,
                             people: PeopleColumns(makeModel: { model }, makeDirectory: { PeopleDirectoryModel(provider: provider) },
                                                   snapshot: { _ in try? await Task.sleep(for: .seconds(30)); return PersonSnapshot() }),
                             isDemo: false), width: 400, height: 700)
            pump()
            return spinners(in: controller.view)
        }
        XCTAssertEqual(try page(DemoSignInTriageProvider.users[0]), 2, "the account and the sign-ins")
        XCTAssertEqual(try page(DirectoryUser(id: "u-none", displayName: "No Address", userPrincipalName: nil)), 0)
    }

    // MARK: - D3

    /// How many separate banners are drawn down the leading edge.
    private func banners(in drawing: Drawing) -> Int {
        var count = 0, run = 0
        for y in 0..<drawing.height {
            if isBanner(drawing.rgb(2, y)) { run += 1 } else { run = 0 }
            if run == 15 { count += 1 }
        }
        return count
    }

    private func groupColumn(isDemo: Bool) -> some View {
        NavigationStack {
            GroupColumn(groupId: "g-hd-vpn",
                        make: { GroupPageModel(groupId: $0, provider: DemoGroupWritesProvider(latency: .milliseconds(1)),
                                               policy: GroupWritePolicy(mode: .all), writesAllowed: false) },
                        isDemo: isDemo, openPerson: nil)
        }
    }

    private func personColumn(isDemo: Bool) -> some View {
        let provider = DemoSignInTriageProvider(latency: .milliseconds(1))
        let model = SignInTriageModel(provider: provider)
        let user = DemoSignInTriageProvider.users[0]
        model.select(user)
        return PersonColumn(user: user, model: model,
                            people: PeopleColumns(makeModel: { model }, makeDirectory: { PeopleDirectoryModel(provider: provider) }),
                            isDemo: isDemo)
    }

    func testAPersonAndAGroupCarryOneBannerInDemoDataAndNoneOtherwise() throws {
        for (isDemo, expected) in [(true, 1), (false, 0)] {
            XCTAssertEqual(banners(in: try draw(host(groupColumn(isDemo: isDemo), width: 400, height: 700))), expected, "group")
            XCTAssertEqual(banners(in: try draw(host(personColumn(isDemo: isDemo), width: 400, height: 700))), expected, "person")
        }
    }

    // MARK: - D4

    func testASeverityPillStaysOnOneLine() {
        for severity in [SecuritySeverity.high, .medium, .low, .informational] {
            let pill = SeverityPill(severity: severity)
            XCTAssertEqual(height(pill, width: 60, size: .accessibility5), height(pill, width: 1000, size: .accessibility5), accuracy: 0.5)
        }
    }

    /// At the largest size the status, the alerts and the age each have a line of their own.
    func testAnIncidentsStatusLineStacksAtTheAccessibilitySizes() throws {
        let incident = try XCTUnwrap(DemoSecurityProvider.incidents(now: Date()).first)
        let row = SecurityIncidentRow(incident: incident)
        let size = DynamicTypeSize.accessibility5, width: CGFloat = 900
        let line = height(Text("Active").font(.caption), width: 1000, size: size)
        // The title and the evidence, laid out as the row lays them out. The rest is the line.
        let others = height(Text(incident.title).font(.body.weight(.medium)).lineLimit(2), width: width, size: size)
            + height(Text(incident.evidenceSummary).font(.caption).lineLimit(2), width: width, size: size)
        XCTAssertGreaterThan(height(row, width: width, size: size) - others, line * 3.5, "one under another even with room beside")
        XCTAssertLessThan(height(row, width: 900, size: .large), 120)
    }
}
