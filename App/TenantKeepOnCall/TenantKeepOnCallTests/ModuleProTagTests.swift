import XCTest
import SwiftUI
import ApprovalsKit
import ConditionalAccessKit
import GroupWritesKit
import InventoryKit
import LicensingKit
import SecurityKit
import SignInTriageKit
import SubscriptionKit
import TenantPulseKit
import ThreatDigestKit
import Vision
@testable import TenantKeepOnCall

// On a free install the module list tags the modules that open to a Pro prompt: People and
// Groups whole, Security in part, its Digest tab free. With Pro, MSP or an organization
// licence, and in demo, nothing is tagged. The rule is run first, then the shell is hosted
// and its module list read back from the drawing.

@MainActor
final class ModuleProTagTests: XCTestCase {
    private var windows: [UIWindow] = []
    private var kept: AppModule?

    override func setUp() async throws {
        kept = AppModule.lastUsed
        AppModule.lastUsed = .credentials
    }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        AppModule.lastUsed = kept
    }

    // MARK: - the rule

    /// `isPro` as the root computes it, from the Apple subscription and the organization licence.
    private func isPro(_ products: Set<SubscriptionProduct>, organization: EntitlementTier) -> Bool {
        SubscriptionEntitlement.merge(subscription: SubscriptionEntitlement(activeProducts: products), organizationTier: organization).isPro
    }

    func testAFreeInstallTagsExactlyTheProModules() {
        let free = isPro([], organization: .free)
        XCTAssertFalse(free)
        let tagged = AppModule.allCases.filter { $0.proTag(isPro: free, isDemo: false) != nil }
        XCTAssertEqual(tagged, [.people, .groups, .security])
        XCTAssertEqual(AppModule.people.proTag(isPro: free, isDemo: false)?.summary, "Pro")
        XCTAssertNil(AppModule.people.proTag(isPro: free, isDemo: false)?.note)
        XCTAssertEqual(AppModule.groups.proTag(isPro: free, isDemo: false)?.summary, "Pro")
        // Security only in part, and the row says which part is not.
        let security = AppModule.security.proTag(isPro: free, isDemo: false)
        XCTAssertEqual(security?.badge, "Pro")
        XCTAssertEqual(security?.summary, "Pro, except the Digest tab")
        XCTAssertEqual(security?.note, "The Digest tab is free.")
    }

    func testProMSPALicenceAndDemoTagNothing() {
        let unlocked: [(String, Bool, Bool)] = [
            ("Pro monthly", isPro([.proMonthly], organization: .free), false),
            ("Pro yearly", isPro([.proYearly], organization: .free), false),
            ("MSP", isPro([.mspYearly], organization: .free), false),
            ("Pro licence", isPro([], organization: .pro), false),
            ("MSP licence", isPro([], organization: .msp), false),
            ("Enterprise licence", isPro([], organization: .enterprise), false),
            ("demo", false, true),
            ("demo with Pro", true, true),
        ]
        for (name, pro, demo) in unlocked {
            for module in AppModule.allCases {
                XCTAssertNil(module.proTag(isPro: pro, isDemo: demo), name + ": " + module.rawValue)
            }
        }
    }

    // MARK: - the shell

    @MainActor
    private final class Shell {
        let devices = DeviceListModel(inventory: DemoInventoryProvider(latency: .milliseconds(1)), meter: RevealMeters.demo)
        let people = PeopleDirectoryModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1)))
        let person = SignInTriageModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1)))
        var controller: UIViewController?
        /// The part of the drawing that is read: the sidebar's column on an iPad, so the device
        /// list beside it does not mix its lines into the module list's.
        var column: UIView?
    }

    private struct Host: View {
        let size: DynamicTypeSize
        let make: () -> ModuleShell
        var body: some View { make().environment(\.dynamicTypeSize, size) }
    }

    /// Where the shell is put: an iPhone's compact stack, which starts on the module list, or
    /// an iPad's regular split view, with the sidebar asked for as a person would.
    private enum Place {
        case iPhone, iPad, narrowIPad
        var name: String {
            switch self {
            case .iPhone: return "iphone"
            case .iPad: return "ipad"
            case .narrowIPad: return "ipad-narrow"
            }
        }
    }

    private func wait(_ seconds: TimeInterval) { RunLoop.main.run(until: Date().addingTimeInterval(seconds)) }

    private func all<T>(_ controller: UIViewController, as type: T.Type) -> [T] {
        ((controller as? T).map { [$0] } ?? []) + controller.children.flatMap { all($0, as: type) }
    }

    private func views<T: UIView>(_ view: UIView, as type: T.Type) -> [T] {
        ((view as? T).map { [$0] } ?? []) + view.subviews.flatMap { views($0, as: type) }
    }

    private func open(_ place: Place, isPro: Bool, isDemo: Bool, size: DynamicTypeSize) throws -> Shell {
        let shell = Shell()
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        // Taller at the largest size, so the whole module list is on screen to be read. Not
        // past what one drawing holds: 8,192 pixels at the screen's scale.
        let largest = size != .large
        switch place {
        case .iPhone: window.frame = CGRect(x: 0, y: 0, width: 402, height: largest ? 2700 : 874)
        case .iPad: window.frame = CGRect(x: 0, y: 0, width: 1376, height: largest ? 2700 : 1032)
        case .narrowIPad: window.frame = CGRect(x: 0, y: 0, width: 744, height: 1133)
        }
        window.traitOverrides.horizontalSizeClass = place == .iPhone ? .compact : .regular
        window.traitOverrides.preferredContentSizeCategory = largest ? .accessibilityExtraExtraExtraLarge : .large
        window.overrideUserInterfaceStyle = .light
        let controller = UIHostingController(rootView: Host(size: size) {
            ModuleShell(
                isDemo: isDemo, isPro: isPro,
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
                savedSearches: nil)
        })
        window.rootViewController = controller
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        shell.controller = controller
        if place == .iPad {
            // iOS 26 and later open a hosted split view with its sidebar closed; the button
            // in the list's bar opens it, which is this.
            wait(0.8)
            let split = try XCTUnwrap(all(controller, as: UISplitViewController.self).first)
            split.show(.primary)
            shell.column = split.viewController(for: .primary)?.view
        }
        return shell
    }

    /// The words drawn on screen, read back from the drawing, which is kept as a capture
    /// under `name`. At the largest size the module list is longer than one drawing can be,
    /// so it is drawn again scrolled to its end.
    private func words(in shell: Shell, name: String, size: DynamicTypeSize) async throws -> [String] {
        try await Task.sleep(for: .seconds(1))
        let view = try XCTUnwrap(shell.controller?.view)
        let crop = shell.column.map { $0.convert($0.bounds, to: view).intersection(view.bounds) }
        var lines = try read(view, crop: crop, name: name)
        let lists = views(shell.column ?? view, as: UICollectionView.self).filter { $0.window != nil }
        if !lists.isEmpty, size != .large {
            // A self-sizing list measures its rows as they come on screen, so its end moves
            // on the way there.
            for _ in 0..<8 {
                for list in lists {
                    list.contentOffset.y = max(0, list.contentSize.height - list.bounds.height + list.adjustedContentInset.bottom)
                }
                try await Task.sleep(for: .milliseconds(300))
            }
            lines += try read(view, crop: crop, name: name + "-end")
        }
        return lines
    }

    private func read(_ view: UIView, crop: CGRect?, name: String) throws -> [String] {
        // Three pixels to the point whatever the screen, so small grey text is read as well on
        // a two-times iPad as on a phone.
        let format = UIGraphicsImageRendererFormat()
        format.scale = 3
        let whole = UIGraphicsImageRenderer(bounds: view.bounds, format: format).image { _ in
            view.drawHierarchy(in: view.bounds, afterScreenUpdates: true)
        }
        var image = whole
        if let crop, !crop.isEmpty, let cg = whole.cgImage?.cropping(to: crop.applying(CGAffineTransform(scaleX: 3, y: 3))) {
            image = UIImage(cgImage: cg, scale: 3, orientation: .up)
        }
        let picture = XCTAttachment(image: image)
        picture.name = name + "-iOS" + UIDevice.current.systemVersion
        picture.lifetime = .keepAlways
        add(picture)
        // Read in overlapping bands: text recognition scales a tall drawing down before it
        // reads it, and a long module list at the largest size came back as noise.
        let cg = try XCTUnwrap(image.cgImage)
        var lines: [String] = []
        for top in stride(from: 0, to: cg.height, by: 1500) {
            let band = CGRect(x: 0, y: top, width: cg.width, height: min(2000, cg.height - top))
            let request = VNRecognizeTextRequest()
            request.recognitionLevel = .accurate
            request.usesLanguageCorrection = false
            request.recognitionLanguages = ["en-US"]
            try VNImageRequestHandler(cgImage: try XCTUnwrap(cg.cropping(to: band))).perform([request])
            lines += (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }
        }
        return lines
    }

    /// The labels VoiceOver is given, from the hosted view's accessibility elements. Empty
    /// where SwiftUI builds none, which some iOS versions do in a unit test.
    private func spokenLabels(in shell: Shell) throws -> [String] {
        let view = try XCTUnwrap(shell.controller?.view)
        var labels: [String] = []
        var seen = 0
        func walk(_ element: NSObject) {
            seen += 1
            guard seen < 5000 else { return }
            if let label = element.accessibilityLabel, !label.isEmpty { labels.append(label) }
            if let view = element as? UIView {
                for child in view.subviews { walk(child) }
            }
            let count = element.accessibilityElementCount()
            if count != NSNotFound, count > 0 {
                for index in 0..<count {
                    if let child = element.accessibilityElement(at: index) as? NSObject { walk(child) }
                }
            } else if let children = element.accessibilityElements as? [NSObject] {
                for child in children { walk(child) }
            }
        }
        walk(view)
        return labels
    }

    /// A word drawn by itself: the tag, not "Pro" inside another word.
    private func drawsTheTag(_ lines: [String]) -> Bool {
        lines.contains { line in
            line.split(whereSeparator: { !$0.isLetter }).contains("Pro")
        }
    }

    /// Whether a module's name is drawn whole. At the largest size a narrow column breaks a
    /// long name over lines, as "Se-", "curi-", "ty", which is wrapping, not truncation: the
    /// name is looked for with the breaks taken out, and no word that starts it may end in an
    /// ellipsis. Text recognition misreads a letter now and then in the narrow grey sidebar of
    /// iOS 18 ("Secrity"), so one wrong letter in five is allowed; a truncated name loses far
    /// more than that, and an ellipsis fails it outright.
    private func drawsWhole(_ title: String, in lines: [String]) -> Bool {
        func squeezed(_ text: String) -> [Character] { Array(latin(text).lowercased().filter { $0.isLetter }) }
        let needle = squeezed(title)
        guard nearlyContains(squeezed(lines.joined()), needle, allowing: max(1, needle.count / 5)) else { return false }
        let start = String(needle.prefix(3))
        return !lines.contains { line in
            line.split(separator: " ").contains { word in
                String(squeezed(String(word))).hasPrefix(start) && (word.hasSuffix("…") || word.hasSuffix("..."))
            }
        }
    }

    /// Text recognition on iOS 18 sometimes returns a Cyrillic letter for the Latin one it looks
    /// like ("Рео- ple"); these are put back.
    private func latin(_ text: String) -> String {
        let lookalikes: [Character: Character] = [
            "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
            "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        ]
        return String(text.map { lookalikes[$0] ?? $0 })
    }

    /// Whether `needle` appears somewhere in `text` with at most `allowing` letters changed,
    /// added or left out (the edit distance of the best match).
    private func nearlyContains(_ text: [Character], _ needle: [Character], allowing: Int) -> Bool {
        guard !needle.isEmpty else { return true }
        var previous = Array(0...needle.count)
        var best = previous[needle.count]
        for letter in text {
            var current = [0]
            for (index, wanted) in needle.enumerated() {
                current.append(min(previous[index] + (letter == wanted ? 0 : 1), previous[index + 1] + 1, current[index] + 1))
            }
            best = min(best, current[needle.count])
            previous = current
        }
        return best <= allowing
    }

    func testTheFreeModuleListShowsTheTagsAtEverySize() async throws {
        for place in [Place.iPhone, .iPad] {
            for size in [DynamicTypeSize.large, .accessibility5] {
                let name = "free-" + place.name + "-" + (size == .large ? "default" : "largest")
                let shell = try open(place, isPro: false, isDemo: false, size: size)
                let drawn = try await words(in: shell, name: name, size: size)
                let joined = drawn.joined(separator: " ")
                XCTAssertTrue(drawsTheTag(drawn), name + ": " + joined)
                // The whole of the note, under Security's description.
                XCTAssertTrue(drawsWhole("The Digest tab is free", in: drawn), name + ": " + joined)
                for title in ["People", "Groups", "Security", "Privileged Access", "Conditional Access"] {
                    XCTAssertTrue(drawsWhole(title, in: drawn), name + " " + title + ": " + joined)
                }
                let spoken = try spokenLabels(in: shell)
                if spoken.contains("LAPSlock") {
                    XCTAssertTrue(spoken.contains("People, Pro"), name + ": " + spoken.joined(separator: " | "))
                    XCTAssertTrue(spoken.contains("Groups, Pro"), name + ": " + spoken.joined(separator: " | "))
                    XCTAssertTrue(spoken.contains("Security, Pro, except the Digest tab"), name + ": " + spoken.joined(separator: " | "))
                }
            }
        }
    }

    func testWithProOrInDemoTheModuleListShowsNoTag() async throws {
        for (label, pro, demo) in [("pro", true, false), ("demo", false, true)] {
            for place in [Place.iPhone, .iPad] {
                for size in [DynamicTypeSize.large, .accessibility5] {
                    let name = label + "-" + place.name + "-" + (size == .large ? "default" : "largest")
                    let shell = try open(place, isPro: pro, isDemo: demo, size: size)
                    let drawn = try await words(in: shell, name: name, size: size)
                    let joined = drawn.joined(separator: " ")
                    XCTAssertTrue(drawsWhole("Security", in: drawn), name + ": " + joined)
                    XCTAssertFalse(drawsTheTag(drawn), name + ": " + joined)
                    XCTAssertFalse(joined.filter { $0.isLetter }.contains("Digesttabisfree"), name + ": " + joined)
                    let spoken = try spokenLabels(in: shell)
                    XCTAssertFalse(spoken.contains { $0.hasSuffix(", Pro") || $0.contains("except the Digest") }, name + ": " + spoken.joined(separator: " | "))
                }
            }
        }
    }

    // MARK: - the Modules menu

    /// The menus in the list's bar that a finger would reach.
    private func menus(in controller: UIViewController) -> [UIButton] {
        guard let split = all(controller, as: UISplitViewController.self).first else { return [] }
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

    /// Where the sidebar does not fit, the module list is a menu in the list's bar: an iPad
    /// before iOS 26 in a narrow window. The open Duo uses the same menu, which a unit test
    /// cannot put the shell into.
    func testTheModulesMenuSaysWhichModulesArePro() throws {
        try XCTSkipUnless(ShellColumns.tilesEverything, "the menu replaces the sidebar on an iPad before iOS 26")
        for (label, pro, demo) in [("free", false, false), ("pro", true, false), ("demo", false, true)] {
            let shell = try open(.narrowIPad, isPro: pro, isDemo: demo, size: .large)
            wait(0.8)
            let controller = try XCTUnwrap(shell.controller)
            let menu = try XCTUnwrap(menus(in: controller).first, label)
            let rows = rows(opening: menu)
            let expected: [String] = label == "free"
                ? ["LAPSlock", "Privileged Access", "People (Pro)", "Groups (Pro)", "Tenant Pulse", "Conditional Access", "Security (Pro, except the Digest tab)"]
                : AppModule.enabled.map(\.title)
            XCTAssertEqual(Array(rows.prefix(expected.count)), expected, label + ": " + rows.joined(separator: " | "))
            windows.forEach { $0.isHidden = true }
            windows = []
        }
    }
}
