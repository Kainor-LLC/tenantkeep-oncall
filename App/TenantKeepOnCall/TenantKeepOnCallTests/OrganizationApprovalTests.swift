import XCTest
import SwiftUI
import AuthKit
@testable import TenantKeepOnCall

// The organization approval before the first sign-in (Kainor-LLC/LAPSlock issue 2: BitLocker
// keys never loaded in an organization that had approved the read-only app without
// `BitLockerKey.*`). The tour's last page and the sign-in screen each have a control that
// opens Microsoft's approval for the read-only app with every permission On-Call asks it for.
// Each test lays out the real screen, as the root builds it, in a window the size of this
// simulator's screen at the default text size, taps the control as VoiceOver would, and reads
// the URL handed to the system's `openURL`. What these do not reach: Safari opening the page,
// and Microsoft's page itself; those are seen in the captures and on a phone.

@MainActor
final class OrganizationApprovalTests: XCTestCase {
    private var windows: [UIWindow] = []
    /// Held for the test, since a tour holds its root weakly.
    private var roots: [AppRootModel] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        roots = []
    }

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

    private func settings() -> UserDefaults {
        let name = "OrganizationApprovalTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        return defaults
    }

    /// A window's root, signed out, as at launch.
    private func signedOutRoot() -> AppRootModel {
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: settings()), ledger: SharedSessionLedger())
        // Kainor's registrations, whatever an earlier run kept on this simulator.
        root.registrationStore = OrganizationRegistrationStore.none
        roots.append(root)
        return root
    }

    /// `view` filling a window the size of this simulator's screen, its safe areas included,
    /// at the default text size, with the system's `openURL` replaced by a recorder.
    private func host(_ view: some View, opened: @escaping (URL) -> Void) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = scene.screen.bounds
        let screen = view
            .dynamicTypeSize(.large)
            .environment(\.openURL, OpenURLAction { url in opened(url); return .handled })
        window.rootViewController = UIHostingController(rootView: screen)
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return window
    }

    private func elements(_ object: NSObject, labelled label: String) -> [NSObject] {
        var all: [NSObject] = []
        if object.accessibilityLabel == label { all.append(object) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += elements(element, labelled: label) }
        if let view = object as? UIView { for subview in view.subviews { all += elements(subview, labelled: label) } }
        return all
    }

    private func labels(_ object: NSObject) -> [String] {
        var all: [String] = []
        if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
        if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
        return all
    }

    /// Waits, a little at a time, until `done` holds, and fails at the line that waited when
    /// five seconds pass first.
    private func settle(_ done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line, done)
    }

    /// The one element labelled `label` that is on screen in `window`, without scrolling.
    private func onScreen(_ label: String, in window: UIWindow) throws -> NSObject {
        let root = try XCTUnwrap(window.rootViewController?.view)
        let visible = elements(root, labelled: label).filter {
            let frame = $0.accessibilityFrame
            return !frame.isEmpty && window.bounds.contains(frame)
        }
        return try XCTUnwrap(visible.first, "\(label) is on screen without scrolling: \(labels(root))")
    }

    /// The link is the read-only app's, naming every permission On-Call asks it for, both
    /// BitLocker ones included, for whichever organization the administrator signs in to.
    private func assertTheWholeReadApproval(_ url: URL?, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(url, AdminConsentLink.url(registration: .read, source: .kainor), file: file, line: line)
        let items = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
        let query = Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(query["client_id"], AppRegistration.read.clientId, file: file, line: line)
        XCTAssertEqual(query["scope"]?.split(separator: " ").map(String.init), AppRegistration.read.qualifiedScopes,
                       file: file, line: line)
        for bitLocker in ["BitLockerKey.ReadBasic.All", "BitLockerKey.Read.All"] {
            XCTAssertTrue(query["scope"]?.contains("https://graph.microsoft.com/" + bitLocker) == true, bitLocker, file: file, line: line)
        }
        XCTAssertTrue(url?.absoluteString.contains("/organizations/v2.0/adminconsent") == true, file: file, line: line)
    }

    /// The tour's last page, as the root builds it: the approval is on screen at the default
    /// text size above Sign in, and opens the whole read-only approval. Opening it records
    /// nothing, so the tour is still there when the administrator comes back.
    func testTheToursLastPageOpensTheWholeReadApproval() async throws {
        try await withAccessibility {
            let root = signedOutRoot()
            let tour = FirstLaunchTour(defaults: settings(), windows: TourWindows())
            tour.attach(to: root)
            XCTAssertTrue(tour.isShowing)
            var opened: [URL] = []
            let window = try host(TourView(ending: tour.ending(for: root), onSkip: {}, startingPage: TourPage.all.count - 1)) {
                opened.append($0)
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.5))
            let approve = try onScreen(OrganizationApprovalButton.title, in: window)
            let signIn = try onScreen("Sign in", in: window)
            XCTAssertLessThanOrEqual(approve.accessibilityFrame.maxY, signIn.accessibilityFrame.minY,
                                     "the approval is in the page, above the buttons")
            XCTAssertTrue(approve.accessibilityActivate(), "the control takes the tap")
            await settle { !opened.isEmpty }
            XCTAssertEqual(opened.count, 1)
            assertTheWholeReadApproval(opened.first)
            XCTAssertTrue(tour.isShowing, "opening the approval leaves the tour where it was")
            XCTAssertFalse(tour.hasBeenSeen)
            XCTAssertFalse(root.isSigningIn, "the approval is not a sign-in")
        }
    }

    /// The sign-in screen, as the root builds it: the approval is on screen at the default
    /// text size above the sign-in button, opens the whole read-only approval, and the link the
    /// approval sheet shares is that same URL.
    func testTheSignInScreenOpensAndSharesTheWholeReadApproval() async throws {
        try await withAccessibility {
            let root = signedOutRoot()
            var opened: [URL] = []
            let window = try host(SignInView(consentState: root.consentState, consentURL: root.signInApproval.link) {}) {
                opened.append($0)
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.5))
            let approve = try onScreen(OrganizationApprovalButton.title, in: window)
            let signIn = try onScreen("Sign in with Microsoft", in: window)
            XCTAssertLessThanOrEqual(approve.accessibilityFrame.maxY, signIn.accessibilityFrame.minY,
                                     "the approval is above the sign-in button, not under it")
            XCTAssertTrue(approve.accessibilityActivate(), "the control takes the tap")
            await settle { !opened.isEmpty }
            XCTAssertEqual(opened.count, 1)
            assertTheWholeReadApproval(opened.first)
            XCTAssertFalse(root.isSigningIn, "the approval is not a sign-in")

            let send = try onScreen("Send the approval link to an administrator", in: window)
            XCTAssertTrue(send.accessibilityActivate(), "the send control takes the tap")
            let controller = try XCTUnwrap(window.rootViewController)
            let shown = try XCTUnwrap(opened.first).absoluteString
            await settle { controller.presentedViewController.map { labels($0.view).contains(shown) } ?? false }
            let sheet = try XCTUnwrap(controller.presentedViewController, "the approval sheet is up")
            XCTAssertTrue(labels(try XCTUnwrap(sheet.view)).contains(shown), "the shared link is the one that opened")
            await withCheckedContinuation { done in sheet.dismiss(animated: false) { done.resume() } }
        }
    }
}
