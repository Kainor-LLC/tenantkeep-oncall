import XCTest
import UIKit
import AuthKit
@testable import TenantKeepOnCall

// A4: a registration link, `tenantkeep-oncall://registration?...`, opened at a cold launch or
// while the app runs. MSAL's redirect still goes to MSAL and a link never does; a link ends
// at the confirmation screen or at words saying why it was not used, and nothing is saved by
// opening one.
//
// The routing is run through `RegistrationLinkRouter.open`, which both the window's
// `.onOpenURL` and the app delegate call, with stand-ins for MSAL and for the window. The
// window's answer is run on the real root (`AppRootModel.answer(toLink:)`), and the notice's
// presenter (`LinkNoticePresenter`) on a real window with controllers stood in for sheets.
// What no test reaches: iOS delivering a URL to `.onOpenURL`, `AppRootView` deciding when to
// answer and presenting the confirmation sheet, a notice over a SwiftUI sheet that is
// closing, and Microsoft Authenticator's real redirect, which need a person or a device.

@MainActor
final class RegistrationLinkTests: A4RootTestCase {

    private let redirect = URL(string: "msauth.com.kainor.tenantkeep.oncall://auth?code=abc&state=def")!

    private func link(_ query: String) -> URL {
        URL(string: "tenantkeep-oncall://registration?" + query)!
    }

    private var goodLink: URL {
        link("tenant=" + a4Home + "&read=" + a4ReadApp + "&write=" + a4WriteApp)
    }

    // MARK: - MSAL's redirect untouched

    func testTheSignInRedirectIsHandedToMSALAndNotTakenForALink() {
        var toMSAL: [URL] = []
        var links = 0
        let handled = RegistrationLinkRouter.open(redirect, signInLibrary: { toMSAL.append($0); return true },
                                                  registrationLink: { _ in links += 1 })
        XCTAssertTrue(handled)
        XCTAssertEqual(toMSAL, [redirect])
        XCTAssertEqual(links, 0)

        // What MSAL answers for its own URL is what the app answers.
        let refused = RegistrationLinkRouter.open(redirect, signInLibrary: { _ in false }, registrationLink: { _ in })
        XCTAssertFalse(refused)
    }

    func testARegistrationLinkIsNotHandedToMSAL() {
        var toMSAL = 0
        var parsed: [Result<OrganizationRegistration, RegistrationLink.Problem>] = []
        for url in [goodLink, link("tenant=x&nonsense=1"), URL(string: "TENANTKEEP-ONCALL://other")!] {
            let handled = RegistrationLinkRouter.open(url, signInLibrary: { _ in toMSAL += 1; return true },
                                                      registrationLink: { parsed.append($0) })
            XCTAssertTrue(handled)
        }
        XCTAssertEqual(toMSAL, 0, "a link, malformed or not, never reaches MSAL")
        guard parsed.count == 3 else { return XCTFail("each link answered once, found " + String(parsed.count)) }
        XCTAssertEqual(try parsed[0].get().readClientId, a4ReadApp)
        XCTAssertEqual(parsed[1], .failure(.unknownParameter))
        XCTAssertEqual(parsed[2], .failure(.malformed))
    }

    /// The built app registers both schemes, and the link's is not MSAL's.
    func testTheBuiltAppRegistersTheLinkSchemeBesideMSALs() throws {
        let types = try XCTUnwrap(Bundle.main.infoDictionary?["CFBundleURLTypes"] as? [[String: Any]])
        let schemes = types.flatMap { ($0["CFBundleURLSchemes"] as? [String]) ?? [] }
        XCTAssertTrue(schemes.contains("msauth.com.kainor.tenantkeep.oncall"))
        XCTAssertTrue(schemes.contains(RegistrationLink.scheme))
        XCTAssertFalse(RegistrationLink.scheme.hasPrefix("msauth"))
        XCTAssertEqual(RegistrationLinkRouter.destination(of: URL(string: schemes.first { $0.hasPrefix("msauth") }! + "://auth")!),
                       .signInLibrary)
    }

    // MARK: - the Intune scheme twin (A6, from A4 R1-6)

    /// Microsoft asks an app that integrates its Intune App SDK to register an `-intunemam`
    /// twin of each URL scheme it declares, which a managed app uses under a policy. The
    /// built app registers the link's twin in the same entry as the link's scheme.
    func testTheBuiltAppRegistersTheLinksIntuneTwin() throws {
        let types = try XCTUnwrap(Bundle.main.infoDictionary?["CFBundleURLTypes"] as? [[String: Any]])
        let entry = try XCTUnwrap(types.first { (($0["CFBundleURLSchemes"] as? [String]) ?? []).contains(RegistrationLink.scheme) })
        XCTAssertEqual(entry["CFBundleURLSchemes"] as? [String], [RegistrationLink.scheme, "tenantkeep-oncall-intunemam"])
        XCTAssertEqual(RegistrationLink.intuneScheme, "tenantkeep-oncall-intunemam")
    }

    /// A link arriving through the twin is routed, parsed and answered exactly as the same
    /// link through the app's own scheme: the same confirmation screen, nothing saved, and
    /// never MSAL.
    func testALinkThroughTheIntuneTwinReachesTheSameConfirmation() async throws {
        let window = try await makeWindow(live: false)
        let twin = try XCTUnwrap(URL(string: "tenantkeep-oncall-intunemam://registration?tenant=" + a4Home
                                     + "&read=" + a4ReadApp + "&write=" + a4WriteApp))
        var toMSAL = 0
        var answers: [RegistrationLinkAnswer?] = []
        let handled = RegistrationLinkRouter.open(twin, signInLibrary: { _ in toMSAL += 1; return true },
                                                  registrationLink: { answers.append(window.root.answer(toLink: $0)) })

        XCTAssertTrue(handled)
        XCTAssertEqual(toMSAL, 0)
        XCTAssertEqual(RegistrationLinkRouter.destination(of: twin), .registrationLink)
        XCTAssertEqual(RegistrationLink.parse(twin), RegistrationLink.parse(goodLink))
        XCTAssertEqual(answers, [.confirm(try organization())])
        XCTAssertNil(window.store.load(), "opening a link saves nothing")
        XCTAssertEqual(window.root.registrations, .kainor)

        // Malformed through the twin is answered in words, as through the app's own scheme.
        let malformed = try XCTUnwrap(URL(string: "TENANTKEEP-ONCALL-INTUNEMAM://other"))
        XCTAssertEqual(window.root.answer(toLink: RegistrationLink.parse(malformed)), .notice(.malformed))
    }

    /// A6 R1-4: a link a managed app opens under a policy may carry query parameters the
    /// sending app added. Beside a complete, valid link they are ignored and the same
    /// confirmation opens, through either scheme; beside an incomplete one the notice says
    /// which parts TenantKeep reads.
    func testALinkWithPartsAManagedAppAddedStillOpensTheConfirmation() async throws {
        let window = try await makeWindow(live: false)
        let query = "registration?tenant=" + a4Home + "&read=" + a4ReadApp + "&write=" + a4WriteApp + "&oid=abc&sourceApp=outlook"
        var toMSAL = 0
        var answers: [RegistrationLinkAnswer?] = []
        for scheme in [RegistrationLink.scheme, RegistrationLink.intuneScheme] {
            let url = try XCTUnwrap(URL(string: scheme + "://" + query))
            XCTAssertTrue(RegistrationLinkRouter.open(url, signInLibrary: { _ in toMSAL += 1; return true },
                                                      registrationLink: { answers.append(window.root.answer(toLink: $0)) }))
        }
        XCTAssertEqual(toMSAL, 0)
        XCTAssertEqual(answers, [.confirm(try organization()), .confirm(try organization())])
        XCTAssertNil(window.store.load(), "opening a link saves nothing")

        let incomplete = link("tenant=" + a4Home + "&oid=abc")
        XCTAssertEqual(window.root.answer(toLink: RegistrationLink.parse(incomplete)), .notice(.unknownParameter))
        XCTAssertTrue(RegistrationLinkNotice.unknownParameter.message.contains("(tenant, read, write and protection)"))
    }

    // MARK: - what a window answers

    func testSignedOutAGoodLinkOpensTheConfirmationAndSavesNothing() async throws {
        let window = try await makeWindow(live: false)

        let answer = window.root.answer(toLink: RegistrationLink.parse(goodLink))

        XCTAssertEqual(answer, .confirm(try organization()))
        XCTAssertNil(window.store.load(), "opening a link saves nothing")
        XCTAssertEqual(window.root.registrations, .kainor)
        let steps = await window.signIn.steps
        XCTAssertEqual(steps, [])
    }

    func testTheWriteAppLeftOutStillOpensTheConfirmation() async throws {
        let window = try await makeWindow(live: false)
        let answer = window.root.answer(toLink: RegistrationLink.parse(link("tenant=" + a4Home + "&read=" + a4ReadApp)))
        XCTAssertEqual(answer, .confirm(try organization(write: nil)))
    }

    func testMalformedOrUnknownOrInvalidLinksAreExplainedInPlainWords() async throws {
        let window = try await makeWindow(live: false)
        let cases: [(URL, RegistrationLinkNotice)] = [
            (URL(string: "tenantkeep-oncall://elsewhere?tenant=" + a4Home)!, .malformed),
            (link("tenant=" + a4Home + "&extra=1"), .unknownParameter),
            (link("tenant=" + a4Home + "&read=nope"), .invalid(.readClientIdNotGUID)),
        ]
        for (url, notice) in cases {
            XCTAssertEqual(window.root.answer(toLink: RegistrationLink.parse(url)), .notice(notice))
            XCTAssertTrue(notice.message.contains("Nothing was changed."), notice.message)
            XCTAssertFalse(notice.message.contains("\u{2014}"), notice.message)
        }
        XCTAssertTrue(RegistrationLinkNotice.invalid(.readClientIdNotGUID).message
            .contains(RegistrationEntry.sentence(for: .readClientIdNotGUID)))
        XCTAssertNil(window.store.load())
    }

    func testALinkWhileSignedInIsExplainedAndSignsNobodyOut() async throws {
        let window = try await makeWindow(live: true)

        let answer = window.root.answer(toLink: RegistrationLink.parse(goodLink))

        XCTAssertEqual(answer, .notice(.signedIn))
        XCTAssertTrue(RegistrationLinkNotice.signedIn.message.contains("sign out, then open the link again"))
        XCTAssertEqual(window.root.mode, .live(a4Person))
        XCTAssertNil(window.store.load())
        let steps = await window.signIn.steps
        XCTAssertEqual(steps, [])
    }

    /// Under the organization's managed configuration, whatever the link holds and whoever
    /// is signed in, it says the configuration is managed and changes nothing.
    func testALinkUnderAManagedConfigurationSaysItIsManagedAndChangesNothing() async throws {
        let managed = ManagedSignIn.configured(try organization(write: nil, origin: .managedConfiguration))
        let signedOut = try await makeWindow(managed: managed, live: false)
        let signedIn = try await makeWindow(managed: managed, live: true)

        XCTAssertEqual(signedOut.root.answer(toLink: RegistrationLink.parse(goodLink)), .notice(.managed))
        XCTAssertEqual(signedOut.root.answer(toLink: .failure(.malformed)), .notice(.managed))
        XCTAssertEqual(signedIn.root.answer(toLink: RegistrationLink.parse(goodLink)), .notice(.managed))
        XCTAssertTrue(RegistrationLinkNotice.managed.message.contains("changes nothing"))
        XCTAssertNil(signedOut.store.load())
        XCTAssertEqual(signedOut.root.registrations.organization?.origin, .managedConfiguration)
    }

    func testALinkInDemoDataIsExplainedAndNeverReachesTheStore() async throws {
        let window = try await makeWindow(live: false)
        window.root.enterDemoMode()
        XCTAssertEqual(window.root.answer(toLink: RegistrationLink.parse(goodLink)), .notice(.demo))
        XCTAssertNil(window.store.load())
    }

    /// At a cold launch the link can arrive before the restore has answered: it waits, so a
    /// person being restored is told to sign out, not shown a screen that would sign them out.
    func testALinkBeforeTheLaunchRestoreHasAnsweredWaitsForIt() async throws {
        let window = try await makeWindow(live: true, restore: false)
        XCTAssertNil(window.root.answer(toLink: RegistrationLink.parse(goodLink)))

        await window.root.restoreSession()

        XCTAssertEqual(window.root.answer(toLink: RegistrationLink.parse(goodLink)), .notice(.signedIn))
    }

    /// A link opened while a change of app registrations is still working waits for it, so it
    /// neither replaces nor closes the screen of that change (R1-2); answered once it ends.
    func testALinkWhileAChangeIsWorkingWaitsForIt() async throws {
        let window = try await makeWindow(live: false)
        window.root.tokenRequestsLimit = .seconds(10)
        window.tokenRequests.begin()
        let change = Task { await window.root.changeOrganizationRegistration(try! self.organization()) }
        await until { window.root.isChangingRegistrations }

        XCTAssertNil(window.root.answer(toLink: RegistrationLink.parse(goodLink)))
        XCTAssertNil(window.root.answer(toLink: RegistrationLink.parse(link("x=1"))))

        window.tokenRequests.end()
        let answer = await change.value
        XCTAssertEqual(answer, .changed)
        XCTAssertNotNil(window.root.answer(toLink: RegistrationLink.parse(goodLink)))
    }

    // MARK: - the notice over whatever is open (R1-3)

    private var noticeWindows: [UIWindow] = []

    override func tearDown() async throws {
        for window in noticeWindows {
            window.rootViewController?.dismiss(animated: false)
            window.isHidden = true
        }
        noticeWindows = []
        try await super.tearDown()
    }

    private func noticeWindow() throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = scene.screen.bounds
        window.rootViewController = UIViewController()
        window.isHidden = false
        noticeWindows.append(window)
        return window
    }

    private func presented(over controller: UIViewController, file: StaticString = #filePath, line: UInt = #line) async -> UIAlertController? {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line) {
            controller.presentedViewController is UIAlertController
        }
        return controller.presentedViewController as? UIAlertController
    }

    /// Waits until `controller` is presented and in its window, with no transition moving.
    private func shown(_ controller: UIViewController, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line) {
            controller.view.window != nil && controller.transitionCoordinator == nil && !controller.isBeingPresented
        }
    }

    /// With nothing open, the notice is presented by the window's own controller.
    func testTheNoticeShowsOverTheWindowWithNothingOpen() async throws {
        let window = try noticeWindow()
        let root = try XCTUnwrap(window.rootViewController)

        LinkNoticePresenter(window: window).show(.malformed, animated: false)

        let alert = await presented(over: root)
        XCTAssertEqual(alert?.title, RegistrationLinkNotice.malformed.title)
        XCTAssertEqual(alert?.message, RegistrationLinkNotice.malformed.message)
        XCTAssertEqual(alert?.actions.map(\.title), ["OK"])
    }

    /// With a sheet open, and a sheet on that sheet, the notice is presented by the one on top,
    /// which the root view's alert could not be while its sheet was up.
    func testTheNoticeShowsOverTheSheetOnTop() async throws {
        let window = try noticeWindow()
        let root = try XCTUnwrap(window.rootViewController)
        let sheet = UIViewController()
        let sheetOnSheet = UIViewController()
        root.present(sheet, animated: false)
        await shown(sheet)
        sheet.present(sheetOnSheet, animated: false)
        await shown(sheetOnSheet)
        XCTAssertTrue(sheetOnSheet.view.window === window)

        LinkNoticePresenter(window: window).show(.signedIn, animated: false)

        let alert = await presented(over: sheetOnSheet)
        XCTAssertEqual(alert?.title, RegistrationLinkNotice.signedIn.title)
        XCTAssertTrue(sheet.presentedViewController === sheetOnSheet)
    }

    /// The screen a link opens is the same confirmation screen typed entry opens, and its
    /// confirm is what saves.
    func testTheLinksConfirmationSavesOnlyOnConfirm() async throws {
        let window = try await makeWindow(live: false)
        guard case .confirm(let registration) = window.root.answer(toLink: RegistrationLink.parse(goodLink)) else {
            return XCTFail("no confirmation")
        }
        XCTAssertEqual(RegistrationScreen.confirm(registration), .confirm(try organization()))
        XCTAssertNil(window.store.load())

        let screen = RegistrationConfirmation(registration: registration,
                                              change: { await window.root.changeOrganizationRegistration($0) })
        let made = await screen.confirm()

        XCTAssertTrue(made)
        XCTAssertEqual(window.store.load(), try organization())
        XCTAssertEqual(window.root.registrations.organization, try organization())
    }
}
