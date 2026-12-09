import XCTest
import SwiftUI
import AuthKit
@testable import TenantKeepOnCall

// The first-launch tour (Q25): when it shows, what records it, Settings' replay, where its
// last page's two buttons lead, what a wipe does to it in a window already signed out and
// over a replay, that it shows in one window at a time (L4), and that it closes or moves
// between windows when another window records it or gives it up (M3). Each test has settings
// and windows of its own, so nothing reaches the app hosting the tests. What these do not reach
// is the view itself: that the root's signed-out branch draws `TourView` for `.tour`, that
// the root's first task attaches its tour, and that tapping Help's row calls its action, are
// seen in the screenshots and on the phone, not run here. The action itself is run below.

@MainActor
final class FirstLaunchTourTests: XCTestCase {
    private func settings() -> (UserDefaults, String) {
        let name = "FirstLaunchTourTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        return (defaults, name)
    }

    private func root() -> AppRootModel {
        let (defaults, _) = settings()
        return AppRootModel(sessionEnds: SessionEndRecord(defaults: defaults), ledger: SharedSessionLedger())
    }

    /// A window's tour on `defaults`, attached to `root` as the root view's first task
    /// attaches it. `windows` nil is a launch with this one window.
    private func window(_ defaults: UserDefaults, in windows: TourWindows? = nil, root: AppRootModel) -> FirstLaunchTour {
        let tour = FirstLaunchTour(defaults: defaults, windows: windows ?? TourWindows())
        tour.attach(to: root)
        return tour
    }

    /// Held for the test, since a tour holds its root weakly, as the window's view holds it.
    private var roots: [AppRootModel] = []

    /// A window's root, signed out, as at launch.
    private func signedOutRoot() -> AppRootModel {
        let made = root()
        roots.append(made)
        return made
    }

    /// A fresh install shows the tour, after the restore and before the sign-in screen.
    func testAFreshInstallShowsTheTourBeforeTheSignInScreen() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        XCTAssertTrue(tour.isShowing)
        XCTAssertFalse(tour.hasBeenSeen)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: true, tourShowing: tour.isShowing, hasReason: false), .restoring,
                       "a signed-in admin's restore is never covered by the tour")
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .tour)
    }

    /// Skipped, it is not shown again, in this launch or the next.
    func testSkippedItIsNotShownAgain() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.skip()
        XCTAssertFalse(tour.isShowing)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .signIn)
        let nextLaunch = window(defaults, root: signedOutRoot())
        XCTAssertFalse(nextLaunch.isShowing)
        nextLaunch.signedOut()
        XCTAssertFalse(nextLaunch.isShowing, "signing out later does not bring it back")
    }

    /// Finished with Sign in, it reaches the sign-in screen and is not shown again.
    func testSignInReachesTheSignInScreenAndIsNotShownAgain() {
        let (defaults, _) = settings()
        let signedOut = signedOutRoot()
        let tour = window(defaults, root: signedOut)
        tour.signIn(signedOut)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .signIn)
        XCTAssertFalse(window(defaults, root: signedOutRoot()).isShowing)
    }

    /// Finished with Try the demo, it enters the same demo mode as the sign-in screen's button.
    func testTryTheDemoEntersDemoModeAndIsNotShownAgain() {
        let (defaults, _) = settings()
        let root = signedOutRoot()
        let tour = window(defaults, root: root)
        tour.tryDemo(root)
        XCTAssertEqual(root.mode, .demo)
        XCTAssertFalse(root.isRestoringSession)
        XCTAssertFalse(tour.isShowing)
        XCTAssertFalse(window(defaults, root: signedOutRoot()).isShowing)
    }

    /// Settings shows it again after it was finished, and closing it leaves it finished.
    func testSettingsShowsItAgain() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.skip()
        var replay = TourReplay()
        XCTAssertFalse(replay.isShowing)
        replay.begin(over: tour)
        XCTAssertTrue(replay.isShowing)
        XCTAssertFalse(tour.isShowing, "the replay is over Settings, not in place of the sign-in screen")
        replay.end(recordingIn: tour)
        XCTAssertFalse(replay.isShowing)
        XCTAssertTrue(tour.hasBeenSeen)
        XCTAssertFalse(window(defaults, root: signedOutRoot()).isShowing)
    }

    /// A replay from the sign-in screen's Settings, with no wipe, records a tour that a
    /// reason had kept from showing.
    func testEndingAReplayRecordsItSeen() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.reasonShown()
        XCTAssertFalse(tour.hasBeenSeen)
        var replay = TourReplay()
        replay.begin(over: tour)
        replay.end(recordingIn: tour)
        XCTAssertTrue(tour.hasBeenSeen)
        XCTAssertFalse(tour.isShowing)
    }

    /// Help's row on the first page of Settings, as `SettingsView` gives it the sheet's replay.
    private func helpSection(_ replay: Binding<TourReplay>, tour: FirstLaunchTour?) -> SettingsHelpSection {
        SettingsHelpSection(replay: replay, tour: tour)
    }

    /// Settings, Help, Show the tour begins the same replay About's row began, over Settings
    /// and not in place of the sign-in screen, and ending it records the tour seen, as before.
    /// A restored session skipped the tour: this is how that person finds it.
    func testHelpShowsTheTourAgainAndEndingItRecordsItSeen() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.reasonShown()
        XCTAssertFalse(tour.hasBeenSeen)
        var replay = TourReplay()
        let help = helpSection(Binding(get: { replay }, set: { replay = $0 }), tour: tour)
        XCTAssertTrue(help.isOffered)
        help.showTour()
        XCTAssertTrue(replay.isShowing, "the row begins the replay")
        XCTAssertFalse(tour.isShowing, "the replay is over Settings, not in place of the sign-in screen")
        XCTAssertFalse(tour.hasBeenSeen, "beginning it records nothing")
        replay.end(recordingIn: tour)
        XCTAssertFalse(replay.isShowing)
        XCTAssertTrue(tour.hasBeenSeen)
        XCTAssertFalse(window(defaults, root: signedOutRoot()).isShowing)
    }

    /// Help's replay is begun at the tour's erasures, as About's was: a wipe while it is open
    /// leaves the tour unrecorded when it ends.
    func testHelpReplayAfterAWipeRecordsNothing() {
        let (defaults, name) = settings()
        let windows = TourWindows()
        let tour = window(defaults, in: windows, root: signedOutRoot())
        tour.skip()
        var replay = TourReplay()
        helpSection(Binding(get: { replay }, set: { replay = $0 }), tour: tour).showTour()
        XCTAssertTrue(replay.isShowing)
        AppProtection.eraseSettings(in: defaults, domain: name)
        windows.settingsErased()
        replay.end(recordingIn: tour)
        XCTAssertFalse(tour.hasBeenSeen, "a wipe since the row began it erased the record, and nothing records it again")
    }

    /// No tour, as in previews: no row.
    func testHelpIsNotOfferedWithoutATour() {
        var replay = TourReplay()
        let help = helpSection(Binding(get: { replay }, set: { replay = $0 }), tour: nil)
        XCTAssertFalse(help.isOffered)
    }

    /// An install whose session began, restored or signed in, has been opened before.
    func testASessionBeginningRecordsItSeen() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.sessionBegan()
        XCTAssertFalse(tour.isShowing)
        XCTAssertFalse(window(defaults, root: signedOutRoot()).isShowing)
    }

    /// A selective wipe erases the app's settings with this one, so the wiped app shows the
    /// tour again when it is back on the signed-out screen.
    func testAWipedAppShowsItAgain() {
        let (defaults, name) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.skip()
        tour.signedOut()
        XCTAssertFalse(tour.isShowing)
        AppProtection.eraseSettings(in: defaults, domain: name)
        tour.signedOut()
        XCTAssertTrue(tour.isShowing)
        XCTAssertTrue(window(defaults, root: signedOutRoot()).isShowing)
    }

    /// Four pages, each tagged by its index, with no em dash and no exclamation mark.
    func testThePagesAreFourAndSayNothingTheRulesForbid() {
        let pages = TourPage.all
        XCTAssertEqual(pages.count, 4)
        XCTAssertEqual(pages.map(\.id), Array(0..<4), "ids are the page indexes the view tags")
        let words = pages.flatMap { [$0.title, $0.note ?? ""] + $0.points.map(\.text) }
        for line in words {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
        }
    }

    /// A replay from Settings left open when that Settings goes away without Skip or Done (the
    /// session ending, a new one beginning, an alert that switches organization and rebuilds
    /// the shell) does not survive into the next Settings: the replay is that Settings' own
    /// state, and the root's model, which outlives it, holds none (R2-1). What this cannot run
    /// is SwiftUI giving a new Settings view fresh `@State`; that is SwiftUI's own rule.
    func testAReplayDoesNotSurviveIntoANewSettings() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.skip()
        var first = TourReplay()
        first.begin(over: tour)
        XCTAssertTrue(first.isShowing)
        // The first Settings is torn down here, its replay never ended.
        tour.signedOut()
        tour.sessionBegan()
        let next = TourReplay()
        XCTAssertFalse(next.isShowing, "a new Settings does not open on the tour")
        XCTAssertFalse(tour.isShowing, "and the root does not show it either")
    }

    /// When the sign-in screen has a reason to give, it shows with it and the tour does not
    /// cover it. The tour is not recorded seen: it shows at a later signed-out moment with
    /// nothing to say, and at the next launch.
    func testASignInReasonIsNotCoveredByTheTour() {
        let (defaults, _) = settings()
        let tour = window(defaults, root: signedOutRoot())
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: true), .signIn,
                       "a reason heard before the tour withdrew is still not covered")
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: true, tourShowing: tour.isShowing, hasReason: true), .restoring)
        tour.reasonShown()
        XCTAssertFalse(tour.isShowing, "heard while signed out, as at the launch restore")
        XCTAssertFalse(tour.hasBeenSeen)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .signIn,
                       "the reason clearing, as when Sign in is tapped, does not bring the tour over the sign-in")
        tour.signedOut()
        XCTAssertTrue(tour.isShowing, "a later signed-out moment with nothing to say")
        XCTAssertTrue(window(defaults, root: signedOutRoot()).isShowing, "the next launch")
    }

    /// An erase for a disabled account from a live session: the settings are gone and the app
    /// is signed out with Microsoft's sentence, which shows in place of the tour.
    func testAnEraseWithAReasonShowsTheReasonAndTheTourWaits() {
        let (defaults, name) = settings()
        let tour = window(defaults, root: signedOutRoot())
        tour.skip()
        AppProtection.eraseSettings(in: defaults, domain: name)
        tour.signedOut(withReason: true)
        XCTAssertFalse(tour.isShowing)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: true), .signIn)
        XCTAssertTrue(window(defaults, root: signedOutRoot()).isShowing, "the next launch shows it")
    }

    // MARK: - L4: a wipe in a signed-out window, a wipe over a replay, one window at a time

    /// (1) A wipe reaching a window already on the sign-in screen with nothing to say shows
    /// the tour at once: the window's mode does not change, so nothing else would.
    func testAWipeReachingASignedOutWindowShowsTheTourAtOnce() {
        let (defaults, name) = settings()
        let windows = TourWindows()
        let tour = window(defaults, in: windows, root: signedOutRoot())
        tour.skip()
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .signIn)
        AppProtection.eraseSettings(in: defaults, domain: name)
        windows.settingsErased()
        XCTAssertTrue(tour.isShowing)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .tour)
    }

    /// (1) and Q25's rule: a window on the sign-in screen with a reason to give keeps it
    /// after a wipe, and the tour waits; a window with a session waits for its end.
    func testAWipeDoesNotCoverASignInReasonOrASession() {
        let (defaults, name) = settings()
        let windows = TourWindows()
        let withReason = signedOutRoot()
        withReason.signInError = "Microsoft ended the sign-in."
        let reasonTour = window(defaults, in: windows, root: withReason)
        reasonTour.reasonShown()
        let demo = signedOutRoot()
        let demoTour = window(defaults, in: windows, root: demo)
        demoTour.tryDemo(demo)
        AppProtection.eraseSettings(in: defaults, domain: name)
        windows.settingsErased()
        XCTAssertFalse(reasonTour.isShowing, "a sign-in screen with a reason is never covered")
        XCTAssertFalse(demoTour.isShowing, "not behind the demo: it shows when that window is signed out")
        demoTour.signedOut()
        XCTAssertTrue(demoTour.isShowing)
    }

    /// (2) A wipe while a replay from Settings is open, in a window already signed out:
    /// ending the replay does not record the tour the wipe erased, so it shows afterwards.
    func testAWipeWhileAReplayIsOpenShowsTheTourAgainAfterwards() {
        let (defaults, name) = settings()
        let windows = TourWindows()
        let tour = window(defaults, in: windows, root: signedOutRoot())
        tour.skip()
        var replay = TourReplay()
        replay.begin(over: tour)
        AppProtection.eraseSettings(in: defaults, domain: name)
        windows.settingsErased()
        replay.end(recordingIn: tour)
        XCTAssertFalse(tour.hasBeenSeen, "the replay does not record what the wipe erased")
        XCTAssertTrue(tour.isShowing)
        XCTAssertTrue(window(defaults, root: signedOutRoot()).isShowing, "nor at the next launch")
    }

    /// (2) The same in a window that is not signed out when the wipe lands (the demo stands
    /// in for a session, which a test cannot sign in to): the window is signed out after
    /// the replay closes, or before, and either way the tour shows once it is.
    func testAWipeWhileAReplayIsOpenInASessionShowsTheTourOnceSignedOut() {
        for replayEndsFirst in [true, false] {
            let (defaults, name) = settings()
            let windows = TourWindows()
            let inSession = signedOutRoot()
            let tour = window(defaults, in: windows, root: inSession)
            tour.tryDemo(inSession)
            var replay = TourReplay()
            replay.begin(over: tour)
            AppProtection.eraseSettings(in: defaults, domain: name)
            windows.settingsErased()
            XCTAssertFalse(tour.isShowing, "not while the window still has a session")
            if replayEndsFirst {
                replay.end(recordingIn: tour)
                tour.signedOut()
            } else {
                tour.signedOut()
                replay.end(recordingIn: tour)
            }
            XCTAssertTrue(tour.isShowing, "replay ended first: \(replayEndsFirst)")
            XCTAssertFalse(tour.hasBeenSeen)
        }
    }

    /// (3) On iPad the tour shows in one window only: a second window opened while it shows
    /// goes straight to the sign-in screen, and finishing in the one window records it.
    func testTheTourShowsInOneWindowOnly() {
        for finish in ["skip", "signIn"] {
            let (defaults, _) = settings()
            let windows = TourWindows()
            let firstRoot = signedOutRoot()
            let first = window(defaults, in: windows, root: firstRoot)
            let second = window(defaults, in: windows, root: signedOutRoot())
            XCTAssertTrue(first.isShowing, finish)
            XCTAssertFalse(second.isShowing, finish)
            XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: second.isShowing, hasReason: false), .signIn,
                           "the second window goes straight to the sign-in screen")
            second.signedOut()
            XCTAssertFalse(second.isShowing, "not at its own signed-out moment either, while the first shows it")
            if finish == "skip" { first.skip() } else { first.signIn(firstRoot) }
            XCTAssertTrue(first.hasBeenSeen && second.hasBeenSeen, finish)
            second.signedOut()
            XCTAssertFalse(second.isShowing, "recorded once for the install: " + finish)
            XCTAssertFalse(window(defaults, in: windows, root: signedOutRoot()).isShowing, finish)
        }
    }

    /// (3) A wipe with two windows on the sign-in screen shows the tour in one of them.
    func testAWipeShowsTheTourInOneWindow() {
        let (defaults, name) = settings()
        let windows = TourWindows()
        let first = window(defaults, in: windows, root: signedOutRoot())
        let second = window(defaults, in: windows, root: signedOutRoot())
        first.skip()
        AppProtection.eraseSettings(in: defaults, domain: name)
        windows.settingsErased()
        XCTAssertEqual([first.isShowing, second.isShowing].filter { $0 }.count, 1)
    }

    /// (3) A copy SwiftUI built and threw away is never the window the tour is held for: a
    /// tour shows only once attached, and a window that closed while showing it lets another
    /// show it.
    func testOnlyAnAttachedWindowHoldsTheTour() {
        let (defaults, _) = settings()
        let windows = TourWindows()
        let copy = FirstLaunchTour(defaults: defaults, windows: windows)
        XCTAssertFalse(copy.isShowing)
        let kept = window(defaults, in: windows, root: signedOutRoot())
        XCTAssertTrue(kept.isShowing, "the copy holds nothing")
        var closing: FirstLaunchTour? = FirstLaunchTour(defaults: defaults, windows: windows)
        kept.reasonShown()
        closing?.attach(to: signedOutRoot())
        XCTAssertEqual(closing?.isShowing, true)
        closing = nil
        kept.signedOut()
        XCTAssertTrue(kept.isShowing, "the window that closed let it go")
    }

    // MARK: - M3: the tour across iPad windows

    /// Waits until `condition` holds, failing at the line that waited after 2 seconds.
    private func waitUntil(file: StaticString = #filePath, line: UInt = #line, _ condition: () -> Bool) async throws {
        await waitFor(within: .seconds(2), every: .milliseconds(10), file: file, line: line, condition)
    }

    /// (1) Recorded in a second window, by a sign-in there or a replay ended from its
    /// Settings, the tour closes in the first window, which then shows the sign-in screen.
    func testRecordingItInAnotherWindowClosesItInTheWindowShowingIt() {
        for way in ["sessionBegan", "replay"] {
            let (defaults, _) = settings()
            let windows = TourWindows()
            let first = window(defaults, in: windows, root: signedOutRoot())
            let second = window(defaults, in: windows, root: signedOutRoot())
            XCTAssertTrue(first.isShowing, way)
            if way == "sessionBegan" {
                second.sessionBegan()
            } else {
                var replay = TourReplay()
                replay.begin(over: second)
                replay.end(recordingIn: second)
            }
            XCTAssertTrue(first.hasBeenSeen, way)
            XCTAssertFalse(first.isShowing, "it was recorded seen, so it does not stay on screen: " + way)
            XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: first.isShowing, hasReason: false), .signIn, way)
            first.signedOut()
            XCTAssertFalse(first.isShowing, way)
        }
    }

    /// (2) The window showing the tour closes without finishing or skipping: the first other
    /// window on the sign-in screen with nothing to say shows it. One with a reason, one in
    /// the demo, and one whose tour SwiftUI built and threw away, are passed over.
    func testAWindowClosingWithTheTourShowsItInAnotherSignedOutWindow() async throws {
        let (defaults, _) = settings()
        let windows = TourWindows()
        var holder: FirstLaunchTour? = window(defaults, in: windows, root: signedOutRoot())
        let withReason = signedOutRoot()
        let reasonTour = window(defaults, in: windows, root: withReason)
        withReason.signInError = "Microsoft ended the sign-in."
        let demo = signedOutRoot()
        let demoTour = window(defaults, in: windows, root: demo)
        demo.enterDemoMode()
        let copy = FirstLaunchTour(defaults: defaults, windows: windows)
        let quiet = window(defaults, in: windows, root: signedOutRoot())
        let later = window(defaults, in: windows, root: signedOutRoot())
        XCTAssertEqual(holder?.isShowing, true)
        XCTAssertFalse(quiet.isShowing)
        holder = nil
        try await waitUntil { quiet.isShowing }
        XCTAssertTrue(quiet.isShowing, "the window on the sign-in screen with nothing to say shows it")
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: quiet.isShowing, hasReason: false), .tour)
        XCTAssertFalse(reasonTour.isShowing, "a sign-in screen with a reason is never covered")
        XCTAssertFalse(demoTour.isShowing, "not behind the demo")
        XCTAssertFalse(copy.isShowing)
        XCTAssertFalse(later.isShowing, "still one window at a time")
        XCTAssertFalse(quiet.hasBeenSeen)
    }

    /// (2) The same when the window showing it gives it up for a reason to give, as when
    /// Microsoft's answer reaches that window: another window shows it at once.
    func testAWindowGivingWayToAReasonShowsTheTourInAnother() {
        let (defaults, _) = settings()
        let windows = TourWindows()
        let first = signedOutRoot()
        let firstTour = window(defaults, in: windows, root: first)
        let second = window(defaults, in: windows, root: signedOutRoot())
        first.signInError = "Microsoft ended the sign-in."
        firstTour.reasonShown()
        XCTAssertFalse(firstTour.isShowing)
        XCTAssertTrue(second.isShowing)
        XCTAssertFalse(second.hasBeenSeen)
    }

    /// (2) A window that closes after the tour was recorded hands nothing on.
    func testAWindowClosingAfterTheTourWasRecordedShowsItNowhere() async throws {
        let (defaults, _) = settings()
        let windows = TourWindows()
        var holder: FirstLaunchTour? = window(defaults, in: windows, root: signedOutRoot())
        let other = window(defaults, in: windows, root: signedOutRoot())
        holder?.skip()
        holder = nil
        for _ in 0 ..< 5 { await Task.yield() }
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertFalse(other.isShowing)
    }

    /// (3) L4 R1-1: an erase for a disabled account heard in a window already signed out.
    /// The erase's last step tells the tours, and with no reason yet on the root the tour
    /// shows for that turn; the reason is set by the same act, and what the root shows is
    /// already the sign-in screen with it; the view's onChange then calls `reasonShown()`,
    /// and the window ends on the sign-in screen with the claim released.
    func testADisabledAccountEraseInASignedOutWindowEndsOnTheSignInScreen() async throws {
        let (defaults, name) = settings()
        let (recordDefaults, _) = settings()
        let kept = SessionEndRecord(defaults: recordDefaults)
        kept.keep(.disabled)
        let windows = TourWindows()
        let root = AppRootModel(sessionEnds: kept, ledger: SharedSessionLedger())
        roots.append(root)
        root.inFrontStandIn = { true }
        let tour = window(defaults, in: windows, root: root)
        tour.skip()
        var erased = 0
        var showingAfterTheErase = false
        // The real erase's last step, after the settings (`OrganizationErase.over`).
        root.eraseStandIn = {
            erased += 1
            AppProtection.eraseSettings(in: defaults, domain: name)
            windows.settingsErased()
            showingAfterTheErase = tour.isShowing
            return true
        }
        let acted = await root.actOnRecordedEnd(for: nil)
        XCTAssertTrue(acted)
        XCTAssertEqual(erased, 1)
        XCTAssertTrue(showingAfterTheErase, "the one turn before the reason arrives")
        XCTAssertEqual(root.mode, .signedOut)
        XCTAssertEqual(root.signInError, try XCTUnwrap(SessionStanding.disabled.sentence))
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing,
                                                       hasReason: root.signInError != nil), .signIn,
                       "the reason is on screen even before the tour hears it")
        // The view's onChange of the reason.
        tour.reasonShown()
        XCTAssertFalse(tour.isShowing)
        XCTAssertFalse(tour.hasBeenSeen, "it waits for a later signed-out moment with nothing to say")
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing,
                                                       hasReason: root.signInError != nil), .signIn)
        XCTAssertTrue(window(defaults, in: windows, root: signedOutRoot()).isShowing,
                      "the claim is released: a window opened now shows it")
    }
}
