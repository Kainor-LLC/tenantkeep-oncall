import XCTest
import AuthKit
@testable import lapslock

// The first-launch tour (Q25): when it shows, what records it, Settings' replay, and where
// its last page's two buttons lead. Each test has settings of its own, so nothing reaches
// the app hosting the tests. What these do not reach is the view itself: that the root's
// signed-out branch draws `TourView` for `.tour`, and that About's row calls `replay()`, are
// seen in the screenshots, not run here.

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

    /// A fresh install shows the tour, after the restore and before the sign-in screen.
    func testAFreshInstallShowsTheTourBeforeTheSignInScreen() {
        let (defaults, _) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        XCTAssertTrue(tour.isShowing)
        XCTAssertFalse(tour.hasBeenSeen)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: true, tourShowing: tour.isShowing, hasReason: false), .restoring,
                       "a signed-in admin's restore is never covered by the tour")
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .tour)
    }

    /// Skipped, it is not shown again, in this launch or the next.
    func testSkippedItIsNotShownAgain() {
        let (defaults, _) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        tour.skip()
        XCTAssertFalse(tour.isShowing)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .signIn)
        let nextLaunch = FirstLaunchTour(defaults: defaults)
        XCTAssertFalse(nextLaunch.isShowing)
        nextLaunch.signedOut()
        XCTAssertFalse(nextLaunch.isShowing, "signing out later does not bring it back")
    }

    /// Finished with Sign in, it reaches the sign-in screen and is not shown again.
    func testSignInReachesTheSignInScreenAndIsNotShownAgain() {
        let (defaults, _) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        tour.signIn()
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: false), .signIn)
        XCTAssertFalse(FirstLaunchTour(defaults: defaults).isShowing)
    }

    /// Finished with Try the demo, it enters the same demo mode as the sign-in screen's button.
    func testTryTheDemoEntersDemoModeAndIsNotShownAgain() {
        let (defaults, _) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        let root = root()
        tour.tryDemo(root)
        XCTAssertEqual(root.mode, .demo)
        XCTAssertFalse(root.isRestoringSession)
        XCTAssertFalse(tour.isShowing)
        XCTAssertFalse(FirstLaunchTour(defaults: defaults).isShowing)
    }

    /// Settings shows it again after it was finished, and closing it leaves it finished.
    func testSettingsShowsItAgain() {
        let (defaults, _) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        tour.skip()
        var replay = TourReplay()
        XCTAssertFalse(replay.isShowing)
        replay.begin()
        XCTAssertTrue(replay.isShowing)
        XCTAssertFalse(tour.isShowing, "the replay is over Settings, not in place of the sign-in screen")
        replay.end(recordingIn: tour)
        XCTAssertFalse(replay.isShowing)
        XCTAssertTrue(tour.hasBeenSeen)
        XCTAssertFalse(FirstLaunchTour(defaults: defaults).isShowing)
    }

    /// An install whose session began, restored or signed in, has been opened before.
    func testASessionBeginningRecordsItSeen() {
        let (defaults, _) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        tour.sessionBegan()
        XCTAssertFalse(tour.isShowing)
        XCTAssertFalse(FirstLaunchTour(defaults: defaults).isShowing)
    }

    /// A selective wipe erases the app's settings with this one, so the wiped app shows the
    /// tour again when it is back on the signed-out screen.
    func testAWipedAppShowsItAgain() {
        let (defaults, name) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        tour.skip()
        tour.signedOut()
        XCTAssertFalse(tour.isShowing)
        AppProtection.eraseSettings(in: defaults, domain: name)
        tour.signedOut()
        XCTAssertTrue(tour.isShowing)
        XCTAssertTrue(FirstLaunchTour(defaults: defaults).isShowing)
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
        let tour = FirstLaunchTour(defaults: defaults)
        tour.skip()
        var first = TourReplay()
        first.begin()
        XCTAssertTrue(first.isShowing)
        // The first Settings is torn down here, its replay never ended.
        tour.signedOut()
        tour.sessionBegan()
        let next = TourReplay()
        XCTAssertFalse(next.isShowing, "a new Settings does not open on the tour")
        XCTAssertFalse(tour.isShowing, "and the root does not show it either")
    }

    /// Ending a replay records the tour seen, as after a wipe that erased the setting while
    /// Settings was open.
    func testEndingAReplayRecordsItSeen() {
        let (defaults, name) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        tour.skip()
        var replay = TourReplay()
        replay.begin()
        AppProtection.eraseSettings(in: defaults, domain: name)
        XCTAssertFalse(tour.hasBeenSeen)
        replay.end(recordingIn: tour)
        XCTAssertTrue(tour.hasBeenSeen)
        XCTAssertFalse(tour.isShowing)
    }

    /// When the sign-in screen has a reason to give, it shows with it and the tour does not
    /// cover it. The tour is not recorded seen: it shows at a later signed-out moment with
    /// nothing to say, and at the next launch.
    func testASignInReasonIsNotCoveredByTheTour() {
        let (defaults, _) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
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
        XCTAssertTrue(FirstLaunchTour(defaults: defaults).isShowing, "the next launch")
    }

    /// An erase for a disabled account from a live session: the settings are gone and the app
    /// is signed out with Microsoft's sentence, which shows in place of the tour.
    func testAnEraseWithAReasonShowsTheReasonAndTheTourWaits() {
        let (defaults, name) = settings()
        let tour = FirstLaunchTour(defaults: defaults)
        tour.skip()
        AppProtection.eraseSettings(in: defaults, domain: name)
        tour.signedOut(withReason: true)
        XCTAssertFalse(tour.isShowing)
        XCTAssertEqual(FirstLaunchTour.signedOutScreen(restoring: false, tourShowing: tour.isShowing, hasReason: true), .signIn)
        XCTAssertTrue(FirstLaunchTour(defaults: defaults).isShowing, "the next launch shows it")
    }
}
