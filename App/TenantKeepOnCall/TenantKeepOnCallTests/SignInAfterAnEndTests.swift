import XCTest
import AuthKit
import DiagnosticsKit
@testable import TenantKeepOnCall

// After a session has ended, the next sign-in asks for credentials, and what the person meets
// around it: fix 5b of the session-ended fixes (CAE-PLAN.md, section 6). The rules are in
// AuthKit and run in the package's SignInAfterAnEndTests; these run the app's side of them.
// The sign-in manager's own MSAL lines (`params.promptType`) cannot be run from a test.
//
// Each test has a ledger and settings of its own, so nothing reaches the app hosting the tests.

private let home = "11111111-1111-4111-8111-111111111111"

@MainActor
final class SessionCheckAroundASignInTests: XCTestCase {
    private let account = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                       username: "admin@contoso.com")

    private func window(_ ledger: SharedSessionLedger) -> AppRootModel {
        let name = "SessionCheckAroundASignInTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: defaults), ledger: ledger)
        root.beginShowing(account)
        return root
    }

    /// Raised by fix 2's second review: coming back from Authenticator or Microsoft's sign-in
    /// sheet runs the check, and a forced refresh sent while the sign-in is open sends the
    /// refresh token it is replacing. No check runs while one opened in the last ten minutes
    /// is open in the process, in any window and through any registration, not even the
    /// ten-minute one. One open longer than that, left in another window or behind an answer
    /// that never came, holds nothing off (this fix's second review, R2-1).
    func testNoCheckRunsWhileASignInIsNewlyOpenAnywhereInTheProcess() {
        let ledger = SharedSessionLedger()
        let root = window(ledger)
        let now = Date()
        XCTAssertTrue(root.sessionCheckIsDue(within: SessionCheck.foregroundGap, now: now))
        let signIn = ledger.ask(through: .roleActivation, interactive: true, at: now)   // Sign in again, in another window
        XCTAssertFalse(root.sessionCheckIsDue(within: SessionCheck.foregroundGap, now: now.addingTimeInterval(5)))
        XCTAssertFalse(root.sessionCheckIsDue(within: 0, now: now.addingTimeInterval(5)), "the ten-minute check waits too")
        XCTAssertTrue(root.sessionCheckIsDue(within: 0, now: now.addingTimeInterval(SessionCheck.interval + 1)),
                      "a sign-in left open stops holding the ten-minute check off")
        XCTAssertTrue(root.sessionCheckIsDue(within: SessionCheck.foregroundGap,
                                             now: now.addingTimeInterval(SessionCheck.interval + 1)))
        _ = ledger.unanswered(signIn)
        XCTAssertTrue(root.sessionCheckIsDue(within: 0, now: now.addingTimeInterval(5)))
    }

    /// An interactive sign-in that completes counts as a check, from Sign in again or any
    /// other, so coming back to the front just after it does not force a refresh. Two minutes
    /// on, it does.
    func testACompletedSignInCountsAsACheck() {
        let ledger = SharedSessionLedger()
        let root = window(ledger)
        let finished = Date()
        _ = ledger.answered(ledger.ask(through: .read, interactive: true), by: account.id, at: finished)
        XCTAssertFalse(root.sessionCheckIsDue(within: SessionCheck.foregroundGap, now: finished.addingTimeInterval(5)))
        XCTAssertTrue(root.sessionCheckIsDue(within: SessionCheck.foregroundGap,
                                             now: finished.addingTimeInterval(SessionCheck.foregroundGap + 1)))
        // A silent answer is not one.
        let other = SharedSessionLedger()
        let quiet = window(other)
        _ = other.answered(other.ask(through: .read, interactive: false), by: account.id, at: finished)
        XCTAssertTrue(quiet.sessionCheckIsDue(within: SessionCheck.foregroundGap, now: finished.addingTimeInterval(5)))
    }
}

// MARK: - a window goes live only on its manager's session (fix 5a's last review, R4-2)

@MainActor
final class GoLiveTests: XCTestCase {
    private let account = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                       username: "admin@contoso.com")
    private let someoneElse = AdminAccount(id: "bbbbbbbb-0000-4000-8000-000000000002." + home, tenantId: home,
                                           username: "other@contoso.com")

    private func window(_ ledger: SharedSessionLedger) -> (AppRootModel, SessionEndRecord) {
        let name = "GoLiveTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let kept = SessionEndRecord(defaults: defaults)
        return (AppRootModel(sessionEnds: kept, ledger: ledger), kept)
    }

    /// A manager that acts as nobody, as someone else, or on a session that ended since it
    /// signed in, and the window does not go live. It went live on the ledger's count
    /// whatever its manager had.
    func testAWindowGoesLiveOnlyOnTheSessionItsManagerHas() {
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger)
        XCTAssertFalse(root.goLive(account, now: nil), "the manager acts as nobody")
        XCTAssertFalse(root.goLive(account, now: (someoneElse, ledger.ended)), "or as someone else")
        let signedInUnder = ledger.ended
        ledger.endSession()   // another window signed out, or Microsoft ended it, meanwhile
        XCTAssertFalse(root.goLive(account, now: (account, signedInUnder)), "a session that has ended since")
        XCTAssertEqual(root.mode, .signedOut)

        XCTAssertTrue(root.goLive(account, now: (account, ledger.ended)))
        XCTAssertEqual(root.mode, .live(account))
        XCTAssertEqual(root.showingSession, ledger.ended, "showing the session its manager has")
    }

    /// A sign-in in this window that another window's sign-out overtook says so. It said
    /// "Sign-in didn't complete. Check your connection and try again" (R2-4).
    func testASignInOvertakenByASignOutElsewhereSaysSo() async {
        let ledger = SharedSessionLedger()
        let (root, _) = window(ledger)
        root.inFrontStandIn = { true }
        let began = ledger.ended
        ledger.endSession()   // signed out in another window while Microsoft's sign-in was open
        await root.signInOvertaken(since: began)
        XCTAssertEqual(root.signInError, AppRootModel.signInOvertakenLine)
        XCTAssertFalse(root.signInError?.lowercased().contains("connection") ?? true)
    }

    /// Overtaken by Microsoft's end of the session instead, it says Microsoft's sentence,
    /// waiting to be acted on or acted on already in another window.
    func testASignInOvertakenByMicrosoftsEndSaysWhy() async throws {
        let msal = SessionStanding.AnswerKeys(
            domain: "MSALErrorDomain", codes: "MSALSTSErrorCodesKey", description: "MSALErrorDescriptionKey",
            oauthError: "MSALOAuthErrorKey", subError: "MSALOAuthSubErrorKey")
        let refused = NSError(domain: "MSALErrorDomain", code: -50002, userInfo: [
            "MSALOAuthErrorKey": "invalid_grant", "MSALOAuthSubErrorKey": "bad_token"])
        for actedOnElsewhere in [false, true] {
            let ledger = SharedSessionLedger()
            let (root, kept) = window(ledger)
            root.inFrontStandIn = { true }
            root.eraseStandIn = { true }
            let began = ledger.ended
            _ = kept.hear(refused, keys: msal, askedIn: home, home: home,
                          ask: ledger.ask(through: .read, interactive: false), ledger: ledger)
            ledger.endSession()
            if actedOnElsewhere { kept.actedOn(try XCTUnwrap(kept.claim())) }
            await root.signInOvertaken(since: began)
            XCTAssertEqual(root.signInError, SessionStanding.endedSentence, "acted on elsewhere: \(actedOnElsewhere)")
        }
    }
}

// MARK: - the login prompt outlasts the erase

@MainActor
final class LoginPromptOutlastsTheEraseTests: XCTestCase {

    /// The app's own erase removes every setting but the record that Microsoft ended a
    /// session, so the next sign-in after an erase still asks for credentials: before anyone
    /// has signed in since, at the sign-in screen, and after, at the first sign-in through
    /// each other registration.
    func testTheNextSignInAfterAnEraseStillAsksForCredentials() throws {
        for signedInSince in [false, true] {
            let name = "LoginPromptOutlastsTheEraseTests." + UUID().uuidString
            let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
            addTeardownBlock { defaults.removePersistentDomain(forName: name) }
            let kept = SessionEndRecord(defaults: defaults)
            kept.keep(.disabled)
            kept.actedOn(try XCTUnwrap(kept.claim()))
            if signedInSince { kept.signedIn(askedFor: kept.promptAtSignIn) }
            defaults.set(true, forKey: "readRoute.moved")

            AppProtection.eraseSettings(in: defaults, domain: name)

            XCTAssertNil(defaults.object(forKey: "readRoute.moved"), "the erase ran")
            let relaunched = SessionEndRecord(defaults: UserDefaults(suiteName: name))
            XCTAssertEqual(relaunched.promptAtSignIn, signedInSince ? .usual : .credentials)
            XCTAssertEqual(relaunched.prompt(registrationHoldsThePerson: false), .credentials)
        }
    }
}

// MARK: - an Intune wipe through any window that still exists (fix 5a's third review, R3-5)

final class WipeThroughAnyWindowTests: XCTestCase {
    private final class Window {}
    private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                      username: "admin@contoso.com", objectId: "aaaaaaaa-0000-4000-8000-000000000001")
    private let someoneElse = AdminAccount(id: "bbbbbbbb-0000-4000-8000-000000000002." + home, tenantId: home,
                                           username: "other@contoso.com", objectId: "bbbbbbbb-0000-4000-8000-000000000002")

    /// The window prepared last was closed: the wipe goes through one that is still open. It
    /// held only that window's root, weakly, so it erased nothing and answered false.
    func testTheWipeGoesThroughAWindowThatStillExists() throws {
        let open = Window()
        let objectId = try XCTUnwrap(person.objectId)
        let chosen = SessionAuth.windowToErase(among: [(root: open, signedInAs: nil), (root: nil, signedInAs: person)],
                                               for: objectId)
        XCTAssertTrue(chosen === open, "the closed window, prepared last, is passed over")
    }

    /// The window signed in as the person Intune names comes first; otherwise any open one;
    /// with none open, nothing, and the wipe answers false.
    func testTheWindowSignedInAsThePersonComesFirst() throws {
        let signedOut = Window(), other = Window(), theirs = Window()
        let objectId = try XCTUnwrap(person.objectId).uppercased()
        let chosen = SessionAuth.windowToErase(
            among: [(root: signedOut, signedInAs: nil), (root: other, signedInAs: someoneElse), (root: theirs, signedInAs: person)],
            for: objectId)
        XCTAssertTrue(chosen === theirs)
        let anyOpen = SessionAuth.windowToErase(among: [(root: signedOut, signedInAs: nil), (root: other, signedInAs: someoneElse)],
                                                for: objectId)
        XCTAssertTrue(anyOpen === signedOut)
        let none = SessionAuth.windowToErase(among: [(root: Window?.none, signedInAs: person)], for: objectId)
        XCTAssertNil(none)
    }
}

// MARK: - the diagnostics record of a Graph 401 (fix 3's last review)

final class GraphDiagnosticsOutcomeTests: XCTestCase {

    /// A GraphClient 401 is recorded as not authorized, as the module records it. It was
    /// recorded as consent required, which says a permission was missing.
    func testA401IsRecordedAsNotAuthorized() {
        XCTAssertEqual(GraphDiagnostics.outcome(for: 401), .notAuthorized)
        XCTAssertEqual(GraphDiagnostics.outcome(for: 403), .notAuthorized)
        XCTAssertEqual(GraphDiagnostics.outcome(for: 200), .success)
        XCTAssertEqual(GraphDiagnostics.outcome(for: nil), .transportError)
    }
}
