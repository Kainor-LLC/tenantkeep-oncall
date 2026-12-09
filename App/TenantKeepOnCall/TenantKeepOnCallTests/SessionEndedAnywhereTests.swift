import XCTest
import AuthKit
import NotificationsKit
@testable import TenantKeepOnCall

// An ended session is acted on wherever Microsoft says so: fix 5a of the session-ended fixes
// (CAE-PLAN.md, section 6). Whichever request heard Microsoft end the session, the session
// check, a module's read, the background check or the watch's background launch, it is kept
// (`SessionEndRecord`, run in the package's SessionEndedAnywhereTests), and these run what
// the app does with it: the next time it is in front it says why and, for a disabled or
// deleted account, erases, once, and marks it done only once the erase has returned. Nothing
// is acted on in the background. Every window that was showing the session says why; a
// sign-out elsewhere says nothing; the demo is left alone. A sign-in acts on a waiting end
// first. The background check pauses only when Microsoft says a sign-in is needed, and says
// why it cannot check when the restore finds nobody.
//
// No test here erases the copy of the app on the simulator it runs in: the erase is stood in
// for (`AppRootModel.eraseStandIn`), and what it leaves is run on settings of the test's own.
// Each test has a ledger of its own, so nothing it ends reaches the app hosting the tests.

private let home = "11111111-1111-4111-8111-111111111111"

/// MSAL 1.9.0's key names, as `MSALError.m` defines them.
private let msal = SessionStanding.AnswerKeys(
    domain: "MSALErrorDomain", codes: "MSALSTSErrorCodesKey", description: "MSALErrorDescriptionKey",
    oauthError: "MSALOAuthErrorKey", subError: "MSALOAuthSubErrorKey")

/// A refresh token Entra refused, as MSAL hands it back.
private func refused(subError: String? = nil, codes: [Int]? = nil) -> NSError {
    var info: [String: Any] = ["MSALErrorDescriptionKey": "User interaction is required", "MSALOAuthErrorKey": "invalid_grant"]
    if let subError { info["MSALOAuthSubErrorKey"] = subError }
    if let codes { info["MSALSTSErrorCodesKey"] = codes.map { NSNumber(value: $0) } }
    return NSError(domain: "MSALErrorDomain", code: -50002, userInfo: info)
}

@MainActor
final class SessionEndActedOnInFrontTests: XCTestCase {
    private let account = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                       username: "admin@contoso.com")

    private func record() -> (SessionEndRecord, String) {
        let name = "SessionEndActedOnInFrontTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        return (SessionEndRecord(defaults: defaults), name)
    }

    /// What a sign-in manager keeps when Microsoft's refusal reaches it first, read as the
    /// manager reads it, for the session `ledger` says is going on.
    private func heard(_ refusal: NSError, in tenant: String = home, into kept: SessionEndRecord, ledger: SharedSessionLedger) {
        _ = kept.hear(refusal, keys: msal, askedIn: tenant, home: home,
                      ask: ledger.ask(through: .read, interactive: false), ledger: ledger)
    }

    private final class Erasures { var count = 0 }

    /// A window's root, keeping answers in `kept`, its sessions in `ledger`, with the erase
    /// and "in front" stood in for.
    private func window(keeping kept: SessionEndRecord, ledger: SharedSessionLedger,
                        inFront: @escaping @MainActor () -> Bool = { true }) -> (AppRootModel, Erasures) {
        let root = AppRootModel(sessionEnds: kept, ledger: ledger)
        let erasures = Erasures()
        root.eraseStandIn = { erasures.count += 1; return true }
        root.inFrontStandIn = inFront
        return (root, erasures)
    }

    private func signedIn(keeping kept: SessionEndRecord, ledger: SharedSessionLedger = SharedSessionLedger(),
                          inFront: @escaping @MainActor () -> Bool = { true }) -> (AppRootModel, Erasures) {
        let (root, erasures) = window(keeping: kept, ledger: ledger, inFront: inFront)
        root.beginShowing(account)
        return (root, erasures)
    }

    /// Waits until `condition` holds, failing at the line that waited after 2 seconds.
    private func waitUntil(file: StaticString = #filePath, line: UInt = #line, _ condition: () -> Bool) async throws {
        await waitFor(within: .seconds(2), every: .milliseconds(10), file: file, line: line, condition)
    }

    // MARK: - in front

    func testAnEndHeardInTheBackgroundIsActedOnInFrontWithTheSentence() async {
        let (kept, _) = record()
        heard(refused(subError: "bad_token"), into: kept, ledger: SharedSessionLedger())
        let (root, erasures) = signedIn(keeping: kept)

        let acted = await root.actOnRecordedEnd(for: account)
        XCTAssertTrue(acted)
        XCTAssertEqual(root.mode, .signedOut, "the session ends")
        XCTAssertEqual(root.signInError, SessionStanding.endedSentence)
        XCTAssertEqual(erasures.count, 0, "a revoke erases nothing")
        XCTAssertNil(kept.pending, "acted on")
        XCTAssertEqual(kept.last, .ended, "and still kept, for the next sign-in")
    }

    func testADisabledOrDeletedAccountHeardInTheBackgroundIsErasedInFront() async throws {
        for (refusal, standing) in [(refused(codes: [50057]), SessionStanding.disabled), (refused(codes: [50034]), .removed)] {
            let (kept, _) = record()
            heard(refusal, into: kept, ledger: SharedSessionLedger())
            let (root, erasures) = signedIn(keeping: kept)
            let acted = await root.actOnRecordedEnd(for: account)
            XCTAssertTrue(acted)
            XCTAssertEqual(erasures.count, 1, "erased, as for an Intune wipe: \(standing)")
            XCTAssertEqual(root.mode, .signedOut)
            XCTAssertEqual(root.signInError, try XCTUnwrap(standing.sentence))
            XCTAssertEqual(kept.last, standing)
        }
    }

    func testItIsActedOnOnce() async {
        let (kept, _) = record()
        heard(refused(codes: [50057]), into: kept, ledger: SharedSessionLedger())
        let (root, erasures) = signedIn(keeping: kept)
        let first = await root.actOnRecordedEnd(for: account)
        root.signInError = nil
        let again = await root.actOnRecordedEnd(for: account)
        XCTAssertTrue(first)
        XCTAssertFalse(again)
        XCTAssertEqual(erasures.count, 1)
        XCTAssertNil(root.signInError, "nothing said twice")

        // Another window acting on the same record finds nothing left to act on.
        let (other, otherErasures) = signedIn(keeping: kept)
        let acted = await other.actOnRecordedEnd(for: account)
        XCTAssertFalse(acted)
        XCTAssertEqual(otherErasures.count, 0)
    }

    /// The next time the app comes to the front, the end is acted on before anything else.
    func testComingToTheFrontActsOnIt() async throws {
        let (kept, _) = record()
        heard(refused(subError: "bad_token", codes: [50057]), into: kept, ledger: SharedSessionLedger())
        let (root, erasures) = signedIn(keeping: kept)
        root.cameToFront()
        defer { root.wentToBackground() }
        try await waitUntil { erasures.count > 0 }
        XCTAssertEqual(erasures.count, 1)
        XCTAssertEqual(root.signInError, SessionStanding.disabled.sentence)
        XCTAssertNil(kept.pending)
    }

    /// Nothing kept, nothing done.
    func testWithNothingKeptNothingHappens() async {
        let (kept, _) = record()
        let (root, erasures) = signedIn(keeping: kept)
        let acted = await root.actOnRecordedEnd(for: account)
        XCTAssertFalse(acted)
        XCTAssertEqual(root.mode, .live(account))
        XCTAssertNil(root.signInError)
        XCTAssertEqual(erasures.count, 0)
    }

    /// A customer organization's answer without `bad_token`, a disabled or removed code
    /// included, is never kept, so the app has nothing to act on. A customer's refusal of the
    /// shared refresh token, `bad_token` with any code, a disabled or removed one included,
    /// ends the session and erases nothing (Connor, 2026-11-26, both decisions). The sign-in
    /// screen says the end was heard in a customer, not the home sentence (third review,
    /// W4); the same refusal heard at home still gets the home sentence.
    func testACustomersAnswerNeverErases() async throws {
        let contoso = "22222222-2222-4222-8222-222222222222"
        for disabled in [refused(codes: [50057]), refused(codes: [50034])] {
            let (kept, _) = record()
            heard(disabled, in: contoso, into: kept, ledger: SharedSessionLedger())
            let (root, erasures) = signedIn(keeping: kept)
            let acted = await root.actOnRecordedEnd(for: account)
            XCTAssertFalse(acted)
            XCTAssertEqual(erasures.count, 0)
            XCTAssertEqual(root.mode, .live(account))
        }
        for sharedToken in [refused(subError: "bad_token"), refused(subError: "bad_token", codes: [50034]),
                            refused(subError: "bad_token", codes: [50057])] {
            let (kept, _) = record()
            heard(sharedToken, in: contoso, into: kept, ledger: SharedSessionLedger())
            let (root, erasures) = signedIn(keeping: kept)
            let acted = await root.actOnRecordedEnd(for: account)
            XCTAssertTrue(acted)
            XCTAssertEqual(erasures.count, 0, "a customer's answer never erases")
            XCTAssertEqual(root.mode, .signedOut)
            XCTAssertEqual(root.signInError, SessionStanding.endedInCustomerSentence)
            XCTAssertEqual(kept.last, .endedInCustomer)
        }
        let (kept, _) = record()
        heard(refused(subError: "bad_token"), into: kept, ledger: SharedSessionLedger())
        let (root, erasures) = signedIn(keeping: kept)
        let acted = await root.actOnRecordedEnd(for: account)
        XCTAssertTrue(acted)
        XCTAssertEqual(erasures.count, 0)
        XCTAssertEqual(root.signInError, SessionStanding.endedSentence, "heard at home: the home sentence")
    }

    // MARK: - a screen's control after an ended session (fix 8, from fix 5b's review, R2-4)

    /// The control the BitLocker list and Privileged Access offer beside the ended sentence,
    /// tapped while the window is still live. An end waiting is acted on: the window ends,
    /// says why, and a disabled account is erased.
    func testTheControlAfterAnEndActsOnTheEndWaiting() async throws {
        for (refusal, standing, erased) in [(refused(subError: "bad_token"), SessionStanding.ended, 0),
                                            (refused(codes: [50057]), .disabled, 1)] {
            let (kept, _) = record()
            let ledger = SharedSessionLedger()
            let (root, erasures) = signedIn(keeping: kept, ledger: ledger)
            heard(refusal, into: kept, ledger: ledger)
            ledger.endSession()   // where the refusal was heard
            await root.signInAfterSessionEnded()
            XCTAssertEqual(root.mode, .signedOut, "\(standing)")
            XCTAssertEqual(root.signInError, try XCTUnwrap(standing.sentence))
            XCTAssertEqual(erasures.count, erased, "\(standing)")
            XCTAssertNil(kept.pending, "acted on")
        }
    }

    /// The same tap, with the end acted on already in another window: this window's session
    /// ends and says why, with nothing erased again. Never the sign-in screen's sign-in over
    /// a live session, which acted on nothing here and left the window live, showing a
    /// session that had ended (fix 5b's review, R2-4).
    func testTheControlAfterAnEndActedOnElsewhereEndsThisWindowAndSignsNobodyIn() async throws {
        let (kept, _) = record()
        let ledger = SharedSessionLedger()
        let (root, erasures) = signedIn(keeping: kept, ledger: ledger)
        heard(refused(codes: [50057]), into: kept, ledger: ledger)
        ledger.endSession()
        kept.actedOn(try XCTUnwrap(kept.claim()))   // another window took it and erased
        await root.signInAfterSessionEnded()
        XCTAssertEqual(root.mode, .signedOut, "the window does not stay live")
        XCTAssertEqual(root.signInError, SessionStanding.disabled.sentence, "and says why")
        XCTAssertEqual(erasures.count, 0, "nothing erased twice")
    }

    // MARK: - not in front (R1-1)

    /// Nothing is acted on, taken, or erased from the background: the window's session ends,
    /// since its sign-in manager acts as nobody now, and the answer waits for the app to be
    /// in front, where it is acted on once.
    func testNothingIsActedOnOrErasedInTheBackground() async throws {
        let (kept, _) = record()
        let ledger = SharedSessionLedger()
        var inFront = false
        let (root, erasures) = signedIn(keeping: kept, ledger: ledger, inFront: { inFront })
        root.observeSessionEnds()

        heard(refused(codes: [50057]), into: kept, ledger: ledger)
        let direct = await root.actOnRecordedEnd(for: account)
        XCTAssertFalse(direct, "nothing acted on from the background")

        ledger.endSession()   // the background check's manager ended the session
        try await waitUntil { root.mode == .signedOut }
        XCTAssertEqual(root.mode, .signedOut, "the window stops reading as if signed in")
        XCTAssertEqual(root.signInError, SessionStanding.disabled.sentence, "and says why when it is next seen")
        XCTAssertEqual(erasures.count, 0, "nothing erased from the background")
        XCTAssertEqual(kept.pending, .disabled, "the answer waits")

        root.cameToFront()   // a scene that comes to the front while iOS still says background
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(erasures.count, 0)
        root.wentToBackground()

        inFront = true
        root.cameToFront()
        defer { root.wentToBackground() }
        try await waitUntil { erasures.count > 0 }
        XCTAssertEqual(erasures.count, 1, "erased once in front: nothing had taken it in the background")
        XCTAssertEqual(root.signInError, SessionStanding.disabled.sentence)
        XCTAssertNil(kept.pending)
    }

    // MARK: - marked only once acted on (R1-2)

    /// The answer stays waiting, for this process and for the next launch, until the erase
    /// has returned. An erase that returns incomplete is marked all the same, so the sign-in
    /// that follows is not erased again at every launch.
    func testTheAnswerIsMarkedActedOnOnlyOnceTheEraseHasReturned() async throws {
        for complete in [true, false] {
            let (kept, name) = record()
            heard(refused(codes: [50057]), into: kept, ledger: SharedSessionLedger())
            let (root, _) = signedIn(keeping: kept)
            var during: [SessionStanding?] = []
            root.eraseStandIn = {
                during.append(kept.pending)
                during.append(SessionEndRecord(defaults: UserDefaults(suiteName: name)).pending)
                return complete
            }
            await root.actOnRecordedEnd(for: account)
            XCTAssertEqual(during, [.disabled, .disabled], "still waiting during the erase, here and for a relaunch")
            XCTAssertNil(kept.pending)
            XCTAssertNil(SessionEndRecord(defaults: UserDefaults(suiteName: name)).pending, "a relaunch finds it done")
        }
    }

    // MARK: - windows (R1-5)

    /// Every window that was showing the session Microsoft ended says why, wherever it was
    /// acted on; it is acted on once; the demo neither acts nor leaves the demo.
    func testEveryWindowShowingTheSessionSaysWhy() async throws {
        for (refusal, standing) in [(refused(subError: "bad_token"), SessionStanding.ended),
                                    (refused(codes: [50057]), .disabled)] {
            let (kept, _) = record()
            let ledger = SharedSessionLedger()
            let (first, firstErasures) = signedIn(keeping: kept, ledger: ledger)
            let (second, secondErasures) = signedIn(keeping: kept, ledger: ledger)
            let (demo, demoErasures) = window(keeping: kept, ledger: ledger)
            demo.mode = .demo
            for root in [first, second, demo] { root.observeSessionEnds() }

            // Microsoft's end, heard by a manager in the process, which ends the session.
            heard(refusal, into: kept, ledger: ledger)
            ledger.endSession()
            try await waitUntil { first.mode == .signedOut && second.mode == .signedOut && kept.pending == nil }
            try await Task.sleep(for: .milliseconds(100))

            XCTAssertEqual(first.signInError, standing.sentence, "\(standing)")
            XCTAssertEqual(second.signInError, standing.sentence, "\(standing)")
            XCTAssertEqual(firstErasures.count + secondErasures.count, standing.erases ? 1 : 0, "once, across the windows")
            XCTAssertEqual(demo.mode, .demo)
            XCTAssertNil(demo.signInError)
            XCTAssertEqual(demoErasures.count, 0)
            XCTAssertNil(kept.pending)
        }
    }

    /// The demo shows no one's session: coming to the front in it acts on nothing and
    /// leaves it in the demo, and the answer waits for a window that is not in it.
    func testTheDemoNeitherActsNorLeavesTheDemo() async throws {
        let (kept, _) = record()
        heard(refused(codes: [50057]), into: kept, ledger: SharedSessionLedger())
        let (demo, erasures) = window(keeping: kept, ledger: SharedSessionLedger())
        demo.mode = .demo
        let acted = await demo.actOnRecordedEnd(for: nil)
        XCTAssertFalse(acted)
        demo.cameToFront()
        try await Task.sleep(for: .milliseconds(100))
        demo.wentToBackground()
        XCTAssertEqual(demo.mode, .demo)
        XCTAssertNil(demo.signInError)
        XCTAssertEqual(erasures.count, 0)
        XCTAssertEqual(kept.pending, .disabled)
    }

    /// A sign-out in another window ends this window's session and says nothing, also after
    /// an earlier end that Microsoft made and the app acted on.
    func testASignOutElsewhereEndsTheSessionAndSaysNothing() async throws {
        let (kept, _) = record()
        let ledger = SharedSessionLedger()
        let (first, _) = signedIn(keeping: kept, ledger: ledger)
        let (second, _) = signedIn(keeping: kept, ledger: ledger)
        for root in [first, second] { root.observeSessionEnds() }

        heard(refused(subError: "bad_token"), into: kept, ledger: ledger)
        ledger.endSession()
        try await waitUntil { first.mode == .signedOut && second.mode == .signedOut && kept.pending == nil }

        // Both sign in again; then a sign-out in a third window.
        for root in [first, second] { root.signInError = nil; root.beginShowing(account) }
        ledger.endSession()
        try await waitUntil { first.mode == .signedOut && second.mode == .signedOut }
        XCTAssertEqual(first.mode, .signedOut)
        XCTAssertEqual(second.mode, .signedOut)
        XCTAssertNil(first.signInError, "a sign-out is not Microsoft's end")
        XCTAssertNil(second.signInError)
    }

    // MARK: - signed-out windows (R3-2)

    /// This fix's third review, R3-2: a window that is signed out, restoring or newly
    /// opened, when another window has acted on Microsoft's end, says why too, and nothing is
    /// erased twice. False says there was nothing left to act on, so a tap on Sign in there
    /// goes on to sign in.
    func testASignedOutWindowSaysWhyAfterAnotherActedOnTheEnd() async {
        for (refusal, standing) in [(refused(subError: "bad_token"), SessionStanding.ended),
                                    (refused(codes: [50057]), .disabled)] {
            let (kept, _) = record()
            let ledger = SharedSessionLedger()
            heard(refusal, into: kept, ledger: ledger)
            let (first, firstErasures) = signedIn(keeping: kept, ledger: ledger)
            let (second, secondErasures) = window(keeping: kept, ledger: ledger)

            let firstActed = await first.actOnRecordedEnd(for: account)
            let secondActed = await second.actOnRecordedEnd(for: nil)
            XCTAssertTrue(firstActed)
            XCTAssertFalse(secondActed, "nothing left to act on: \(standing)")
            XCTAssertEqual(second.mode, .signedOut)
            XCTAssertEqual(second.signInError, standing.sentence, "\(standing)")
            XCTAssertEqual(firstErasures.count, standing.erases ? 1 : 0)
            XCTAssertEqual(secondErasures.count, 0, "erased once")
        }
    }

    /// The same while the first window is still erasing: the second finds the answer waiting
    /// and taken. A restore there, or a tap on Sign in, says why and erases nothing.
    func testASignedOutWindowSaysWhyWhileAnotherIsStillActingOnIt() async {
        let (kept, _) = record()
        let ledger = SharedSessionLedger()
        heard(refused(codes: [50057]), into: kept, ledger: ledger)
        let (first, firstErasures) = signedIn(keeping: kept, ledger: ledger)
        let (second, secondErasures) = window(keeping: kept, ledger: ledger)
        var restored: (acted: Bool, said: String?)?
        var tapped: String?
        first.eraseStandIn = {
            firstErasures.count += 1
            let acted = await second.actOnRecordedEnd(for: nil)
            restored = (acted, second.signInError)
            second.signInError = nil
            await second.signIn()
            tapped = second.signInError
            return true
        }
        await first.actOnRecordedEnd(for: account)
        XCTAssertEqual(restored?.acted, true, "still waiting, and taken")
        XCTAssertEqual(restored?.said, SessionStanding.disabled.sentence)
        XCTAssertEqual(tapped, SessionStanding.disabled.sentence)
        XCTAssertEqual(firstErasures.count, 1)
        XCTAssertEqual(secondErasures.count, 0, "erased once")
        XCTAssertEqual(first.signInError, SessionStanding.disabled.sentence)
        XCTAssertNil(kept.pending)
    }

    /// Not from what is kept alone: once someone has signed in again since, a window that is
    /// signed out after a sign-out says nothing about the earlier end.
    func testAfterASignInAgainASignedOutWindowSaysNothingOfTheEarlierEnd() async {
        let (kept, _) = record()
        let ledger = SharedSessionLedger()
        heard(refused(subError: "bad_token"), into: kept, ledger: ledger)
        let (first, _) = signedIn(keeping: kept, ledger: ledger)
        await first.actOnRecordedEnd(for: account)

        first.signInError = nil
        first.beginShowing(account)   // signed in again
        ledger.endSession()           // and signed out
        let (opened, erasures) = window(keeping: kept, ledger: ledger)
        let acted = await opened.actOnRecordedEnd(for: nil)
        XCTAssertFalse(acted)
        XCTAssertNil(opened.signInError, "a sign-out since is not Microsoft's end")
        XCTAssertEqual(erasures.count, 0)
        XCTAssertEqual(kept.last, .ended, "though the record still holds it")
    }

    // MARK: - a sign-in (R1-6)

    /// An end kept while the app was not in front, and not acted on at launch, is acted on
    /// as the person taps Sign in, before Microsoft is asked: the sentence, and the erase for
    /// a disabled account. The next tap signs in.
    func testASignInActsOnAWaitingEndFirst() async throws {
        for (refusal, standing) in [(refused(subError: "bad_token"), SessionStanding.ended),
                                    (refused(codes: [50057]), .disabled)] {
            let (kept, _) = record()
            heard(refusal, into: kept, ledger: SharedSessionLedger())
            let (root, erasures) = window(keeping: kept, ledger: SharedSessionLedger())
            await root.signIn()
            XCTAssertEqual(root.signInError, standing.sentence)
            XCTAssertEqual(erasures.count, standing.erases ? 1 : 0)
            XCTAssertNil(kept.pending)
            XCTAssertFalse(root.isSigningIn, "Microsoft was not asked")
        }
    }

    // MARK: - the erase

    /// The erase removes every setting but Microsoft's SDK's and the record that a session
    /// ended, which the next sign-in reads.
    func testTheEraseLeavesTheRecordAndNothingElseOfTheApps() throws {
        let name = "SessionEndActedOnInFrontTests.erase." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let kept = SessionEndRecord(defaults: defaults)
        kept.keep(.disabled)
        kept.actedOn(try XCTUnwrap(kept.claim()))
        defaults.set(true, forKey: "readRoute.moved")
        defaults.set("t-home", forKey: "notifications.lastTenant")
        defaults.set(2, forKey: "notifications.unreached.t-home")
        defaults.set("sdk", forKey: "com.microsoft.intune.mam.something")

        AppProtection.eraseSettings(in: defaults, domain: name)

        XCTAssertEqual(kept.last, .disabled, "the record outlasts the erase")
        XCTAssertNil(kept.pending, "still acted on")
        XCTAssertNil(defaults.object(forKey: "readRoute.moved"))
        XCTAssertNil(defaults.object(forKey: "notifications.lastTenant"))
        XCTAssertNil(defaults.object(forKey: "notifications.unreached.t-home"))
        XCTAssertEqual(defaults.string(forKey: "com.microsoft.intune.mam.something"), "sdk")
    }
}

// MARK: - the background check

/// A signed-in person whose every silent request fails with `error`.
private final class RefusingAuth: AuthManaging, @unchecked Sendable {
    var error: Error
    init(_ error: Error) { self.error = error }
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "p." + home, tenantId: home, username: "admin@contoso.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw error }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { throw error }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Fix 3's implementer found the check pausing on every failed probe, a lost connection
/// included. It now pauses and asks for a sign-in only when Microsoft said one is needed,
/// and says why when the restore found nobody to check as (this fix's first review, R1-4).
@MainActor
final class AlertsRunnerProbeTests: XCTestCase {
    private var saved: (any NotificationPreferencesStoring, any LastSeenStoring, any AlertCheckLogging, SessionEndRecord, Bool,
                        @MainActor () async -> AlertsRunner.Plan)!
    private var prefs: InMemoryNotificationPreferencesStore!
    private var kept: SessionEndRecord!

    override func setUp() async throws {
        saved = (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds, DigestAlerts.isOn,
                 AlertsRunner.currentPlan)
        let name = "AlertsRunnerProbeTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let store = UserDefaultsLastSeenStore(defaults: defaults)
        prefs = InMemoryNotificationPreferencesStore(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: home, label: "contoso.com", enabled: true, kinds: [.serviceIncident]),
        ]))
        kept = SessionEndRecord(defaults: defaults)
        AlertsRunner.preferencesStore = prefs
        AlertsRunner.lastSeen = store
        AlertsRunner.checkLog = store
        AlertsRunner.sessionEnds = kept
        DigestAlerts.isOn = false
        // The plan allows notifications here: these are about the probe, not the plan
        // (`AlertsRunnerPlanTests` runs the plan).
        AlertsRunner.currentPlan = { .apple }
    }

    override func tearDown() async throws {
        (AlertsRunner.preferencesStore, AlertsRunner.lastSeen, AlertsRunner.checkLog, AlertsRunner.sessionEnds, DigestAlerts.isOn,
         AlertsRunner.currentPlan) = saved
    }

    private var paused: Bool { (try? prefs.load().tenant(home)?.paused) == true }

    func testALostConnectionWaitsForTheNextRunAndSaysSoAfterSeveral() async {
        let lost = RefusingAuth(AuthError.underlying("MSAL error -50000"))
        var posted: [Int] = []
        for _ in 0 ..< 4 { posted.append(await AlertsRunner.run(auth: lost)) }
        XCTAssertFalse(paused, "a lost connection pauses nothing")
        XCTAssertEqual(posted, [0, 0, 1, 0], "one line, once the third run in a row could not reach Microsoft")
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 4)

        // A sign-in Microsoft asks for afterwards still pauses, and the count starts again.
        let refused = await AlertsRunner.run(auth: RefusingAuth(AuthError.interactionRequired))
        XCTAssertEqual(refused, 1)
        XCTAssertTrue(paused)
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 0)
    }

    func testMicrosoftEndingTheSessionPausesAndAsksForASignIn() async {
        let posted = await AlertsRunner.run(auth: RefusingAuth(AuthError.sessionEnded(.home)))
        XCTAssertEqual(posted, 1)
        XCTAssertTrue(paused)
    }

    func testOnlyAnAnswerThatNeedsASignInPauses() {
        for needs in [AuthError.sessionEnded(.home), .interactionRequired, .consentRequired, .noAccount] {
            XCTAssertEqual(AlertsRunner.probeOutcome(for: needs), .needsSignIn, "\(needs)")
        }
        for waits: Error in [AuthError.underlying("MSAL error -50000"), AuthError.tenantMismatch,
                             URLError(.timedOut), URLError(.notConnectedToInternet)] {
            XCTAssertEqual(AlertsRunner.probeOutcome(for: waits), .unreachable, "\(waits)")
        }
        XCTAssertEqual(AlertsRunner.probeOutcome(for: CancellationError()), .cancelled)
    }

    /// The session ended at this run's own restore (the restore says so), or in an earlier
    /// background launch (kept): there is nobody to check as, and every organization pauses
    /// and says so, once.
    func testAnEndHeardAtTheRestorePausesAndSaysSo() async {
        let posted = await AlertsRunner.run(restore: { .nobody(AlertsRunner.probeOutcome(for: AuthError.sessionEnded(.home))) })
        XCTAssertEqual(posted, 1)
        XCTAssertTrue(paused)
        let again = await AlertsRunner.run(restore: { .nobody(.needsSignIn) })
        XCTAssertEqual(again, 0, "paused, it is not said again")
    }

    func testAnEndKeptFromAnEarlierLaunchPausesWhenNobodyIsRestored() async {
        kept.keep(.ended)
        let posted = await AlertsRunner.run(restore: { .nobody(nil) })
        XCTAssertEqual(posted, 1)
        XCTAssertTrue(paused)
    }

    /// Multifactor authentication due, or a sign-in frequency policy, met at the restore:
    /// a sign-in is needed, so the check pauses and says so.
    func testARestoreThatNeedsASignInPauses() async {
        let posted = await AlertsRunner.run(restore: { .nobody(AlertsRunner.probeOutcome(for: AuthError.interactionRequired)) })
        XCTAssertEqual(posted, 1)
        XCTAssertTrue(paused)
    }

    /// A restore that could not reach Microsoft, with the app not in memory: nothing pauses,
    /// each run counts, and the third in a row says so.
    func testARestoreThatCouldNotReachMicrosoftWaitsAndSaysSoAfterSeveral() async {
        var posted: [Int] = []
        for _ in 0 ..< 4 {
            posted.append(await AlertsRunner.run(restore: { .nobody(AlertsRunner.probeOutcome(for: AuthError.underlying("MSAL error -50000"))) }))
        }
        XCTAssertEqual(posted, [0, 0, 1, 0])
        XCTAssertFalse(paused)
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 4)
    }

    /// Fix 5a's second review, R2-4: "Couldn't reach Microsoft" was posted once for each
    /// organization at the third run, so a provider with thirty customers offline for three
    /// runs got thirty at once. One notice says it for all of them, whether the run probed
    /// each or found nobody to check as.
    func testOneNoticeSaysItForEveryOrganizationThatCouldNotBeReached() async throws {
        let customers = (1 ... 30).map { n in
            TenantAlertPreferences(tenantId: String(format: "2222%04d-2222-4222-8222-222222222222", n),
                                   label: "customer\(n).com", enabled: true, kinds: [.serviceIncident])
        }
        try prefs.save(NotificationPreferences(tenants: customers))
        let lost = RefusingAuth(AuthError.underlying("MSAL error -50000"))
        var probed: [Int] = []
        for _ in 0 ..< 4 { probed.append(await AlertsRunner.run(auth: lost)) }
        XCTAssertEqual(probed, [0, 0, 1, 0], "one notice, not thirty")
        for customer in customers { XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: customer.tenantId), 4) }

        for customer in customers { AlertsRunner.checkLog.setUnreachedRuns(0, tenantId: customer.tenantId) }
        var nobody: [Int] = []
        for _ in 0 ..< 3 {
            nobody.append(await AlertsRunner.run(restore: { .nobody(AlertsRunner.probeOutcome(for: AuthError.underlying("MSAL error -50000"))) }))
        }
        XCTAssertEqual(nobody, [0, 0, 1], "the same with nobody to check as")
    }

    func testNobodySignedInWithNoEndKeptSaysNothing() async {
        let posted = await AlertsRunner.run(restore: { .nobody(nil) })
        XCTAssertEqual(posted, 0)
        XCTAssertFalse(paused)
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 0)
    }

    /// A run that gets through starts the count again, so the line comes after several runs
    /// in a row and not after several in all (this fix's third review, R3-5). The
    /// organization's one kind was read just now, so a run that gets through reads nothing.
    func testARunThatGetsThroughStartsTheCountAgain() async throws {
        try prefs.save(NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: home, label: "contoso.com", enabled: true, kinds: [.secureScoreDrop]),
        ]))
        AlertsRunner.checkLog.setChecked(Date(), tenantId: home, kind: .secureScoreDrop)
        let lost = RefusingAuth(AuthError.underlying("MSAL error -50000"))
        var posted: [Int] = []
        for _ in 0 ..< 2 { posted.append(await AlertsRunner.run(auth: lost)) }
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 2)
        posted.append(await AlertsRunner.run(auth: AnsweringAuth()))
        XCTAssertEqual(AlertsRunner.checkLog.unreachedRuns(tenantId: home), 0, "the count starts again")
        for _ in 0 ..< 3 { posted.append(await AlertsRunner.run(auth: lost)) }
        XCTAssertEqual(posted, [0, 0, 0, 0, 0, 1], "said on the third in a row after the run that got through")
        XCTAssertFalse(paused)
    }
}

/// A signed-in person whose every silent request gets a token.
private final class AnsweringAuth: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "p." + home, tenantId: home, username: "admin@contoso.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func silentToken(scopes: [String], tenantId: String) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

// MARK: - which sign-in manager the background check and Intune ask (R3-1)

/// A sign-in manager that acts as `account`, or as nobody, as each window's does once a
/// session has ended anywhere in the process.
private final class StandInManager: AuthManaging, @unchecked Sendable {
    let account: AdminAccount?
    init(_ account: AdminAccount?) { self.account = account }
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// This fix's third review, R3-1: since this fix a sign-in manager acts as nobody once any
/// manager in the process ends a session, until its own window signs in or restores again.
/// The background check and Intune's token source held the manager of the window prepared
/// last, which may be the one still signed out. They now ask one that acts as someone.
final class SessionAuthChoiceTests: XCTestCase {
    private let person = AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + home, tenantId: home,
                                      username: "admin@contoso.com", objectId: "aaaaaaaa-0000-4000-8000-000000000001")
    private let someoneElse = AdminAccount(id: "bbbbbbbb-0000-4000-8000-000000000002." + home, tenantId: home,
                                           username: "other@contoso.com", objectId: "bbbbbbbb-0000-4000-8000-000000000002")

    /// Window 1 signed in again; window 2, prepared last, is still signed out.
    func testTheCheckAsksTheWindowThatIsSignedIn() async {
        let signedOut = StandInManager(nil), signedIn = StandInManager(person), never = StandInManager(person)
        for windows in [[signedOut, signedIn], [signedIn, signedOut]] {
            let (chosen, problem) = await SessionAuth.forCheck(windows: windows, earlier: nil) { (never, nil) }
            XCTAssertTrue(chosen === signedIn)
            XCTAssertNil(problem)
        }
    }

    /// Window 1 signed in again and was closed: the window left is signed out, and a fresh
    /// restore finds the sign-in in the caches every manager shares.
    func testAWindowSignedOutIsPassedOverForAFreshRestore() async {
        let signedOut = StandInManager(nil), restored = StandInManager(person)
        let (chosen, problem) = await SessionAuth.forCheck(windows: [signedOut], earlier: nil) { (restored, nil) }
        XCTAssertTrue(chosen === restored)
        XCTAssertNil(problem)
    }

    /// One restored by an earlier check is used while it acts as someone, after any window
    /// that does, and passed over once it acts as nobody.
    func testAnEarlierRestoreIsUsedOnlyWhileItActsAsSomeone() async {
        let signedOut = StandInManager(nil), earlier = StandInManager(person), restored = StandInManager(person)
        let kept = await SessionAuth.forCheck(windows: [signedOut], earlier: earlier) { (restored, nil) }
        XCTAssertTrue(kept.manager === earlier)
        let ended = await SessionAuth.forCheck(windows: [signedOut], earlier: StandInManager(nil)) { (restored, nil) }
        XCTAssertTrue(ended.manager === restored)
    }

    /// Nobody signed in anywhere and nobody cached: a window's manager is used, as before,
    /// so every probe finds nobody and asks for a sign-in. A fresh restore that heard why it
    /// found nobody says so, and with no window, nothing is used.
    func testNobodyAnywhere() async {
        let signedOut = StandInManager(nil)
        let asBefore = await SessionAuth.forCheck(windows: [signedOut], earlier: nil) { (nil, nil) }
        XCTAssertTrue(asBefore.manager === signedOut)
        XCTAssertNil(asBefore.problem)
        let heard = await SessionAuth.forCheck(windows: [signedOut], earlier: nil) { (nil, AuthError.sessionEnded(.home)) }
        XCTAssertNil(heard.manager)
        XCTAssertEqual(heard.problem, .sessionEnded(.home))
        let none = await SessionAuth.forCheck(windows: [StandInManager](), earlier: nil) { (nil, nil) }
        XCTAssertNil(none.manager)
        XCTAssertNil(none.problem)
    }

    /// Intune's token source asks the window that acts as the person Intune names, not the
    /// window prepared last, and finds nobody when no window does.
    func testTheTokenSourceFollowsTheWindowSignedInAsThePerson() async throws {
        let signedOut = StandInManager(nil), other = StandInManager(someoneElse), signedIn = StandInManager(person)
        let objectId = try XCTUnwrap(person.objectId)
        let found = await SessionAuth.signedIn(among: [other, signedOut, signedIn], as: objectId.uppercased())
        XCTAssertTrue(found?.manager === signedIn)
        XCTAssertEqual(found?.account, person)
        let nobody = await SessionAuth.signedIn(among: [signedOut, other], as: objectId)
        XCTAssertNil(nobody)
    }
}
