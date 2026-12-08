import XCTest
import Foundation
@testable import AuthKit

/// After a session has ended, the next sign-in asks for credentials: fix 5b of the
/// session-ended fixes (CAE-PLAN.md, section 6). Step 0's first run, on a phone with
/// Microsoft Authenticator: after a revoke, two sign-ins came back from Authenticator within
/// seconds with the token it already held, for about 39 minutes. So the sign-in after
/// Microsoft ended a session asks for credentials (`prompt=login`), on the read registration
/// and at the first sign-in through every other registration after it; a sign-in that
/// succeeds puts the sign-in screen back to its usual prompt; a sign-out by the person ends
/// it; and it reads only what fix 5a keeps, so it holds through a relaunch and an erase.
///
/// Also here, the rest of fix 5b that AuthKit holds: a sign-in that finishes counts as a
/// session check and none runs while one is open (`SessionCheck.isDue`), the end of a session
/// removes the person a refused request was asked for (R4-1), and a window goes live only on
/// the session its manager has (R4-2). The sign-in manager's own MSAL lines are not run here:
/// MSAL cannot be driven from a test.
final class SignInAfterAnEndTests: XCTestCase {

    private let home = "11111111-1111-4111-8111-111111111111"

    private let msal = SessionStanding.AnswerKeys(
        domain: "MSALErrorDomain", codes: "MSALSTSErrorCodesKey", description: "MSALErrorDescriptionKey",
        oauthError: "MSALOAuthErrorKey", subError: "MSALOAuthSubErrorKey")

    private func refused(subError: String? = nil, codes: [Int]? = nil) -> NSError {
        var info: [String: Any] = ["MSALErrorDescriptionKey": "User interaction is required", "MSALOAuthErrorKey": "invalid_grant"]
        if let subError { info["MSALOAuthSubErrorKey"] = subError }
        if let codes { info["MSALSTSErrorCodesKey"] = codes.map { NSNumber(value: $0) } }
        return NSError(domain: "MSALErrorDomain", code: -50002, userInfo: info)
    }

    private func record() -> (SessionEndRecord, UserDefaults, String) {
        let name = "SignInAfterAnEndTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        return (SessionEndRecord(defaults: defaults), defaults, name)
    }

    /// Both prompts a sign-in can ask for: the sign-in screen's, and a registration's that
    /// holds no sign-in of the person's.
    private func prompts(_ kept: SessionEndRecord) -> [SignInPrompt] {
        [kept.promptAtSignIn, kept.prompt(registrationHoldsThePerson: false)]
    }

    // MARK: - after an end

    /// Microsoft's end, heard by any silent request and read by the session check's rules,
    /// makes the next sign-in ask for credentials, on the read registration and through any
    /// other: ended, disabled or removed, acted on or not.
    func testAfterAnEndedSessionTheNextSignInAsksForCredentials() throws {
        for (refusal, standing) in [(refused(subError: "bad_token"), SessionStanding.ended),
                                    (refused(codes: [50173]), .ended),
                                    (refused(codes: [50057]), .disabled),
                                    (refused(codes: [50034]), .removed)] {
            let (kept, _, _) = record()
            let ledger = SharedSessionLedger()
            let heard = kept.hear(refusal, keys: msal, askedIn: home, home: home,
                                  ask: ledger.ask(through: .read, interactive: false), ledger: ledger)
            XCTAssertEqual(heard, standing)
            XCTAssertEqual(prompts(kept), [.credentials, .credentials], "\(standing), waiting")
            kept.actedOn(try XCTUnwrap(kept.claim()))
            XCTAssertEqual(prompts(kept), [.credentials, .credentials], "\(standing), acted on")
            XCTAssertEqual(kept.prompt(registrationHoldsThePerson: true), .usual,
                           "a registration that holds the person has had its sign-in since")
        }
    }

    /// With nothing kept, and after an answer that ends nothing, every sign-in asks as it
    /// always did.
    func testWithNoEndKeptEverySignInAsksAsUsual() {
        let (kept, _, _) = record()
        XCTAssertEqual(prompts(kept), [.usual, .usual])
        let ledger = SharedSessionLedger()
        for meaningless in [refused(codes: [50078]), refused(subError: "bad_token", codes: [70043])] {
            _ = kept.hear(meaningless, keys: msal, askedIn: home, home: home,
                          ask: ledger.ask(through: .read, interactive: false), ledger: ledger)
        }
        XCTAssertEqual(prompts(kept), [.usual, .usual])
        XCTAssertEqual(SessionEndRecord(defaults: nil).promptAtSignIn, .usual, "a store that keeps nothing")
    }

    // MARK: - after a sign-in that succeeds

    /// Once a sign-in that asked for credentials has succeeded, the sign-in screen asks as
    /// usual again. The first sign-in through each other registration in that session still
    /// asks for credentials, and once a registration holds the person it asks as usual.
    func testAfterASignInThatSucceedsTheSignInScreenAsksAsUsual() {
        let (kept, _, _) = record()
        kept.keep(.ended)
        kept.signedIn(askedFor: kept.promptAtSignIn)
        XCTAssertEqual(kept.promptAtSignIn, .usual, "the sign-in screen, once it has signed in with credentials")
        XCTAssertNil(kept.last, "the answer is done with")
        XCTAssertNil(kept.pending, "nothing to act on")
        XCTAssertEqual(kept.prompt(registrationHoldsThePerson: false), .credentials,
                       "the first sign-in through another registration after the end")
        XCTAssertEqual(kept.prompt(registrationHoldsThePerson: true), .usual)
    }

    /// A sign-in that asked as usual is not the one that follows the end: an answer kept
    /// while it was open still asks next time.
    func testASignInThatAskedAsUsualLeavesTheAnswer() {
        let (kept, _, _) = record()
        kept.keep(.ended)
        kept.signedIn(askedFor: .usual)
        XCTAssertEqual(kept.last, .ended)
        XCTAssertEqual(prompts(kept), [.credentials, .credentials])
    }

    // MARK: - sign-out

    /// An ordinary sign-out, chosen by the person, never sets it: the sign-in after it asks
    /// as it always did.
    func testAnOrdinarySignOutDoesNotSetIt() {
        let (kept, defaults, name) = record()
        kept.signedOut()
        XCTAssertEqual(prompts(kept), [.usual, .usual])
        XCTAssertTrue((defaults.persistentDomain(forName: name) ?? [:]).isEmpty, "nothing kept")
    }

    /// A sign-out ends the session that began after the end: the next session asks as usual
    /// everywhere. An end no sign-in has followed is not ended by a sign-out.
    func testASignOutEndsTheSessionThatFollowedTheEndAndNothingElse() {
        let (after, _, _) = record()
        after.keep(.ended)
        after.signedIn(askedFor: .credentials)
        after.signedOut()
        XCTAssertEqual(prompts(after), [.usual, .usual])

        let (before, _, _) = record()
        before.keep(.disabled)
        before.signedOut()
        XCTAssertEqual(prompts(before), [.credentials, .credentials], "no sign-in has followed it")
        XCTAssertEqual(before.pending, .disabled)
    }

    /// A sign-out with an answer kept and already acted on leaves it acted on: a disabled
    /// account erased once is never waiting again, in this launch or the next, so nothing
    /// erases twice. Fix 10 (fix 5b's last review, R3-2): the case above signs out before the
    /// answer is acted on, where clearing the mark changes nothing, so the guard in
    /// `signedOut()` was held by no test.
    func testASignOutLeavesAnAnswerActedOnActedOn() {
        for standing in [SessionStanding.disabled, .removed, .ended] {
            let (kept, defaults, _) = record()
            kept.keep(standing)
            XCTAssertEqual(kept.claim(), standing)
            kept.actedOn(standing)
            XCTAssertNil(kept.pending, "acted on: \(standing)")

            kept.signedOut()
            XCTAssertNil(kept.pending, "still acted on after the sign-out: \(standing)")
            XCTAssertNil(SessionEndRecord(defaults: defaults).claim(), "the next launch has nothing to act on: \(standing)")
            XCTAssertEqual(kept.last, standing, "and the answer is still kept for the next sign-in")
            XCTAssertEqual(prompts(kept), [.credentials, .credentials], "\(standing)")
        }
    }

    /// A new end in a session that began after one asks again from the sign-in screen.
    func testANewEndAfterTheSignInAsksAgain() {
        let (kept, _, _) = record()
        kept.keep(.ended)
        kept.signedIn(askedFor: .credentials)
        XCTAssertTrue(kept.keep(.ended))
        XCTAssertEqual(kept.pending, .ended, "waiting to be acted on")
        XCTAssertEqual(prompts(kept), [.credentials, .credentials])
    }

    // MARK: - a sign-in the organization refuses (fix 7)

    private struct SignOutFailed: Error {}

    /// A sign-in refused by the tenant pin is signed straight back out. It has not followed
    /// Microsoft's end and its sign-out is not the person's: the record holds what it held
    /// before that sign-in, so the next sign-in asks for credentials on the read
    /// registration and on the first sign-in through each other one. Before fix 7 the
    /// sign-in removed the answer and its sign-out the second value, and the next sign-in
    /// asked as usual.
    func testASignInRefusedByThePinLeavesTheRecordAsItWas() async throws {
        for start in ["waiting", "acted on", "signed in since", "nothing"] {
            let (kept, defaults, name) = record()
            if start != "nothing" { kept.keep(.ended) }
            if start == "acted on" || start == "signed in since" { kept.actedOn(try XCTUnwrap(kept.claim())) }
            if start == "signed in since" { kept.signedIn(askedFor: kept.promptAtSignIn) }
            let promptsBefore = prompts(kept)
            let storedBefore = (defaults.persistentDomain(forName: name) ?? [:]) as NSDictionary

            let before = kept.signedIn(askedFor: kept.promptAtSignIn)
            var signOuts = 0
            await kept.signInRefused(before) { signOuts += 1; kept.signedOut() }

            XCTAssertEqual(signOuts, 1, start)
            XCTAssertEqual(prompts(kept), promptsBefore, start)
            XCTAssertEqual((defaults.persistentDomain(forName: name) ?? [:]) as NSDictionary, storedBefore, start)
        }
        let (kept, _, _) = record()
        kept.keep(.ended)
        let before = kept.signedIn(askedFor: kept.promptAtSignIn)
        await kept.signInRefused(before) { kept.signedOut() }
        XCTAssertEqual(prompts(kept), [.credentials, .credentials], "after an end, the next sign-in asks for credentials")
        XCTAssertEqual(kept.last, .ended)
    }

    /// The same when the sign-out throws: it has still removed what it could, and the
    /// record is put back all the same.
    func testASignInRefusedWhoseSignOutThrowsIsPutBackToo() async throws {
        let (kept, _, _) = record()
        kept.keep(.disabled)
        kept.actedOn(try XCTUnwrap(kept.claim()))
        let before = kept.signedIn(askedFor: kept.promptAtSignIn)
        do {
            try await kept.signInRefused(before) { kept.signedOut(); throw SignOutFailed() }
            XCTFail("the sign-out's error reaches the caller")
        } catch is SignOutFailed {}
        XCTAssertEqual(prompts(kept), [.credentials, .credentials])
        XCTAssertEqual(kept.last, .disabled)
        XCTAssertNil(kept.pending, "acted on already: never pending again, never erased twice")
    }

    /// An answer Microsoft gave while the refused sign-in was being signed out is kept as it
    /// came, not replaced by what was there before.
    func testAnAnswerKeptDuringTheRefusalStays() async {
        let (kept, _, _) = record()
        let before = kept.signedIn(askedFor: kept.promptAtSignIn)
        await kept.signInRefused(before) { kept.signedOut(); kept.keep(.removed) }
        XCTAssertEqual(kept.pending, .removed)
        XCTAssertEqual(prompts(kept), [.credentials, .credentials])
    }

    /// After an end, a refused sign-in and then the person's own: theirs asks for
    /// credentials, and the person's sign-out after it ends the session that followed the
    /// end, as fix 5b left it. Before fix 7 their sign-in asked as usual.
    func testThePersonsOwnSignInAndSignOutAfterARefusal() async {
        let (kept, defaults, name) = record()
        kept.keep(.ended)
        await kept.signInRefused(kept.signedIn(askedFor: kept.promptAtSignIn)) { kept.signedOut() }

        let theirs = kept.promptAtSignIn
        XCTAssertEqual(theirs, .credentials, "the person the end was for is asked for credentials")
        kept.signedIn(askedFor: theirs)
        XCTAssertEqual(prompts(kept), [.usual, .credentials])
        kept.signedOut()
        XCTAssertEqual(prompts(kept), [.usual, .usual])
        XCTAssertTrue((defaults.persistentDomain(forName: name) ?? [:]).isEmpty, "nothing kept")
    }

    // MARK: - a restore the organization refuses (Q3)

    /// A session restored at launch that the tenant pin refuses is signed straight back out,
    /// and that sign-out is not the person's either: the record holds what it held before
    /// the restore. Before Q3 the restore was signed out as a sign-out chosen by the person,
    /// which cleared "the session began after an end", so the first sign-in through each
    /// other registration after it asked as usual.
    func testARestoreRefusedByThePinLeavesTheRecordAsItWas() async throws {
        for start in ["waiting", "acted on", "signed in since", "nothing"] {
            let (kept, defaults, name) = record()
            if start != "nothing" { kept.keep(.ended) }
            if start == "acted on" || start == "signed in since" { kept.actedOn(try XCTUnwrap(kept.claim())) }
            if start == "signed in since" { kept.signedIn(askedFor: kept.promptAtSignIn) }
            let promptsBefore = prompts(kept)
            let storedBefore = (defaults.persistentDomain(forName: name) ?? [:]) as NSDictionary

            let before = kept.restored()
            XCTAssertEqual((defaults.persistentDomain(forName: name) ?? [:]) as NSDictionary, storedBefore,
                           "a restore changes nothing: " + start)
            var signOuts = 0
            await kept.signInRefused(before) { signOuts += 1; kept.signedOut() }

            XCTAssertEqual(signOuts, 1, start)
            XCTAssertEqual(prompts(kept), promptsBefore, start)
            XCTAssertEqual((defaults.persistentDomain(forName: name) ?? [:]) as NSDictionary, storedBefore, start)
        }
    }

    /// After an end, the person signed in with credentials and the app was relaunched; the
    /// restore is refused by the pin. The next sign-in, and the first through each other
    /// registration after it, ask as they would have before the restore: the session going
    /// on began after the end. A sign-out the person chooses after that still ends it, as
    /// fix 5b left it.
    func testAfterARefusedRestoreTheNextSessionStillAsksForCredentialsElsewhere() async throws {
        let (kept, defaults, name) = record()
        kept.keep(.ended)
        kept.actedOn(try XCTUnwrap(kept.claim()))
        kept.signedIn(askedFor: kept.promptAtSignIn)
        XCTAssertEqual(prompts(kept), [.usual, .credentials])

        await kept.signInRefused(kept.restored()) { kept.signedOut() }

        let theirs = kept.promptAtSignIn
        kept.signedIn(askedFor: theirs)
        XCTAssertEqual(kept.prompt(registrationHoldsThePerson: false), .credentials,
                       "the first sign-in through each other registration asks for credentials")
        kept.signedOut()
        XCTAssertEqual(prompts(kept), [.usual, .usual])
        XCTAssertTrue((defaults.persistentDomain(forName: name) ?? [:]).isEmpty, "nothing kept")
    }

    // MARK: - a relaunch and an erase

    /// It is read from what fix 5a keeps, so a relaunch finds it: before the sign-in, and
    /// after it, for the first sign-in through each other registration.
    func testItHoldsAfterARelaunch() throws {
        let (before, _, name) = record()
        before.keep(.ended)
        let relaunch = { SessionEndRecord(defaults: UserDefaults(suiteName: name)) }
        XCTAssertEqual(prompts(relaunch()), [.credentials, .credentials])
        relaunch().signedIn(askedFor: .credentials)
        XCTAssertEqual(prompts(relaunch()), [.usual, .credentials])
        relaunch().signedOut()
        XCTAssertEqual(prompts(relaunch()), [.usual, .usual])
    }

    /// An erase removes every setting but the record's two (`outlastsAnErase`; the app's
    /// own erase is run in the app's tests). What is left still asks.
    func testItHoldsAfterAnErase() throws {
        for signedInSince in [false, true] {
            let (kept, defaults, name) = record()
            kept.keep(.disabled)
            kept.actedOn(try XCTUnwrap(kept.claim()))
            if signedInSince { kept.signedIn(askedFor: .credentials) }
            defaults.set(true, forKey: "readRoute.moved")
            for key in (defaults.persistentDomain(forName: name) ?? [:]).keys where !SessionEndRecord.outlastsAnErase(key) {
                defaults.removeObject(forKey: key)
            }
            XCTAssertNil(defaults.object(forKey: "readRoute.moved"), "the erase took the rest")
            let afterErase = SessionEndRecord(defaults: UserDefaults(suiteName: name))
            XCTAssertEqual(prompts(afterErase), signedInSince ? [.usual, .credentials] : [.credentials, .credentials])
        }
    }

    /// No new stored item: the same two values fix 5a keeps, whatever state it is in.
    func testNothingMoreIsKept() throws {
        let (kept, defaults, name) = record()
        kept.keep(.removed)
        kept.actedOn(try XCTUnwrap(kept.claim()))
        kept.signedIn(askedFor: .credentials)
        let stored = try XCTUnwrap(defaults.persistentDomain(forName: name))
        XCTAssertTrue(Set(stored.keys).isSubset(of: [SessionEndRecord.answerKey, SessionEndRecord.actedOnKey]))
        kept.signedOut()
        XCTAssertTrue((defaults.persistentDomain(forName: name) ?? [:]).isEmpty)
    }

    // MARK: - a sign-in that finishes counts as a check (raised by fix 2's second review)

    /// Coming back from Authenticator or Microsoft's sign-in sheet runs the session check. A
    /// forced refresh sent while the sign-in is still open sends the refresh token it is
    /// replacing, which Entra refuses after a revoke. Not while one opened in the last ten
    /// minutes is open, and a sign-in that finished counts as a check.
    func testNoCheckWhileASignInIsOpenAndAFinishedSignInCountsAsOne() {
        let now = Date()
        let gap = SessionCheck.foregroundGap
        let justOpened = now.addingTimeInterval(-5)
        XCTAssertTrue(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil, newestOpenSignIn: nil, gap: gap, now: now))
        XCTAssertFalse(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil, newestOpenSignIn: justOpened, gap: gap, now: now))
        XCTAssertFalse(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil, newestOpenSignIn: justOpened, gap: 0, now: now),
                       "not even the ten-minute check, while the sign-in is new")
        XCTAssertFalse(SessionCheck.isDue(lastCheck: nil, lastSignIn: now.addingTimeInterval(-30), newestOpenSignIn: nil,
                                          gap: gap, now: now), "a sign-in half a minute ago is a check")
        XCTAssertFalse(SessionCheck.isDue(lastCheck: now.addingTimeInterval(-30), lastSignIn: nil, newestOpenSignIn: nil,
                                          gap: gap, now: now), "as before")
        XCTAssertTrue(SessionCheck.isDue(lastCheck: now.addingTimeInterval(-600), lastSignIn: now.addingTimeInterval(-gap - 1),
                                         newestOpenSignIn: nil, gap: gap, now: now))
        XCTAssertTrue(SessionCheck.isDue(lastCheck: now, lastSignIn: now, newestOpenSignIn: nil, gap: 0, now: now),
                      "the ten-minute check asks whenever no sign-in is open")
    }

    /// The hold has a limit (this fix's second review, R2-1): a sign-in left open in another
    /// iPad window, or one whose answer never comes, stops holding the check off once it
    /// has been open for one check's interval, at the front and every ten minutes.
    func testASignInOpenLongerThanOneIntervalHoldsNoCheckOff() {
        let now = Date()
        let old = now.addingTimeInterval(-SessionCheck.signInHold - 1)
        XCTAssertEqual(SessionCheck.signInHold, SessionCheck.interval)
        XCTAssertTrue(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil, newestOpenSignIn: old, gap: 0, now: now),
                      "the ten-minute check runs past a sign-in left open")
        XCTAssertTrue(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil, newestOpenSignIn: old,
                                         gap: SessionCheck.foregroundGap, now: now))
        XCTAssertFalse(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil,
                                          newestOpenSignIn: now.addingTimeInterval(-SessionCheck.signInHold + 1),
                                          gap: 0, now: now))

        // The ledger gives the newest sign-in open: one left open long ago does not stop a new
        // one holding the check off, and once the new one answers the old one holds nothing.
        let ledger = SharedSessionLedger()
        let person = "p." + home
        XCTAssertNil(ledger.newestOpenSignIn)
        let leftOpen = ledger.ask(through: .read, interactive: true, at: old)
        XCTAssertEqual(ledger.newestOpenSignIn, old)
        let fresh = now.addingTimeInterval(-3)
        let signIn = ledger.ask(through: .roleActivation, interactive: true, at: fresh)
        XCTAssertEqual(ledger.newestOpenSignIn, fresh)
        XCTAssertFalse(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil, newestOpenSignIn: ledger.newestOpenSignIn,
                                          gap: 0, now: now))
        _ = ledger.unanswered(signIn)
        XCTAssertEqual(ledger.newestOpenSignIn, old, "the sign-in that answered is no longer open")
        XCTAssertTrue(SessionCheck.isDue(lastCheck: nil, lastSignIn: nil, newestOpenSignIn: ledger.newestOpenSignIn,
                                         gap: 0, now: now))
        _ = ledger.ask(through: .read, interactive: false, at: now)
        XCTAssertEqual(ledger.newestOpenSignIn, old, "a silent request opens no sign-in")
        _ = ledger.answered(leftOpen, by: person, at: now)
        XCTAssertNil(ledger.newestOpenSignIn)
    }

    /// The process's ledger says when a sign-in is open, through any registration, and when
    /// the last one finished with its answer used. A silent answer, a sign-in that failed
    /// and one whose session ended while it was open are not checks.
    func testTheLedgerKnowsWhenASignInIsOpenAndWhenOneFinished() {
        let ledger = SharedSessionLedger()
        let person = "p." + home
        let finished = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertNil(ledger.newestOpenSignIn)
        XCTAssertNil(ledger.lastSignIn)

        let silent = ledger.ask(through: .read, interactive: false)
        XCTAssertNil(ledger.newestOpenSignIn, "a silent request is not a sign-in")
        _ = ledger.answered(silent, by: person, at: finished)
        XCTAssertNil(ledger.lastSignIn)

        let signIn = ledger.ask(through: .roleActivation, interactive: true)
        XCTAssertNotNil(ledger.newestOpenSignIn)
        _ = ledger.answered(signIn, by: person, at: finished)
        XCTAssertNil(ledger.newestOpenSignIn)
        XCTAssertEqual(ledger.lastSignIn, finished)

        let cancelled = ledger.ask(through: .read, interactive: true)
        XCTAssertNotNil(ledger.newestOpenSignIn)
        _ = ledger.unanswered(cancelled)
        XCTAssertNil(ledger.newestOpenSignIn)
        XCTAssertEqual(ledger.lastSignIn, finished, "a sign-in that did not finish is not a check")

        let overtaken = ledger.ask(through: .read, interactive: true)
        ledger.endSession()
        _ = ledger.answered(overtaken, by: person, at: finished.addingTimeInterval(60))
        XCTAssertEqual(ledger.lastSignIn, finished, "nor one whose session ended while it was open")
    }

    // MARK: - the end removes the person the request was for (fix 5a's last review, R4-1)

    /// The actor the answers are read on: who it acts as, which a restore cut short lets go
    /// of without ending a session, and whose session each end it was told to end was for.
    private actor Owner {
        var actingAs: String?
        var endedFor: [String?] = []
        /// Who was removed from every registration and nothing else (fix 9).
        var removed: [String] = []
        init(actingAs: String?) { self.actingAs = actingAs }
        func letGo() { actingAs = nil }
        /// Runs `body` on this actor, as the sign-in manager runs its own steps (Q4).
        func run<T: Sendable>(_ body: @Sendable (isolated Owner) -> T) -> T { body(self) }
    }

    private final class Held: @unchecked Sendable {
        var done: (@Sendable (String?, Error?) -> Void)?
    }

    /// A restore cut short lets go of its person without ending a session. Its check's
    /// refusal, landing late, still ends the session of the person the request was asked
    /// for, so they are removed from every registration and no later launch restores them
    /// on the cached token. Until this fix the end step removed whoever the manager acted
    /// as when the answer came: nobody.
    func testALateRefusalEndsTheSessionOfThePersonItWasAskedFor() async throws {
        let person = "aaaaaaaa-0000-4000-8000-000000000001." + home
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: person)
        let held = Held()
        let sent = expectation(description: "sent")
        let asked = SilentRequest.Asked(ask: ledger.ask(through: .read, interactive: false), tenant: home, home: home,
                                        person: person)
        let restore = Task {
            try await requests.send(
                asked, on: owner,
                request: { (done: @escaping @Sendable (String?, Error?) -> Void) in
                    held.done = done
                    sent.fulfill()
                },
                use: { (_: isolated Owner, _: String, _: SessionLedger.Ask) in true },
                endSession: { (me: isolated Owner, whose: String?) in
                    me.endedFor.append(whose)
                    ledger.endSession()
                },
                removePerson: { (me: isolated Owner, whose: String) in me.removed.append(whose) })
        }
        await fulfillment(of: [sent], timeout: 2)
        restore.cancel()                  // the background check's deadline
        _ = try? await restore.value
        await owner.letGo()               // the restore lets go of its person
        let actingAs = await owner.actingAs
        XCTAssertNil(actingAs)

        held.done?(nil, refused(subError: "bad_token"))
        for _ in 0 ..< 200 where await owner.endedFor.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        let endedFor = await owner.endedFor
        XCTAssertEqual(endedFor, [person], "the person the request was asked for, not nobody")
        XCTAssertEqual(kept.pending, .ended)
        XCTAssertEqual(kept.promptAtSignIn, .credentials, "and the next sign-in asks for credentials")
    }

    // MARK: - a late refusal for one person ends no one else's session (fix 9)

    private let personA = "aaaaaaaa-0000-4000-8000-000000000001.11111111-1111-4111-8111-111111111111"
    private let personB = "bbbbbbbb-0000-4000-8000-000000000002.11111111-1111-4111-8111-111111111111"

    private func account(_ id: String) -> AdminAccount {
        AdminAccount(id: id, tenantId: home, username: "admin@contoso.com")
    }

    /// One silent request for `person` on `owner`, the way the sign-in manager sends it,
    /// with the manager's three steps recorded on `owner`.
    private func send(for person: String, on owner: Owner, through requests: SilentRequest,
                      request: @escaping @Sendable (@escaping @Sendable (String?, Error?) -> Void) -> Void) async throws -> String {
        let ledger = requests.ledger
        let asked = SilentRequest.Asked(ask: ledger.ask(through: .read, interactive: false), tenant: home, home: home,
                                        person: person)
        return try await requests.send(
            asked, on: owner,
            request: request,
            use: { (_: isolated Owner, _: String, _: SessionLedger.Ask) in true },
            endSession: { (me: isolated Owner, whose: String?) in
                me.endedFor.append(whose)
                ledger.endSession()
            },
            removePerson: { (me: isolated Owner, whose: String) in me.removed.append(whose) })
    }

    /// The background check's restore for A is cut short and lets go of A, `meanwhile` runs,
    /// then Microsoft's `refusal` of A's check lands with nobody waiting. Returns once the
    /// owner has acted on it, or after two seconds.
    private func restoreCutShort(for restoring: inout SignedInPerson, on owner: Owner, through requests: SilentRequest,
                                 refusal: NSError, meanwhile: () -> Void) async throws {
        let ledger = requests.ledger
        restoring.set(account(personA), in: ledger)
        let held = Held()
        let sent = expectation(description: "sent")
        let restore = Task {
            try await send(for: personA, on: owner, through: requests) { done in
                held.done = done
                sent.fulfill()
            }
        }
        await fulfillment(of: [sent], timeout: 2)
        restore.cancel()                          // the background check's deadline
        _ = try? await restore.value
        restoring.set(nil, in: ledger)            // the restore lets go of A
        await owner.letGo()
        meanwhile()
        held.done?(nil, refusal)
        for _ in 0 ..< 200 {
            let endedFor = await owner.endedFor, removed = await owner.removed
            if !endedFor.isEmpty || !removed.isEmpty { break }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    /// The remediation report of fix 5b, R2-2: a restore for A cut short, B signs in in the
    /// same ledger session, then A's late refusal lands. A is removed from every registration
    /// and nothing else changes: B's session goes on in every window, nothing is announced,
    /// nothing is kept, so no sentence, no credentials asked at B's next sign-in, no erase.
    /// Before this fix B's session was ended and told Microsoft ended it.
    func testALateRefusalForSomeoneElseRemovesOnlyThemAndEndsNothing() async throws {
        for refusal in [refused(subError: "bad_token"), refused(codes: [50057]), refused(codes: [50034])] {
            let (kept, _, _) = record()
            let ledger = SharedSessionLedger()
            let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
            let owner = Owner(actingAs: personA)
            var restoring = SignedInPerson()
            var window = SignedInPerson()
            let announced = expectation(forNotification: SharedSessionLedger.endedNotification, object: ledger)
            announced.isInverted = true

            try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refusal) {
                window.set(account(personB), in: ledger)   // B signs in in a window
            }
            await fulfillment(of: [announced], timeout: 0.2)

            let removed = await owner.removed
            let endedFor = await owner.endedFor
            XCTAssertEqual(removed, [personA], "A, from every registration")
            XCTAssertEqual(endedFor, [], "no session is ended")
            XCTAssertEqual(ledger.ended, 0)
            XCTAssertEqual(window.current(in: ledger)?.id, personB, "B's window goes on")
            XCTAssertEqual(ledger.person, personB)
            XCTAssertNil(kept.pending, "nothing to act on: no sentence, no erase")
            XCTAssertNil(kept.last)
            XCTAssertNil(kept.claim())
            XCTAssertEqual(kept.promptAtSignIn, .usual, "B's next sign-in asks as usual")
            XCTAssertEqual(kept.prompt(registrationHoldsThePerson: false), .usual)
        }
    }

    /// The same while a caller still waits for A's answer, as the background check's restore
    /// does when B signs in in a window: A is removed, nothing ends, and the caller is told
    /// nothing about the session going on.
    func testARefusalWaitedForForSomeoneElseTellsTheCallerNothingAboutTheSession() async throws {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: personA)
        var restoring = SignedInPerson()
        var window = SignedInPerson()
        restoring.set(account(personA), in: ledger)
        window.set(account(personB), in: ledger)
        let refusal = refused(subError: "bad_token")
        do {
            _ = try await send(for: personA, on: owner, through: requests) { done in done(nil, refusal) }
            XCTFail("refused")
        } catch let thrown as SilentRequest.Refused {
            XCTAssertEqual(thrown.standing, .unknown)
            XCTAssertEqual(thrown.error as NSError?, refusal)
        }
        let removed = await owner.removed
        let endedFor = await owner.endedFor
        XCTAssertEqual(removed, [personA])
        XCTAssertEqual(endedFor, [])
        XCTAssertEqual(window.current(in: ledger)?.id, personB)
        XCTAssertNil(kept.last)
    }

    /// The same late refusal, for the person of the session going on, ends it as before:
    /// every window, announced, kept for the sentence, and the next sign-in asks for
    /// credentials. Here A's restore was cut short while A was signed in in a window.
    func testALateRefusalForThePersonOfTheSessionGoingOnEndsItAsBefore() async throws {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: personA)
        var restoring = SignedInPerson()
        var window = SignedInPerson()
        let announced = expectation(forNotification: SharedSessionLedger.endedNotification, object: ledger)

        try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refused(subError: "bad_token")) {
            window.set(account(personA), in: ledger)   // A is signed in in a window
        }
        await fulfillment(of: [announced], timeout: 2)

        let removed = await owner.removed
        let endedFor = await owner.endedFor
        XCTAssertEqual(endedFor, [personA])
        XCTAssertEqual(removed, [], "the end removes them, not the removal alone")
        XCTAssertEqual(ledger.ended, 1)
        XCTAssertNil(window.current(in: ledger), "every window showing A's session ends")
        XCTAssertNil(ledger.person)
        XCTAssertEqual(kept.pending, .ended)
        XCTAssertEqual(kept.promptAtSignIn, .credentials)
    }

    /// Whose session it is, is the ledger's, shared by every manager in the process: the
    /// last person signed in or restored, kept when a manager lets go of them, cleared when
    /// a session ends (a sign-out, Microsoft's end and an erase all end it).
    func testTheLedgerKnowsWhoseSessionIsGoingOn() {
        let ledger = SharedSessionLedger()
        var restoring = SignedInPerson()
        var window = SignedInPerson()
        XCTAssertNil(ledger.person)
        XCTAssertTrue(ledger.isFor(personA), "nobody has said whose it is")

        restoring.set(account(personA), in: ledger)
        XCTAssertEqual(ledger.person, personA)
        restoring.set(nil, in: ledger)
        XCTAssertEqual(ledger.person, personA, "letting go is not the session ending")
        XCTAssertTrue(ledger.isFor(personA))

        window.set(account(personB), in: ledger)
        XCTAssertEqual(ledger.person, personB)
        XCTAssertFalse(ledger.isFor(personA))
        XCTAssertFalse(ledger.isFor(nil))
        XCTAssertTrue(ledger.isFor(personB))
        XCTAssertEqual(window.currentSession(in: ledger)?.session, ledger.ended)

        ledger.endSession()
        XCTAssertNil(ledger.person)
        XCTAssertTrue(ledger.isFor(personA))
    }

    /// Whether any manager acts as anyone is told apart from whose session the ledger names:
    /// a restore that let go of its person leaves them named with nobody acting, a second
    /// manager still acting keeps it true until it lets go too, and an end clears it (A2, R2-1).
    func testWhetherAnyoneActsIsNotWhoseSessionItIs() {
        let ledger = SharedSessionLedger()
        var restoring = SignedInPerson()
        var window = SignedInPerson()
        XCTAssertFalse(ledger.anyoneActs)

        restoring.set(account(personA), in: ledger)
        XCTAssertTrue(ledger.anyoneActs)
        restoring.set(nil, in: ledger)
        XCTAssertEqual(ledger.person, personA)
        XCTAssertFalse(ledger.anyoneActs, "a restore that let go acts as nobody")

        window.set(account(personA), in: ledger)
        restoring.set(account(personA), in: ledger)
        restoring.set(nil, in: ledger)
        XCTAssertTrue(ledger.anyoneActs, "the window still acts as A")

        ledger.endSession()
        XCTAssertFalse(ledger.anyoneActs)
    }

    // MARK: - another person's open sign-in survives a late refusal (Q4)

    /// What a sign-in manager does when its sign-in answers for `person`: the held end is
    /// decided, the ledger settles the answer, and what is still held is decided again, in
    /// the order `MSALAuthManager.acquireInteractive` runs them. Returns the ledger's answer.
    private func signInAnswers(_ ask: SessionLedger.Ask, for person: String, on owner: Owner,
                               through requests: SilentRequest) async -> LateAnswer {
        let ledger = requests.ledger
        return await owner.run { me in
            requests.signInAnswering(ask, by: person, on: me, endSession: { (me: isolated Owner, whose: String?) in
                me.endedFor.append(whose)
                ledger.endSession()
            })
            let answer = ledger.answered(ask, by: person).0
            requests.signInClosed(on: me, endSession: { (me: isolated Owner, whose: String?) in
                me.endedFor.append(whose)
                ledger.endSession()
            })
            return answer
        }
    }

    /// The same for a sign-in that came back with no answer: cancelled or failed.
    private func signInComesBackEmpty(_ ask: SessionLedger.Ask, on owner: Owner, through requests: SilentRequest) async {
        let ledger = requests.ledger
        await owner.run { me in
            _ = ledger.unanswered(ask)
            requests.signInClosed(on: me, endSession: { (me: isolated Owner, whose: String?) in
                me.endedFor.append(whose)
                ledger.endSession()
            })
        }
    }

    /// SESSION-HANDOFF.md 2026-11-28 item 3: a restore for A cut short, B's sign-in open
    /// from the sign-in screen, then A's late refusal lands, then B's sign-in answers. A is
    /// removed from every registration at once; B's sign-in completes and becomes the
    /// session: nothing is ended or announced, nothing kept, so no sentence, no credentials
    /// asked next time and no erase. Before this, A's refusal ended the session and B's
    /// answer came back late, was removed again and the sign-in failed.
    func testAnOpenSignInBySomeoneElseSurvivesALateRefusal() async throws {
        for refusal in [refused(subError: "bad_token"), refused(codes: [50057]), refused(codes: [50034])] {
            let (kept, _, name) = record()
            let ledger = SharedSessionLedger()
            let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
            let owner = Owner(actingAs: personA)
            var restoring = SignedInPerson()
            var window = SignedInPerson()
            let announced = expectation(forNotification: SharedSessionLedger.endedNotification, object: ledger)
            announced.isInverted = true
            var signIn: SessionLedger.Ask?

            try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refusal) {
                signIn = ledger.ask(through: .read, interactive: true)   // B taps Sign in
            }
            let ask = try XCTUnwrap(signIn)
            let removed = await owner.removed
            XCTAssertEqual(removed, [personA], "A, from every registration, at once")
            XCTAssertEqual(ledger.ended, 0, "nothing ends while B's sign-in is open")
            XCTAssertNil(kept.last)

            let answer = await signInAnswers(ask, for: personB, on: owner, through: requests)
            XCTAssertEqual(answer, .use, "B's sign-in is kept")
            window.set(account(personB), in: ledger)
            await fulfillment(of: [announced], timeout: 0.2)

            let endedFor = await owner.endedFor
            XCTAssertEqual(endedFor, [], "no session is ended")
            XCTAssertEqual(ledger.ended, 0)
            XCTAssertEqual(window.current(in: ledger)?.id, personB, "B's session is the one going on")
            XCTAssertEqual(ledger.person, personB)
            XCTAssertNil(kept.pending, "nothing to act on: no sentence, no erase")
            XCTAssertNil(kept.last)
            XCTAssertEqual(kept.promptAtSignIn, .usual, "B's next sign-in asks as usual")
            XCTAssertEqual(kept.prompt(registrationHoldsThePerson: false), .usual)
            let relaunch = SessionEndRecord(defaults: UserDefaults(suiteName: name))
            XCTAssertNil(relaunch.last, "what was kept while it waited is withdrawn, for the next launch too")
            XCTAssertEqual(prompts(relaunch), [.usual, .usual])

            // Nothing is left waiting to end B's session later.
            await signInComesBackEmpty(ledger.ask(through: .actions, interactive: true), on: owner, through: requests)
            let endedLater = await owner.endedFor
            XCTAssertEqual(endedLater, [])
            XCTAssertEqual(ledger.ended, 0)
        }
    }

    /// The same, when the sign-in left open is A's own: the end is carried out before A's
    /// answer is settled, so it is late and removed, as it always was, and the next
    /// sign-in asks for credentials.
    func testAnOpenSignInByTheSamePersonEndsAsBefore() async throws {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: personA)
        var restoring = SignedInPerson()
        var signIn: SessionLedger.Ask?

        try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refused(subError: "bad_token")) {
            signIn = ledger.ask(through: .read, interactive: true)
        }
        let ask = try XCTUnwrap(signIn)
        let announced = expectation(forNotification: SharedSessionLedger.endedNotification, object: ledger)
        let answer = await signInAnswers(ask, for: personA, on: owner, through: requests)
        await fulfillment(of: [announced], timeout: 2)

        XCTAssertEqual(answer, .remove, "A's answer is late and removed")
        let endedFor = await owner.endedFor
        XCTAssertEqual(endedFor, [personA])
        XCTAssertEqual(ledger.ended, 1)
        XCTAssertEqual(kept.pending, .ended)
        XCTAssertEqual(kept.answer(endingSession: 0), .ended, "the sign-in screen says Microsoft ended it")
        XCTAssertEqual(kept.promptAtSignIn, .credentials)
    }

    /// The same, when the sign-in left open is cancelled: nobody else's session began, so
    /// the end is carried out once it comes back, as it would have been without the wait.
    /// The stronger answer heard is the one kept.
    func testACancelledSignInCarriesOutTheEndHeldForIt() async throws {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: personA)
        var restoring = SignedInPerson()
        var signIn: SessionLedger.Ask?

        try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refused(codes: [50057])) {
            signIn = ledger.ask(through: .read, interactive: true)
        }
        let ask = try XCTUnwrap(signIn)
        XCTAssertEqual(ledger.ended, 0)
        let announced = expectation(forNotification: SharedSessionLedger.endedNotification, object: ledger)
        await signInComesBackEmpty(ask, on: owner, through: requests)
        await fulfillment(of: [announced], timeout: 2)

        let endedFor = await owner.endedFor
        XCTAssertEqual(endedFor, [personA])
        XCTAssertEqual(ledger.ended, 1)
        XCTAssertEqual(kept.pending, .disabled, "a disabled account is still erased at the next launch in front")
        XCTAssertEqual(kept.promptAtSignIn, .credentials)
    }

    /// A window that still shows A's session acts at once, sign-in open elsewhere or not:
    /// fix 5a's rule that every window showing the person's session acts stands, and only a
    /// session nobody shows waits.
    func testALateRefusalForASessionAWindowShowsEndsItAtOnce() async throws {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: personA)
        var restoring = SignedInPerson()
        var window = SignedInPerson()
        let announced = expectation(forNotification: SharedSessionLedger.endedNotification, object: ledger)

        try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refused(subError: "bad_token")) {
            window.set(account(personA), in: ledger)                    // A is shown in a window
            _ = ledger.ask(through: .read, interactive: true)         // a sign-in open in another
        }
        await fulfillment(of: [announced], timeout: 2)

        let endedFor = await owner.endedFor
        let removed = await owner.removed
        XCTAssertEqual(endedFor, [personA])
        XCTAssertEqual(removed, [])
        XCTAssertNil(window.current(in: ledger))
        XCTAssertEqual(kept.pending, .ended)
    }

    /// An end held for a session that ends meanwhile (a sign-out, an erase) is that
    /// session's: nobody else's sign-in became the session, so it is kept, as it was when
    /// it was kept the moment it was heard, and nothing more is ended for it afterwards
    /// (Q4's first review, R1-1).
    func testAnEndHeldForASessionThatEndsMeanwhileIsKeptWithIt() async throws {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: personA)
        var restoring = SignedInPerson()
        var signIn: SessionLedger.Ask?

        try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refused(subError: "bad_token")) {
            signIn = ledger.ask(through: .read, interactive: true)
        }
        XCTAssertNil(kept.pending)
        ledger.endSession()                                              // a sign-out elsewhere
        await signInComesBackEmpty(try XCTUnwrap(signIn), on: owner, through: requests)

        let endedFor = await owner.endedFor
        XCTAssertEqual(endedFor, [], "the session had ended already")
        XCTAssertEqual(ledger.ended, 1)
        XCTAssertEqual(kept.last, .ended)
        XCTAssertEqual(kept.pending, .ended)
        XCTAssertEqual(kept.answer(endingSession: 0), .ended, "the sign-in screen says Microsoft ended it")
        XCTAssertEqual(kept.promptAtSignIn, .credentials)
    }

    /// Q4's first review, R1-1: the process ends while an end is held, before the open
    /// sign-in has come back (force-quit, iOS ending the app while the person is in
    /// Authenticator, the Mac app quit with the sign-in window open). The next launch finds
    /// the end as it would have found it before the wait: waiting to be acted on (the
    /// sentence, and the erase for a disabled or deleted account), and the next sign-in
    /// asking for credentials. In the process that holds it, nothing reads it yet, so a
    /// return from Authenticator acts on nothing.
    func testAnEndHeldWhenTheProcessEndsIsActedOnAtTheNextLaunch() async throws {
        let cases: [(NSError, SessionStanding)] = [(refused(subError: "bad_token"), .ended),
                                                   (refused(codes: [50057]), .disabled),
                                                   (refused(codes: [50034]), .removed)]
        for (refusal, standing) in cases {
            let (kept, _, name) = record()
            let ledger = SharedSessionLedger()
            let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
            let owner = Owner(actingAs: personA)
            var restoring = SignedInPerson()

            try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refusal) {
                _ = ledger.ask(through: .read, interactive: true)        // a sign-in opens, never closes
            }
            let removed = await owner.removed
            XCTAssertEqual(removed, [personA])
            XCTAssertEqual(ledger.ended, 0)
            XCTAssertNil(kept.pending, "the process that holds it acts on nothing yet")
            XCTAssertNil(kept.claim())
            XCTAssertNil(kept.last)
            XCTAssertEqual(prompts(kept), [.usual, .usual])

            let nextLaunch = SessionEndRecord(defaults: UserDefaults(suiteName: name))
            XCTAssertEqual(nextLaunch.pending, standing, "the next launch acts on it")
            XCTAssertEqual(nextLaunch.promptAtSignIn, .credentials)
            XCTAssertEqual(nextLaunch.claim(), standing)
        }
    }

    /// What was kept before an end was held is what someone else's sign-in leaves, in the
    /// process and for the next launch: an end acted on earlier that no sign-in has followed
    /// still asks for credentials, and the held one, a disabled account here, is withdrawn,
    /// so nothing is erased (Q4's first review, R1-1).
    func testAWithdrawnEndPutsBackWhatWasKeptBefore() async throws {
        let (kept, _, name) = record()
        kept.keep(.ended)
        kept.actedOn(try XCTUnwrap(kept.claim()))
        let ledger = SharedSessionLedger()
        let requests = SilentRequest(ledger: ledger, record: kept, keys: msal)
        let owner = Owner(actingAs: personA)
        var restoring = SignedInPerson()
        var signIn: SessionLedger.Ask?

        try await restoreCutShort(for: &restoring, on: owner, through: requests, refusal: refused(codes: [50057])) {
            signIn = ledger.ask(through: .read, interactive: true)
        }
        XCTAssertNil(kept.pending, "the earlier end was acted on, and the held one is unseen")
        XCTAssertEqual(SessionEndRecord(defaults: UserDefaults(suiteName: name)).pending, .disabled)

        let answer = await signInAnswers(try XCTUnwrap(signIn), for: personB, on: owner, through: requests)
        XCTAssertEqual(answer, .use)
        for seen in [kept, SessionEndRecord(defaults: UserDefaults(suiteName: name))] {
            XCTAssertNil(seen.pending, "the disabled end is withdrawn: no erase")
            XCTAssertEqual(seen.last, .ended, "the earlier end is as it was")
            XCTAssertEqual(seen.promptAtSignIn, .credentials)
        }
    }

    /// An end held while a sign-in was open, then the session ending in the ledger (a
    /// sign-out elsewhere), then Microsoft's answer for that session asked for before
    /// anything else reads the record: the held end is carried out with that session, as
    /// Q4 decided, so the answer is Microsoft's end and not nil. Before loop task 42c the
    /// session was compared before the held end was carried out, so this first read gave
    /// nil, and a Graph read refused by the ledger then said nothing of Microsoft's end.
    func testAHeldEndIsMicrosoftsAnswerAtTheFirstReadAfterItsSessionEnds() {
        for standing in [SessionStanding.ended, .endedInCustomer, .disabled] {
            let (kept, _, _) = record()
            let ledger = SharedSessionLedger()
            let session = ledger.ended
            _ = ledger.ask(through: .read, interactive: true)          // a sign-in open
            kept.hold(standing, endingSession: session, in: ledger)
            ledger.endSession()                                         // a sign-out elsewhere
            XCTAssertEqual(kept.answer(endingSession: session), standing, "\(standing): the first read")
            XCTAssertEqual(kept.answer(endingSession: session), standing, "\(standing): and after")
            XCTAssertNil(kept.answer(endingSession: session + 1), "\(standing): not a later session's")
        }
    }

    /// While the end is still held, no session having ended since, nothing reads it: Q4's
    /// rule stands.
    func testAHeldEndIsNotMicrosoftsAnswerWhileItStillWaits() {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        _ = ledger.ask(through: .read, interactive: true)
        kept.hold(.ended, endingSession: ledger.ended, in: ledger)
        XCTAssertNil(kept.answer(endingSession: ledger.ended))
        XCTAssertNil(kept.last)
    }

    // MARK: - a window goes live on its manager's session (fix 5a's last review, R4-2)

    /// What a window goes live on: who its manager acts as and the session it signed in or
    /// restored, read together. Nothing once any manager in the process has ended a session.
    func testAManagerSaysWhichSessionItActsIn() throws {
        let account = AdminAccount(id: "p." + home, tenantId: home, username: "admin@contoso.com")
        let ledger = SharedSessionLedger()
        var person = SignedInPerson()
        XCTAssertNil(person.currentSession(in: ledger), "nobody yet")
        person.set(account, in: ledger)
        let now = try XCTUnwrap(person.currentSession(in: ledger))
        XCTAssertEqual(now.account, account)
        XCTAssertEqual(now.session, ledger.ended)
        ledger.endSession()
        XCTAssertNil(person.currentSession(in: ledger), "a session ended elsewhere: it acts as nobody")
        person.set(account, in: ledger)
        XCTAssertEqual(person.currentSession(in: ledger)?.session, ledger.ended)
    }
}
