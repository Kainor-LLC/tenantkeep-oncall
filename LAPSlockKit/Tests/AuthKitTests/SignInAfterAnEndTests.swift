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
        XCTAssertFalse(ledger.isSigningIn)
        XCTAssertNil(ledger.lastSignIn)

        let silent = ledger.ask(through: .read, interactive: false)
        XCTAssertFalse(ledger.isSigningIn, "a silent request is not a sign-in")
        _ = ledger.answered(silent, by: person, at: finished)
        XCTAssertNil(ledger.lastSignIn)

        let signIn = ledger.ask(through: .roleActivation, interactive: true)
        XCTAssertTrue(ledger.isSigningIn)
        _ = ledger.answered(signIn, by: person, at: finished)
        XCTAssertFalse(ledger.isSigningIn)
        XCTAssertEqual(ledger.lastSignIn, finished)

        let cancelled = ledger.ask(through: .read, interactive: true)
        XCTAssertTrue(ledger.isSigningIn)
        _ = ledger.unanswered(cancelled)
        XCTAssertFalse(ledger.isSigningIn)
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
        init(actingAs: String?) { self.actingAs = actingAs }
        func letGo() { actingAs = nil }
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
                })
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
