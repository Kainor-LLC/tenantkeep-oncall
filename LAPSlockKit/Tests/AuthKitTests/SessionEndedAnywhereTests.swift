import XCTest
import Foundation
@testable import AuthKit

/// An ended session is acted on wherever Microsoft says so: fix 5a of the session-ended
/// fixes (CAE-PLAN.md, section 6). Whichever silent request hears Microsoft's refusal first,
/// the session check or any other, in front or in a background launch, waited for or
/// cancelled in flight, reads it by the session check's rules, ends the session and keeps
/// the answer, which survives a relaunch and an erase and is acted on once. A customer
/// organization's answer ends the session only when MSAL deleted the shared refresh token,
/// and never erases. Every sign-in manager in the process shares one ledger and acts as
/// nobody once any of them ends a session.
///
/// The sign-in manager sends every silent request through `SilentRequest`, which these run
/// with a request they make up, on an actor that stands in for the manager. The manager's
/// own lines that hand MSAL's request to it are held as text at the end, and are not proof.
final class SessionEndedAnywhereTests: XCTestCase {

    private let home = "11111111-1111-4111-8111-111111111111"
    private let contoso = "22222222-2222-4222-8222-222222222222"

    /// MSAL 1.9.0's domain and key names, as `MSALError.m` defines them.
    private let msal = SessionStanding.AnswerKeys(
        domain: "MSALErrorDomain", codes: "MSALSTSErrorCodesKey", description: "MSALErrorDescriptionKey",
        oauthError: "MSALOAuthErrorKey", subError: "MSALOAuthSubErrorKey")

    /// A refused refresh the way MSAL builds it: its own "User interaction is required" on
    /// top, with the OAuth error, sub-error and Entra's codes, and Entra's answer underneath.
    private func refused(subError: String? = nil, codes: [Int]? = nil) -> NSError {
        var top: [String: Any] = ["MSALErrorDescriptionKey": "User interaction is required",
                                  "MSALOAuthErrorKey": "invalid_grant"]
        var server: [String: Any] = ["MSALOAuthErrorKey": "invalid_grant"]
        if let subError { top["MSALOAuthSubErrorKey"] = subError; server["MSALOAuthSubErrorKey"] = subError }
        if let codes {
            top["MSALSTSErrorCodesKey"] = codes.map { NSNumber(value: $0) }
            server["MSALSTSErrorCodesKey"] = codes.map { NSNumber(value: $0) }
        }
        top[NSUnderlyingErrorKey] = NSError(domain: "MSALErrorDomain", code: -50000, userInfo: server)
        return NSError(domain: "MSALErrorDomain", code: -50002, userInfo: top)
    }

    /// What a request gets once another request has heard the refusal and MSAL has deleted
    /// the refresh token: MSAL's own "No token matching arguments found in the cache", an
    /// interaction required with no code and no OAuth error.
    private let nothingCached = NSError(domain: "MSALErrorDomain", code: -50002, userInfo: [
        "MSALErrorDescriptionKey": "No token matching arguments found in the cache"])

    private let offline = NSError(domain: "MSALErrorDomain", code: -50000,
                                  userInfo: [NSUnderlyingErrorKey: NSError(domain: NSURLErrorDomain, code: NSURLErrorNotConnectedToInternet)])

    private func record() -> (SessionEndRecord, UserDefaults, String) {
        let name = "SessionEndedAnywhereTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        return (SessionEndRecord(defaults: defaults), defaults, name)
    }

    // MARK: - a stand-in for the sign-in manager

    /// The actor the answers are read on, with the manager's two steps: whether a token may
    /// be used, and ending the session, which moves the ledger on as `dropSession` does.
    private actor Manager {
        var ended = 0
        /// Whose session each end was for: the person the request named.
        var endedFor: [String?] = []
        /// Who was removed and nothing else (fix 9).
        var removed: [String] = []
        var used: [String] = []
        var allowed = true
        func refuseTokens() { allowed = false }
    }

    /// The request and the answer it is to give, held until the test gives it.
    private final class Held: @unchecked Sendable {
        var done: (@Sendable (String?, Error?) -> Void)?
    }

    private struct Rig {
        let ledger: SharedSessionLedger
        let kept: SessionEndRecord
        let manager = Manager()
        let requests: SilentRequest

        func asked(in tenant: String?, home: String?, person: String? = "p") -> SilentRequest.Asked {
            SilentRequest.Asked(ask: ledger.ask(through: .read, interactive: false), tenant: tenant, home: home,
                                person: person)
        }

        /// One request through the sequence the sign-in manager uses, answered by `answer`.
        func send(_ asked: SilentRequest.Asked,
                  answer: @escaping @Sendable (@escaping @Sendable (String?, Error?) -> Void) -> Void) async throws -> String {
            let ledger = self.ledger
            return try await requests.send(
                asked, on: manager,
                request: answer,
                use: { (me: isolated Manager, token: String, _: SessionLedger.Ask) in
                    me.used.append(token)
                    return me.allowed
                },
                endSession: { (me: isolated Manager, person: String?) in
                    me.ended += 1
                    me.endedFor.append(person)
                    ledger.endSession()
                },
                removePerson: { (me: isolated Manager, person: String) in me.removed.append(person) })
        }

        /// The caller's error, or nil when a token came back.
        func failure(_ asked: SilentRequest.Asked, refusing error: Error?) async -> Error? {
            do {
                _ = try await send(asked) { done in done(nil, error) }
                return nil
            } catch {
                return error
            }
        }
    }

    private func rig() -> Rig {
        let (kept, _, _) = record()
        let ledger = SharedSessionLedger()
        return Rig(ledger: ledger, kept: kept, requests: SilentRequest(ledger: ledger, record: kept, keys: msal))
    }

    private func waitUntil(_ condition: @escaping () async -> Bool) async throws {
        for _ in 0 ..< 200 {
            if await condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    // MARK: - whichever request hears it first

    /// A module's read, the background check's probe, the watch's request or the session
    /// check itself meets the refusal while its caller waits. The caller learns what it
    /// meant, the answer is kept, and the session is ended there and then, exactly as the
    /// session check's own reading would say.
    func testARefusalWaitedForIsReadKeptAndEndsTheSession() async throws {
        let answers: [(NSError, SessionStanding)] = [
            (refused(subError: "bad_token"), .ended),
            (refused(codes: [50173]), .ended),
            (refused(subError: "bad_token", codes: [50057]), .disabled),
            (refused(codes: [50034]), .removed),
        ]
        for (refusal, expected) in answers {
            let rig = rig()
            let error = await rig.failure(rig.asked(in: home, home: home), refusing: refusal)
            let thrown = try XCTUnwrap(error as? SilentRequest.Refused, "\(expected)")
            XCTAssertEqual(thrown.standing, SessionStanding.from(refusal: refusal, keys: msal), "the session check's own rules")
            XCTAssertEqual(thrown.standing, expected)
            XCTAssertEqual(thrown.error as NSError?, refusal, "the library's own error goes on to be mapped")
            XCTAssertEqual(rig.kept.pending, expected, "kept, to be acted on")
            let ended = await rig.manager.ended
            XCTAssertEqual(ended, 1, "the session ends where it was heard")
        }
    }

    /// R1-3 of fix 1's first review: once another request has heard the end, MSAL has
    /// deleted the refresh token, and the session check that follows finds nothing to send
    /// and reads `unknown`. What the first request heard is still kept, and acted on.
    func testTheSessionCheckAfterAnotherRequestHeardTheEndLosesNothing() async throws {
        let rig = rig()
        let read = await rig.failure(rig.asked(in: home, home: home), refusing: refused(subError: "bad_token"))
        XCTAssertEqual((read as? SilentRequest.Refused)?.standing, .ended)
        let check = await rig.failure(rig.asked(in: home, home: home), refusing: nothingCached)
        XCTAssertEqual((check as? SilentRequest.Refused)?.standing, .unknown)
        XCTAssertEqual(rig.kept.pending, .ended)
        let ended = await rig.manager.ended
        XCTAssertEqual(ended, 1, "ended once, by the request that heard it")
    }

    /// A refusal that means nothing changes nothing: no network, multifactor authentication
    /// due again, a sign-in frequency policy, the cache emptied, no error at all.
    func testARefusalThatMeansNothingIsNotKeptAndEndsNothing() async throws {
        let rig = rig()
        for meaningless: Error? in [offline, refused(codes: [50078]), refused(subError: "bad_token", codes: [70043]), nothingCached, nil] {
            let error = await rig.failure(rig.asked(in: home, home: home), refusing: meaningless)
            XCTAssertEqual((error as? SilentRequest.Refused)?.standing, .unknown)
        }
        XCTAssertNil(rig.kept.pending)
        XCTAssertNil(rig.kept.last)
        let ended = await rig.manager.ended
        XCTAssertEqual(ended, 0)
    }

    /// An answer to a request from a session that has ended since, by a sign-out or an
    /// earlier end, is that session's, and is not kept to end the one going on.
    func testAnAnswerFromASessionThatHasEndedSinceIsNotKept() async throws {
        let rig = rig()
        let asked = rig.asked(in: home, home: home)
        rig.ledger.endSession()
        let error = await rig.failure(asked, refusing: refused(codes: [50057]))
        XCTAssertEqual((error as? SilentRequest.Refused)?.standing, .unknown)
        XCTAssertNil(rig.kept.pending)
        let ended = await rig.manager.ended
        XCTAssertEqual(ended, 0)
    }

    /// With no organization or no person signed in to say whose it is, nothing is kept.
    func testAnAnswerWithNoOrganizationToReadIsNotKept() async throws {
        let rig = rig()
        for asked in [rig.asked(in: nil, home: home), rig.asked(in: home, home: nil)] {
            let error = await rig.failure(asked, refusing: refused(codes: [50057]))
            XCTAssertEqual((error as? SilentRequest.Refused)?.standing, .unknown)
        }
        XCTAssertNil(rig.kept.pending)
    }

    // MARK: - a token

    /// A token waited for is the caller's when the ledger says it may be used, and
    /// otherwise the caller finds nobody signed in.
    func testATokenWaitedForIsUsedOnlyWhenTheLedgerSaysSo() async throws {
        let rig = rig()
        let token = try await rig.send(rig.asked(in: home, home: home)) { done in done("token-1", nil) }
        XCTAssertEqual(token, "token-1")
        await rig.manager.refuseTokens()
        do {
            _ = try await rig.send(rig.asked(in: home, home: home)) { done in done("token-2", nil) }
            XCTFail("a token that is not to be used is not handed on")
        } catch {
            XCTAssertEqual(error as? AuthError, .noAccount)
        }
        let used = await rig.manager.used
        XCTAssertEqual(used, ["token-1", "token-2"], "both were settled with the ledger")
    }

    // MARK: - a request cancelled in flight

    /// R2-2: the session check is cancelled when the app goes to the background, while MSAL's
    /// request is still out. Whatever waited on it stops at once, with a cancellation. MSAL's
    /// answer comes afterwards, finds nobody waiting, and is still read: kept, and the
    /// session ended, as any other would be.
    func testACancelledRequestsLateRefusalIsRead() async throws {
        let rig = rig()
        let held = Held()
        let sent = expectation(description: "sent")
        let caller = Task {
            try await rig.send(rig.asked(in: home, home: home)) { done in
                held.done = done
                sent.fulfill()
            }
        }
        await fulfillment(of: [sent], timeout: 2)
        caller.cancel()
        do {
            _ = try await caller.value
            XCTFail("the cancelled caller stops at once")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
        XCTAssertNil(rig.kept.pending, "nothing heard yet")

        // MSAL's answer, after the cancellation: the refusal that made it delete the refresh
        // token, with nobody waiting for it.
        held.done?(nil, refused(subError: "bad_token", codes: [50057]))
        try await waitUntil { await rig.manager.ended == 1 }
        XCTAssertEqual(rig.kept.pending, .disabled)
        let ended = await rig.manager.ended
        XCTAssertEqual(ended, 1)
    }

    /// The same for a token that lands late: settled with the ledger, so a refresh that
    /// comes back after its session ended is removed again (fix 4).
    func testACancelledRequestsLateTokenIsSettled() async throws {
        let rig = rig()
        let held = Held()
        let sent = expectation(description: "sent")
        let caller = Task {
            try await rig.send(rig.asked(in: home, home: home)) { done in
                held.done = done
                sent.fulfill()
            }
        }
        await fulfillment(of: [sent], timeout: 2)
        caller.cancel()
        _ = try? await caller.value
        held.done?("late", nil)
        try await waitUntil { await rig.manager.used == ["late"] }
        let used = await rig.manager.used
        XCTAssertEqual(used, ["late"])
    }

    /// Cancelled before anything was asked: nothing is asked.
    func testACallerCancelledBeforeAskingAsksNothing() async {
        let once = SilentResume<String>()
        once.cancel()
        let began = await withCheckedContinuation { (outer: CheckedContinuation<Bool, Never>) in
            Task {
                do {
                    _ = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<String, Error>) in
                        outer.resume(returning: once.begin(cont))
                    }
                } catch {}
            }
        }
        XCTAssertFalse(began)
    }

    // MARK: - a customer's organization

    /// The codes a customer's refusal is tried with: a disabled account (50057), an account
    /// the directory does not hold (50034), an account that is not a guest there (50020),
    /// two that mean nothing in the person's own organization (multifactor authentication
    /// due again, 50078; a sign-in frequency policy, 70043), a revoke (50173), and none.
    private let customerCodes: [[Int]?] = [[50057], [50034], [50020], [50078], [70043], [50173], nil]

    /// Connor, 2026-11-26, both decisions (this fix's first review, R1-3, and second, R2-1):
    /// MSAL keeps one refresh token per registration for every organization and deletes it
    /// on `invalid_grant` with `bad_token` whichever organization was asked, whatever code
    /// came with it. Heard through a request to a customer, that has ended the person's own
    /// sign-in in fact, so whatever code it carries, a disabled or removed one included: the
    /// session ends once, the answer is kept as ended in a customer, never disabled or
    /// removed, and nothing is erased.
    func testACustomersRefusalOfTheSharedRefreshTokenEndsTheSessionAndErasesNothing() async throws {
        for codes in customerCodes {
            let rig = rig()
            let error = await rig.failure(rig.asked(in: contoso, home: home), refusing: refused(subError: "bad_token", codes: codes))
            let standing = try XCTUnwrap((error as? SilentRequest.Refused)?.standing, "\(String(describing: codes))")
            XCTAssertEqual(standing, .endedInCustomer, "\(String(describing: codes))")
            XCTAssertFalse(standing.erases)
            XCTAssertEqual(rig.kept.pending, .endedInCustomer, "kept as ended, so the app says why and erases nothing")
            XCTAssertEqual(rig.kept.last, .endedInCustomer)
            let ended = await rig.manager.ended
            XCTAssertEqual(ended, 1, "ended once")
        }
    }

    /// R1-8 of fix 3's first review: a customer organization's refusal that leaves the
    /// shared refresh token in place, with no `bad_token`, ends nothing and erases nothing of
    /// the person's own session, whatever code it carries. The same disabled code from the
    /// person's own organization erases.
    func testACustomerOrganizationsDisabledOrRemovedAnswerErasesNothingAndEndsNothing() async throws {
        for codes in customerCodes {
            let rig = rig()
            let refusal = refused(codes: codes)
            let error = await rig.failure(rig.asked(in: contoso, home: home), refusing: refusal)
            let standing = try XCTUnwrap((error as? SilentRequest.Refused)?.standing)
            XCTAssertEqual(standing, .unknown, "\(refusal.userInfo)")
            XCTAssertNil(rig.kept.pending, "nothing to act on")
            XCTAssertNil(rig.kept.last)
            let ended = await rig.manager.ended
            XCTAssertEqual(ended, 0, "the person's own session stands")
        }
        let rig = rig()
        let own = await rig.failure(rig.asked(in: home.uppercased(), home: home), refusing: refused(codes: [50057]))
        XCTAssertEqual((own as? SilentRequest.Refused)?.standing, .disabled, "the person's own organization, however it is written")
        XCTAssertEqual(rig.kept.pending, .disabled)
    }

    /// The customer reading on its own, apart from the sequence: ended in a customer exactly
    /// when the sign-in library's own refusal is `invalid_grant` with `bad_token`, whatever
    /// codes it carries, and nothing otherwise.
    func testTheCustomerReadingIsEndedAtMost() {
        for codes in customerCodes {
            XCTAssertEqual(SessionStanding.from(customerRefusal: refused(subError: "bad_token", codes: codes), keys: msal), .endedInCustomer)
            XCTAssertEqual(SessionStanding.from(customerRefusal: refused(subError: "BAD_TOKEN", codes: codes), keys: msal), .endedInCustomer)
            XCTAssertEqual(SessionStanding.from(customerRefusal: refused(codes: codes), keys: msal), .unknown)
        }
        let anotherLibrary = NSError(domain: "SomeOtherDomain", code: -50002, userInfo: [
            "MSALOAuthErrorKey": "invalid_grant", "MSALOAuthSubErrorKey": "bad_token"])
        let notAGrant = NSError(domain: "MSALErrorDomain", code: -50002, userInfo: [
            "MSALOAuthErrorKey": "invalid_request", "MSALOAuthSubErrorKey": "bad_token"])
        for nothing: Error? in [refused(subError: "consent_required"), anotherLibrary, notAGrant, nothingCached, offline, nil] {
            XCTAssertEqual(SessionStanding.from(customerRefusal: nothing, keys: msal), .unknown)
        }
        // The two rules differ on one shape: `bad_token` with a code that means nothing in the
        // person's own organization reads `unknown` there (fix 1's rule) and ended from a
        // customer (Connor, 2026-11-26).
        XCTAssertEqual(SessionStanding.from(refusal: refused(subError: "bad_token", codes: [70043]), keys: msal), .unknown)
        XCTAssertEqual(SessionStanding.from(customerRefusal: refused(subError: "bad_token", codes: [70043]), keys: msal), .endedInCustomer)
    }

    /// Third review, W4: which sentence the sign-in screen gets for each end, read where it
    /// was heard and kept. A customer's refusal of the shared refresh token says the end was
    /// heard in a customer, which can be that customer's sign-in policy, and that the next
    /// sign-in asks for credentials; the same refusal heard at home says what it always
    /// said; an erase says its own. The next sign-in asks for credentials after each.
    func testEachEndGetsItsOwnSentence() async throws {
        let cases: [(tenant: String, refusal: NSError, sentence: String)] = [
            (contoso, refused(subError: "bad_token"), SessionStanding.endedInCustomerSentence),
            (contoso, refused(subError: "bad_token", codes: [70043]), SessionStanding.endedInCustomerSentence),
            (contoso, refused(subError: "bad_token", codes: [50057]), SessionStanding.endedInCustomerSentence),
            (home, refused(subError: "bad_token"), SessionStanding.endedSentence),
            (home, refused(codes: [50173]), SessionStanding.endedSentence),
            (home, refused(codes: [50057]), try XCTUnwrap(SessionStanding.disabled.sentence)),
            (home, refused(codes: [50034]), try XCTUnwrap(SessionStanding.removed.sentence)),
        ]
        for (tenant, refusal, sentence) in cases {
            let rig = rig()
            _ = await rig.failure(rig.asked(in: tenant, home: home), refusing: refusal)
            let taken = try XCTUnwrap(rig.kept.claim(), "\(tenant) \(refusal.userInfo)")
            XCTAssertEqual(taken.sentence, sentence, "\(tenant) \(refusal.userInfo)")
            XCTAssertEqual(rig.kept.promptAtSignIn, .credentials, "the next sign-in asks for credentials")
        }
        let customer = SessionStanding.endedInCustomerSentence
        XCTAssertNotEqual(customer, SessionStanding.endedSentence)
        XCTAssertTrue(customer.contains("customer organization"), customer)
        XCTAssertTrue(customer.contains("sign-in policy"), customer)
        XCTAssertTrue(customer.contains("credentials"), customer)
        XCTAssertFalse(customer.contains("\u{2014}"), "no em dash")
        XCTAssertFalse(customer.contains("!"))
        // The home sentence is unchanged, word for word.
        XCTAssertEqual(SessionStanding.endedSentence, "Microsoft ended your sign-in. An administrator may have revoked your sessions or blocked your account, or your password may have changed. Sign in again, or ask an administrator if Microsoft refuses.")
    }

    /// An end waiting is not replaced by another end that erases nothing, wherever each was
    /// heard: the first is what the sign-in screen says, and nothing is taken to act on a
    /// second time. An erase still replaces either, and is never lowered.
    func testAnEndWaitingIsNotReplacedByAnotherThatErasesNothing() throws {
        for (first, second) in [(SessionStanding.ended, SessionStanding.endedInCustomer), (.endedInCustomer, .ended)] {
            let (kept, _, _) = record()
            XCTAssertTrue(kept.keep(first))
            XCTAssertEqual(kept.claim(), first)
            XCTAssertFalse(kept.keep(second), "\(first) then \(second)")
            XCTAssertEqual(kept.pending, first)
            XCTAssertNil(kept.claim(), "taken once")
            XCTAssertTrue(kept.keep(.disabled), "an erase replaces it")
            XCTAssertEqual(kept.claim(), .disabled)
            XCTAssertFalse(kept.keep(second))
            XCTAssertEqual(kept.pending, .disabled, "never lowered")
        }
    }

    // MARK: - acted on once, kept through a relaunch and an erase

    /// Taken to act on once in the process, and marked acted on only once the action has
    /// run (this fix's first review, R1-2): until then a relaunch still finds it waiting.
    func testItIsActedOnOnceAndMarkedOnlyWhenDone() throws {
        let (kept, _, name) = record()
        XCTAssertTrue(kept.keep(.disabled))
        XCTAssertEqual(kept.claim(), .disabled)
        XCTAssertNil(kept.claim(), "once in the process")
        XCTAssertEqual(kept.pending, .disabled, "still waiting while it is acted on")
        let relaunch = SessionEndRecord(defaults: try XCTUnwrap(UserDefaults(suiteName: name)))
        XCTAssertEqual(relaunch.pending, .disabled, "a process that ends part way leaves it for the next launch")

        kept.actedOn(.disabled)
        XCTAssertNil(kept.pending)
        XCTAssertNil(relaunch.pending)
        XCTAssertNil(kept.claim())
        XCTAssertEqual(kept.last, .disabled, "the answer itself stays, for the next sign-in")
    }

    /// An erase waiting is never lowered to an ended session or replaced, an ended one
    /// waiting becomes an erase when the stronger answer comes, and an answer already acted
    /// on gives way to a new one.
    func testAnEraseWaitingIsNeverLowered() {
        let (kept, _, _) = record()
        kept.keep(.disabled)
        XCTAssertFalse(kept.keep(.ended))
        XCTAssertFalse(kept.keep(.removed))
        XCTAssertEqual(kept.pending, .disabled)

        let (rising, _, _) = record()
        rising.keep(.ended)
        XCTAssertTrue(rising.keep(.removed))
        XCTAssertEqual(rising.pending, .removed)

        XCTAssertEqual(rising.claim(), .removed)
        rising.actedOn(.removed)
        XCTAssertTrue(rising.keep(.ended), "a new end after one acted on")
        XCTAssertEqual(rising.pending, .ended)

        XCTAssertFalse(rising.keep(.unknown))
        XCTAssertFalse(rising.keep(.current))
        XCTAssertEqual(rising.pending, .ended)
    }

    /// A disabled account heard while a window acts on an ended session stays waiting, to
    /// be taken and erased: marking the ended one done does not mark it.
    func testAStrongerAnswerHeardWhileOneIsActedOnStaysWaiting() {
        let (kept, _, _) = record()
        kept.keep(.ended)
        XCTAssertEqual(kept.claim(), .ended)
        XCTAssertTrue(kept.keep(.disabled))
        XCTAssertEqual(kept.claim(), .disabled)
        kept.actedOn(.ended)
        XCTAssertEqual(kept.pending, .disabled)
        kept.actedOn(.disabled)
        XCTAssertNil(kept.pending)
    }

    /// What a background launch keeps is there at the next launch: another copy over the
    /// same settings, as the next process reads them, finds it and acts on it, and each sees
    /// what the other did.
    func testTheRecordSurvivesARelaunch() throws {
        let (before, _, name) = record()
        before.keep(.removed)
        let after = SessionEndRecord(defaults: try XCTUnwrap(UserDefaults(suiteName: name)))
        XCTAssertEqual(after.pending, .removed)
        XCTAssertEqual(after.claim(), .removed)
        after.actedOn(.removed)
        XCTAssertNil(before.pending)
        XCTAssertEqual(before.last, .removed)
    }

    /// A window tells Microsoft's end of the session it was showing from a sign-out: the
    /// answer heard in this process is tied to the session it ended, in memory only.
    func testTheAnswerIsTiedToTheSessionItEnded() throws {
        let rig = rig()
        let showing = rig.ledger.ended
        _ = rig.kept.hear(refused(subError: "bad_token"), keys: msal, askedIn: home, home: home,
                          ask: rig.ledger.ask(through: .read, interactive: false), ledger: rig.ledger)
        XCTAssertEqual(rig.kept.answer(endingSession: showing), .ended)
        XCTAssertNil(rig.kept.answer(endingSession: showing + 1), "a later session's end is not Microsoft's")
        let (other, _, _) = record()
        other.keep(.ended)
        XCTAssertNil(other.answer(endingSession: 0), "kept by another process, or with no session named")
    }

    // MARK: - the end every screen is handed (W1)

    /// The end a screen is handed when its own reads heard nothing: Microsoft's end of the
    /// last session to end, at home or in a customer as the sign-in screen words it, until
    /// someone signs in or restores again.
    func testTheEndAScreenIsHandedIsMicrosoftsEndOfTheLastSessionUntilANewOne() {
        for (answer, heard) in [(refused(subError: "bad_token"), SessionEndHeard.home),
                                (refused(codes: [50057]), .home)] {
            let rig = rig()
            _ = rig.ledger.began(for: "p", holder: UUID())
            XCTAssertNil(rig.kept.endHeard(since: rig.ledger), "nothing ended yet")
            _ = rig.kept.hear(answer, keys: msal, askedIn: home, home: home,
                              ask: rig.ledger.ask(through: .read, interactive: false), ledger: rig.ledger)
            rig.ledger.endSession()   // where the refusal was heard
            XCTAssertEqual(rig.kept.endHeard(since: rig.ledger), heard)
            _ = rig.ledger.began(for: "p", holder: UUID())
            XCTAssertNil(rig.kept.endHeard(since: rig.ledger), "a new session clears it")
        }
    }

    /// Heard in a customer: the sign-in screen's sentence, which names no customer (Q24).
    func testAnEndHeardInACustomerIsHandedOnAsTheSignInScreenSaysIt() {
        let rig = rig()
        _ = rig.ledger.began(for: "p", holder: UUID())
        _ = rig.kept.hear(refused(subError: "bad_token"), keys: msal, askedIn: contoso, home: home,
                          ask: rig.ledger.ask(through: .read, interactive: false), ledger: rig.ledger)
        rig.ledger.endSession()
        XCTAssertEqual(rig.kept.endHeard(since: rig.ledger), .customer(nil))
        XCTAssertEqual(rig.kept.endHeard(since: rig.ledger).map(SessionStanding.endedSentence(heard:)),
                       SessionStanding.endedInCustomerSentence)
    }

    /// A sign-out, an end nobody heard Microsoft give, and an answer that ends nothing hand
    /// nothing on, so a real consent refusal keeps its own words.
    func testNothingIsHandedOnForASignOutOrAnAnswerThatEndsNothing() {
        let signedOut = rig()
        _ = signedOut.ledger.began(for: "p", holder: UUID())
        signedOut.ledger.endSession()
        XCTAssertNil(signedOut.kept.endHeard(since: signedOut.ledger), "a sign-out")

        let quiet = rig()
        _ = quiet.ledger.began(for: "p", holder: UUID())
        _ = quiet.kept.hear(offline, keys: msal, askedIn: home, home: home,
                            ask: quiet.ledger.ask(through: .read, interactive: false), ledger: quiet.ledger)
        XCTAssertNil(quiet.kept.endHeard(since: quiet.ledger), "no connection ends nothing")

        let later = rig()
        _ = later.ledger.began(for: "p", holder: UUID())
        _ = later.kept.hear(refused(subError: "bad_token"), keys: msal, askedIn: home, home: home,
                            ask: later.ledger.ask(through: .read, interactive: false), ledger: later.ledger)
        later.ledger.endSession()
        _ = later.ledger.began(for: "q", holder: UUID())
        later.ledger.endSession()   // the next session's sign-out
        XCTAssertNil(later.kept.endHeard(since: later.ledger), "the last session ended by a sign-out")
    }

    /// This fix's third review, R3-2: a window that did not take the answer can still say
    /// why nobody is signed in, while it is acted on and after, until someone signs in
    /// again. In memory only: a relaunch reads what is kept instead.
    func testTheAnswerTakenIsKnownInTheProcessUntilSomeoneSignsInAgain() throws {
        let (kept, _, name) = record()
        kept.keep(.ended)
        XCTAssertNil(kept.takenInProcess, "nothing taken yet")
        XCTAssertEqual(kept.claim(), .ended)
        XCTAssertEqual(kept.takenInProcess, .ended, "while it is acted on")
        kept.keep(.disabled)
        XCTAssertEqual(kept.claim(), .disabled)
        XCTAssertEqual(kept.takenInProcess, .disabled, "the stronger answer, once taken")
        kept.actedOn(.disabled)
        XCTAssertEqual(kept.takenInProcess, .disabled, "and after it was acted on")
        XCTAssertNil(SessionEndRecord(defaults: try XCTUnwrap(UserDefaults(suiteName: name))).takenInProcess,
                     "never kept")

        kept.sessionBegan()
        XCTAssertNil(kept.takenInProcess, "someone is signed in again")
        XCTAssertEqual(kept.last, .disabled, "while the record still holds the answer")
    }

    /// An erase leaves the record and nothing else of the app's: an erase that follows a
    /// disabled account must not forget why the session ended.
    func testOnlyTheRecordOutlastsAnErase() {
        XCTAssertTrue(SessionEndRecord.outlastsAnErase(SessionEndRecord.answerKey))
        XCTAssertTrue(SessionEndRecord.outlastsAnErase(SessionEndRecord.actedOnKey))
        for other in ["readRoute.moved", "readRoute.home", "notifications.lastTenant", "relay.state", "sessionEnd", ""] {
            XCTAssertFalse(SessionEndRecord.outlastsAnErase(other), other)
        }
    }

    /// It holds the fact and nothing about the person: two values, which answer and whether
    /// it was acted on. No account, organization, name or time.
    func testTheRecordHoldsNothingButTheAnswer() throws {
        let (kept, defaults, name) = record()
        let ledger = SharedSessionLedger()
        _ = kept.hear(refused(codes: [50057]), keys: msal, askedIn: home, home: home,
                      ask: ledger.ask(through: .read, interactive: false), ledger: ledger)
        kept.actedOn(try XCTUnwrap(kept.claim()))
        let stored = try XCTUnwrap(defaults.persistentDomain(forName: name))
        XCTAssertEqual(Set(stored.keys), [SessionEndRecord.answerKey, SessionEndRecord.actedOnKey])
        XCTAssertEqual(stored[SessionEndRecord.answerKey] as? String, "disabled")
        XCTAssertEqual(stored[SessionEndRecord.actedOnKey] as? Bool, true)
        XCTAssertFalse(String(describing: stored).contains(home))
    }

    /// A store that keeps nothing keeps nothing and hands out nothing to act on.
    func testAStoreThatKeepsNothingHasNothingToActOn() {
        let none = SessionEndRecord(defaults: nil)
        XCTAssertFalse(none.keep(.disabled))
        XCTAssertNil(none.pending)
        XCTAssertNil(none.claim())
    }

    // MARK: - one ledger for every sign-in manager in the process

    /// Fix 4's implementer and its last review, R4-5: the background check's restored
    /// manager, the watch's, and each iPad window's, ask through the same caches. A refresh
    /// one of them asked for that lands after another ended the session is late for every
    /// one of them and is removed. With a ledger each, as before, it was used.
    func testALateAnswerIsSettledAcrossEveryManagerInTheProcess() {
        let person = "aaaaaaaa-0000-4000-8000-000000000001.11111111-1111-4111-8111-111111111111"
        let process = SharedSessionLedger()
        let background = process   // the background check's restored manager
        let window = process       // an iPad window's manager
        let refresh = background.ask(through: .appProtection, interactive: false)
        window.endSession()
        let (answer, removals) = background.answered(refresh, by: person)
        XCTAssertEqual(answer, .remove)
        XCTAssertEqual(removals, [SessionLedger.Removal(person: person, registration: .appProtection)])

        // The shape before: a ledger each, and the late answer was used.
        var backgroundsOwn = SessionLedger()
        var windowsOwn = SessionLedger()
        let before = backgroundsOwn.ask(through: .appProtection, interactive: false)
        windowsOwn.endSession()
        XCTAssertEqual(backgroundsOwn.answered(before, by: person).0, .use)
    }

    /// Every manager in the process acts as nobody once any of them ends a session, a
    /// window's sign-out or Microsoft's end heard by the background check, and as the next
    /// person once it signs in or restores again.
    func testEveryManagerActsAsNobodyOnceAnyEndsASession() {
        let account = AdminAccount(id: "p." + home, tenantId: home, username: "admin@contoso.com")
        let process = SharedSessionLedger()
        var window = SignedInPerson()
        var background = SignedInPerson()
        window.set(account, in: process)
        background.set(account, in: process)
        XCTAssertEqual(window.current(in: process), account)

        process.endSession()   // the background check's manager heard Microsoft end it
        XCTAssertNil(window.current(in: process), "the window's manager stops acting as them")
        XCTAssertNil(background.current(in: process))

        window.set(account, in: process)   // signed in again in the window
        XCTAssertEqual(window.current(in: process), account)
        XCTAssertNil(background.current(in: process), "the earlier restore stays ended until it restores again")
    }

    /// A session ended by one manager has ended for every one: its count moves on for all of
    /// them, and each ending is announced, with the ledger as its object, so a window still
    /// showing the session can stop.
    func testEverySessionEndIsAnnouncedToTheWholeProcess() {
        let process = SharedSessionLedger()
        let other = SharedSessionLedger()
        let began = process.ended
        let announced = expectation(forNotification: SharedSessionLedger.endedNotification, object: process)
        let elsewhere = expectation(forNotification: SharedSessionLedger.endedNotification, object: other)
        elsewhere.isInverted = true
        process.endSession()
        wait(for: [announced, elsewhere], timeout: 0.5)
        XCTAssertEqual(process.ended, began + 1)
        XCTAssertTrue(SharedSessionLedger.process === SharedSessionLedger.process)
    }

    // MARK: - never a prompt for an ended session

    /// R1-7: a request that may show a sign-in never does for a session Microsoft ended,
    /// nor for one that ended while it was out (another request's refusal, a sign-out),
    /// which finds nobody signed in. Otherwise it asks as before.
    func testAnEndedSessionIsNeverAnsweredWithAPrompt() {
        // Where the end was heard goes through unchanged, for the words (L5).
        for heard in [SessionEndHeard.home, .customer("contoso.com"), .customer(nil)] {
            XCTAssertEqual(PromptAfterSilent.after(.sessionEnded(heard), allowInteractive: true, sessionStands: true), .fail(.sessionEnded(heard)))
            XCTAssertEqual(PromptAfterSilent.after(.sessionEnded(heard), allowInteractive: true, sessionStands: false), .fail(.sessionEnded(heard)))
        }
        XCTAssertEqual(PromptAfterSilent.after(.interactionRequired, allowInteractive: true, sessionStands: false), .fail(.noAccount))
        XCTAssertEqual(PromptAfterSilent.after(.consentRequired, allowInteractive: true, sessionStands: false), .fail(.noAccount))
        XCTAssertEqual(PromptAfterSilent.after(.interactionRequired, allowInteractive: true, sessionStands: true), .prompt)
        XCTAssertEqual(PromptAfterSilent.after(.consentRequired, allowInteractive: true, sessionStands: true), .prompt)
        XCTAssertEqual(PromptAfterSilent.after(.consentRequired, allowInteractive: false, sessionStands: true), .fail(.interactionRequired))
        XCTAssertEqual(PromptAfterSilent.after(.tenantMismatch, allowInteractive: true, sessionStands: true), .fail(.tenantMismatch))
    }

    // MARK: - the sign-in manager's side, as text (not proof)

    private func managerSource() throws -> String {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("Sources/AuthKitMSAL/MSALAuthManager.swift"), encoding: .utf8)
    }

    private func function(_ signature: String, in source: String) throws -> Substring {
        let start = try XCTUnwrap(source.range(of: signature), signature + " not found")
        let rest = source[start.upperBound...]
        let end = rest.range(of: "\n    }\n")?.upperBound ?? rest.endIndex
        return rest[..<end]
    }

    /// Text, not proof: the manager hands every silent request to `SilentRequest`, which
    /// the tests above run, with MSAL's own request, the organization the authority names,
    /// the person's own organization, and its three steps. What it throws for a refusal
    /// carries the reading, and `token` asks `PromptAfterSilent` before any prompt.
    func testTheManagerHandsEveryRequestToTheSequence() throws {
        let source = try managerSource()
        let silent = try function("private func acquireSilent(_ app: MSALPublicClientApplication, _ params: MSALSilentTokenParameters) async throws -> MSALResult {", in: source)
        for hand in ["SilentRequest.Asked(ask: ask, tenant: params.authority?.url.lastPathComponent,",
                     "home: pinnedAccount?.tenantId, person: params.account?.identifier)",
                     "return try await silentRequests.send(", "asked, on: self,",
                     "request: { done in app.acquireTokenSilent(with: params) { result, error in done(result, error) } },",
                     "me.settle(result, asked: ask) == .use",
                     "endSession: { (me: isolated MSALAuthManager, person: String?) in me.dropSession(person: person) },",
                     "removePerson: { (me: isolated MSALAuthManager, person: String) in me.sweep(.sessionEnded(person)) })",
                     "throw MSALFailure(error: refused.error, standing: refused.standing, tenant: asked.tenant)"] {
            XCTAssertTrue(silent.contains(hand), hand)
        }
        let recording = try function("private func recording<T>(_ step: AuthStep, _ body: () async throws -> T) async throws -> T {", in: source)
        XCTAssertTrue(recording.contains("if step == .tokenSilent, failure.standing.endsTheSession {"))
        XCTAssertTrue(recording.contains("throw ended(failure)"))
        // Where the end was heard is read by `SessionEndHeard.from`, run by
        // SessionEndHeardTests, from the refusal's reading and the organization asked (L5).
        let ended = try function("private func ended(_ failure: MSALFailure) -> AuthError {", in: source)
        XCTAssertTrue(ended.contains(".sessionEnded(SessionEndHeard.from(failure.standing, askedIn: failure.tenant, name: customerName))"))
        XCTAssertFalse(recording.contains("SessionStanding.from(refusal:"), "read once, where the organization and the session are known")
        // Both public ways in hand their request to the one sequence: the organization being
        // worked in, and the person's own for Instant alerts (D1).
        let operating = try function("public func token(scopes: [String], allowInteractive: Bool) async throws -> String {", in: source)
        XCTAssertTrue(operating.contains("return try await token(scopes: scopes, allowInteractive: allowInteractive, account: account, pin: pin)"))
        let own = try function("public func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String {", in: source)
        XCTAssertTrue(own.contains("guard let account = pinnedAccount, let home = TenantPin(expected: account.tenantId) else { throw AuthError.noAccount }"))
        XCTAssertTrue(own.contains("return try await token(scopes: scopes, allowInteractive: allowInteractive, account: account, pin: home)"))
        let token = try function("private func token(scopes: [String], allowInteractive: Bool, account: AdminAccount, pin: TenantPin) async throws -> String {", in: source)
        XCTAssertTrue(token.contains("switch PromptAfterSilent.after(error, allowInteractive: allowInteractive,"))
        XCTAssertTrue(token.contains("sessionStands: pinnedAccount?.id == account.id)"))
        XCTAssertEqual(token.components(separatedBy: "interactiveToken(").count - 1, 2, "the first token on a registration, and the one prompt the rule allows")
    }

    /// Text, not proof (this fix's second review, R2-2): entering a customer still waiting
    /// to move asks `PromptAfterSilent`, run above, before its prompt, so a session that
    /// ended while its probes were out, by Microsoft's answer to one of them or elsewhere, is
    /// never answered with Microsoft's sign-in. A probe that heard the end says so.
    func testAWaitingCustomerIsNeverAPromptForAnEndedSession() throws {
        let source = try managerSource()
        let probe = try function("private func probe(_ registration: AppRegistration, pin: TenantPin, account: AdminAccount) async -> ProbeAnswer {", in: source)
        XCTAssertTrue(probe.contains("let error = failure.standing.endsTheSession ? ended(failure) : Self.map(failure.error)"))
        let settle = try function("private func settleReadRoute(for pin: TenantPin, account: AdminAccount) async throws {", in: source)
        let rule = try XCTUnwrap(settle.range(of: "if case .fail(let failure) = PromptAfterSilent.after(heard, allowInteractive: true,"))
        let prompt = try XCTUnwrap(settle.range(of: "interactiveToken("))
        XCTAssertLessThan(rule.lowerBound, prompt.lowerBound, "asked before the prompt")
        XCTAssertTrue(settle.contains("sessionStands: pinnedAccount?.id == account.id)"))
        XCTAssertTrue(settle.contains("let heard: AuthError = [read, original].lazy.compactMap { $0?.error }\n                .first { $0.sessionEndHeard != nil } ?? .interactionRequired"))
        XCTAssertEqual(settle.components(separatedBy: "interactiveToken(").count - 1, 1, "the one prompt, after the rule")
    }

    /// Text, not proof (this fix's second review, R2-3): the restore says why it found
    /// nobody, which the background check reads through `SessionAuth.restoring()` and passes
    /// to `run(restore:)`, run by the app's AlertsRunnerProbeTests. Microsoft's end, as the
    /// session check read it, or the error the restore's token request met; nothing from an
    /// earlier restore.
    func testTheRestoreSaysWhyItFoundNobody() throws {
        let source = try managerSource()
        let restore = try function("public func restoreSession() async -> AdminAccount? {", in: source)
        XCTAssertTrue(restore.contains("restoreProblem = nil"))
        let through = try function("private func restore(through registration: AppRegistration) async -> AdminAccount? {", in: source)
        XCTAssertTrue(through.contains("if await checkSession().endsTheSession {\n            starts.forget()\n            restoreProblem = .sessionEnded(.home)\n            return nil"))
        XCTAssertTrue(through.contains("} catch {\n            restoreProblem = error as? AuthError"))
    }

    /// Text, not proof (fix 5b): the manager asks `SessionEndRecord`, run in
    /// SignInAfterAnEndTests, what each sign-in asks for, and tells it when the sign-in
    /// screen's has succeeded and when the person signs out. That MSAL then sends
    /// `prompt=login` is MSAL's (`MSIDWebviewFactory.m`, `MSIDDefaultBrokerTokenRequest.m`),
    /// and whether Authenticator honours it is to be seen on a phone.
    func testEverySignInAsksTheRecordWhatToAskFor() throws {
        let source = try managerSource()
        let signIn = try function("public func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?)", in: source)
        let asked = try XCTUnwrap(signIn.range(of: "let prompt = sessionEnds.promptAtSignIn"))
        let set = try XCTUnwrap(signIn.range(of: "params.promptType = prompt == .credentials ? .login : .selectAccount"))
        let sent = try XCTUnwrap(signIn.range(of: "acquireInteractive(app, params)"))
        let pinned = try XCTUnwrap(signIn.range(of: "self.pinnedAccount = account"))
        let done = try XCTUnwrap(signIn.range(of: "starts.signedIn(person: account.id, tenant: account.tenantId, askedFor: prompt)"))
        XCTAssertLessThan(asked.lowerBound, set.lowerBound)
        XCTAssertLessThan(set.lowerBound, sent.lowerBound)
        XCTAssertLessThan(pinned.lowerBound, done.lowerBound, "only once the sign-in has succeeded")
        let interactive = try function("private func interactiveToken(", in: source)
        XCTAssertTrue(interactive.contains("let holds = (try? app.account(forIdentifier: account.id)) != nil"))
        XCTAssertTrue(interactive.contains("if sessionEnds.prompt(registrationHoldsThePerson: holds) == .credentials { params.promptType = .login }"))
        XCTAssertLessThan(try XCTUnwrap(interactive.range(of: "params.promptType = .login")).lowerBound,
                          try XCTUnwrap(interactive.range(of: "acquireInteractive(app, params)")).lowerBound)
        XCTAssertTrue(try function("private func signOut(_ account: AdminAccount, forgettingReadRoutes: Bool) async throws {", in: source)
            .contains("sessionEnds.signedOut()"))
        XCTAssertFalse(try function("public func dropSession() {", in: source).contains("signedOut"),
                       "Microsoft's end is not a sign-out")
    }

    /// Text, not proof: the manager's ledger is the process's, and who it acts as is
    /// `SignedInPerson`'s, run above.
    func testEveryManagerSharesTheProcessLedger() throws {
        let source = try managerSource()
        XCTAssertTrue(source.contains("private let ledger = SharedSessionLedger.process"))
        XCTAssertFalse(source.contains("SessionLedger()"))
        XCTAssertTrue(source.contains("get { signedIn.current(in: ledger) }"))
        XCTAssertTrue(source.contains("set { signedIn.set(newValue, in: ledger) }"))
    }
}
