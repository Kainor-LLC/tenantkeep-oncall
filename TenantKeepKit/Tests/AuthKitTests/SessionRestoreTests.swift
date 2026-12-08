import XCTest
import Foundation
@testable import AuthKit

/// What a launch restores, and what a sign-out leaves behind. The sign-in manager itself
/// needs MSAL and cannot run here, so the decision it follows is a pure function tested
/// directly, and the manager's shapes are held by reading its source.
final class SessionRestoreTests: XCTestCase {

    // MARK: - the decision

    func testAnInstallOnTheReadRegistrationRestoresThroughItAndNothingElse() {
        for moved in [false, true] {
            XCTAssertEqual(SessionRestore.plan(readAccounts: 1, originalAccounts: 0, movedToRead: moved), .through(.read))
            // The person is still cached on the original registration after finishing the
            // update. That must not make it a fallback: its tokens carry every write.
            XCTAssertEqual(SessionRestore.plan(readAccounts: 1, originalAccounts: 1, movedToRead: moved), .through(.read))
            XCTAssertEqual(SessionRestore.plan(readAccounts: 1, originalAccounts: 3, movedToRead: moved), .through(.read))
        }
    }

    func testOnlyAnInstallThatNeverMovedReadsThroughTheOriginal() {
        XCTAssertEqual(SessionRestore.plan(readAccounts: 0, originalAccounts: 1, movedToRead: false), .through(.actions))
    }

    /// An install that has moved, with nobody on the read registration and the original
    /// still holding someone: a removal that did not take, or a refresh token MSAL removed.
    /// It is emptied and starts with a sign-in on the read registration (fix 4).
    func testAnInstallThatHasMovedNeverFallsBackToTheOriginal() {
        for original in 1...3 {
            XCTAssertEqual(SessionRestore.plan(readAccounts: 0, originalAccounts: original, movedToRead: true), .clearThenSignIn)
        }
        XCTAssertEqual(SessionRestore.plan(readAccounts: 0, originalAccounts: 0, movedToRead: true), .signIn)
    }

    func testNothingCachedMeansTheSignInScreen() {
        XCTAssertEqual(SessionRestore.plan(readAccounts: 0, originalAccounts: 0, movedToRead: false), .signIn)
    }

    /// 1.0 had no same-account check, so its cache can hold an administrator beside the
    /// technician. Picking one could sign the phone in as the wrong person.
    func testMoreThanOnePersonInACacheIsNeverRestored() {
        for moved in [false, true] {
            XCTAssertEqual(SessionRestore.plan(readAccounts: 2, originalAccounts: 0, movedToRead: moved), .clearThenSignIn)
            XCTAssertEqual(SessionRestore.plan(readAccounts: 2, originalAccounts: 1, movedToRead: moved), .clearThenSignIn)
            XCTAssertEqual(SessionRestore.plan(readAccounts: 0, originalAccounts: 2, movedToRead: moved), .clearThenSignIn)
        }
    }

    func testNoPlanFallsBackFromTheReadRegistrationToAWriteOne() {
        for moved in [false, true] {
            for read in 0...3 {
                for original in 0...3 {
                    if case .through(let registration) = SessionRestore.plan(readAccounts: read, originalAccounts: original, movedToRead: moved) {
                        if read > 0 || moved { XCTAssertEqual(registration, .read, "read \(read), original \(original), moved \(moved)") }
                    }
                }
            }
        }
    }

    /// A launch that finds the read registration holding anyone records the move before
    /// deciding, so the record is there whatever is removed after.
    func testALaunchRecordsTheMoveWhenTheReadRegistrationHoldsAnyone() throws {
        let name = "SessionRestoreTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let routes = ReadRouteStore(defaults: defaults)
        var held: [AppRegistration: [String]] = [.actions: ["jane"]]
        XCTAssertEqual(SessionRestore.atLaunch(people: { held[$0] ?? [] }, routes: routes), .through(.actions))
        XCTAssertFalse(routes.hasMoved, "an install that never moved is not recorded as moved")
        held[.read] = ["jane", "sam"]
        XCTAssertEqual(SessionRestore.atLaunch(people: { held[$0] ?? [] }, routes: routes), .clearThenSignIn)
        XCTAssertTrue(routes.hasMoved)
        held[.read] = []
        XCTAssertEqual(SessionRestore.atLaunch(people: { held[$0] ?? [] }, routes: routes), .clearThenSignIn)
    }

    // MARK: - the manager follows it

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

    /// Restore asks the plan, tries one registration, and has no second attempt.
    func testRestoreFollowsThePlanWithNoSecondAttempt() throws {
        let source = try managerSource()
        let restore = try function("public func restoreSession() async -> AdminAccount? {", in: source)
        XCTAssertTrue(restore.contains("SessionRestore.atLaunch(people: { cachedPeople(on: $0) }, routes: readRoutes)"))
        XCTAssertEqual(restore.components(separatedBy: "await restore(through:").count - 1, 1, "restore is attempted through more than one registration")
        XCTAssertFalse(restore.contains("restore(through: .actions)"), "the original registration is named as a fallback again")
        // Whoever else is cached goes when a session is restored, and everyone goes when
        // the cache cannot be restored from.
        XCTAssertTrue(restore.contains("sweep(.othersThan(account.id))"))
        XCTAssertTrue(restore.contains("sweep(.unclearCache)"))
    }

    // Text, not proof, from here on: that the manager calls AuthKit's endings and ledger,
    // and with what. What each ending removes, in what order, what the ledger decides and
    // what a launch then restores, is run in SignOutClearsEveryRegistrationTests. No test
    // reaches MSAL itself: who `allAccounts()` lists, what `remove` takes, the Keychain
    // calls in `emptyCacheGroup`, and that each closure below does what its name says.

    /// Sign-out runs `AccountSweep.signOut`: everyone from every registration, Microsoft's
    /// sign-out through the registration the session lives on, and the session cleared at
    /// the end, even when Microsoft's sign-out throws.
    func testSignOutLeavesNobodyCachedEvenWhenItThrows() throws {
        let source = try managerSource()
        XCTAssertTrue(try function("public func signOut(account: AdminAccount) async throws {", in: source)
            .contains("try await signOut(account, forgettingReadRoutes: true)"))
        let signOut = try function("private func signOut(_ account: AdminAccount, forgettingReadRoutes: Bool) async throws {", in: source)
        let primary = try XCTUnwrap(signOut.range(of: "let primary = primaryRegistration"))
        let sequence = try XCTUnwrap(signOut.range(of: "try await AccountSweep.signOut("))
        XCTAssertLessThan(primary.lowerBound, sequence.lowerBound)
        XCTAssertEqual(signOut.components(separatedBy: "try ").count - 1, 2, "only the sequence, and Microsoft's sign-out inside it")
        for hand in ["primary: primary,", "people: { cachedPeople(on: $0) },", "remove: { removeCached($0, from: $1) },",
                     "atMicrosoft: { try await signOutAtMicrosoft(account, through: primary) },",
                     "end: { if pinnedAccount?.id == account.id { clearSession(forgettingReadRoutes: forgettingReadRoutes) } })"] {
            XCTAssertTrue(signOut.contains(hand), hand)
        }
        let microsoft = try function("private func signOutAtMicrosoft(_ account: AdminAccount, through registration: AppRegistration) async throws {", in: source)
        XCTAssertTrue(microsoft.contains("let app = try application(for: registration)"))
        XCTAssertTrue(microsoft.contains("try await performSignout(app, msalAccount, params)"))
    }

    /// Microsoft ending the session runs `AccountSweep.sessionEnded` for the person: the one
    /// signed in, read before anything is cleared, or, for a refused request, the person it
    /// was asked for (fix 5b, R4-1, run in SignInAfterAnEndTests). It touches nothing the
    /// plan says stays (CAE-PLAN.md, section 1).
    func testTheSessionEndingSweepsThePersonAndOnlyThem() throws {
        let source = try managerSource()
        let signedIn = try function("public func dropSession() {", in: source)
        XCTAssertTrue(signedIn.contains("dropSession(person: pinnedAccount?.id)"))
        let drop = try function("private func dropSession(person: String?) {", in: source)
        let sequence = try XCTUnwrap(drop.range(of: "AccountSweep.sessionEnded("))
        let person = try XCTUnwrap(drop.range(of: "person: person,"))
        let end = try XCTUnwrap(drop.range(of: "end: {"))
        let ended = try XCTUnwrap(drop.range(of: "ledger.endSession()"))
        let cleared = try XCTUnwrap(drop.range(of: "pinnedAccount = nil"))
        XCTAssertLessThan(sequence.lowerBound, person.lowerBound)
        XCTAssertLessThan(person.lowerBound, end.lowerBound)
        XCTAssertLessThan(end.lowerBound, ended.lowerBound, "the ledger moves on in the end step, after the sweep")
        XCTAssertLessThan(end.lowerBound, cleared.lowerBound, "the person is read before they are cleared")
        XCTAssertEqual(drop.components(separatedBy: "pinnedAccount").count - 1, 1, "cleared once, read by the caller")
        for wider in ["sweep(", ".erase", ".unclearCache", ".othersThan(", "forgetEveryone", "emptyCacheGroup", "clearSession"] {
            XCTAssertFalse(drop.contains(wider), wider)
        }
    }

    /// The erase runs `AccountSweep.erase`: everyone from every registration, then the
    /// Keychain group, and its answer is whether that is complete.
    func testTheEraseSweepsEveryoneBeforeEmptyingTheGroup() throws {
        let source = try managerSource()
        let forget = try function("public func forgetEveryone() -> Bool {", in: source)
        XCTAssertTrue(forget.contains("AccountSweep.erase("))
        for hand in ["people: { cachedPeople(on: $0) },", "remove: { removeCached($0, from: $1) },",
                     "emptyGroup: { emptyCacheGroup() },", "end: { clearSession() })"] {
            XCTAssertTrue(forget.contains(hand), hand)
        }
        let group = try function("private func emptyCacheGroup() -> Bool {", in: source)
        // The rule moved to AuthKit's `CacheGroupErase` (fix 6, R1-1), where
        // `CacheGroupEraseTests` runs it: nothing found is empty, a failed listing or delete
        // is not, and both queries stay in the data protection keychain. Here, the manager
        // hands it the real Keychain calls and the group MSAL is told to use.
        for hand in ["CacheGroupErase.run(",
                     "bundleIdentifier: Bundle.main.bundleIdentifier ?? \"com.kainor.tenantkeep.oncall\",",
                     "let status = SecItemCopyMatching(query as CFDictionary, &found)",
                     "return (status, found as? [[String: Any]])",
                     "delete: { SecItemDelete($0 as CFDictionary) })"] {
            XCTAssertTrue(group.contains(hand), hand)
        }
    }

    /// The manager's two hands into MSAL's caches: who a registration lists, and MSAL's
    /// removal. Every sweep goes through `AccountSweep`, and each ending is one of its own.
    func testEverySweepGoesThroughAccountSweep() throws {
        let source = try managerSource()
        let sweep = try function("private func sweep(_ reason: AccountSweep.Reason) -> Set<AppRegistration> {", in: source)
        XCTAssertTrue(sweep.contains("AccountSweep.run(reason,"))
        XCTAssertTrue(sweep.contains("people: { cachedPeople(on: $0) }"))
        XCTAssertTrue(sweep.contains("remove: { removeCached($0, from: $1) }"))
        let remove = try function("private func removeCached(_ person: String, from registration: AppRegistration) {", in: source)
        XCTAssertTrue(remove.contains("ledger.removed(person, from: registrations().sharing(registration) ?? registration)"))
        XCTAssertTrue(remove.contains("for account in accounts where (account.identifier ?? \"\") == person {"))
        XCTAssertTrue(remove.contains("try? app.remove(account)"))
        let listed = try function("private func cachedPeople(on registration: AppRegistration) -> [String] {", in: source)
        XCTAssertTrue(listed.contains("return accounts.map { $0.identifier ?? \"\" }"))
        // MSAL's removal is called in two places only: taking someone out of a cache, and
        // someone else answering a prompt, whom the sweep then takes everywhere.
        XCTAssertEqual(source.components(separatedBy: "app.remove(").count - 1, 2)
        for ending in ["AccountSweep.signOut(", "AccountSweep.sessionEnded(", "AccountSweep.erase("] {
            XCTAssertEqual(source.components(separatedBy: ending).count - 1, 1, ending)
        }
    }

    /// A sign-in records the move, and so does finishing the update.
    func testASignInOnTheReadRegistrationRecordsTheMove() throws {
        let source = try managerSource()
        let signIn = try function("public func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?)", in: source)
        let signed = try XCTUnwrap(signIn.range(of: "let account = try Self.account(from: result)"))
        let recorded = try XCTUnwrap(signIn.range(of: "readRoutes.recordMove()"))
        XCTAssertLessThan(signed.lowerBound, recorded.lowerBound, "recorded once the sign-in has come back")
        XCTAssertTrue(signIn.contains("sweep(.othersThan(account.id))"))
        let move = try function("public func moveReadsToReadRegistration(customers: [String] = []) async throws {", in: source)
        let moved = try XCTUnwrap(move.range(of: "interactiveToken(read, scopes: Self.baseScopes, account: account, pin: home, claims: nil)"))
        let then = try XCTUnwrap(move.range(of: "readRoutes.recordMove()"))
        XCTAssertLessThan(moved.lowerBound, then.lowerBound)
    }

    /// Every request MSAL answers, interactive or silent, waited for or not, is asked and
    /// answered through the ledger, which every ending moves on.
    func testEveryAnswerIsSettledAgainstTheSessionItWasAskedFor() throws {
        let source = try managerSource()
        let interactive = try function("private func acquireInteractive(_ app: MSALPublicClientApplication, _ params: MSALInteractiveTokenParameters) async throws -> MSALResult {", in: source)
        let asked = try XCTUnwrap(interactive.range(of: "let ask = ledger.ask(through: registration(of: app), interactive: true)"))
        let shown = try XCTUnwrap(interactive.range(of: "app.acquireToken(with: params)"))
        XCTAssertLessThan(asked.lowerBound, shown.lowerBound)
        XCTAssertTrue(interactive.contains("remove(ledger.unanswered(ask))"), "a sign-in that fails settles what it held back")
        XCTAssertTrue(interactive.contains("let settled = settle(result, asked: ask)"))
        XCTAssertTrue(interactive.contains("guard settled == .use else { throw AuthError.noAccount }"))
        // An end held while the sign-in was open is decided before the answer is settled,
        // and again once it is settled or has failed (Q4). Text only: the sequence itself is
        // run in SignInAfterAnEndTests (testAnOpenSignInBySomeoneElseSurvivesALateRefusal).
        let answering = try XCTUnwrap(interactive.range(of: "silentRequests.signInAnswering(ask, by: result.account.identifier ?? \"\", on: self, endSession: endHeld)"))
        let settledAt = try XCTUnwrap(interactive.range(of: "let settled = settle(result, asked: ask)"))
        XCTAssertLessThan(answering.lowerBound, settledAt.lowerBound)
        XCTAssertEqual(interactive.components(separatedBy: "silentRequests.signInClosed(on: self, endSession: endHeld)").count, 3,
                       "after a failed sign-in and after a settled one")
        let silent = try function("private func acquireSilent(_ app: MSALPublicClientApplication, _ params: MSALSilentTokenParameters) async throws -> MSALResult {", in: source)
        let silentAsked = try XCTUnwrap(silent.range(of: "let ask = ledger.ask(through: registration(of: app), interactive: false)"))
        let sent = try XCTUnwrap(silent.range(of: "app.acquireTokenSilent(with: params)"))
        XCTAssertLessThan(silentAsked.lowerBound, sent.lowerBound)
        // A silent answer, waited for or arriving after the caller was cancelled, is settled
        // by `SilentRequest` in AuthKit (fix 5a), through the manager's `settle`, and a token
        // not to be used is `noAccount`. That sequence is run in SessionEndedAnywhereTests
        // (testATokenWaitedForIsUsedOnlyWhenTheLedgerSaysSo, testACancelledRequestsLateTokenIsSettled).
        XCTAssertTrue(silent.contains("return try await silentRequests.send("))
        XCTAssertTrue(silent.contains("me.settle(result, asked: ask) == .use"))
        let settle = try function("private func settle(_ result: MSALResult, asked ask: SessionLedger.Ask) -> LateAnswer {", in: source)
        XCTAssertTrue(settle.contains("let (answer, removals) = ledger.answered(ask, by: result.account.identifier ?? \"\")"))
        XCTAssertTrue(settle.contains("remove(removals)"))
        XCTAssertTrue(try function("private func remove(_ removals: [SessionLedger.Removal]) {", in: source)
            .contains("removeCached(removal.person, from: removal.registration)"))
        XCTAssertTrue(try function("private func clearSession(forgettingReadRoutes: Bool = true) {", in: source).contains("ledger.endSession()"))
        // Every MSAL request goes through the two wrappers, and the ledger moves on only
        // where a session ends: Microsoft's end, and the session cleared.
        XCTAssertEqual(source.components(separatedBy: "app.acquireToken(with:").count - 1, 1)
        XCTAssertEqual(source.components(separatedBy: "app.acquireTokenSilent(with:").count - 1, 1)
        XCTAssertEqual(source.components(separatedBy: "ledger.endSession()").count - 1, 2)
    }

    /// When someone else answers a prompt, their session is swept from every registration,
    /// not only removed once with the failure ignored.
    func testADifferentAccountIsSweptFromEveryRegistration() throws {
        let source = try managerSource()
        let guardStart = try XCTUnwrap(source.range(of: "guard result.account.identifier == account.id else {"))
        let thrown = try XCTUnwrap(source.range(of: "throw AuthError.differentAccount", range: guardStart.upperBound..<source.endIndex))
        XCTAssertTrue(source[guardStart.upperBound..<thrown.lowerBound].contains("sweep(.othersThan(account.id))"))
        XCTAssertTrue(source[guardStart.upperBound..<thrown.lowerBound].contains("ledger.removed(result.account.identifier ?? \"\", from: registration)"))
    }
}
