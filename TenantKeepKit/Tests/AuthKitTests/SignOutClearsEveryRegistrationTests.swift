import XCTest
import Foundation
@testable import AuthKit

/// Sign-out clears every registration's account: fix 4 of the session-ended fixes
/// (CAE-PLAN.md, section 6). Sign-out, Microsoft ending the session and an erase remove the
/// sign-in from the read registration, the original one, each write registration, Instant
/// alerts and App Protection, and no mix of removals lets a launch restore a person who has
/// moved through the original registration, which holds every write.
///
/// These run `AccountSweep`'s three endings, `SessionRestore.atLaunch`, `ReadRoutes.enter`
/// and `SessionLedger`, the same functions the sign-in manager calls with MSAL's caches. The
/// manager itself needs MSAL and cannot run here; that it calls them is held as text in
/// SessionRestoreTests.
final class SignOutClearsEveryRegistrationTests: XCTestCase {

    /// Two people, as the sign-in library names accounts, and an account it gives no
    /// identifier, which the manager lists as an empty string.
    private let jane = "aaaaaaaa-0000-4000-8000-000000000001.11111111-1111-4111-8111-111111111111"
    private let sam = "aaaaaaaa-0000-4000-8000-000000000002.11111111-1111-4111-8111-111111111111"
    private let nameless = ""
    private let home = "11111111-1111-4111-8111-111111111111"
    private let contoso = "22222222-2222-4222-8222-222222222222"

    private struct MicrosoftRefused: Error {}

    /// The sign-in library's caches, one per registration. A registration in `stuck`
    /// refuses removals, as a Keychain error would. `budget` is how many removals happen
    /// before the sweep stops, as a process ended part way would. `steps` records what ran,
    /// in order.
    private final class Caches {
        var held: [AppRegistration: [String]]
        var stuck: Set<AppRegistration> = []
        var budget = Int.max
        var steps: [String] = []

        init(_ held: [AppRegistration: [String]]) { self.held = held }

        func people(_ registration: AppRegistration) -> [String] { held[registration] ?? [] }

        func remove(_ person: String, _ registration: AppRegistration) {
            guard budget > 0 else { return }
            budget -= 1
            guard !stuck.contains(registration) else { return }
            held[registration]?.removeAll { $0 == person }
        }

        var holding: Set<AppRegistration> { Set(held.filter { !$0.value.isEmpty }.keys) }

        /// The manager's sign-out. Microsoft's own sign-out removes the account from the
        /// primary registration, as MSAL's does locally, or throws without touching it.
        func signOut(_ person: String, primary: AppRegistration = .read, microsoftThrows: Bool = false) async {
            do {
                try await AccountSweep.signOut(
                    primary: primary, people: people, remove: remove,
                    atMicrosoft: {
                        self.steps.append("microsoft, primary holding \(self.people(primary).count), others \(self.holding.subtracting([primary]).map(\.rawValue).sorted())")
                        if microsoftThrows { throw MicrosoftRefused() }
                        self.remove(person, primary)
                    },
                    end: { self.steps.append("end, holding \(self.holding.map(\.rawValue).sorted())") })
            } catch {
                steps.append("threw")
            }
        }

        func sessionEnded(_ person: String?) {
            AccountSweep.sessionEnded(person: person, people: people, remove: remove,
                                      end: { self.steps.append("end, holding \(self.holding.map(\.rawValue).sorted())") })
        }

        /// `groupEmptied` is what the Keychain group's delete answers. `groupTakesCaches` is
        /// whether it took what MSAL's removal left: by default it did when it answered
        /// true. The manager's delete also answers true having deleted nothing, when the
        /// listing finds no item, or none in the group.
        func erase(groupEmptied: Bool, groupTakesCaches: Bool? = nil) -> Bool {
            AccountSweep.erase(
                people: people, remove: remove,
                emptyGroup: {
                    self.steps.append("group")
                    if groupTakesCaches ?? groupEmptied { self.held = [:] }
                    return groupEmptied
                },
                end: { self.steps.append("end") })
        }

        /// What the next launch does. The app, the background check, the watch's background
        /// launch and the Mac menu bar app all restore through this.
        func launch(_ routes: ReadRouteStore) -> SessionRestore {
            SessionRestore.atLaunch(people: people, routes: routes)
        }
    }

    private func everywhere(_ people: String...) -> [AppRegistration: [String]] {
        Dictionary(uniqueKeysWithValues: AppRegistration.allCases.map { ($0, people) })
    }

    private func settings() -> (defaults: UserDefaults, name: String) {
        let name = "SignOutClearsEveryRegistrationTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        return (defaults, name)
    }

    /// An install whose person is on every registration and has launched once on this
    /// build, which recorded the move.
    private func movedInstall() -> (Caches, ReadRouteStore, (defaults: UserDefaults, name: String)) {
        let stored = settings()
        let routes = ReadRouteStore(defaults: stored.defaults)
        let caches = Caches(everywhere(jane))
        XCTAssertEqual(caches.launch(routes), .through(.read))
        XCTAssertTrue(routes.hasMoved)
        return (caches, routes, stored)
    }

    /// Every combination of registrations refusing removals that matters to the restore:
    /// none, each one alone, the original with each other one, and all of them.
    private var refusals: [Set<AppRegistration>] {
        var sets: [Set<AppRegistration>] = [[], Set(AppRegistration.allCases)]
        for registration in AppRegistration.allCases {
            sets.append([registration])
            sets.append([.actions, registration])
        }
        return sets
    }

    // MARK: - who goes, and from where

    func testTheOriginalGoesFirstAndTheReadRegistrationLast() {
        XCTAssertEqual(AccountSweep.order.first, .actions)
        XCTAssertEqual(AccountSweep.order.last, .read)
        XCTAssertEqual(AccountSweep.order.count, AppRegistration.allCases.count)
        XCTAssertEqual(Set(AccountSweep.order), Set(AppRegistration.allCases))
    }

    /// Microsoft's sign-out finds the person still on the registration it talks through,
    /// and nobody anywhere else; afterwards no registration holds them.
    func testAfterSignOutNoRegistrationHoldsTheAccount() async {
        let caches = Caches(everywhere(jane))
        await caches.signOut(jane)
        XCTAssertEqual(caches.steps, ["microsoft, primary holding 1, others []", "end, holding []"])
        for registration in [AppRegistration.read, .actions, .roleActivation, .deviceActions, .userActions,
                             .accountRecovery, .groupMembership, .alerts, .appProtection] {
            XCTAssertEqual(caches.people(registration), [], "\(registration)")
        }
    }

    /// An install that never moved signs out through the original registration.
    func testSignOutOnTheOriginalRegistrationLeavesNothingEither() async {
        let caches = Caches([.actions: [jane], .alerts: [jane], .appProtection: [jane]])
        await caches.signOut(jane, primary: .actions)
        XCTAssertEqual(caches.steps.first, "microsoft, primary holding 1, others []")
        XCTAssertEqual(caches.holding, [])
    }

    /// Decided by Connor, 2026-11-25: sign-out removes every account from every
    /// registration, as it did before fix 4, against anyone 1.0 or a failed removal left
    /// cached. Two people and an account with no identifier, on several registrations.
    func testSignOutLeavesNoAccountOfAnyone() async {
        var held = everywhere(jane)
        for registration in [AppRegistration.read, .actions, .roleActivation, .alerts, .appProtection] {
            held[registration] = [sam, jane, nameless]
        }
        held[.groupMembership] = [sam]
        let caches = Caches(held)
        await caches.signOut(jane)
        XCTAssertEqual(caches.holding, [])
    }

    /// Microsoft's sign-out throwing still leaves nobody cached, and the session is cleared
    /// after the caches are emptied.
    func testSignOutLeavesNobodyCachedEvenWhenMicrosoftsSignOutThrows() async {
        let caches = Caches(everywhere(jane, sam))
        await caches.signOut(jane, microsoftThrows: true)
        XCTAssertEqual(caches.steps, ["microsoft, primary holding 2, others []", "end, holding []", "threw"])
        XCTAssertEqual(caches.holding, [])
    }

    func testAfterTheSessionEndsNoRegistrationHoldsTheAccount() {
        let caches = Caches(everywhere(jane))
        caches.sessionEnded(jane)
        XCTAssertEqual(caches.steps, ["end, holding []"], "the sign-in goes before the manager stops acting as them")
        XCTAssertEqual(caches.holding, [])
    }

    func testTheSessionEndingLeavesAnotherPersonsAccounts() {
        let caches = Caches([.read: [jane], .actions: [sam, jane], .alerts: [jane, sam]])
        caches.sessionEnded(jane)
        XCTAssertEqual(caches.people(.read), [])
        XCTAssertEqual(caches.people(.actions), [sam])
        XCTAssertEqual(caches.people(.alerts), [sam])
    }

    func testTheSessionEndingWithNobodySignedInRemovesNobody() {
        let caches = Caches([.read: [jane]])
        caches.sessionEnded(nil)
        XCTAssertEqual(caches.people(.read), [jane])
        XCTAssertEqual(caches.steps, ["end, holding [\"read\"]"])
    }

    func testAfterAnEraseNoRegistrationHoldsAnyone() {
        let caches = Caches(everywhere(jane, sam, nameless))
        XCTAssertTrue(caches.erase(groupEmptied: true))
        XCTAssertEqual(caches.steps, ["group", "end"])
        XCTAssertEqual(caches.holding, [])
    }

    /// Found by this fix's implementer: MSAL's removal failing on the original registration
    /// and the Keychain group's delete failing leave the person restorable through the read
    /// registration, which the erase held back. That erase does not say it is complete.
    func testAnEraseWithAFailedRemovalIsNotReportedComplete() {
        let caches = Caches(everywhere(jane))
        caches.stuck = [.actions]
        XCTAssertFalse(caches.erase(groupEmptied: false))
        XCTAssertEqual(caches.holding, [.actions, .read])

        // The group's delete alone failing leaves the library's record of who was signed in.
        let recordLeft = Caches(everywhere(jane))
        XCTAssertFalse(recordLeft.erase(groupEmptied: false))
        XCTAssertEqual(recordLeft.holding, [])

        // A removal MSAL refused that the group's delete then took is complete.
        let taken = Caches(everywhere(jane))
        taken.stuck = [.actions]
        XCTAssertTrue(taken.erase(groupEmptied: true))

        // Second review, R2-2: the group's delete answers true and takes nothing, as it does
        // when the Keychain listing finds no item in the group. A registration that still
        // lists someone decides: not complete.
        let nothingTaken = Caches(everywhere(jane))
        nothingTaken.stuck = [.actions]
        XCTAssertFalse(nothingTaken.erase(groupEmptied: true, groupTakesCaches: false))
        XCTAssertEqual(nothingTaken.holding, [.actions, .read])
    }

    /// A session that begins sweeps everyone else, and keeps the person's own accounts.
    func testASessionThatBeginsRemovesEveryoneElse() {
        let caches = Caches([.read: [jane], .actions: [sam, jane], .alerts: [sam]])
        AccountSweep.run(.othersThan(jane), people: caches.people, remove: caches.remove)
        XCTAssertEqual(caches.people(.read), [jane])
        XCTAssertEqual(caches.people(.actions), [jane])
        XCTAssertEqual(caches.people(.alerts), [])
    }

    // MARK: - the next launch

    /// After the session ends, a relaunch restores nobody, through any path: they all
    /// decide with `SessionRestore.atLaunch` over the same caches.
    func testAfterTheSessionEndsARelaunchRestoresNobody() {
        let (caches, routes, _) = movedInstall()
        caches.sessionEnded(jane)
        XCTAssertEqual(caches.launch(routes), .signIn)
    }

    func testAfterSignOutARelaunchRestoresNobody() async {
        let (caches, routes, _) = movedInstall()
        await caches.signOut(jane)
        XCTAssertEqual(caches.launch(routes), .signIn)
    }

    /// The person moved, and the read registration's cache is empty while the original
    /// still holds them: MSAL removed a refresh token Microsoft refused and the account fell
    /// out of the read registration's list. Their next session starts with a sign-in there.
    func testAMovedPersonWithAnEmptyReadCacheIsNotRestoredThroughTheOriginal() {
        let (caches, routes, _) = movedInstall()
        caches.held[.read] = []
        XCTAssertEqual(caches.launch(routes), .clearThenSignIn)
        AccountSweep.run(.unclearCache, people: caches.people, remove: caches.remove)
        XCTAssertEqual(caches.holding, [])
        XCTAssertEqual(caches.launch(routes), .signIn)
    }

    /// Whichever registration refuses its removal, and wherever the sweep stops, a sign-out
    /// or the session ending never leaves a moved person restorable through the original.
    func testNoMixOfRemovalsAfterASignOutOrTheSessionEndingRestoresThroughTheOriginal() async {
        for ending in ["sign-out", "session ended"] {
            for stuck in refusals {
                for budget in 0...(2 * AppRegistration.allCases.count) {
                    let (caches, routes, _) = movedInstall()
                    caches.stuck = stuck
                    caches.budget = budget
                    if ending == "sign-out" { await caches.signOut(jane) } else { caches.sessionEnded(jane) }
                    XCTAssertNotEqual(caches.launch(routes), .through(.actions),
                                      "\(ending), refused by \(stuck.map(\.rawValue).sorted()), stopped after \(budget)")
                }
            }
        }
    }

    /// The erase removes every setting, and the record of the move with them. The order,
    /// and the read registration held back while the original holds anyone, are what keep
    /// a failed erase from leaving the original as the fallback.
    func testNoMixOfRemovalsAfterAnEraseRestoresThroughTheOriginal() {
        for people in [[jane], [jane, sam]] {
            for stuck in refusals {
                for budget in 0...(2 * AppRegistration.allCases.count) {
                    let (caches, _, stored) = movedInstall()
                    caches.held = Dictionary(uniqueKeysWithValues: AppRegistration.allCases.map { ($0, people) })
                    caches.stuck = stuck
                    caches.budget = budget
                    let complete = caches.erase(groupEmptied: false)
                    stored.defaults.removePersistentDomain(forName: stored.name)
                    let afterErase = ReadRouteStore(defaults: stored.defaults)
                    XCTAssertFalse(afterErase.hasMoved, "the erase takes the record")
                    XCTAssertNotEqual(caches.launch(afterErase), .through(.actions),
                                      "\(people.count) cached, refused by \(stuck.map(\.rawValue).sorted()), stopped after \(budget)")
                    XCTAssertFalse(complete, "the group's delete failed")
                }
            }
        }
    }

    func testTheEraseHoldsTheReadRegistrationBackOnlyWhileTheOriginalHoldsSomeone() {
        let caches = Caches(everywhere(jane))
        caches.stuck = [.actions]
        XCTAssertEqual(AccountSweep.run(.erase, people: caches.people, remove: caches.remove), [.actions, .read])
        XCTAssertEqual(caches.holding, [.actions, .read], "every other registration is emptied")
        caches.stuck = []
        XCTAssertEqual(AccountSweep.run(.erase, people: caches.people, remove: caches.remove), [])
        XCTAssertEqual(caches.holding, [])
    }

    /// The record of the move survives a sign-out and the session ending, so those empty the
    /// read registration whatever the original does, and nothing comes back at a launch.
    func testOnlyTheEraseHoldsTheReadRegistrationBack() async {
        for ending in ["sign-out", "session ended"] {
            let (caches, routes, _) = movedInstall()
            caches.stuck = [.actions]
            if ending == "sign-out" { await caches.signOut(jane) } else { caches.sessionEnded(jane) }
            XCTAssertEqual(caches.holding, [.actions], ending)
            XCTAssertEqual(caches.people(.read), [], ending)
            XCTAssertEqual(caches.launch(routes), .clearThenSignIn, ending)
        }
    }

    /// An install from before the split that never moved keeps reading through the
    /// original registration, as it always did.
    func testAnInstallThatNeverMovedStillRestoresThroughTheOriginal() async {
        let routes = ReadRouteStore(defaults: settings().defaults)
        let caches = Caches([.actions: [jane], .alerts: [jane]])
        XCTAssertEqual(caches.launch(routes), .through(.actions))
        XCTAssertFalse(routes.hasMoved)
        await caches.signOut(jane, primary: .actions)
        XCTAssertEqual(caches.launch(routes), .signIn)
    }

    // MARK: - a customer still waiting to move, after the session ended

    /// Decided by Connor, 2026-11-25. The session ended, which removed the person's sign-in
    /// on the original registration and kept the customers waiting to move; they signed in
    /// again on the read registration. The tap that enters a waiting customer asks them to
    /// sign in to the original for it, and nothing is asked through the original silently.
    func testAfterTheSessionEndedAWaitingCustomerAsksForTheOriginalFromATap() async {
        let (caches, routes, _) = movedInstall()
        routes.begin(home: home, person: jane, waiting: [contoso])
        caches.sessionEnded(jane)
        // The sign-in again: the read registration only, and the list stays theirs.
        caches.held[.read] = [jane]
        routes.keep(onlyFor: home, person: jane, at: .signIn)
        XCTAssertTrue(routes.waits(contoso, home: home))
        XCTAssertEqual(caches.people(.actions), [])

        var probed: [AppRegistration] = []
        let hasSession: (AppRegistration) -> Bool = { caches.people($0).contains(self.jane) }
        // Contoso has not approved the read registration: the original is asked for.
        let step = await ReadRoutes.enter(
            hasSession: hasSession,
            probe: { probed.append($0); return $0 == .read ? .notApproved : .token },
            askedReadBefore: false)
        XCTAssertEqual(step, .ask(.actions))
        XCTAssertEqual(probed, [.read], "nothing goes through the original silently with no sign-in there")

        // The read registration wants a prompt: it is asked first, then the original.
        probed = []
        let first = await ReadRoutes.enter(hasSession: hasSession,
                                           probe: { probed.append($0); return .needsPrompt }, askedReadBefore: false)
        let second = await ReadRoutes.enter(hasSession: hasSession,
                                            probe: { probed.append($0); return .needsPrompt }, askedReadBefore: true)
        XCTAssertEqual(first, .ask(.read))
        XCTAssertEqual(second, .ask(.actions))
        XCTAssertEqual(probed, [.read, .read])

        // And no launch reads through the original on its own.
        XCTAssertEqual(caches.launch(routes), .through(.read))
    }

    /// Once they have signed in to the original for it, the customer reads through it
    /// silently, as before the session ended; and a customer that has approved the read
    /// registration moves without the original being asked.
    func testAWaitingCustomerReadsThroughTheOriginalOnceSignedInThereAndMovesWhenItCan() async {
        var probed: [AppRegistration] = []
        let signedInBoth: (AppRegistration) -> Bool = { _ in true }
        let stays = await ReadRoutes.enter(hasSession: signedInBoth,
                                           probe: { probed.append($0); return $0 == .read ? .notApproved : .token },
                                           askedReadBefore: false)
        XCTAssertEqual(stays, .original)
        XCTAssertEqual(probed, [.read, .actions], "the read registration first, always")

        probed = []
        let moves = await ReadRoutes.enter(hasSession: signedInBoth,
                                           probe: { probed.append($0); return .token }, askedReadBefore: false)
        XCTAssertEqual(moves, .read)
        XCTAssertEqual(probed, [.read])
    }

    // MARK: - the record of the move

    /// What clears the waiting customers does not clear the move: a sign-out, another
    /// person's sign-in, the list emptying.
    func testTheRecordOfTheMoveOutlastsTheList() {
        let routes = ReadRouteStore(defaults: settings().defaults)
        XCTAssertFalse(routes.hasMoved)
        routes.recordMove()
        routes.begin(home: home, person: jane, waiting: [contoso])
        routes.keep(onlyFor: home, person: sam, at: .signIn)
        XCTAssertEqual(routes.waiting(home: home), [])
        routes.clear()
        XCTAssertTrue(routes.hasMoved)
    }

    func testTheRecordKeepsNothingAboutAnyone() throws {
        let stored = settings()
        ReadRouteStore(defaults: stored.defaults).recordMove()
        let kept = stored.defaults.dictionaryRepresentation().filter { $0.key.hasPrefix("readRoute.") }
        XCTAssertEqual(kept.count, 1)
        XCTAssertEqual(kept["readRoute.moved"] as? Bool, true)
    }

    func testAStoreThatKeepsNothingHasNotMoved() {
        ReadRouteStore.none.recordMove()
        XCTAssertFalse(ReadRouteStore.none.hasMoved)
    }

    // MARK: - an answer that comes back after its session ended

    /// Applies what the ledger says to the caches, as the manager does.
    private func apply(_ removals: [SessionLedger.Removal], to caches: Caches) {
        for removal in removals { caches.remove(removal.person, removal.registration) }
    }

    /// A sign-in of the session going on, through one registration.
    private func signIn(_ person: String, through registration: AppRegistration, in ledger: inout SessionLedger) {
        let ask = ledger.ask(through: registration, interactive: true)
        XCTAssertEqual(ledger.answered(ask, by: person).0, .use)
    }

    func testAnAnswerInTheSessionItWasAskedInIsUsed() {
        var ledger = SessionLedger()
        for interactive in [false, true] {
            let ask = ledger.ask(through: .appProtection, interactive: interactive)
            let (answer, removals) = ledger.answered(ask, by: jane)
            XCTAssertEqual(answer, .use)
            XCTAssertEqual(removals, [])
        }
    }

    /// The Intune SDK's token, or Instant alerts', that sign-out stopped waiting for: MSAL
    /// saved it, and it is removed again, on every registration.
    func testARefreshThatLandsAfterTheSignOutIsRemoved() async {
        for registration in AppRegistration.allCases {
            let (caches, routes, _) = movedInstall()
            var ledger = SessionLedger()
            let ask = ledger.ask(through: registration, interactive: false)
            await caches.signOut(jane)
            ledger.endSession()
            caches.held[registration] = [jane]
            let (answer, removals) = ledger.answered(ask, by: jane)
            XCTAssertEqual(answer, .remove, "\(registration)")
            apply(removals, to: caches)
            XCTAssertEqual(caches.holding, [], "\(registration)")
            XCTAssertEqual(caches.launch(routes), .signIn, "\(registration)")
        }
    }

    /// A Microsoft sign-in left open on the Mac while the person signs out from the menu
    /// leaves no account behind when it returns.
    func testASignInOpenThroughASignOutLeavesNoAccount() async {
        for registration in [AppRegistration.roleActivation, .read, .actions] {
            let (caches, routes, _) = movedInstall()
            var ledger = SessionLedger()
            let ask = ledger.ask(through: registration, interactive: true)
            await caches.signOut(jane)
            ledger.endSession()
            caches.held[registration] = [jane]
            let (answer, removals) = ledger.answered(ask, by: jane)
            XCTAssertEqual(answer, .remove, "\(registration)")
            apply(removals, to: caches)
            XCTAssertEqual(caches.holding, [], "\(registration)")
            XCTAssertEqual(caches.launch(routes), .signIn, "\(registration)")
        }
    }

    /// Second review, R2-1: the session that ends began with a sign-in through the
    /// registration, as one begun at the sign-in screen does, and was removed there without
    /// the ledger hearing of it, as Microsoft's sign-out removes it from the primary one. A
    /// refresh of that session that lands after the sign-out is still removed: the session
    /// that follows has signed in through nothing yet.
    func testALateAnswerFromASessionThatSignedInThroughTheRegistrationIsRemoved() async {
        for registration in AppRegistration.allCases {
            let (caches, routes, _) = movedInstall()
            var ledger = SessionLedger()
            signIn(jane, through: registration, in: &ledger)
            let refresh = ledger.ask(through: registration, interactive: false)
            await caches.signOut(jane)
            ledger.endSession()
            caches.held[registration] = [jane]
            let (answer, removals) = ledger.answered(refresh, by: jane)
            XCTAssertEqual(answer, .remove, "\(registration)")
            XCTAssertEqual(removals, [SessionLedger.Removal(person: jane, registration: registration)], "\(registration)")
            apply(removals, to: caches)
            XCTAssertEqual(caches.holding, [], "\(registration)")
            XCTAssertEqual(caches.launch(routes), .signIn, "\(registration)")
        }
    }

    /// First review, R1-6: a refresh from the session signed out of lands while the same
    /// person's next sign-in is open on that registration. It waits for the sign-in, and
    /// the sign-in it lands beside is not removed.
    func testALateAnswerWhileTheNextSignInIsOpenWaitsAndLeavesThatSignIn() {
        var ledger = SessionLedger()
        let refresh = ledger.ask(through: .read, interactive: false)
        ledger.endSession()
        let signIn = ledger.ask(through: .read, interactive: true)
        let (late, now) = ledger.answered(refresh, by: jane)
        XCTAssertEqual(late, .held)
        XCTAssertEqual(now, [])
        let (answer, removals) = ledger.answered(signIn, by: jane)
        XCTAssertEqual(answer, .use)
        XCTAssertEqual(removals, [], "the new sign-in is the person's session there now")
    }

    /// The same, with the sign-in cancelled or answered by someone else: the late answer
    /// is the ended session's, and it goes.
    func testALateAnswerHeldForASignInThatDoesNotSignThemInIsRemoved() {
        var cancelled = SessionLedger()
        let refresh = cancelled.ask(through: .read, interactive: false)
        cancelled.endSession()
        let signIn = cancelled.ask(through: .read, interactive: true)
        XCTAssertEqual(cancelled.answered(refresh, by: jane).0, .held)
        XCTAssertEqual(cancelled.unanswered(signIn), [SessionLedger.Removal(person: jane, registration: .read)])

        var someoneElse = SessionLedger()
        let old = someoneElse.ask(through: .read, interactive: false)
        someoneElse.endSession()
        let theirs = someoneElse.ask(through: .read, interactive: true)
        XCTAssertEqual(someoneElse.answered(old, by: jane).0, .held)
        let (answer, removals) = someoneElse.answered(theirs, by: sam)
        XCTAssertEqual(answer, .use)
        XCTAssertEqual(removals, [SessionLedger.Removal(person: jane, registration: .read)])
    }

    /// First review, R1-6, Instant alerts and App Protection: a late answer on a
    /// registration the next session has already signed in through is left, and one on a
    /// registration it has not is removed, so that registration's first token in the new
    /// session is asked for through the new sign-in.
    func testALateAnswerIsLeftOnlyWhereTheNextSessionHasSignedIn() {
        var ledger = SessionLedger()
        let alerts = ledger.ask(through: .alerts, interactive: false)
        let protection = ledger.ask(through: .appProtection, interactive: false)
        ledger.endSession()
        signIn(jane, through: .read, in: &ledger)
        signIn(jane, through: .appProtection, in: &ledger)
        XCTAssertEqual(ledger.answered(protection, by: jane).0, .keep)
        let (answer, removals) = ledger.answered(alerts, by: jane)
        XCTAssertEqual(answer, .remove)
        XCTAssertEqual(removals, [SessionLedger.Removal(person: jane, registration: .alerts)])
    }

    /// A silent answer in the next session does not count as signing in there: after an
    /// ending the caches are empty, so it can only stand on the late answer itself.
    func testASilentAnswerInTheNextSessionDoesNotKeepALateOne() {
        var ledger = SessionLedger()
        let late = ledger.ask(through: .alerts, interactive: false)
        ledger.endSession()
        let silent = ledger.ask(through: .alerts, interactive: false)
        XCTAssertEqual(ledger.answered(silent, by: jane).0, .use)
        XCTAssertEqual(ledger.answered(late, by: jane).0, .remove)
    }

    func testAnotherPersonsLateAnswerIsRemoved() {
        var ledger = SessionLedger()
        let samsRefresh = ledger.ask(through: .read, interactive: false)
        let unnamed = ledger.ask(through: .read, interactive: false)
        ledger.endSession()
        ledger.endSession()
        signIn(jane, through: .read, in: &ledger)
        XCTAssertEqual(ledger.answered(samsRefresh, by: sam).0, .remove)
        XCTAssertEqual(ledger.answered(unnamed, by: nameless).0, .remove)
    }

    /// Someone removed from a registration no longer counts as signed in there: the person
    /// who answered a prompt in another's place is swept, and a late answer of theirs goes.
    func testARemovalEndsWhatTheLedgerCountsAsSignedIn() {
        var ledger = SessionLedger()
        let late = ledger.ask(through: .roleActivation, interactive: false)
        ledger.endSession()
        signIn(sam, through: .roleActivation, in: &ledger)
        ledger.removed(sam, from: .roleActivation)
        XCTAssertEqual(ledger.answered(late, by: sam).0, .remove)
    }
}
