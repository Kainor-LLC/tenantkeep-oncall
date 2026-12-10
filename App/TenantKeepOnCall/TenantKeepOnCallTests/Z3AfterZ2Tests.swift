import XCTest
import AuthKit
import PrivilegedAccessKit
@testable import TenantKeepOnCall

// Z3, after Z2 (its review notes R1-2 to R1-5), the parts that run in the app:
//
// - Item 2 (R1-3): a scene's set of windows drops a root model that is gone, and the drafts
//   kept in its window go under the scene's name, so an identity used again by another root
//   model cannot let go of that scene's drafts, and the drafts still follow the scene.
// - Item 3 (R1-4): Check again, after the window heard Microsoft's end, says the end for
//   consent required, a 403 and a plain 401, as the read does.
// - Item 4 (R1-5): a discarded scene is told to each root model's own `feedbackShelf`, the one
//   its view records its scene into (`AppRootModel.scenesDiscarded`), also when the root model
//   that recorded it is gone (review note R1-1).
// - Review note R1-2: a draft kept by a root given a gone root's identity, before its view
//   records its scene, is not filed under the gone root's scene.
//
// Item 1, the resumed write's line, is in the package: ActionGateKitTests/
// ResumedSignInStepCancelledTests. What no test reaches: the app delegate's
// `didDiscardSceneSessions` (a `UISceneSession` cannot be made in a test) and `AppRootView`
// recording its scene with its root as the owner (a view's `WindowSceneReader`).

private final class Z3Window {}

@MainActor
final class Z3AfterZ2Tests: XCTestCase {

    private func draft(in window: ObjectIdentifier, on shelf: UnansweredFeedback) -> SendFeedbackModel {
        let model = SendFeedbackModel(route: .emailOnly(.notInThisBuild), sender: nil)
        model.window = window
        shelf.keep(model)
        return model
    }

    private func keptModels(_ shelf: UnansweredFeedback) -> [SendFeedbackModel] {
        guard let first = shelf.model else { return [] }
        var all = [first]
        var next = shelf.other(than: first)
        while let model = next, model !== first {
            all.append(model)
            next = shelf.other(than: model)
        }
        return all
    }

    private func isKept(_ model: SendFeedbackModel, _ shelf: UnansweredFeedback) -> Bool {
        keptModels(shelf).contains { $0 === model }
    }

    /// Scene one's first root model keeps a draft and is gone; the scene reconnects with a new
    /// root, which keeps one too; scene two has its own. Returns the gone root's identity.
    private func twoScenes(_ shelf: UnansweredFeedback, after: Z3Window, other: Z3Window)
        -> (goneId: ObjectIdentifier, older: SendFeedbackModel, newer: SendFeedbackModel, theirs: SendFeedbackModel) {
        var before: Z3Window? = Z3Window()
        let goneId = ObjectIdentifier(before!)
        shelf.window(goneId, inScene: "scene-one", owner: before)
        let older = draft(in: goneId, on: shelf)
        shelf.window(ObjectIdentifier(other), inScene: "scene-two", owner: other)
        let theirs = draft(in: ObjectIdentifier(other), on: shelf)
        before = nil
        // The scene reconnects with a new root model.
        shelf.window(ObjectIdentifier(after), inScene: "scene-one", owner: after)
        let newer = draft(in: ObjectIdentifier(after), on: shelf)
        return (goneId, older, newer, theirs)
    }

    // MARK: - item 2: a gone root's identity, used again, names no scene

    /// Another root model given the gone root's identity lets go before its view records its
    /// scene: scene one's drafts, the gone root's and the new root's, stay. Until Z3 the scene
    /// still held the gone identity, so both were let go.
    func testAReusedIdentityBeforeItsSceneIsRecordedLetsGoOfNoOtherScenesDrafts() {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let after = Z3Window(), other = Z3Window()
        let (goneId, older, newer, theirs) = twoScenes(shelf, after: after, other: other)

        shelf.letGoOfEverything(in: goneId)

        XCTAssertTrue(isKept(older, shelf), "the gone root's draft is scene one's, not the identity's")
        XCTAssertTrue(isKept(newer, shelf), "scene one's new root's draft stays")
        XCTAssertTrue(isKept(theirs, shelf), "scene two's draft stays")
    }

    /// The reused identity is recorded in scene two and that window leaves the demo: scene two's
    /// draft goes with it, and scene one's older draft stays. Until Z3 the older draft was named
    /// by the identity and went with scene two.
    func testAReusedIdentityInAnotherSceneTakesNoneOfTheGoneRootsDrafts() {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        let after = Z3Window(), other = Z3Window(), reused = Z3Window()
        let (goneId, older, newer, theirs) = twoScenes(shelf, after: after, other: other)

        shelf.window(goneId, inScene: "scene-two", owner: reused)
        shelf.demoLeft(in: goneId)

        XCTAssertFalse(isKept(theirs, shelf), "scene two's draft goes with its window")
        XCTAssertTrue(isKept(older, shelf), "the gone root's draft is scene one's")
        XCTAssertTrue(isKept(newer, shelf))
        withExtendedLifetime(reused) {}
    }

    /// Z2's rule still holds once the first root is gone: the older draft follows scene one when
    /// it is discarded, or when its new root leaves the demo, and scene two's stays.
    func testTheGoneRootsDraftStillFollowsItsScene() {
        for leaving in ["discarded", "demoLeft"] {
            let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
            let after = Z3Window(), other = Z3Window()
            let (_, older, newer, theirs) = twoScenes(shelf, after: after, other: other)

            if leaving == "discarded" {
                shelf.scenesDiscarded(["scene-one"])
            } else {
                shelf.demoLeft(in: ObjectIdentifier(after))
            }

            XCTAssertFalse(isKept(older, shelf), "the older draft goes with its scene: " + leaving)
            if leaving == "discarded" {
                XCTAssertFalse(isKept(newer, shelf), leaving)
            }
            XCTAssertTrue(isKept(theirs, shelf), "scene two's stays: " + leaving)
        }
    }

    /// A scene whose only window's root is gone is still known, so discarding it lets go of
    /// that root's draft, and a scene never heard of lets go of nothing.
    func testASceneWithOnlyAGoneRootIsStillDiscarded() {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        var root: Z3Window? = Z3Window()
        let id = ObjectIdentifier(root!)
        shelf.window(id, inScene: "scene-alone", owner: root)
        let kept = draft(in: id, on: shelf)
        root = nil

        shelf.scenesDiscarded(["scene-unknown"])
        XCTAssertTrue(isKept(kept, shelf))
        shelf.scenesDiscarded(["scene-alone"])
        XCTAssertFalse(isKept(kept, shelf))
    }

    // MARK: - item 3: Check again's end line for each failure that follows an end

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    private func checkAgain(failingWith error: PrivilegedAccessError, endHeard: SessionEndHeard?) async -> ActivateFormState {
        let reads = ActivateFormReads(eligible: { .success([]) }, policy: { _ in .unknown },
                                      recheck: { _, _ in .failure(error) })
        let state = ActivateFormState()
        state.signInAgain.windowEnd = { endHeard }
        state.recheckSignIn.windowEnd = { endHeard }
        await state.recheck("r1", for: role, reads)
        return state
    }

    private static let followingAnEnd: [(name: String, error: PrivilegedAccessError)] = [
        ("consent required", .consentRequired),
        ("a 403", .notAuthorized),
        ("a plain 401", .serviceError(status: 401, code: nil)),
    ]

    func testCheckAgainAfterTheEndSaysTheEndForConsentA403AndAPlain401() async {
        for (name, error) in Self.followingAnEnd {
            let state = await checkAgain(failingWith: error, endHeard: .customer("Contoso"))
            XCTAssertTrue(state.lastCheckFailed, name)
            XCTAssertEqual(state.recheckSignInLine, SessionStanding.endedSentence(heard: .customer("Contoso")),
                           "the end, as the read says it: " + name)
            XCTAssertTrue(state.offersSignInAfterEnd, "with what the session check gives: " + name)
        }
    }

    func testCheckAgainWithNoEndHeardDoesNotSayTheEnd() async {
        for (name, error) in Self.followingAnEnd {
            let state = await checkAgain(failingWith: error, endHeard: nil)
            XCTAssertTrue(state.lastCheckFailed, name)
            XCTAssertNotEqual(state.recheckSignInLine, SessionStanding.endedSentence(heard: .customer("Contoso")), name)
            XCTAssertFalse(state.offersSignInAfterEnd, name)
        }
        // A failure that does not follow an end never says it, end heard or not.
        let state = await checkAgain(failingWith: .serviceError(status: 500, code: nil), endHeard: .customer("Contoso"))
        XCTAssertNotEqual(state.recheckSignInLine, SessionStanding.endedSentence(heard: .customer("Contoso")))
        XCTAssertFalse(state.offersSignInAfterEnd)
    }

    // MARK: - item 4: a discarded scene reaches each root's own shelf

    func testADiscardedSceneIsToldToEachRootsOwnShelf() {
        let ledger = SharedSessionLedger()
        let first = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger)
        let second = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger)
        first.feedbackShelf = UnansweredFeedback(ledger: ledger)
        second.feedbackShelf = UnansweredFeedback(ledger: ledger)
        let sceneA = "z3-scene-a-" + UUID().uuidString, sceneB = "z3-scene-b-" + UUID().uuidString
        first.feedbackShelf.window(first.feedbackWindow, inScene: sceneA, owner: first)
        second.feedbackShelf.window(second.feedbackWindow, inScene: sceneB, owner: second)
        let ours = draft(in: first.feedbackWindow, on: first.feedbackShelf)
        let theirs = draft(in: second.feedbackWindow, on: second.feedbackShelf)

        AppRootModel.scenesDiscarded([sceneA])
        XCTAssertFalse(isKept(ours, first.feedbackShelf), "the first root's own shelf heard it")
        XCTAssertTrue(isKept(theirs, second.feedbackShelf), "the other scene's draft stays")

        AppRootModel.scenesDiscarded([sceneB])
        XCTAssertFalse(isKept(theirs, second.feedbackShelf), "and the second root's own shelf")
    }

    /// Review note R1-1: the root model that recorded its scene is gone when iOS discards the
    /// scene. The shelf it recorded into is still told, so the draft is let go.
    func testADiscardedSceneReachesTheShelfWhenItsRootIsGone() {
        let ledger = SharedSessionLedger()
        let shelf = UnansweredFeedback(ledger: ledger)
        let scene = "z3-scene-gone-" + UUID().uuidString
        var root: AppRootModel? = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: ledger)
        root!.feedbackShelf = shelf
        shelf.window(root!.feedbackWindow, inScene: scene, owner: root)
        let kept = draft(in: root!.feedbackWindow, on: shelf)
        weak var gone = root
        root = nil
        XCTAssertNil(gone, "the root model is out of memory before the discard")

        AppRootModel.scenesDiscarded([scene])
        XCTAssertFalse(isKept(kept, shelf), "the shelf hears the discard with no root left")
    }

    // MARK: - review note R1-2: a draft kept before its window records its scene

    /// A new root given the gone root's identity keeps a draft before its view records its
    /// scene, then records scene two: the draft is scene two's, and discarding scene one leaves
    /// it. Without `keep` dropping gone windows first, the draft was filed under scene one.
    func testADraftKeptBeforeAReusedIdentityRecordsItsSceneIsNotTheGoneScenes() {
        let shelf = UnansweredFeedback(ledger: SharedSessionLedger())
        var before: Z3Window? = Z3Window()
        let goneId = ObjectIdentifier(before!)
        shelf.window(goneId, inScene: "scene-one", owner: before)
        let older = draft(in: goneId, on: shelf)
        before = nil

        let reused = Z3Window()
        let newer = draft(in: goneId, on: shelf)
        shelf.window(goneId, inScene: "scene-two", owner: reused)

        shelf.scenesDiscarded(["scene-one"])
        XCTAssertFalse(isKept(older, shelf), "the gone root's draft goes with scene one")
        XCTAssertTrue(isKept(newer, shelf), "the new root's draft is scene two's")
        withExtendedLifetime(reused) {}
    }
}
