import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// Fix 6 of the session-ended fixes: a role activation from the Mac menu bar app (CAE-PLAN.md,
// section 6). The session check runs immediately before it is sent, and an end it hears
// stops it; and it is sent through `PrivilegedAccessService.activate` once, so a claims
// challenge gets one interactive request with the claims and one more send, never more.
// These run the activation through the real service, over stubbed HTTP, with the session
// check's own type (`MenuBarSession`) and the Mac app's steps stood in for.

@MainActor
final class MenuBarActivationTests: XCTestCase {

    private var auth: RecordingAuth!
    private var service: PrivilegedAccessService!

    private let roleDef = "7698a772-787b-4ac8-901f-60d6b08affd2"
    private var role: EligibleAccess {
        EligibleAccess(id: "s1", kind: .directoryRole(roleDefinitionId: roleDef, directoryScopeId: "/"),
                       displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)
    }
    private var claimsHeader: [String: String] {
        let json = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
        return ["WWW-Authenticate": "Bearer error=\"insufficient_claims\", claims=\"" + Data(json.utf8).base64EncodedString() + "\""]
    }
    private let activated = StubProtocol.Reply(status: 201, body: #"{"id":"r1","status":"Provisioned"}"#)

    override func setUp() {
        super.setUp()
        StubProtocol.reset()
        auth = RecordingAuth()
        service = PrivilegedAccessService(auth: auth, session: StubProtocol.session())
    }

    override func tearDown() { StubProtocol.reset(); super.tearDown() }

    private var posts: Int { StubProtocol.lock.withLock { StubProtocol.requests.filter { $0.method == "POST" }.count } }

    /// The Mac app's steps, and what each was asked.
    final class Mac {
        var answer: SessionStanding = .current
        var delay: Duration?
        var asked = 0
        /// How many activations had been sent when the check was asked.
        var postsWhenAsked: [Int] = []
        var ended = 0
        var erased = 0
        var said: [String] = []
    }

    private func session(_ mac: Mac, limit: Duration = .seconds(5)) -> MenuBarSession {
        let name = "MenuBarActivationTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let record = SessionEndRecord(defaults: defaults)
        let ledger = SharedSessionLedger()
        let box = Box(mac)
        return MenuBarSession(
            record: record, ledger: ledger, limit: limit,
            steps: MenuBarSession.Steps(
                check: {
                    let (answer, delay) = await MainActor.run { () -> (SessionStanding, Duration?) in
                        box.mac.asked += 1
                        box.mac.postsWhenAsked.append(StubProtocol.lock.withLock { StubProtocol.requests.filter { $0.method == "POST" }.count })
                        return (box.mac.answer, box.mac.delay)
                    }
                    if let delay {
                        do { try await Task.sleep(for: delay) } catch { return .unknown }
                    }
                    // Kept where it was heard, as the sign-in manager keeps it.
                    if answer.endsTheSession { record.keep(answer, endingSession: ledger.ended) }
                    return answer
                },
                endSession: { box.mac.ended += 1 },
                erase: { box.mac.erased += 1 },
                say: { box.mac.said.append($0) }))
    }

    private func activate(_ mac: Mac, limit: Duration = .seconds(5), organizationApps: Bool = false,
                          signIn: () async throws -> Void = {}) async -> String {
        let check = session(mac, limit: limit)
        return await MenuBarActivation.activate(role, justification: "INC-1", duration: "PT1H", through: service,
                                                organizationApps: organizationApps,
                                                signIn: signIn, check: { await check.beforeWrite() })
    }

    // MARK: - the check before the activation

    func testTheCheckRunsImmediatelyBeforeTheActivationIsSent() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let mac = Mac()
        let line = await activate(mac)
        XCTAssertEqual(line, "Cloud Device Administrator is active.")
        XCTAssertEqual(mac.asked, 1)
        XCTAssertEqual(mac.postsWhenAsked, [0], "asked before anything was sent")
        XCTAssertEqual(posts, 1)
    }

    func testAnEndedAnswerEndsTheSessionWithTheReasonAndSendsNoActivation() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let mac = Mac()
        mac.answer = .ended
        let line = await activate(mac)
        XCTAssertEqual(posts, 0, "nothing sent")
        XCTAssertTrue(line.contains("nothing was activated"))
        XCTAssertEqual(mac.ended, 1)
        XCTAssertEqual(mac.erased, 0)
        XCTAssertEqual(mac.said, [SessionStanding.endedSentence])
    }

    func testADisabledAccountIsErasedAndNothingIsSent() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let mac = Mac()
        mac.answer = .disabled
        _ = await activate(mac)
        XCTAssertEqual(posts, 0)
        XCTAssertEqual(mac.erased, 1)
        XCTAssertEqual(mac.said, [SessionStanding.disabled.sentence!])
    }

    func testARemovedAccountIsErasedAndNothingIsSent() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let mac = Mac()
        mac.answer = .removed
        _ = await activate(mac)
        XCTAssertEqual(posts, 0)
        XCTAssertEqual(mac.erased, 1)
        XCTAssertEqual(mac.said, [SessionStanding.removed.sentence!])
    }

    func testAnAnswerThatMeansNothingLetsTheActivationGo() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let mac = Mac()
        mac.answer = .unknown
        let line = await activate(mac)
        XCTAssertEqual(line, "Cloud Device Administrator is active.")
        XCTAssertEqual(posts, 1)
        XCTAssertEqual(mac.ended + mac.erased, 0)
        XCTAssertTrue(mac.said.isEmpty)
    }

    func testACheckThatDoesNotAnswerInTimeLetsTheActivationGo() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let mac = Mac()
        mac.answer = .ended
        mac.delay = .seconds(30)
        let started = ContinuousClock.now
        let line = await activate(mac, limit: .milliseconds(100))
        XCTAssertLessThan(ContinuousClock.now - started, .seconds(5))
        XCTAssertEqual(line, "Cloud Device Administrator is active.")
        XCTAssertEqual(posts, 1)
        XCTAssertEqual(mac.ended + mac.erased, 0)
    }

    func testASignInThatDidNotFinishSendsNothingAndAsksNothing() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let mac = Mac()
        _ = await activate(mac, signIn: { throw AuthError.userCancelled })
        XCTAssertEqual(posts, 0)
        XCTAssertEqual(mac.asked, 0)
    }

    /// A7d (A7b R1-3): under TenantKeep's app registrations a sign-in that did not finish
    /// points to tenantkeep.app/consent. Under the organization's own write app nothing can be
    /// approved there, so it says where the organization's administrator grants consent, in
    /// the iPhone's words, with no link. Nothing is sent either way.
    func testASignInThatDidNotFinishUnderTheOrganizationsOwnAppsSaysWhereToApprove() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
        let kainors = await activate(Mac(), signIn: { throw AuthError.consentRequired })
        XCTAssertEqual(kainors, "Role activation needs one more sign-in, to the app your organization approved for it, and it didn't complete. An Entra administrator can approve one at tenantkeep.app/consent.")

        let mac = Mac()
        let organizations = await activate(mac, organizationApps: true, signIn: { throw AuthError.consentRequired })
        XCTAssertEqual(organizations, "Role activation needs one more sign-in, to your organization's write app, and it didn't complete. Your organization's Entra administrator grants consent to its own app registrations in the Microsoft Entra admin center, under App registrations, then each app's API permissions and Grant admin consent.")
        XCTAssertFalse(organizations.contains("tenantkeep.app"))
        XCTAssertEqual(mac.asked, 0)
        XCTAssertEqual(posts, 0)

        // A session ended is said the same way under either.
        let ended = await activate(Mac(), organizationApps: true, signIn: { throw AuthError.sessionEnded(.home) })
        XCTAssertEqual(ended, SessionStanding.endedSentence + " Nothing was activated.")
        // Signed in, the organization's apps change nothing that is sent or said.
        let active = await activate(Mac(), organizationApps: true)
        XCTAssertEqual(active, "Cloud Device Administrator is active.")
        XCTAssertEqual(posts, 1)
    }

    func testASessionEndedAtTheActivationsSignInSaysSo() async {
        let mac = Mac()
        let line = await activate(mac, signIn: { throw AuthError.sessionEnded(.home) })
        XCTAssertEqual(line, SessionStanding.endedSentence + " Nothing was activated.")
        XCTAssertEqual(posts, 0)
    }

    /// L5: heard in a customer, the activation's sign-in and a refused activation say so.
    func testASessionEndedInACustomerSaysSoWhereverItWasHeard() async {
        let heard = SessionEndHeard.customer("contoso.com")
        let named = SessionStanding.endedSentence(heard: heard) + " Nothing was activated."
        XCTAssertTrue(named.contains("working in contoso.com"), named)
        let line = await activate(Mac(), signIn: { throw AuthError.sessionEnded(heard) })
        XCTAssertEqual(line, named)
        XCTAssertEqual(posts, 0)
        XCTAssertEqual(MenuBarActivation.line(for: .sessionEnded(scopes: [], heard: heard)), named)
        XCTAssertEqual(MenuBarActivation.line(for: .signInDidNotFinish(.sessionEnded(heard))), named)
        XCTAssertEqual(MenuBarActivation.line(for: .sessionEnded(scopes: [], heard: .home)),
                       SessionStanding.endedSentence + " Nothing was activated.")
        XCTAssertEqual(MenuBarActivation.eligibleReadLine(for: PrivilegedAccessError.sessionEnded(scopes: ["x"], heard: heard)),
                       SessionStanding.endedSentence(heard: heard))
    }

    // MARK: - never auto-retry a write

    func testAChallengeAfterTheOneRetryIsShownAndTheActivationIsNotSentAgain() async {
        // Microsoft keeps asking. Before fix 6 the Mac answered each with another sign-in
        // and sent the whole activation again, with no limit.
        StubProtocol.replies = ["roleAssignmentScheduleRequests": Array(repeating: .init(status: 401, body: "{}", headers: claimsHeader), count: 6)
                                + [activated]]
        let mac = Mac()
        let line = await activate(mac)
        XCTAssertEqual(posts, 2, "sent once, and once more after the sign-in with the claims")
        XCTAssertEqual(auth.calls.filter { $0.claims != nil }.count, 1, "one interactive request with the claims")
        XCTAssertTrue(auth.calls.filter { $0.claims != nil }.allSatisfy(\.interactive))
        XCTAssertTrue(line.contains("Microsoft still asked for one, so TenantKeep stopped. Nothing was activated."), line)
        XCTAssertEqual(mac.asked, 1, "checked once, before the first send")
    }

    func testAChallengeAnsweredByTheRetryActivates() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [.init(status: 401, body: "{}", headers: claimsHeader), activated]]
        let line = await activate(Mac())
        XCTAssertEqual(line, "Cloud Device Administrator is active.")
        XCTAssertEqual(posts, 2)
    }

    func testAnActivationsSignInThatDidNotFinishSaysWhyNotATicketNumber() async {
        // The service's own sign-in for the request did not finish, so nothing was sent.
        for why in [AuthError.userCancelled, .interactionRequired, .noAccount, .underlying("x")] {
            StubProtocol.reset()
            StubProtocol.replies = ["roleAssignmentScheduleRequests": [activated]]
            auth.failures = [PrivilegedAccessGraph.activateScopes[0]: why]
            let line = await activate(Mac())
            XCTAssertEqual(posts, 0, "\(why)")
            XCTAssertFalse(line.contains("ticket number"), "\(why): " + line)
            XCTAssertTrue(line.contains("nothing was activated"), "\(why): " + line)
        }
    }

    // MARK: - what the Roles view says

    func testTheRolesReadSaysWhatHappened() {
        XCTAssertEqual(MenuBarActivation.eligibleReadLine(for: PrivilegedAccessError.sessionEnded(scopes: ["x"], heard: .home)),
                       SessionStanding.endedSentence, "a refused refresh is the ended session, not a permission to turn on")
        XCTAssertNil(MenuBarActivation.eligibleReadLine(for: PrivilegedAccessError.noEligibleAccess), "nothing eligible is an empty list")
        XCTAssertTrue(MenuBarActivation.eligibleReadLine(for: PrivilegedAccessError.consentRequired)!.contains("Turn on role activation"))
        XCTAssertFalse(MenuBarActivation.eligibleReadLine(for: PrivilegedAccessError.notAuthorized)!.contains("Turn on role activation"))
        XCTAssertFalse(MenuBarActivation.eligibleReadLine(for: PrivilegedAccessError.transport)!.contains("Turn on role activation"))
    }

    func testARefusedRefreshOnTheRolesReadIsTheEndedSentence() async {
        // Through the real read: both surfaces' silent token requests meet a refused refresh.
        auth.failures = [PrivilegedAccessGraph.roleReadScope: .sessionEnded(.home), PrivilegedAccessGraph.groupReadScope: .sessionEnded(.home)]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("expected the read to fail")
        } catch {
            XCTAssertEqual(MenuBarActivation.eligibleReadLine(for: error), SessionStanding.endedSentence)
        }
    }

    /// Z1 (Q1's review, R1-6): a role already active says so by its name, not the
    /// ticket-number line; an account with no object ID says the activation was not sent.
    func testAnAlreadyActiveRoleAndNoObjectIdSayWhatTheyAre() {
        XCTAssertEqual(MenuBarActivation.line(for: .alreadyActive, name: "Helpdesk Administrator"),
                       "Helpdesk Administrator is already active.")
        XCTAssertEqual(MenuBarActivation.line(for: .alreadyActive), "The role is already active.")
        XCTAssertEqual(MenuBarActivation.line(for: .noObjectId), MenuBarActivation.notSentLine)
        for error in [PrivilegedAccessError.alreadyActive, .noObjectId, .transport] {
            XCTAssertFalse(MenuBarActivation.line(for: error).contains("ticket number"), "\(error)")
        }
    }

    func testTheWordsFollowTheRules() {
        let lines = [MenuBarActivation.ticketNumberLine, MenuBarActivation.signInLine, MenuBarActivation.organizationSignInLine]
            + [PrivilegedAccessError.transport, .cancelled, .sessionEnded(scopes: [], heard: .home), .signInDidNotFinish(.userCancelled),
               .signInDidNotFinish(.noAccount), .signInDidNotFinish(.interactionRequired), .notAuthorized,
               .alreadyActive, .noObjectId].map(MenuBarActivation.line(for:))
            + [PrivilegedAccessError.consentRequired, .notAuthorized, .transport, .decodeFailure].compactMap { MenuBarActivation.eligibleReadLine(for: $0) }
        for line in lines {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
        }
    }
}

/// Carries the main-actor stand-in into the check's `@Sendable` closure, which touches it
/// only on the main actor.
private final class Box: @unchecked Sendable {
    let mac: MenuBarActivationTests.Mac
    init(_ mac: MenuBarActivationTests.Mac) { self.mac = mac }
}
