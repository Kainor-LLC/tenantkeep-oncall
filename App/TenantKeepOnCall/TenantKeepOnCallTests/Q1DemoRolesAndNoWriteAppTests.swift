import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
import TenantPulseKit
import UserActionsKit
import WatchBridgeKit
@testable import TenantKeepOnCall

// Q1 (C11-d, A5e and the L8-c and L2 leftovers folded in, Connor 2026-12-09). What each
// screen says for an organization whose app registrations name no write app
// (`AuthError.noWriteApp`), access already active on the wrist, the glance's sign-in line,
// Activate with no live session, and an end heard by a card that still answered reaching
// the rest of Tenant Pulse. Each runs the screen's own code; the package halves are in
// ActionGateKitTests, ApprovalsKitTests and PrivilegedAccessKitTests.

/// A sign-in whose every token request is refused as the sign-in manager refuses one when the
/// organization's app registrations name no write app, before anything is sent.
private struct NoWriteAppAuth: AuthManaging {
    let account = AdminAccount(id: "oid-1." + "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               tenantId: "4470dc21-a4b7-4729-a232-56d4c0eedf73",
                               username: "tech@example.com", objectId: "oid-1")
    var currentAccount: AdminAccount? { get async { account } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noWriteApp }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { throw AuthError.noWriteApp }
    func signIn() async throws -> AdminAccount { account }
    func signOut(account: AdminAccount) async throws {}
}

/// Counts anything sent, and answers nothing.
private final class NothingSent: URLProtocol {
    nonisolated(unsafe) static var count = 0
    static let lock = NSLock()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.withLock { Self.count += 1 }
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
    static var sent: Int { lock.withLock { count } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return URLSession(configuration: cfg)
    }
}

/// Tenant Pulse's four cards: the Expiring card answers (its registrations from a cached
/// token), and the other three find nobody signed in, as they do once an extra of the
/// Expiring card has heard Microsoft's end.
private struct ExpiringAnsweredOthersFindNobody: TenantPulseProviding {
    func health() async throws -> ServiceHealthReport { throw TenantPulseError.consentRequired }
    func messages() async throws -> [ServiceMessage] { throw TenantPulseError.consentRequired }
    func expiringItems() async throws -> [ExpiringItem] { [] }
    func secureScore() async throws -> SecureScoreSummary? { throw TenantPulseError.consentRequired }
}

@MainActor
final class Q1DemoRolesAndNoWriteAppTests: XCTestCase {

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    override func setUp() {
        super.setUp()
        NothingSent.lock.withLock { NothingSent.count = 0 }
    }

    // MARK: - A5e item 1: no write app at all

    /// Activate through the real service, under app registrations with no write app: the
    /// activation's token is refused with `noWriteApp`, nothing is sent, and the form says
    /// the plain line, not "Microsoft stopped the sign-in with an error".
    func testActivateWithNoWriteAppSaysThePlainLine() async throws {
        let service = PrivilegedAccessService(auth: NoWriteAppAuth(), session: NothingSent.session())
        let state = ActivateFormState()
        state.eligible = [role]
        state.selected = role
        state.justification = "On-call work"
        state.phase = .ready
        await state.activate { access, justification, ticket, duration, policy in
            do {
                return .success(try await service.activate(access, justification: justification, ticketNumber: ticket,
                                                           duration: duration, policy: policy))
            } catch let error as PrivilegedAccessError {
                return .failure(error)
            } catch {
                return .failure(.transport)
            }
        }
        let failure = try XCTUnwrap(state.failure)
        XCTAssertEqual(failure.explanation, WriteAppRefusal.noWriteAppLine + " Nothing was activated.")
        XCTAssertFalse(failure.explanation.contains("Microsoft stopped"))
        XCTAssertEqual(NothingSent.sent, 0, "nothing sent")
    }

    /// A Temporary Access Pass refused the same way: the plain line, logged as refused, and
    /// nothing issued.
    func testAPassWithNoWriteAppSaysThePlainLine() {
        let (failure, line) = UserActionsModel.passRefusedAtSignIn(AuthError.noWriteApp)
        XCTAssertEqual(failure, .refused(reason: WriteAppRefusal.noWriteAppLine))
        XCTAssertEqual(line, WriteAppRefusal.noWriteAppLine + " Nothing was issued.")
    }

    /// The wrist refused the same way: the plain line, not "Activate it on your iPhone",
    /// where it would be refused too.
    func testTheWristWithNoWriteAppSaysThePlainLine() {
        let reply = WatchHandlers.activationFailed(PrivilegedAccessError.signInDidNotFinish(AuthError.noWriteApp),
                                                   name: "Reports Reader")
        XCTAssertEqual(reply.outcome, .failed)
        XCTAssertEqual(reply.message, WriteAppRefusal.noWriteAppLine + " Reports Reader was not activated.")
    }

    /// Any other library error keeps the words it had on every screen.
    func testAnotherSignInErrorKeepsItsWords() {
        let other = AuthError.underlying("MSAL error -50000")
        XCTAssertTrue(PrivilegedFailure.activationSignIn(other).hasPrefix("Microsoft stopped the sign-in with an error"))
        XCTAssertEqual(UserActionsModel.passRefusedAtSignIn(other).line,
                       "Couldn't issue a pass: the sign-in failed before anything was sent. Nothing was issued.")
        XCTAssertEqual(WatchHandlers.activationFailed(PrivilegedAccessError.signInDidNotFinish(other), name: "Reports Reader").message,
                       "The sign-in this needed didn't finish, so Reports Reader was not activated. Activate it on your iPhone.")
    }

    // MARK: - L8-c leftovers on the wrist

    /// Microsoft says the access is already active: the wrist says so, not "Couldn't
    /// activate ... ticket number".
    func testTheWristSaysAccessAlreadyActive() {
        let reply = WatchHandlers.activationFailed(PrivilegedAccessError.alreadyActive, name: "Cloud Device Administrator")
        XCTAssertEqual(reply.message, "Cloud Device Administrator is already active.")
        XCTAssertFalse(reply.message.contains("ticket number"))
    }

    /// The glance says to check the connection only for a connection failure (`transport`,
    /// which the told-apart read gives when the sign-in noted a URL system code); a token
    /// request that failed otherwise does not guess at it (L8-c's review, R1-5).
    func testTheGlanceSaysCheckTheConnectionOnlyForAConnectionFailure() {
        let connection = WatchHandlers.glanceEligibleFailedLine(PrivilegedAccessError.transport)
        XCTAssertEqual(connection,
                       "Couldn't reach Microsoft to check what you can activate. Check your iPhone's connection, then update now to try again.")
        XCTAssertTrue(connection.contains("connection"))
        for why in [AuthError.underlying("MSAL error -50000"), .tenantMismatch, .interactionRequired] {
            let line = WatchHandlers.glanceEligibleFailedLine(PrivilegedAccessError.signInDidNotFinish(why))
            XCTAssertFalse(line.contains("connection"), line)
            XCTAssertFalse(line.contains("refused"), line)
        }
    }

    // MARK: - L8-c R1-2: Activate with no live session

    /// The window's root with nobody signed in: Activate is not sent, and the form says the
    /// person is signed out, not that Microsoft refused a request it never saw.
    func testActivateWithNoLiveSessionSaysSignedOut() async throws {
        let root = AppRootModel(sessionEnds: SessionEndRecord(defaults: nil), ledger: SharedSessionLedger())
        XCTAssertNil(root.liveSession)
        let result = await root.activatePrivilegedAccess(role, justification: "On-call work", ticketNumber: nil, duration: "PT1H")
        XCTAssertEqual(result, .failure(.signInDidNotFinish(.noAccount)))
        guard case .failure(let error) = result else { return XCTFail("\(result)") }
        let failure = PrivilegedFailure(error, activation: true)
        XCTAssertEqual(failure.explanation, "You're signed out, so nothing was activated.")
        XCTAssertNotEqual(failure.title, "Microsoft refused the request")
    }

    // MARK: - L2 (L7's review, R1-2): an end heard beside a card that answered

    /// The Expiring card answers while the other three find nobody signed in, after an end
    /// the window has heard: every failed card says the end in this load, and the screen
    /// offers its sign-in, where they said a permission was missing until the next load.
    func testAnEndHeardBesideAnAnsweredCardReachesEveryCard() async {
        let model = TenantPulseModel(provider: ExpiringAnsweredOthersFindNobody())
        model.signInAgain.windowEnd = { .home }
        await model.load()
        let ended = SessionStanding.endedSentence(heard: .home)
        XCTAssertEqual(model.signInAgain.endHeard, .home)
        XCTAssertEqual(model.health, .failed(message: ended, needsConsent: false))
        XCTAssertEqual(model.messages, .failed(message: ended, needsConsent: false))
        XCTAssertEqual(model.score, .failed(message: ended, needsConsent: false))
        XCTAssertEqual(model.expiring, .loaded([]))
        XCTAssertFalse(model.needsConsent, "no permission asked for")
    }

    /// With no end heard, a card that finds nobody signed in still says consent required.
    func testWithNoEndHeardTheCardsStillSayConsent() async {
        let model = TenantPulseModel(provider: ExpiringAnsweredOthersFindNobody())
        model.signInAgain.windowEnd = { nil }
        await model.load()
        XCTAssertNil(model.signInAgain.endHeard)
        XCTAssertEqual(model.health, .failed(message: TenantPulseModel.describe(TenantPulseError.consentRequired), needsConsent: true))
        XCTAssertTrue(model.needsConsent)
    }
}
