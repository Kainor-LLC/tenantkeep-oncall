import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// L8-c, from L8-b's review (R2-1, R2-2): what the watch's copy of the service throws, run
// against `eligibleAccess()` and `activate` on the plain service with the same failure, so
// both sides of the difference are held. `tellingRefusalsApart()` keeps a token request
// that failed on the phone apart from Microsoft refusing; the plain service, which the
// iPhone, the Mac and the role gate use, is unchanged there. A plain 401 is its own status
// from both since Q1, so every surface words it as the watch does (L8-c's review, R2-3,
// R1-4). Uses the stand-ins from PrivilegedAccessServiceTests.swift.

final class EligibleAccessRefusalsTests: XCTestCase {

    private var auth: RecordingAuth!
    private var service: PrivilegedAccessService!

    override func setUp() {
        super.setUp()
        StubProtocol.reset()
        auth = RecordingAuth()
        service = PrivilegedAccessService(auth: auth, session: StubProtocol.session())
    }

    override func tearDown() { StubProtocol.reset(); super.tearDown() }

    private let readScopes = [PrivilegedAccessGraph.roleReadScope, PrivilegedAccessGraph.groupReadScope]

    private var role: EligibleAccess {
        EligibleAccess(
            id: "s1",
            kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
            displayName: "Cloud Device Administrator",
            eligibilityEndsAt: nil)
    }

    private func both(_ status: Int) {
        StubProtocol.replies = [
            "roleEligibilitySchedules": [.init(status: status, body: "{}")],
            "privilegedAccess/group/eligibilitySchedules": [.init(status: status, body: "{}")],
        ]
    }

    private func thrown(_ body: () async throws -> some Any) async -> PrivilegedAccessError? {
        do {
            _ = try await body()
            return nil
        } catch {
            return error as? PrivilegedAccessError
        }
    }

    // MARK: - a token request that failed on the phone

    func test_aSilentTokenFailureIsSignInDidNotFinishOnlyWhenToldApart() async {
        for failure in [AuthError.underlying("offline"), .noAccount] {
            for scope in readScopes { auth.failures[scope] = failure }
            let told = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
            XCTAssertEqual(told, .signInDidNotFinish(failure), "\(failure)")
            let toldCopy = await thrown { try await service.tellingRefusalsApart().eligibleAccess() }
            XCTAssertEqual(toldCopy, .signInDidNotFinish(failure), "the copy's own eligibleAccess(): \(failure)")
            let plain = await thrown { try await service.eligibleAccess() }
            XCTAssertEqual(plain, .notAuthorized, "the plain service is unchanged: \(failure)")
        }
        XCTAssertTrue(StubProtocol.requests.isEmpty, "no token, nothing sent")
    }

    /// Consent and an ended session read the same either way.
    func test_consentAndAnEndedSessionAreTheSameEitherWay() async {
        for scope in readScopes { auth.failures[scope] = .interactionRequired }
        let toldConsent = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        let plainConsent = await thrown { try await service.eligibleAccess() }
        XCTAssertEqual(toldConsent, .consentRequired)
        XCTAssertEqual(plainConsent, .consentRequired)

        for scope in readScopes { auth.failures[scope] = .sessionEnded(.home) }
        let toldEnded = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        guard case .sessionEnded(_, .home)? = toldEnded else { return XCTFail("\(String(describing: toldEnded))") }
    }

    // MARK: - Microsoft's own answers

    func test_a403IsARefusalEitherWay() async {
        both(403)
        let told = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        XCTAssertEqual(told, .notAuthorized)
        both(403)
        let plain = await thrown { try await service.eligibleAccess() }
        XCTAssertEqual(plain, .notAuthorized)
    }

    /// A 401 with no claims challenge: the token was not accepted, not a missing permission,
    /// from the plain service too since Q1 (L8-c's review, R1-4).
    func test_aPlain401IsItsOwnStatusEitherWay() async {
        both(401)
        let told = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        XCTAssertEqual(told, .serviceError(status: 401, code: nil))
        both(401)
        let plain = await thrown { try await service.eligibleAccess() }
        XCTAssertEqual(plain, .serviceError(status: 401, code: nil))
        XCTAssertEqual(MenuBarActivation.eligibleReadLine(for: plain!), ActivationLines.readSignInNotAccepted)
    }

    /// A silent token request that failed because it could not reach Microsoft (the sign-in
    /// noted a URL system code) is a connection failure from the told-apart copy, so the
    /// glance says to check the connection only then; one that failed otherwise stays
    /// `signInDidNotFinish`. The plain service is unchanged (L8-c's review, R1-5).
    func test_aTokenRequestThatFailedOnTheNetworkIsAConnectionFailureWhenToldApart() async {
        for scope in readScopes { auth.failures[scope] = .underlying("MSAL error -50000") }
        auth.failureURLErrorCode = URLError.notConnectedToInternet.rawValue
        let told = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        XCTAssertEqual(told, .transport)
        let plain = await thrown { try await service.eligibleAccess() }
        XCTAssertEqual(plain, .notAuthorized, "the plain service is unchanged")
        // Consent and an ended session are what they are, even with a code noted.
        for scope in readScopes { auth.failures[scope] = .interactionRequired }
        let consent = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        XCTAssertEqual(consent, .consentRequired)
        auth.failureURLErrorCode = nil
        for scope in readScopes { auth.failures[scope] = .underlying("MSAL error -50000") }
        let noCode = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        XCTAssertEqual(noCode, .signInDidNotFinish(.underlying("MSAL error -50000")))
        XCTAssertTrue(StubProtocol.requests.isEmpty, "no token, nothing sent")
    }

    func test_aServerErrorIsTheSameEitherWay() async {
        both(503)
        let told = await thrown { try await service.eligibleAccessTellingRefusalsApart() }
        XCTAssertEqual(told, .serviceError(status: 503, code: nil))
    }

    // MARK: - the activation

    func test_anActivationWithNoObjectIdIsNotSentEitherWay() async {
        auth.account = AdminAccount(id: "x.y", tenantId: "t", username: "u", objectId: nil)
        let told = await thrown {
            try await service.tellingRefusalsApart().activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: nil)
        }
        let plain = await thrown { try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: nil) }
        // `noObjectId` since Z1 (L8-c's review, R2-1): said as not sent, recorded as missing.
        XCTAssertEqual(told, .noObjectId)
        XCTAssertEqual(plain, .noObjectId)
        XCTAssertTrue(StubProtocol.requests.isEmpty, "nothing reaches the network")
    }

    /// Nobody signed in, as the real sign-in manager is then: no account, no object ID, and a
    /// token request that throws `noAccount`, while the session's pinned tenant is still
    /// there. The object ID guard comes before any token request, so it says signed out
    /// itself, not that the activation was not sent (L8-c's review, R1-1).
    func test_anActivationWithNobodySignedInSaysSignedOutEitherWay() async {
        let signedOut = SignedOutAuth()
        let service = PrivilegedAccessService(auth: signedOut, session: StubProtocol.session())
        let told = await thrown {
            try await service.tellingRefusalsApart().activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: nil)
        }
        let plain = await thrown { try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: nil) }
        XCTAssertEqual(told, .signInDidNotFinish(.noAccount))
        XCTAssertEqual(plain, .signInDidNotFinish(.noAccount))
        XCTAssertTrue(StubProtocol.requests.isEmpty, "nothing reaches the network")
        let line = await MenuBarActivation.activate(
            role, justification: "j", duration: "PT1H", through: service,
            signIn: {}, check: { .go })
        XCTAssertEqual(line, "You're signed out, so nothing was activated.")
        XCTAssertTrue(StubProtocol.requests.isEmpty, "nothing reaches the network")
    }

    /// The Mac's activation, through the plain service, says it was not sent.
    func test_theMacSaysAnActivationWithNoObjectIdWasNotSent() async {
        auth.account = AdminAccount(id: "x.y", tenantId: "t", username: "u", objectId: nil)
        let line = await MenuBarActivation.activate(
            role, justification: "j", duration: "PT1H", through: service,
            signIn: {}, check: { .go })
        XCTAssertEqual(line, ActivationLines.activationNotSent)
        XCTAssertFalse(line.contains("ticket number"))
        XCTAssertTrue(StubProtocol.requests.isEmpty, "nothing reaches the network")
    }

    func test_anActivationAnswered401IsItsOwnStatusEitherWay() async {
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [.init(status: 401, body: "{}")]]
        let told = await thrown {
            try await service.tellingRefusalsApart().activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: nil)
        }
        XCTAssertEqual(told, .serviceError(status: 401, code: nil))
        StubProtocol.replies = ["roleAssignmentScheduleRequests": [.init(status: 401, body: "{}")]]
        let plain = await thrown { try await service.activate(role, justification: "j", ticketNumber: nil, duration: "PT1H", policy: nil) }
        XCTAssertEqual(plain, .serviceError(status: 401, code: nil))
        XCTAssertEqual(StubProtocol.requests.filter { $0.method == "POST" }.count, 2, "each sent once, never again")
    }

    /// The Mac, through the plain service: a plain 401 says the sign-in was not accepted, a
    /// server error says Microsoft could not complete it and to check My roles first, and a
    /// 403 says Microsoft refused, each sent once, none of them the ticket-number line
    /// (L8-c's review, R1-4). A 400 keeps it.
    func test_theMacWordsA401AServerErrorAndA403AsWhatTheyAre() async {
        func line(_ status: Int) async -> String {
            StubProtocol.reset()
            StubProtocol.replies = ["roleAssignmentScheduleRequests": [.init(status: status, body: "{}")]]
            return await MenuBarActivation.activate(role, justification: "j", duration: "PT1H", through: service,
                                                    signIn: {}, check: { .go })
        }
        let unauthorized = await line(401)
        XCTAssertEqual(unauthorized, ActivationLines.activationSignInNotAccepted)
        XCTAssertEqual(StubProtocol.requests.filter { $0.method == "POST" }.count, 1)
        for status in [500, 502, 503, 504] {
            let said = await line(status)
            XCTAssertEqual(said, "Microsoft couldn't complete the activation just now (HTTP " + String(status) + "). "
                           + ActivationLines.activationServerErrorExplanation)
            XCTAssertFalse(said.contains("Nothing was activated"), "it may have arrived")
            XCTAssertEqual(StubProtocol.requests.filter { $0.method == "POST" }.count, 1, "not sent again")
        }
        let refused = await line(403)
        XCTAssertEqual(refused, MenuBarActivation.refusedLine)
        for said in [unauthorized, refused] {
            XCTAssertFalse(said.contains("ticket number"), said)
        }
        let badRequest = await line(400)
        XCTAssertEqual(badRequest, MenuBarActivation.ticketNumberLine)
    }
}

/// Nobody signed in, as `SessionPinnedAuth` over `MSALAuthManager` answers then: the
/// session's tenant still pinned, no account, no object ID, and every token request refused
/// with `noAccount`.
private final class SignedOutAuth: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? { get async { nil } }
    var operatingTenantId: String? { get async { "t" } }
    func objectId(inTenant tenantId: String) async -> String? { nil }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}
