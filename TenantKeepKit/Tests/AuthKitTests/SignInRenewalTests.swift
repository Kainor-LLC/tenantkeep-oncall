import XCTest
@testable import AuthKit

// Fix 2 of the session-ended fixes (CAE-PLAN.md, section 6): a claims challenge on a read is
// its own error, carrying what Sign in again needs, and Sign in again is asked once for each
// read. These run the shared Graph client and the offer every screen keeps.

// MARK: - doubles

/// Records every token request, the claims and whether a prompt was allowed included.
private final class AskingAuth: AuthManaging, @unchecked Sendable {
    struct Ask: Equatable {
        let scopes: [String]
        let claims: String?
        let interactive: Bool
    }
    private let lock = NSLock()
    private var recorded: [Ask] = []
    var asks: [Ask] { lock.withLock { recorded } }
    var refusal: AuthError?

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }

    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        lock.withLock { recorded.append(Ask(scopes: scopes, claims: claims, interactive: allowInteractive)) }
        if let refusal, claims != nil { throw refusal }
        return "token"
    }

    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers each request with the next reply, and keeps what was sent.
private final class RenewalStub: URLProtocol {
    struct Reply {
        var status: Int
        var body: String = "{}"
        var headers: [String: String] = [:]
    }
    nonisolated(unsafe) static var replies: [Reply] = []
    nonisolated(unsafe) static var sent: [String] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let reply: Reply = Self.lock.withLock {
            Self.sent.append((request.httpMethod ?? "GET") + " " + (request.url?.path ?? ""))
            return Self.replies.isEmpty ? Reply(status: 599) : Self.replies.removeFirst()
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status,
                                       httpVersion: "HTTP/1.1", headerFields: reply.headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset() { lock.withLock { replies = []; sent = [] } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [RenewalStub.self]
        return URLSession(configuration: cfg)
    }
}

/// What Graph sent after the revoke on step 0's first run: `insufficient_claims` and a
/// claims challenge, here one asking for a token issued after a moment.
private let revokedClaims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
private let revokedHeader = ["WWW-Authenticate": "Bearer realm=\"\", authorization_uri=\"https://login.microsoftonline.com/common/oauth2/authorize\", error=\"insufficient_claims\", claims=\""
                     + Data(revokedClaims.utf8).base64EncodedString() + "\""]

// MARK: - the shared client

final class SignInRenewalClientTests: XCTestCase {

    private var auth: AskingAuth!
    private var client: GraphClient!
    private let scopes = ["DeviceManagementManagedDevices.Read.All"]

    override func setUp() {
        super.setUp()
        RenewalStub.reset()
        auth = AskingAuth()
        client = GraphClient(auth: auth, session: RenewalStub.session(), retryPolicy: .standard,
                             tracer: GraphResponseTracer(), sleep: { _ in }, jitter: { _ in 0 })
    }

    override func tearDown() {
        RenewalStub.reset()
        super.tearDown()
    }

    private var read: GraphRequest {
        GraphRequest(path: "/deviceManagement/managedDevices", scopes: scopes)
    }

    private func renewal(_ work: () async throws -> Void) async -> SignInRenewal? {
        do {
            try await work()
            XCTFail("expected the read to be refused")
            return nil
        } catch let error as GraphError {
            guard case .signInRenewal(let renewal) = error else {
                XCTFail("expected signInRenewal, got \(error)")
                return nil
            }
            return renewal
        } catch {
            XCTFail("expected a GraphError, got \(error)")
            return nil
        }
    }

    /// The finding: Graph's 401 with a claims challenge on a read was consent required, and
    /// the screen's Try again sent the refused token again.
    func testAClaimsChallengeOnAReadIsItsOwnErrorCarryingTheClaimsAndTheReadsScopes() async {
        RenewalStub.replies = [.init(status: 401, headers: revokedHeader)]
        let found = await renewal { _ = try await client.send(read) }
        XCTAssertEqual(found?.challenge.json, revokedClaims)
        XCTAssertEqual(found?.scopes, scopes)
        XCTAssertEqual(found?.status, 401)
        XCTAssertNotNil(found.map { GraphError.signInRenewal($0) }.flatMap { SignInRenewal.carried(by: $0) })
        XCTAssertEqual(RenewalStub.sent.count, 1, "a challenge is never retried by the client")
    }

    func testAPagedReadAndAReadOnlyPostMeetItTheSameWay() async {
        struct Row: Decodable, Sendable { let id: String }
        RenewalStub.replies = [.init(status: 401, headers: revokedHeader)]
        let paged = await renewal { _ = try await client.collection(Row.self, from: read) }
        XCTAssertEqual(paged?.challenge.json, revokedClaims)

        RenewalStub.replies = [.init(status: 401, headers: revokedHeader)]
        let hunting = GraphRequest(method: .post, path: "/security/runHuntingQuery", body: Data("{}".utf8),
                                   scopes: ["ThreatHunting.Read.All"], readOnly: true)
        let post = await renewal { _ = try await client.send(hunting) }
        XCTAssertEqual(post?.scopes, ["ThreatHunting.Read.All"])
    }

    func testA403CarryingAChallengeIsOneTooAndKeepsItsStatus() async {
        RenewalStub.replies = [.init(status: 403, headers: revokedHeader)]
        let found = await renewal { _ = try await client.send(read) }
        XCTAssertEqual(found?.status, 403)
    }

    /// A 401 or 403 without a claims challenge is not a renewal. Since fix 3 a read's 401 is
    /// `unauthorized`, read by each module as its role line; it was consent required.
    func testA401Or403WithoutAChallengeIsNotARenewal() async {
        RenewalStub.replies = [.init(status: 401, headers: ["WWW-Authenticate": "Bearer error=\"invalid_token\""])]
        do { _ = try await client.send(read); XCTFail("expected a refusal") } catch {
            XCTAssertEqual(error as? GraphError, .unauthorized)
            XCTAssertNil(SignInRenewal.carried(by: error))
        }
        RenewalStub.replies = [.init(status: 403)]
        do { _ = try await client.send(read); XCTFail("expected a refusal") } catch {
            XCTAssertEqual(error as? GraphError, .notAuthorized)
        }
    }

    /// Sign in again: one interactive request carrying the claims, for the read's scopes,
    /// through the auth the read went through. Then the read, once more, silently.
    func testSignInAgainAsksTheReadsAuthInteractivelyWithTheClaimsThenTheReadIsMadeOnce() async throws {
        RenewalStub.replies = [.init(status: 401, headers: revokedHeader), .init(status: 200, body: #"{"value":[]}"#)]
        let found = await renewal { _ = try await client.send(read) }
        let renewal = try XCTUnwrap(found)
        XCTAssertEqual(auth.asks, [.init(scopes: scopes, claims: nil, interactive: false)])

        try await renewal.signInAgain()
        XCTAssertEqual(auth.asks.last, .init(scopes: scopes, claims: revokedClaims, interactive: true))
        XCTAssertEqual(auth.asks.filter { $0.claims != nil }.count, 1)

        _ = try await client.send(read)
        XCTAssertEqual(RenewalStub.sent.count, 2)
        XCTAssertEqual(auth.asks.last, .init(scopes: scopes, claims: nil, interactive: false), "the read after it is silent")
    }

    func testASignInThatDoesNotFinishThrowsWhatTheAuthSaid() async throws {
        RenewalStub.replies = [.init(status: 401, headers: revokedHeader)]
        let found = await renewal { _ = try await client.send(read) }
        let renewal = try XCTUnwrap(found)
        auth.refusal = .userCancelled
        do {
            try await renewal.signInAgain()
            XCTFail("expected the cancelled sign-in")
        } catch {
            XCTAssertEqual(error as? AuthError, .userCancelled)
        }
    }

    /// A write that met a challenge is not resent by any of this. Through `send`, which no
    /// write uses, it stays consent required; through `sendUnvalidated`, the gate's path, the
    /// answer comes back for its owner to read. Either way, one request.
    func testAWriteThatMeetsAChallengeIsSentOnceAndIsNotARenewal() async throws {
        let write = GraphRequest(method: .post, path: "/deviceManagement/managedDevices/d1/syncDevice",
                                 scopes: ["DeviceManagementManagedDevices.PrivilegedOperations.All"])
        RenewalStub.replies = [.init(status: 401, headers: revokedHeader)]
        do {
            _ = try await client.send(write)
            XCTFail("expected a refusal")
        } catch {
            XCTAssertEqual(error as? GraphError, .consentRequired)
            XCTAssertNil(SignInRenewal.carried(by: error))
        }
        XCTAssertEqual(RenewalStub.sent.count, 1)

        RenewalStub.replies = [.init(status: 401, headers: revokedHeader)]
        let answer = try await client.sendUnvalidated(write)
        XCTAssertEqual(answer.status, 401)
        XCTAssertEqual(RenewalStub.sent.count, 2)
        XCTAssertTrue(auth.asks.allSatisfy { $0.claims == nil && !$0.interactive }, "nothing asked with the claims")
    }

    /// A malformed or hostile challenge is no challenge: the answer is what it was.
    func testAChallengeThatIsNotAClaimsObjectIsNotARenewal() {
        let url = URL(string: "https://graph.microsoft.com/v1.0/x")!
        let junk = HTTPURLResponse(url: url, statusCode: 401, httpVersion: nil,
                                   headerFields: ["WWW-Authenticate": "Bearer claims=\"" + Data("[1,2]".utf8).base64EncodedString() + "\""])!
        XCTAssertNil(SignInRenewal.from(junk, scopes: scopes, auth: auth))
        let ok = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: revokedHeader)!
        XCTAssertNil(SignInRenewal.from(ok, scopes: scopes, auth: auth))
    }

    func testItsDescriptionNamesTheScopesAndNotTheClaims() throws {
        let renewal = SignInRenewal(challenge: try XCTUnwrap(ClaimsChallenge(json: revokedClaims)), scopes: scopes, auth: auth)
        XCTAssertFalse(String(describing: GraphError.signInRenewal(renewal)).contains("nbf"))
        XCTAssertTrue(String(describing: renewal).contains("DeviceManagementManagedDevices.Read.All"))
    }
}

// MARK: - the offer a screen keeps

final class SignInRenewalOfferTests: XCTestCase {

    private let auth = AskingAuth()

    private func challenge(_ scopes: [String]) throws -> GraphError {
        .signInRenewal(SignInRenewal(challenge: try XCTUnwrap(ClaimsChallenge(json: revokedClaims)), scopes: scopes, auth: auth))
    }

    func testAChallengeIsOfferedAndTryAgainIsNot() throws {
        var offer = SignInRenewalOffer()
        XCTAssertEqual(offer.readFailed(try challenge(["A"])), SignInRenewal.needsRenewingLine)
        XCTAssertTrue(offer.isOffered)
        XCTAssertTrue(offer.metChallenge, "Try again is not offered for a challenge")
    }

    /// It cannot loop: after one interactive request with the claims, a second challenge on
    /// the same read is shown and nothing is offered.
    func testASecondChallengeOnTheSameReadIsShownNotOffered() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readFailed(try challenge(["A"]))
        let asked = try XCTUnwrap(offer.beginSigningIn())
        XCTAssertEqual(asked.scopes, ["A"])
        XCTAssertNil(offer.beginSigningIn(), "a second tap while the first is out asks nothing")
        XCTAssertNil(offer.finishedSigningIn(failure: nil))

        XCTAssertEqual(offer.readFailed(try challenge(["A"])), SignInRenewal.stillRefusedLine)
        XCTAssertEqual(offer.state, .stillRefused)
        XCTAssertFalse(offer.isOffered)
        XCTAssertNil(offer.beginSigningIn(), "nothing more is asked of Microsoft")
        XCTAssertTrue(offer.metChallenge, "and Try again is still not offered")
    }

    /// One tap is one sign-in, for the first challenge the load met, however many reads met
    /// one. MSAL keeps the new token in place of every one it held for the registration, so
    /// the read again after it is answered.
    func testOneTapIsOneSignInForTheFirstChallengeMet() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readsEnded([(read: "health", failure: try challenge(["H"])), (read: "messages", failure: try challenge(["M"])),
                              (read: "expiring", failure: try challenge(["H"])), (read: "score", failure: GraphError.notFound)])
        XCTAssertEqual(offer.beginSigningIn()?.scopes, ["H"], "one request, for the first challenge")
        XCTAssertNil(offer.finishedSigningIn(failure: nil))
        XCTAssertEqual(offer.state, .none)
        XCTAssertNil(offer.readsEnded([(read: "health", failure: nil), (read: "messages", failure: nil),
                                       (read: "expiring", failure: nil), (read: "score", failure: GraphError.notFound)]))
        XCTAssertFalse(offer.metChallenge)
    }

    /// A read still refused after another read's sign-in has not had its own, so it is
    /// offered on the next tap, once. Each read is asked about once at most.
    func testAReadStillRefusedAfterAnothersSignInIsOfferedOnTheNextTapOnce() throws {
        var offer = SignInRenewalOffer()
        var asked: [[String]] = []
        _ = offer.readsEnded([(read: "health", failure: try challenge(["H"])), (read: "messages", failure: try challenge(["M"]))])
        asked.append(try XCTUnwrap(offer.beginSigningIn()).scopes)
        _ = offer.finishedSigningIn(failure: nil)

        XCTAssertEqual(offer.readsEnded([(read: "health", failure: nil), (read: "messages", failure: try challenge(["M"]))]),
                       SignInRenewal.needsRenewingLine)
        asked.append(try XCTUnwrap(offer.beginSigningIn(), "the read not signed in for yet").scopes)
        _ = offer.finishedSigningIn(failure: nil)

        XCTAssertEqual(offer.readsEnded([(read: "health", failure: nil), (read: "messages", failure: try challenge(["M"]))]),
                       SignInRenewal.stillRefusedLine)
        XCTAssertNil(offer.beginSigningIn())
        XCTAssertEqual(asked, [["H"], ["M"]])
    }

    /// Two reads on the same scopes have both had their sign-in from one request: one being
    /// answered does not turn the other's second challenge into an offer, which would let
    /// a tap ask again for ever.
    func testEveryReadWaitingOnTheScopesSignedInForHasHadItsSignIn() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readsEnded([(read: "list", failure: try challenge(["A"])), (read: "names", failure: try challenge(["A"]))])
        _ = try XCTUnwrap(offer.beginSigningIn())
        _ = offer.finishedSigningIn(failure: nil)
        XCTAssertEqual(offer.readsEnded([(read: "list", failure: nil), (read: "names", failure: try challenge(["A"]))]),
                       SignInRenewal.stillRefusedLine)
        XCTAssertNil(offer.beginSigningIn())
    }

    /// Review R1-3: a read is forgotten once its own read is answered, even while another read
    /// of the screen keeps failing for its own reason. Its next challenge is a new one, offered.
    func testAReadIsForgottenOnceItIsAnsweredWhileAnotherKeepsFailing() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readsEnded([(read: "health", failure: try challenge(["H"])), (read: "score", failure: GraphError.notAuthorized)])
        _ = try XCTUnwrap(offer.beginSigningIn())
        _ = offer.finishedSigningIn(failure: nil)
        XCTAssertNil(offer.readsEnded([(read: "health", failure: nil), (read: "score", failure: GraphError.notAuthorized)]))
        XCTAssertEqual(offer.state, .none)

        XCTAssertEqual(offer.readsEnded([(read: "health", failure: try challenge(["H"])), (read: "score", failure: GraphError.notAuthorized)]),
                       SignInRenewal.needsRenewingLine)
        XCTAssertTrue(offer.isOffered)
    }

    /// A read that failed another way after its sign-in (no network) was not answered, so a
    /// challenge after that is still the second one, shown and not offered.
    func testAReadThatFailedAnotherWayAfterItsSignInIsStillRemembered() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readFailed(try challenge(["A"]))
        _ = try XCTUnwrap(offer.beginSigningIn())
        _ = offer.finishedSigningIn(failure: nil)
        XCTAssertNil(offer.readFailed(GraphError.transport(status: -1)))
        XCTAssertFalse(offer.metChallenge, "Try again is offered for the network")
        XCTAssertEqual(offer.readFailed(try challenge(["A"])), SignInRenewal.stillRefusedLine)
        XCTAssertNil(offer.beginSigningIn())
    }

    /// A network failure is a real retry: the offer is withdrawn and Try again comes back.
    func testANetworkFailureWithdrawsTheOfferSoTryAgainIsOffered() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readFailed(try challenge(["A"]))
        XCTAssertNil(offer.readFailed(GraphError.transport(status: -1)))
        XCTAssertFalse(offer.metChallenge)
        XCTAssertNil(offer.readFailed(GraphError.throttled(retryAfter: 5)))
        XCTAssertNil(offer.readFailed(GraphError.serviceUnavailable(status: 503)))
        XCTAssertFalse(offer.metChallenge)
    }

    /// The sign-in did not finish: nothing was asked with the claims, so the same challenge is
    /// offered again, with the reason.
    func testASignInThatDidNotFinishIsOfferedAgain() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readsEnded([(read: "health", failure: try challenge(["H"])), (read: "messages", failure: try challenge(["M"]))])
        _ = try XCTUnwrap(offer.beginSigningIn())
        let line = offer.finishedSigningIn(failure: AuthError.userCancelled)
        XCTAssertEqual(line, SignInRenewal.describe(signInFailure: AuthError.userCancelled))
        XCTAssertTrue(offer.isOffered)
        XCTAssertEqual(offer.beginSigningIn()?.scopes, ["H"])
    }

    func testAnAnsweredReadOffersTheNextChallengeAfresh() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readFailed(try challenge(["A"]))
        _ = try XCTUnwrap(offer.beginSigningIn())
        _ = offer.finishedSigningIn(failure: nil)
        offer.readAnswered()
        XCTAssertEqual(offer.readFailed(try challenge(["A"])), SignInRenewal.needsRenewingLine)
        XCTAssertTrue(offer.isOffered)
    }

    /// The line a screen shows beside the button follows the state, and goes when the read is
    /// answered (review R1-1).
    func testTheLineFollowsTheState() throws {
        var offer = SignInRenewalOffer()
        XCTAssertNil(offer.line)
        _ = offer.readFailed(try challenge(["A"]), read: "metadata")
        XCTAssertEqual(offer.line, SignInRenewal.needsRenewingLine)
        _ = offer.beginSigningIn()
        XCTAssertEqual(offer.line, SignInRenewal.needsRenewingLine, "while Microsoft's sign-in is open")
        _ = offer.finishedSigningIn(failure: nil)
        _ = offer.readFailed(try challenge(["A"]), read: "metadata")
        XCTAssertEqual(offer.line, SignInRenewal.stillRefusedLine)
        offer.readAnswered(read: "metadata")
        XCTAssertNil(offer.line)
    }

    /// The offer words a sign-in that did not finish for the app it is in: the Mac menu bar
    /// app passes `.menuBar` (`MacModel.signInAgain`), the iPhone app passes nothing.
    func testASignInThatDidNotFinishIsWordedForTheAppItIsIn() throws {
        var phone = SignInRenewalOffer()
        _ = phone.readFailed(try challenge(["A"]))
        _ = try XCTUnwrap(phone.beginSigningIn())
        XCTAssertEqual(phone.finishedSigningIn(failure: AuthError.interactionRequired), SignInRenewal.interactionRequiredOnCallLine)
        XCTAssertTrue(phone.isOffered)

        var mac = SignInRenewalOffer()
        _ = mac.readFailed(try challenge(["A"]))
        _ = try XCTUnwrap(mac.beginSigningIn())
        let line = mac.finishedSigningIn(failure: AuthError.interactionRequired, shownIn: .menuBar)
        XCTAssertEqual(line, SignInRenewal.interactionRequiredMenuBarLine)
        XCTAssertFalse(line?.contains("On-Call") ?? true)
        XCTAssertTrue(mac.isOffered)
    }

    func testItSaysWhichReadsATapWouldAnswer() throws {
        var offer = SignInRenewalOffer()
        _ = offer.readFailed(try challenge(["A"]), read: "metadata")
        XCTAssertTrue(offer.isWaiting(on: "metadata"))
        XCTAssertFalse(offer.isWaiting(on: "password"))
        _ = offer.beginSigningIn()
        XCTAssertFalse(offer.isWaiting(on: "metadata"), "not while the sign-in is open")
    }

    /// Fix 3, from fix 2's first review: a sign-in Microsoft stopped with consent required or
    /// an error it does not name said "Check your connection and try again", and a disabled
    /// account's sign-in most likely ends as one of the two. Each now says what happened.
    func testASignInMicrosoftStoppedSaysWhatHappened() {
        let consent = SignInRenewal.describe(signInFailure: AuthError.consentRequired)
        XCTAssertEqual(consent, SignInRenewal.consentRefusedLine)
        XCTAssertTrue(consent.contains("permission"), consent)
        let stopped = SignInRenewal.describe(signInFailure: AuthError.underlying("MSAL error -50000"))
        XCTAssertEqual(stopped, SignInRenewal.stoppedWithAnErrorLine)
        XCTAssertTrue(stopped.contains("blocked from signing in"), stopped)
        for line in [consent, stopped] {
            XCTAssertFalse(line.contains("Check your connection and try again"), line)
            XCTAssertTrue(line.contains("nothing was loaded"), line)
        }
        XCTAssertEqual(SignInRenewal.describe(signInFailure: AuthError.sessionEnded(.home)), SessionStanding.endedSentence)
        // Heard in a customer: that customer's sentence (L5).
        XCTAssertEqual(SignInRenewal.describe(signInFailure: AuthError.sessionEnded(.customer("contoso.com"))),
                       SessionStanding.endedSentence(heard: .customer("contoso.com")))
        XCTAssertEqual(SignInRenewal.describe(signInFailure: AuthError.sessionEnded(.customer(nil))),
                       SessionStanding.endedInCustomerSentence)
    }

    /// The Mac menu bar app shows `describe(signInFailure:)` under its own Sign in again, and
    /// has no Settings and no diagnostics report. No line may point at either (fix 3's first
    /// review, R1-4).
    func testNoSignInFailureLinePointsAtSomethingTheMacDoesNotHave() {
        let failures: [Error] = [AuthError.userCancelled, AuthError.differentAccount, AuthError.tenantMismatch,
                                 AuthError.noAccount, AuthError.interactionRequired, AuthError.consentRequired,
                                 AuthError.sessionEnded(.home), AuthError.underlying("MSAL error -50000"), GraphError.transport(status: -1)]
        for failure in failures {
            for app in [SignInRenewal.ShownIn.onCall, .menuBar] {
                let line = SignInRenewal.describe(signInFailure: failure, shownIn: app)
                XCTAssertFalse(line.contains("Settings"), "\(failure) \(app): " + line)
                XCTAssertFalse(line.lowercased().contains("diagnostics"), "\(failure) \(app): " + line)
            }
        }
    }

    /// Loop 22: the line for a sign-in Microsoft wanted and the request could not show said
    /// "Open TenantKeep On-Call" on the Mac too. Each app now gets its own. Loop 24: the
    /// iPhone's line is shown inside TenantKeep On-Call, so it says to sign out and sign in
    /// again rather than to open the app the person is already in.
    func testTheCannotShowLineNamesTheAppItIsShownIn() {
        let phone = SignInRenewal.describe(signInFailure: AuthError.interactionRequired)
        XCTAssertEqual(phone, "TenantKeep couldn't show Microsoft's sign-in for this. Sign out, then sign in again.")
        XCTAssertEqual(SignInRenewal.describe(signInFailure: AuthError.interactionRequired, shownIn: .onCall), phone)
        let mac = SignInRenewal.describe(signInFailure: AuthError.interactionRequired, shownIn: .menuBar)
        XCTAssertEqual(mac, "TenantKeep Menu Bar couldn't show Microsoft's sign-in for this. Choose Sign out in its menu, then sign in again.")
        XCTAssertFalse(mac.contains("On-Call"), mac)
        XCTAssertTrue(mac.contains("TenantKeep Menu Bar"), mac)
    }

    /// Loop 24: no line the iPhone and iPad app shows under its Sign in again tells the person
    /// to open TenantKeep On-Call, or to go to any other app: they are in it already.
    func testNoSignInFailureLineOnTheIPhoneSendsThePersonToTheAppTheyAreIn() throws {
        let failures: [Error] = [AuthError.userCancelled, AuthError.differentAccount, AuthError.tenantMismatch,
                                 AuthError.noAccount, AuthError.interactionRequired, AuthError.consentRequired,
                                 AuthError.sessionEnded(.home), AuthError.sessionEnded(.customer("contoso.com")),
                                 AuthError.underlying("MSAL error -50000"), GraphError.transport(status: -1)]
        var lines = failures.map { SignInRenewal.describe(signInFailure: $0, shownIn: .onCall) }
        var phone = SignInRenewalOffer()
        _ = phone.readFailed(try challenge(["A"]))
        _ = try XCTUnwrap(phone.beginSigningIn())
        lines.append(phone.finishedSigningIn(failure: AuthError.interactionRequired) ?? "")
        lines += [SignInRenewal.needsRenewingLine, SignInRenewal.stillRefusedLine]
        for line in lines {
            XCTAssertFalse(line.isEmpty)
            XCTAssertFalse(line.contains("On-Call"), line)
            XCTAssertFalse(line.lowercased().contains("open "), line)
            XCTAssertFalse(line.lowercased().contains(" there."), line)
        }
    }

    /// No line the Mac can show under its Sign in again names the iPhone app, and every other
    /// line is the same in both apps.
    func testNoSignInFailureLineOnTheMacNamesTheIPhoneApp() {
        let failures: [Error] = [AuthError.userCancelled, AuthError.differentAccount, AuthError.tenantMismatch,
                                 AuthError.noAccount, AuthError.interactionRequired, AuthError.consentRequired,
                                 AuthError.sessionEnded(.home), AuthError.sessionEnded(.customer("contoso.com")),
                                 AuthError.underlying("MSAL error -50000"), GraphError.transport(status: -1)]
        for failure in failures {
            let mac = SignInRenewal.describe(signInFailure: failure, shownIn: .menuBar)
            XCTAssertFalse(mac.contains("On-Call"), "\(failure): " + mac)
            if case AuthError.interactionRequired? = failure as? AuthError { continue }
            XCTAssertEqual(mac, SignInRenewal.describe(signInFailure: failure), "\(failure)")
        }
        for line in [SignInRenewal.needsRenewingLine, SignInRenewal.stillRefusedLine] {
            XCTAssertFalse(line.contains("On-Call"), line)
        }
    }

    func testTheWordsFollowTheRules() {
        let failures: [Error] = [AuthError.userCancelled, AuthError.differentAccount, AuthError.tenantMismatch,
                                 AuthError.noAccount, AuthError.interactionRequired, AuthError.consentRequired,
                                 AuthError.sessionEnded(.home), AuthError.underlying("x"), GraphError.transport(status: -1)]
        let lines = [SignInRenewal.needsRenewingLine, SignInRenewal.stillRefusedLine]
            + failures.map { SignInRenewal.describe(signInFailure: $0) }
            + failures.map { SignInRenewal.describe(signInFailure: $0, shownIn: .menuBar) }
        for line in lines {
            XCTAssertFalse(line.isEmpty)
            XCTAssertFalse(line.contains("\u{2014}"), "no em dashes: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation marks: " + line)
            XCTAssertFalse(line.lowercased().contains("expired"), "a claims challenge is not an expired session: " + line)
        }
    }
}
