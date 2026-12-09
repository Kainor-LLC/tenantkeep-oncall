import XCTest
import AuthKit
@testable import TenantPulseKit

// M4: Microsoft's end of the session, met by a card's token request, reaches this module as
// its own `sessionEnded` with where it was heard, not as consent required, which made the
// screen say a permission was missing. A real consent refusal stays consent required.

private final class EndingAuth: AuthManaging, @unchecked Sendable {
    let refusal: AuthError
    init(_ refusal: AuthError) { self.refusal = refusal }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw refusal }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// Counts what reaches the network: nothing should.
private final class NothingSent: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

final class TenantPulseSessionEndedTests: XCTestCase {
    private func service(_ refusal: AuthError) -> TenantPulseService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return TenantPulseService(graph: GraphClient(auth: EndingAuth(refusal), session: URLSession(configuration: cfg), retryPolicy: .none))
    }

    private func healthError(_ refusal: AuthError) async -> TenantPulseError? {
        do {
            _ = try await service(refusal).health()
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? TenantPulseError
        }
    }

    func testAnEndIsThisModulesEndWithWhereItWasHeard() async {
        NothingSent.count = 0
        let atHome = await healthError(.sessionEnded(.home))
        XCTAssertEqual(atHome, .sessionEnded(.home))
        let inContoso = await healthError(.sessionEnded(.customer("Contoso")))
        XCTAssertEqual(inContoso, .sessionEnded(.customer("Contoso")))
        XCTAssertEqual(inContoso?.sessionEndHeard, .customer("Contoso"))
        XCTAssertEqual(SessionEndHeard.carried(by: inContoso!), .customer("Contoso"))
        XCTAssertEqual(NothingSent.count, 0, "nothing goes out once the session has ended")
    }

    func testARealConsentRefusalIsStillConsentRequired() async {
        let refused = await healthError(.consentRequired)
        XCTAssertEqual(refused, .consentRequired)
        XCTAssertNil(refused?.sessionEndHeard)
        XCTAssertEqual(TenantPulseError(GraphError.sessionEnded(.customer(nil))), .sessionEnded(.customer(nil)))
    }
}

/// One token request hears Microsoft's end, the first for `scope` made in the caller's own
/// task (`inCaller`) or in one of the reads it starts at once; every other finds nobody
/// signed in, as the sign-in is left once the end is heard. The caller's task tells apart two
/// reads of one scope: the card's main read runs in it, the reads beside it in their own.
private final class OneReadHearsTheEnd: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var told = false
    let heard: SessionEndHeard
    let scope: String
    let inCaller: Bool
    let caller: Int?
    init(_ heard: SessionEndHeard, at scope: String, inCaller: Bool) {
        self.heard = heard
        self.scope = scope
        self.inCaller = inCaller
        self.caller = withUnsafeCurrentTask { $0?.hashValue }
    }
    var toldTheEnd: Bool { lock.withLock { told } }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let fromCaller = withUnsafeCurrentTask { $0?.hashValue } == caller
        let hears = lock.withLock {
            guard !told, scopes.contains(scope), fromCaller == inCaller else { return false }
            told = true
            return true
        }
        throw hears ? AuthError.sessionEnded(heard) : AuthError.noAccount
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// M4, second review R2-1: a card that reads more than one thing at once says the end
/// whichever of its reads heard it, not the other read's "nobody signed in" as consent.
final class TenantPulseOneReadHeardTheEndTests: XCTestCase {
    private func service(_ auth: AuthManaging) -> TenantPulseService {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        return TenantPulseService(graph: GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none))
    }

    private func caught(_ read: () async throws -> Void) async -> TenantPulseError? {
        do {
            try await read()
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error as? TenantPulseError
        }
    }

    func testHealthSaysTheEndWhenOnlyTheOverviewsReadHeardIt() async {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let auth = OneReadHearsTheEnd(heard, at: TenantPulseScopes.health, inCaller: false)
            let svc = service(auth)
            let error = await caught { _ = try await svc.health() }
            XCTAssertTrue(auth.toldTheEnd, "the overviews read asked for its token")
            XCTAssertEqual(error, .sessionEnded(heard))
        }
    }

    func testHealthSaysTheEndWhenOnlyTheIssuesReadHeardIt() async {
        let auth = OneReadHearsTheEnd(.customer("Contoso"), at: TenantPulseScopes.health, inCaller: true)
        let svc = service(auth)
        let error = await caught { _ = try await svc.health() }
        XCTAssertTrue(auth.toldTheEnd)
        XCTAssertEqual(error, .sessionEnded(.customer("Contoso")))
    }

    func testExpiringSaysTheEndWhenOnlyAnIntuneExtraHeardIt() async {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            // The push certificate and the VPP tokens: whichever asks first hears it.
            let auth = OneReadHearsTheEnd(heard, at: TenantPulseScopes.deviceConfig, inCaller: false)
            let svc = service(auth)
            let error = await caught { _ = try await svc.expiringItems() }
            XCTAssertTrue(auth.toldTheEnd)
            XCTAssertEqual(error, .sessionEnded(heard))
        }
    }

    func testExpiringSaysTheEndWhenOnlyTheSAMLReadHeardIt() async {
        // The SAML read shares the registrations' scope; it runs beside them, not in the caller.
        let auth = OneReadHearsTheEnd(.home, at: TenantPulseScopes.applications, inCaller: false)
        let svc = service(auth)
        let error = await caught { _ = try await svc.expiringItems() }
        XCTAssertTrue(auth.toldTheEnd)
        XCTAssertEqual(error, .sessionEnded(.home))
    }

    func testARealConsentRefusalOnEveryReadIsStillConsentRequired() async {
        let svc = service(EndingAuth(.consentRequired))
        let health = await caught { _ = try await svc.health() }
        XCTAssertEqual(health, .consentRequired)
        let expiring = await caught { _ = try await svc.expiringItems() }
        XCTAssertEqual(expiring, .consentRequired)
    }
}

/// The Secure Score history, two days a week apart, so the card reads two snapshots whole
/// at once. Anything else goes unanswered.
private final class ScoreHistory: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let body = #"{"value":[{"id":"s0","createdDateTime":"2026-10-25T00:00:00Z","currentScore":612,"maxScore":1176},"#
            + #"{"id":"s7","createdDateTime":"2026-10-18T00:00:00Z","currentScore":598,"maxScore":1176}]}"#
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

/// The history read gets its token; the first snapshot read to ask hears Microsoft's end,
/// late, so the other snapshot read's "nobody signed in" is the group's first failure.
private final class EndsAtTheFirstSnapshot: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var asked = 0
    let heard: SessionEndHeard
    init(_ heard: SessionEndHeard) { self.heard = heard }
    var toldTheEnd: Bool { lock.withLock { asked >= 2 } }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let place = lock.withLock { asked += 1; return asked }
        if place == 1 { return "token" }
        guard place == 2 else { throw AuthError.noAccount }
        // Late, but not lost: cancelled by the other read's failure, it still says why.
        try? await Task.sleep(for: .milliseconds(200))
        throw AuthError.sessionEnded(heard)
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

/// M4's third review, R3-4: the Secure Score card reads the compared snapshots at once and
/// says the end whichever of them heard it.
final class TenantPulseScoreSnapshotHeardTheEndTests: XCTestCase {
    func testSecureScoreSaysTheEndWhenOnlyOneSnapshotReadHeardIt() async {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [ScoreHistory.self]
            let auth = EndsAtTheFirstSnapshot(heard)
            let svc = TenantPulseService(graph: GraphClient(auth: auth, session: URLSession(configuration: cfg), retryPolicy: .none))
            do {
                _ = try await svc.secureScore()
                XCTFail("expected the read to fail")
            } catch {
                XCTAssertTrue(auth.toldTheEnd, "a snapshot read asked for its token")
                XCTAssertEqual(error as? TenantPulseError, .sessionEnded(heard))
            }
        }
    }
}

/// W1: the Mac's service health line after another read heard Microsoft's end. The pulse
/// read finds nobody signed in, which reaches it as consent required; the line says the
/// ended sentence the Mac has heard, not "Open Tenant Pulse ... to grant it". A real consent
/// refusal with no end heard keeps those words. Run with the service's own errors.
final class MenuBarPulseLineTests: XCTestCase {
    private func healthFailure(_ refusal: AuthError) async -> Error? {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [NothingSent.self]
        let svc = TenantPulseService(graph: GraphClient(auth: EndingAuth(refusal), session: URLSession(configuration: cfg), retryPolicy: .none))
        do {
            _ = try await svc.health()
            XCTFail("expected the read to fail")
            return nil
        } catch {
            return error
        }
    }

    func testAReadAfterAnotherReadsEndSaysTheEndedSentence() async throws {
        let afterTheEndFound = await healthFailure(.noAccount)
        let afterTheEnd = try XCTUnwrap(afterTheEndFound)
        XCTAssertEqual(MenuBarPulseLine.describe(afterTheEnd, endHeard: .home), SessionStanding.endedSentence)
        XCTAssertEqual(MenuBarPulseLine.describe(afterTheEnd, endHeard: .customer(nil)),
                       SessionStanding.endedInCustomerSentence)
        let consentShapedFound = await healthFailure(.consentRequired)
        let consentShaped = try XCTUnwrap(consentShapedFound)
        XCTAssertEqual(MenuBarPulseLine.describe(consentShaped, endHeard: .home), SessionStanding.endedSentence)
    }

    func testARealConsentRefusalWithNoEndKeepsItsOwnWords() async throws {
        let refusedFound = await healthFailure(.consentRequired)
        let refused = try XCTUnwrap(refusedFound)
        XCTAssertEqual(MenuBarPulseLine.describe(refused, endHeard: nil), MenuBarPulseLine.needsPermissionLine)
    }

    func testTheReadThatHeardTheEndSaysWhereItWasHeard() async throws {
        let heardFound = await healthFailure(.sessionEnded(.customer("Contoso")))
        let heard = try XCTUnwrap(heardFound)
        XCTAssertEqual(MenuBarPulseLine.describe(heard, endHeard: nil),
                       SessionStanding.endedSentence(heard: .customer("Contoso")))
    }

    /// L16 (L13 R1-2): the sign-in's interaction required, met directly rather than through
    /// `GraphClient`, follows an end as no account and consent required do, as on the phone.
    /// With no end heard it keeps the permission line.
    func testInteractionRequiredAfterAnEndSaysTheEndedSentence() {
        XCTAssertEqual(MenuBarPulseLine.describe(AuthError.interactionRequired, endHeard: .home),
                       SessionStanding.endedSentence)
        XCTAssertEqual(MenuBarPulseLine.describe(AuthError.interactionRequired, endHeard: .customer(nil)),
                       SessionStanding.endedInCustomerSentence)
        XCTAssertEqual(MenuBarPulseLine.describe(AuthError.interactionRequired, endHeard: nil),
                       MenuBarPulseLine.needsPermissionLine)
    }

    func testAFailureThatIsNotTheEndKeepsItsWordsAfterAnEnd() {
        XCTAssertEqual(MenuBarPulseLine.describe(TenantPulseError.throttled(retryAfter: nil), endHeard: .home),
                       MenuBarPulseLine.needsPermissionLine)
    }
}
