import XCTest
import AuthKit
import InventoryKit
import SignInTriageKit
import DiagnosticsKit
@testable import TenantKeepOnCall

// Partial lists (V2.1-PLAN.md, item 2; the second review's R2-25). While a list is still
// loading or stopped short, People's lookup in Graph also finds a person by the start of a
// second mail address, a stopped or capped fill carries on from its next-page link rather
// than the first page, and a search for part of a serial number on a device list not all
// loaded says so and offers to load the rest. These run the screens' models against a
// stand-in Graph that keeps every request.

/// The sign-in the services are built on: every silent request answers, unless its scope is
/// in `notApproved`, and each is kept with whether it could prompt.
private final class KeptAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [[String]] = []
    private var prompts: [Bool] = []
    private var refused: Set<String> = []
    private var needsPrompt = false
    private var waits: [String: Duration] = [:]
    var scopes: [[String]] { lock.withLock { asked } }
    var interactive: [Bool] { lock.withLock { prompts } }
    /// Scopes this organization has not approved: a silent request for one is refused for
    /// consent, as MSAL refuses it.
    var notApproved: Set<String> {
        get { lock.withLock { refused } }
        set { lock.withLock { refused = newValue } }
    }

    /// Every silent request needs a prompt, as under a sign-in frequency policy or MFA due
    /// again: refused as MSAL refuses it, whatever the scope.
    var everySilentRequestNeedsAPrompt: Bool {
        get { lock.withLock { needsPrompt } }
        set { lock.withLock { needsPrompt = newValue } }
    }
    /// How long a request for each scope takes to answer, so a test decides which of two
    /// requests at once answers first.
    var delays: [String: Duration] {
        get { lock.withLock { waits } }
        set { lock.withLock { waits = newValue } }
    }
    private var refusals: [Int: AuthError] = [:]
    /// Token requests the sign-in refuses, by their place in order (1 is the first), as
    /// MSAL refuses a refresh after Microsoft ended the session.
    var refusing: [Int: AuthError] {
        get { lock.withLock { refusals } }
        set { lock.withLock { refusals = newValue } }
    }

    private var ends: [String: SessionEndHeard] = [:]
    private var gone: Set<String> = []
    /// Scopes whose silent request hears Microsoft's end of the session, with where.
    var endHeardAt: [String: SessionEndHeard] {
        get { lock.withLock { ends } }
        set { lock.withLock { ends = newValue } }
    }
    /// Scopes whose silent request finds nobody signed in, as every request after the end
    /// does but one a token still held answers.
    var nobodySignedInAt: Set<String> {
        get { lock.withLock { gone } }
        set { lock.withLock { gone = newValue } }
    }

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, claims: nil, allowInteractive: allowInteractive)
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        let (refusedNow, promptNeeded, wait, refusal): (Bool, Bool, Duration?, AuthError?) = lock.withLock {
            asked.append(scopes)
            prompts.append(allowInteractive)
            let ended = allowInteractive ? nil : scopes.lazy.compactMap { self.ends[$0] }.first
            let nobody = !allowInteractive && scopes.contains { gone.contains($0) }
            return (!allowInteractive && scopes.contains { refused.contains($0) },
                    !allowInteractive && needsPrompt,
                    scopes.lazy.compactMap { self.waits[$0] }.first,
                    refusals[asked.count] ?? ended.map { AuthError.sessionEnded($0) } ?? (nobody ? .noAccount : nil))
        }
        if let wait { try? await Task.sleep(for: wait) }
        if let refusal { throw refusal }
        if promptNeeded { throw AuthError.interactionRequired }
        if refusedNow { throw AuthError.consentRequired }
        return "token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Microsoft Graph, stood in for: `answer` decides each reply from the request, and every
/// request is kept.
private final class PartialGraph: URLProtocol {
    nonisolated(unsafe) static var answer: (URLRequest, Int) -> (status: Int, body: String) = { _, _ in (200, #"{"value":[]}"#) }
    nonisolated(unsafe) static var kept: [URLRequest] = []
    /// Requests whose reply waits until `release()`, as a slow or throttled answer waits.
    nonisolated(unsafe) static var holdWhen: (URLRequest) -> Bool = { _ in false }
    nonisolated(unsafe) static var held: [(PartialGraph, (status: Int, body: String))] = []
    static let lock = NSLock()

    static var requests: [URLRequest] { lock.withLock { kept } }
    /// Each request's address, decoded, so a filter reads as it was written.
    static var addresses: [String] { requests.compactMap { $0.url?.absoluteString.removingPercentEncoding } }
    /// How many requests so far contain `text` in their decoded address.
    static func count(_ text: String) -> Int { addresses.filter { $0.contains(text) }.count }

    static func reset(_ answer: @escaping (URLRequest, Int) -> (status: Int, body: String)) {
        lock.withLock {
            kept = []
            held = []
            holdWhen = { _ in false }
            self.answer = answer
        }
    }

    /// The held replies, sent now.
    static func release() {
        let waiting: [(PartialGraph, (status: Int, body: String))] = lock.withLock {
            defer { held = [] }
            return held
        }
        for (loading, reply) in waiting { loading.deliver(reply) }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reply: (status: Int, body: String) = Self.lock.withLock {
            Self.kept.append(request)
            let address = request.url?.absoluteString.removingPercentEncoding ?? ""
            let seen = Self.kept.filter { ($0.url?.absoluteString.removingPercentEncoding ?? "") == address }.count
            return Self.answer(request, seen)
        }
        let holding: Bool = Self.lock.withLock {
            guard Self.holdWhen(request) else { return false }
            Self.held.append((self, reply))
            return true
        }
        if !holding { deliver(reply) }
    }

    private func deliver(_ reply: (status: Int, body: String)) {
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: nil, headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [PartialGraph.self]
        return URLSession(configuration: configuration)
    }
}

/// Waits until `done` holds, or fails the test at the line that waited once three seconds pass.
private func settle(until done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
    if !done() { XCTFail("waited three seconds and what the test waits for never held", file: file, line: line) }
}

// MARK: - People

private let secondPeoplePage = "https://graph.microsoft.com/v1.0/users?$skiptoken=p2"

/// The directory: one person on its first page, then a second page, which the test decides.
/// The name and address lookup finds nobody; the second-address lookup finds Jo Smith by an
/// old address, or is refused.
private func directory(secondPage: @escaping (Int) -> (status: Int, body: String),
                       secondAddress: (status: Int, body: String) = (200, #"{"@odata.count":1,"value":[{"id":"u-jo","displayName":"Jo Smith","userPrincipalName":"jo@c.example","proxyAddresses":["SMTP:jo@c.example","smtp:jsmith@old.example"]}]}"#))
    -> (URLRequest, Int) -> (status: Int, body: String) {
    { request, seen in
        let address = request.url?.absoluteString.removingPercentEncoding ?? ""
        if address.contains("proxyAddresses/any") { return secondAddress }
        if address.contains("startswith(") { return (200, #"{"value":[]}"#) }
        if address.contains("$skiptoken=p2") { return secondPage(seen) }
        return (200, #"{"value":[{"id":"u-al","displayName":"Al Abbott","userPrincipalName":"al@c.example"}],"@odata.nextLink":""# + secondPeoplePage + #""}"#)
    }
}

private let lastPeoplePage = (status: 200, body: #"{"value":[{"id":"u-bo","displayName":"Bo Berg","userPrincipalName":"bo@c.example"}]}"#)

@MainActor
final class PeoplePartialListTests: XCTestCase {

    private var auth: KeptAuth!

    override func setUp() {
        super.setUp()
        auth = KeptAuth()
    }

    override func tearDown() {
        PartialGraph.reset { _, _ in (200, #"{"value":[]}"#) }
        super.tearDown()
    }

    private func model(maxPeople: Int = DirectoryFill.defaultMaxPeople) -> PeopleDirectoryModel {
        let graph = GraphClient(auth: auth, session: PartialGraph.session(), retryPolicy: .none)
        return PeopleDirectoryModel(provider: SignInTriageService(graph: graph), maxPeople: maxPeople)
    }

    /// (a) and (d): while People has not loaded everyone, the lookup asks Graph twice, the
    /// five-field filter that finds a surname under `User.ReadBasic.All`, and the start of a
    /// second mail address under `User.Read.All` with `ConsistencyLevel: eventual` and
    /// `$count=true`. Whoever the second finds shows among the results.
    func testThePartialListLookupFindsASurnameAndASecondAddress() async throws {
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))

        // The two lookups run at once, and Jo shows as soon as the second-address lookup
        // answers, which can be before the name lookup's request has gone out. So the test
        // waits for the name lookup to answer too (`isLookingUp` goes false only then)
        // before reading its request. It read the requests once Jo showed, and failed when
        // the name lookup was still waiting for its token (T3, seen in lane d's L14
        // integrate). The name lookup's token is made slow here so that order is the one
        // run every time.
        auth.delays = [SignInTriageScopes.users: .milliseconds(150)]
        model.query = "jsmith"
        await settle { model.visible.contains { $0.id == "u-jo" } && !model.isLookingUp }
        XCTAssertFalse(model.isLookingUp, "the name lookup answered")
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "found by an old address, and shown")
        XCTAssertNil(model.lookupProblem)

        let nameLookup = try XCTUnwrap(PartialGraph.requests.first { ($0.url?.absoluteString.removingPercentEncoding ?? "").contains("startswith(displayName") })
        let nameFilter = try XCTUnwrap(nameLookup.url?.absoluteString.removingPercentEncoding)
        for field in ["displayName", "givenName", "surname", "userPrincipalName", "mail"] {
            XCTAssertTrue(nameFilter.contains("startswith(" + field + ",'jsmith')"), field + ": " + nameFilter)
        }
        XCTAssertNil(nameLookup.value(forHTTPHeaderField: "ConsistencyLevel"), "the five-field lookup is not an advanced query")

        let secondLookup = try XCTUnwrap(PartialGraph.requests.first { ($0.url?.absoluteString.removingPercentEncoding ?? "").contains("proxyAddresses/any") })
        let secondFilter = try XCTUnwrap(secondLookup.url?.absoluteString.removingPercentEncoding)
        XCTAssertTrue(secondFilter.contains("$filter=proxyAddresses/any(p:startswith(p,'smtp:jsmith'))"), secondFilter)
        XCTAssertTrue(secondFilter.contains("$count=true"), secondFilter)
        XCTAssertEqual(secondLookup.value(forHTTPHeaderField: "ConsistencyLevel"), "eventual")

        // The directory and the name lookup keep the basic profile; only the one lookup asks
        // for more, and only when it runs.
        XCTAssertEqual(Set(auth.scopes), Set([[SignInTriageScopes.users], [SignInTriageScopes.secondAddresses]]))
        XCTAssertEqual(auth.scopes.filter { $0 == [SignInTriageScopes.secondAddresses] }.count, 1)
    }

    /// Typed text with a quote goes in escaped, as the other lookups escape it.
    func testTheSecondAddressIsEscapedForOData() async throws {
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "o'brien"
        await settle { PartialGraph.count("proxyAddresses/any") == 1 && !model.isLookingUp }
        let address = try XCTUnwrap(PartialGraph.addresses.first { $0.contains("proxyAddresses/any") })
        XCTAssertTrue(address.contains("startswith(p,'smtp:o''brien')"), address)
    }

    /// Not granted or refused, the second lookup finds nobody and says nothing alarming: no
    /// line of its own, and the name lookup's answer stands.
    func testARefusedSecondAddressLookupSaysNothingAlarming() async {
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }, secondAddress: (403, "{}")))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "jsmith"
        await settle { PartialGraph.count("proxyAddresses/any") == 1 && !model.isLookingUp }
        XCTAssertNil(model.lookupProblem)
        XCTAssertEqual(model.searchNote, .nobodyLoadedOrInGraph)
    }

    /// With everyone loaded the list is the answer: Graph is not asked, and `User.Read.All`
    /// never requested.
    func testACompleteDirectoryAsksForNothingMore() async {
        PartialGraph.reset(directory(secondPage: { _ in lastPeoplePage }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .complete }
        model.query = "jsmith"
        await settle { model.searchNote == .nobody }
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 0)
        XCTAssertFalse(auth.scopes.contains([SignInTriageScopes.secondAddresses]))
    }

    /// The quiet offer (Connor, 2026-11-28): where `User.Read.All` is not approved, the
    /// second lookup's silent token is refused, the name lookup's answer stands, and a line
    /// under the results offers to ask for it. The refused request is not sent again on the
    /// next search. Taking the offer asks with a prompt, then looks the search up again.
    func testASecondAddressNotApprovedOffersToAskForIt() async throws {
        auth.notApproved = [SignInTriageScopes.secondAddresses]
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }

        model.query = "jsmith"
        await settle { model.offersSecondAddressApproval }
        XCTAssertTrue(model.offersSecondAddressApproval)
        await settle { !model.isLookingUp }
        XCTAssertNil(model.lookupProblem, "not an error")
        XCTAssertEqual(model.searchNote, .nobodyLoadedOrInGraph)
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 0, "no token, no request")
        XCTAssertEqual(auth.scopes.filter { $0 == [SignInTriageScopes.secondAddresses] }.count, 1)

        model.query = "jsmit"
        await settle { PartialGraph.count("startswith(displayName,'jsmit')") == 1 && !model.isLookingUp }
        XCTAssertEqual(auth.scopes.filter { $0 == [SignInTriageScopes.secondAddresses] }.count, 1,
                       "not asked silently again on every search")
        XCTAssertTrue(model.offersSecondAddressApproval)

        // The tap: the app's request asks for `secondAddressApproval` with a prompt, which
        // `ScopeRouter` sends through the read registration (SignInTriageServiceTests).
        let auth = auth!
        var asked: [String]?
        let refusal = await model.approveSecondAddresses {
            asked = SignInTriageScopes.secondAddressApproval
            _ = try? await auth.token(scopes: SignInTriageScopes.secondAddressApproval, allowInteractive: true)
            auth.notApproved = []
            return nil
        }
        XCTAssertNil(refusal)
        XCTAssertEqual(asked, [SignInTriageScopes.secondAddresses])
        XCTAssertFalse(model.offersSecondAddressApproval)
        await settle { model.visible.contains { $0.id == "u-jo" } }
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "looked up again once approved")
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 1)
    }

    /// R2-1 (the second review's round 2): a session that needs a prompt refuses every
    /// silent token, the second lookup's as well as the name lookup's. That is not "not
    /// approved". Once the name lookup's recovery succeeds, the second lookup is asked again,
    /// answers, and no offer says an administrator has not approved what it has.
    /// `secondAnswersFirst` decides which refusal lands first, since the two run at once.
    private func checkASessionNeedingAPromptIsNotReadAsNotApproved(secondAnswersFirst: Bool) async {
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }

        auth.everySilentRequestNeedsAPrompt = true
        auth.delays = secondAnswersFirst ? [SignInTriageScopes.users: .milliseconds(150)]
                                         : [SignInTriageScopes.secondAddresses: .milliseconds(150)]
        model.query = "jsmith"
        await settle { model.lookupProblem != nil }
        XCTAssertNotNil(model.lookupProblem, "the name lookup says why it did not answer")
        try? await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(auth.scopes.filter { $0 == [SignInTriageScopes.secondAddresses] }.count, 1, "the second lookup was asked")
        XCTAssertFalse(model.secondAddressesNotApproved, "a refused sign-in is not a permission not approved")

        // The name lookup's recovery: Sign in again or the permission request, then Search
        // again, as `PeopleSearchNote` does.
        auth.everySilentRequestNeedsAPrompt = false
        auth.delays = [:]
        model.searchAgain()
        await settle { model.visible.contains { $0.id == "u-jo" } && !model.isLookingUp }
        XCTAssertNil(model.lookupProblem)
        XCTAssertFalse(model.offersSecondAddressApproval, "no line saying the organization has not approved it")
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "second addresses are searched again")
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 1)
    }

    /// M4's third review, R3-1: the two lookups run at once and only the second-address
    /// lookup's token request hears Microsoft's end. The name lookup beside it finds nobody
    /// signed in, which reads as consent required, or answers from a token still held. In
    /// either case and in either order, the note says the end with Sign in, not that a
    /// permission is missing, and no quiet offer says `User.Read.All` is not approved.
    private func checkAnEndOnlyTheSecondLookupHeardIsSaid(heard: SessionEndHeard, secondAnswersFirst: Bool,
                                                          nameLookupAnswers: Bool) async {
        let context = "\(heard), second first: \(secondAnswersFirst), name answers: \(nameLookupAnswers)"
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }

        auth.endHeardAt = [SignInTriageScopes.secondAddresses: heard]
        auth.nobodySignedInAt = nameLookupAnswers ? [] : [SignInTriageScopes.users]
        auth.delays = secondAnswersFirst ? [SignInTriageScopes.users: .milliseconds(150)]
                                         : [SignInTriageScopes.secondAddresses: .milliseconds(150)]
        let secondAsked = auth.scopes.filter { $0 == [SignInTriageScopes.secondAddresses] }.count
        model.query = "jsmith"
        await settle { model.lookupSignIn.endHeard != nil && !model.isLookingUp }
        // Both have landed: the later one is what could have replaced the end.
        try? await Task.sleep(for: .milliseconds(250))
        XCTAssertFalse(model.isLookingUp, context)
        XCTAssertEqual(auth.scopes.filter { $0 == [SignInTriageScopes.secondAddresses] }.count, secondAsked + 1, context)
        XCTAssertEqual(model.lookupProblem, SessionStanding.endedSentence(heard: heard)
                       + " People not loaded yet may be missing from these results.", context)
        XCTAssertEqual(model.lookupSignIn.endHeard, heard, context)
        XCTAssertFalse(model.lookupFailureWasConsent, "not a missing permission, " + context)
        XCTAssertEqual(model.lookupOffer(canRequestPermission: true, canSignInAfterEnd: true), .signInAfterEnd, context)
        XCTAssertFalse(model.secondAddressesNotApproved, context)
        XCTAssertFalse(model.offersSecondAddressApproval, context)
        auth.endHeardAt = [:]
        auth.nobodySignedInAt = []
        auth.delays = [:]
    }

    func testAnEndOnlyTheSecondLookupHeardIsSaidWhenItLandsFirst() async {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            await checkAnEndOnlyTheSecondLookupHeardIsSaid(heard: heard, secondAnswersFirst: true, nameLookupAnswers: false)
        }
    }

    func testAnEndOnlyTheSecondLookupHeardIsSaidWhenItLandsLast() async {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            await checkAnEndOnlyTheSecondLookupHeardIsSaid(heard: heard, secondAnswersFirst: false, nameLookupAnswers: false)
        }
    }

    func testAnEndOnlyTheSecondLookupHeardIsSaidWhenTheNameLookupAnswers() async {
        for heard in [SessionEndHeard.home, .customer("Contoso")] {
            for secondAnswersFirst in [true, false] {
                await checkAnEndOnlyTheSecondLookupHeardIsSaid(heard: heard, secondAnswersFirst: secondAnswersFirst, nameLookupAnswers: true)
            }
        }
    }

    func testASessionNeedingAPromptIsNotReadAsNotApprovedWhenTheSecondLookupAnswersFirst() async {
        await checkASessionNeedingAPromptIsNotReadAsNotApproved(secondAnswersFirst: true)
    }

    func testASessionNeedingAPromptIsNotReadAsNotApprovedWhenTheNameLookupAnswersFirst() async {
        await checkASessionNeedingAPromptIsNotReadAsNotApproved(secondAnswersFirst: false)
    }

    /// Refused at the prompt, the offer stays, with the reason under it, and nothing else is
    /// asked.
    func testARefusedApprovalKeepsTheOffer() async {
        auth.notApproved = [SignInTriageScopes.secondAddresses]
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "jsmith"
        await settle { model.offersSecondAddressApproval }
        let refusal = await model.approveSecondAddresses { "Only an Entra administrator can approve this." }
        XCTAssertEqual(refusal, "Only an Entra administrator can approve this.")
        XCTAssertTrue(model.offersSecondAddressApproval)
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 0)
    }

    /// Approved, or with everyone loaded, there is no offer.
    func testNoOfferWhereItIsApproved() async {
        PartialGraph.reset(directory(secondPage: { _ in (403, "{}") }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        model.query = "jsmith"
        // Jo shows when the second-address lookup answers; the name lookup may still be out
        // (T3), so both are waited for, here and in the tests below.
        await settle { model.visible.contains { $0.id == "u-jo" } && !model.isLookingUp }
        XCTAssertFalse(model.offersSecondAddressApproval)
    }

    /// R1-2: someone already loaded is found by a second address too. Their page's entry has
    /// no second addresses, so the lookup's entry takes its place; a refresh while the
    /// search stands keeps them found.
    func testSomeoneAlreadyLoadedIsFoundByASecondAddress() async {
        let joOnTheFirstPage = #"{"value":[{"id":"u-jo","displayName":"Jo Smith","userPrincipalName":"jo@c.example"}],"@odata.nextLink":""# + secondPeoplePage + #""}"#
        PartialGraph.reset { request, seen in
            let address = request.url?.absoluteString.removingPercentEncoding ?? ""
            if address.contains("proxyAddresses/any") {
                return (200, #"{"@odata.count":1,"value":[{"id":"u-jo","displayName":"Jo Smith","userPrincipalName":"jo@c.example","proxyAddresses":["SMTP:jo@c.example","smtp:jsmith@old.example"]}]}"#)
            }
            if address.contains("startswith(") { return (200, #"{"value":[]}"#) }
            if address.contains("$skiptoken=p2") { return lastPeoplePage }
            return (200, joOnTheFirstPage)
        }
        // Capped at one, so the refresh below stops at the cap too and replaces the list.
        let model = model(maxPeople: 1)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertEqual(model.entries.map(\.id), ["u-jo"], "already loaded")

        // Before the search is applied the whole list shows, so wait for both lookups.
        model.query = "jsmith"
        await settle { PartialGraph.count("proxyAddresses/any") == 1 && PartialGraph.count("startswith(displayName") == 1 && !model.isLookingUp }
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "found by her old address though already loaded")
        XCTAssertNil(model.searchNote)
        XCTAssertEqual(model.entries.map(\.id), ["u-jo"], "once, not twice")

        await model.refresh()
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertNil(model.problemOverRows, "the refresh answered and replaced the list")
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "still found after a refresh replaced the list")
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 1, "found by what was kept, not asked again")
    }

    /// Q23 (6): someone a lookup found beyond where the fill stopped stays after a refresh
    /// that stops at the cap too, while the search that found them stands. The capped walk
    /// replaced the list and dropped them, and the search was not asked again.
    func testACappedRefreshKeepsThePersonALookupFound() async {
        PartialGraph.reset(directory(secondPage: { _ in lastPeoplePage }))
        let model = model(maxPeople: 1)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertEqual(model.entries.map(\.id), ["u-al"])

        model.query = "jsmith"
        await settle { model.visible.contains { $0.id == "u-jo" } && !model.isLookingUp }
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "found by a lookup, not on the page loaded")

        await model.refresh()
        XCTAssertEqual(model.fill, .incomplete(loaded: 2))
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "still shown after the capped refresh")
        XCTAssertEqual(Set(model.entries.map(\.id)), ["u-al", "u-jo"])
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 1, "kept, not asked again")
    }

    /// Q23 item (29): a capped refresh keeps only the people a lookup found who match the
    /// search that stands. Found by an earlier search and not matched by this one, they
    /// are not kept for good.
    func testACappedRefreshKeepsOnlyTheFoundPeopleTheStandingSearchMatches() async {
        PartialGraph.reset(directory(secondPage: { _ in lastPeoplePage }))
        let model = model(maxPeople: 1)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }

        model.query = "jsmith"
        await settle { model.visible.contains { $0.id == "u-jo" } && !model.isLookingUp }
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"])

        model.query = "abbott"
        await settle { model.visible.map(\.id) == ["u-al"] && !model.isLookingUp }
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.visible.map(\.id), ["u-al"])

        await model.refresh()
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.entries.map(\.id), ["u-al"], "the person found by the earlier search is not kept")
        XCTAssertEqual(model.visible.map(\.id), ["u-al"])
    }

    /// Clearing the search forgets who its lookups found: a capped refresh then keeps none
    /// of them, and the same search typed again asks Graph again, so what it finds is kept.
    func testClearingTheSearchForgetsWhoItsLookupsFound() async {
        PartialGraph.reset(directory(secondPage: { _ in lastPeoplePage }))
        let model = model(maxPeople: 1)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }

        model.query = "jsmith"
        await settle { model.visible.contains { $0.id == "u-jo" } && !model.isLookingUp }
        model.query = ""
        try? await Task.sleep(for: .milliseconds(300))
        await model.refresh()
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.entries.map(\.id), ["u-al"], "nobody kept with no search standing")

        model.query = "jsmith"
        await settle { PartialGraph.count("proxyAddresses/any") == 2 && model.visible.contains { $0.id == "u-jo" } && !model.isLookingUp }
        XCTAssertEqual(PartialGraph.count("proxyAddresses/any"), 2, "asked again, not taken as already asked")
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"])
        await model.refresh()
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.visible.map(\.id), ["u-jo"], "kept while the search that found them stands")
    }

    /// Q23e review R1-1: someone opened by address (an alert, an incident, a saved search)
    /// has no search standing, so a capped refresh dropped them from the list while their
    /// page stayed open. They stay while it is open, and are forgotten once it closes.
    func testACappedRefreshKeepsThePersonWhosePageIsOpenUntilItCloses() async {
        PartialGraph.reset { request, _ in
            let address = request.url?.absoluteString.removingPercentEncoding ?? ""
            if address.contains("proxyAddresses/any") { return (200, #"{"@odata.count":0,"value":[]}"#) }
            if address.contains("startswith(") {
                return (200, #"{"value":[{"id":"u-jo","displayName":"Jo Smith","userPrincipalName":"jo@c.example"}]}"#)
            }
            if address.contains("$skiptoken=p2") { return lastPeoplePage }
            return (200, #"{"value":[{"id":"u-al","displayName":"Al Abbott","userPrincipalName":"al@c.example"}],"@odata.nextLink":""# + secondPeoplePage + #""}"#)
        }
        let model = model(maxPeople: 1)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertEqual(model.entries.map(\.id), ["u-al"])

        // As the shell opens a person from an address: asked of Graph, then their page.
        let opened = await model.person(withAddress: "jo@c.example")
        XCTAssertEqual(opened?.id, "u-jo")
        model.openPersonId = "u-jo"
        XCTAssertEqual(Set(model.entries.map(\.id)), ["u-al", "u-jo"])

        await model.refresh()
        XCTAssertEqual(Set(model.entries.map(\.id)), ["u-al", "u-jo"], "kept while their page is open")
        XCTAssertTrue(model.visible.contains { $0.id == "u-jo" }, "and shown in the list")
        XCTAssertEqual(model.entry("u-jo")?.id, "u-jo")

        // Their page closes: the next capped refresh drops them, as the walk did not reach them.
        model.openPersonId = nil
        await model.refresh()
        XCTAssertEqual(model.entries.map(\.id), ["u-al"], "forgotten once the page closed")
        XCTAssertEqual(model.visible.map(\.id), ["u-al"])
        XCTAssertNil(model.entry("u-jo"))
    }

    /// R1-3: the name lookup's people show when it answers, without waiting for the second
    /// lookup, which joins when it answers.
    func testTheNameLookupDoesNotWaitForTheSecondAddress() async {
        PartialGraph.reset { request, _ in
            let address = request.url?.absoluteString.removingPercentEncoding ?? ""
            if address.contains("proxyAddresses/any") {
                return (200, #"{"value":[{"id":"u-jo","displayName":"Jo Smith","userPrincipalName":"jo@c.example","proxyAddresses":["smtp:smith.j@old.example"]}]}"#)
            }
            if address.contains("startswith(") {
                return (200, #"{"value":[{"id":"u-sam","displayName":"Sam Smithers","userPrincipalName":"sam@c.example"}]}"#)
            }
            if address.contains("$skiptoken=p2") { return (403, "{}") }
            return (200, #"{"value":[{"id":"u-al","displayName":"Al Abbott","userPrincipalName":"al@c.example"}],"@odata.nextLink":""# + secondPeoplePage + #""}"#)
        }
        PartialGraph.lock.withLock {
            PartialGraph.holdWhen = { ($0.url?.absoluteString.removingPercentEncoding ?? "").contains("proxyAddresses/any") }
        }
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }

        // Both lookups start at once and either request can go out first, so the test waits
        // for the second-address request to be held as well as for Sam (T3).
        model.query = "smith"
        await settle { model.visible.contains { $0.id == "u-sam" } && PartialGraph.lock.withLock { PartialGraph.held.count } == 1 }
        XCTAssertEqual(model.visible.map(\.id), ["u-sam"], "the surname, while the second lookup is still out")
        XCTAssertFalse(model.isLookingUp)
        XCTAssertEqual(PartialGraph.lock.withLock { PartialGraph.held.count }, 1)

        PartialGraph.release()
        await settle { model.visible.contains { $0.id == "u-jo" } }
        XCTAssertEqual(Set(model.visible.map(\.id)), ["u-sam", "u-jo"])
    }

    /// (b): the fill stopping on a failure, then Try again, asks for the page that failed,
    /// by its next-page link. It read the directory again from the first page.
    func testTryAgainCarriesTheStoppedFillOnFromItsNextPageLink() async {
        PartialGraph.reset(directory(secondPage: { seen in seen == 1 ? (403, "{}") : lastPeoplePage }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertNotNil(model.problemOverRows)
        XCTAssertEqual(model.resumeFrom?.absoluteString, secondPeoplePage)
        let before = PartialGraph.requests.count

        await model.tryAgain()
        let after = PartialGraph.addresses.dropFirst(before)
        XCTAssertEqual(Array(after), [secondPeoplePage], "the page that failed, and not the first page again")
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(Set(model.entries.map(\.id)), ["u-al", "u-bo"])
        XCTAssertNil(model.problemOverRows)
        XCTAssertNil(model.resumeFrom)
    }

    /// R1-4: a next-page link Graph refuses for itself (a 400, as for a stale skiptoken) is
    /// not carried on from, so Try again reads the directory again from the first page
    /// instead of asking for the dead link every time.
    func testTryAgainAfterARefusedLinkReadsFromTheFirstPage() async {
        PartialGraph.reset(directory(secondPage: { seen in seen == 1 ? (400, #"{"error":{"code":"BadRequest"}}"#) : lastPeoplePage }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertNotNil(model.problemOverRows)
        XCTAssertNil(model.resumeFrom, "nothing to carry on from")
        let before = PartialGraph.requests.count

        await model.tryAgain()
        let after = Array(PartialGraph.addresses.dropFirst(before))
        XCTAssertEqual(after.count, 2, "the first page again, then the second")
        XCTAssertFalse(after.first?.contains("skiptoken") ?? true, after.first ?? "")
        XCTAssertEqual(model.fill, .complete)
        XCTAssertNil(model.problemOverRows)
    }

    /// (b): a fill that stopped at the cap offers to load the rest, which carries on from the
    /// next-page link and adds to the people already here.
    func testACappedFillLoadsTheRestFromItsNextPageLink() async {
        PartialGraph.reset(directory(secondPage: { _ in lastPeoplePage }))
        let model = model(maxPeople: 1)
        model.loadIfNeeded()
        await settle { model.fill == .incomplete(loaded: 1) }
        XCTAssertNil(model.problemOverRows, "a cap is not a failure")
        XCTAssertTrue(model.canLoadTheRest)
        let before = PartialGraph.requests.count

        await model.loadTheRest()
        XCTAssertEqual(Array(PartialGraph.addresses.dropFirst(before)), [secondPeoplePage])
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(Set(model.entries.map(\.id)), ["u-al", "u-bo"])
        XCTAssertFalse(model.canLoadTheRest)
    }

    /// A refresh that fails keeps the list from before it, and Try again refreshes again: its
    /// walk is not the list on screen, so it is not carried on.
    func testAFailedRefreshIsReadAgainNotCarriedOn() async {
        // The second page answers the first read, fails the refresh, and answers again.
        PartialGraph.reset(directory(secondPage: { seen in seen == 2 ? (403, "{}") : lastPeoplePage }))
        let model = model()
        model.loadIfNeeded()
        await settle { model.fill == .complete }
        await model.refresh()
        XCTAssertNotNil(model.problemOverRows)
        XCTAssertNil(model.resumeFrom)
        let before = PartialGraph.requests.count
        await model.tryAgain()
        let after = Array(PartialGraph.addresses.dropFirst(before))
        XCTAssertEqual(after.count, 2, "the first page again, then the second")
        XCTAssertFalse(after[0].contains("skiptoken"), after[0])
        XCTAssertEqual(model.fill, .complete)
    }
}

// MARK: - devices

private let firstDevicePage = #"{"value":[{"id":"m1","deviceName":"LT-FIELD-207","operatingSystem":"Windows","azureADDeviceId":"e1","serialNumber":"5CG1234ABC"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=d2"}"#
private let lastDevicePage = #"{"value":[{"id":"m2","deviceName":"LT-FIELD-208","operatingSystem":"Windows","azureADDeviceId":"e2","serialNumber":"5CG9876XYZ"}]}"#

/// The tenant: a first page, then a second page the test decides. Intune's own lookups find
/// nothing, as `eq` on part of a serial finds nothing.
private func tenant(secondPage: @escaping (Int) -> (status: Int, body: String)) -> (URLRequest, Int) -> (status: Int, body: String) {
    { request, seen in
        let address = request.url?.absoluteString.removingPercentEncoding ?? ""
        if address.contains("$filter") { return (200, #"{"value":[]}"#) }
        if address.contains("$skiptoken=d2") { return secondPage(seen) }
        return (200, firstDevicePage)
    }
}

@MainActor
final class DevicePartialListTests: XCTestCase {

    private var model: DeviceListModel!

    override func setUp() {
        super.setUp()
        model = DeviceListModel(inventory: DeviceInventoryService(auth: KeptAuth(), pageSize: 1, fillPageSize: 1, session: PartialGraph.session()))
    }

    override func tearDown() {
        PartialGraph.reset { _, _ in (200, #"{"value":[]}"#) }
        super.tearDown()
    }

    /// (c): part of a serial typed on a list that stopped short says the list is not all
    /// loaded and offers to load the rest. Load the rest carries the fill on from its
    /// next-page link (b), and then the offer goes.
    func testPartOfASerialOnAPartialListOffersToLoadTheRest() async {
        PartialGraph.reset(tenant(secondPage: { seen in seen == 1 ? (403, "{}") : (200, lastDevicePage) }))
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))

        model.query = "5CG98"
        XCTAssertTrue(model.offersToLoadTheRest)
        model.query = "LT-FIELD"
        XCTAssertFalse(model.offersToLoadTheRest, "a device name, which Intune finds by its start")
        model.query = "5CG98"

        let before = PartialGraph.requests.count
        await model.loadTheRest()
        let paged = PartialGraph.addresses.dropFirst(before).filter { !$0.contains("$filter") }
        XCTAssertEqual(Array(paged), ["https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=d2"],
                       "the page that failed, not the first page")
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.map(\.id), ["m1", "m2"])
        XCTAssertFalse(model.offersToLoadTheRest, "the whole tenant is here")
        await settle { model.visibleDevices.map(\.id) == ["m2"] }
        XCTAssertEqual(model.visibleDevices.map(\.id), ["m2"], "the serial is found once its device is loaded")
    }

    /// The same search on a list that is all here offers nothing: the list is the answer.
    func testPartOfASerialOnAFullListOffersNothing() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .complete)
        model.query = "5CG98"
        XCTAssertFalse(model.offersToLoadTheRest)
    }

    // MARK: Q16: a refused link, and a failed refresh of a whole list

    /// Each read of the first page hands out a next-page link of its own, as Graph's
    /// skiptokens are. `refused` says which of them Graph refuses, every time it is asked.
    private func tenantWithFreshLinks(refused: @escaping (String) -> (status: Int, body: String)?) -> (URLRequest, Int) -> (status: Int, body: String) {
        { request, seen in
            let address = request.url?.absoluteString.removingPercentEncoding ?? ""
            if address.contains("$filter") { return (200, #"{"value":[]}"#) }
            if let range = address.range(of: "$skiptoken=") {
                let token = String(address[range.upperBound...])
                return refused(token) ?? (200, lastDevicePage)
            }
            let first = #"{"value":[{"id":"m1","deviceName":"LT-FIELD-207","operatingSystem":"Windows","azureADDeviceId":"e1","serialNumber":"5CG1234ABC"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=walk"#
            return (200, first + String(seen) + #""}"#)
        }
    }

    private static let badRequest = (status: 400, body: #"{"error":{"code":"BadRequest","message":"Invalid skip token"}}"#)

    /// Which pages were read after `before`, as first page or by their skiptoken.
    private func pagesRead(after before: Int) -> [String] {
        PartialGraph.addresses.dropFirst(before).filter { !$0.contains("$filter") }.map { address in
            address.range(of: "$skiptoken=").map { String(address[$0.upperBound...]) } ?? "first"
        }
    }

    /// (a): the fill's next-page link refused with a lasting 400. Try again reads the tenant
    /// again from the first page, as People does, and does not ask for the dead link again.
    func testTryAgainAfterTheFillsLinkIsRefusedReadsFromTheFirstPage() async {
        PartialGraph.reset(tenantWithFreshLinks { $0 == "walk1" ? Self.badRequest : nil })
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertEqual(model.failedRead, .fill)
        XCTAssertNotNil(model.problemOverRows)
        XCTAssertTrue(model.nextLinkRefused)

        let before = PartialGraph.requests.count
        await model.tryAgain()
        XCTAssertEqual(pagesRead(after: before), ["first", "walk2"], "the first page again, then its own next page; not the refused link")
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.map(\.id), ["m1", "m2"])
        XCTAssertNil(model.problemOverRows)
        XCTAssertFalse(model.nextLinkRefused)
    }

    /// (a): Load the rest, offered for part of a serial after the refused link, reads from
    /// the first page too.
    func testLoadTheRestAfterARefusedLinkReadsFromTheFirstPage() async {
        PartialGraph.reset(tenantWithFreshLinks { $0 == "walk1" ? (404, "{}") : nil })
        await model.load()
        await settle { !model.isFilling }
        model.query = "5CG98"
        XCTAssertTrue(model.offersToLoadTheRest)

        let before = PartialGraph.requests.count
        await model.loadTheRest()
        XCTAssertEqual(pagesRead(after: before), ["first", "walk2"])
        XCTAssertEqual(model.fill, .complete)
        XCTAssertFalse(model.offersToLoadTheRest)
    }

    /// (a): a page asked for by hand whose link is refused: Try again reads from the first
    /// page rather than asking for that link again.
    func testTryAgainAfterARefusedPageByHandReadsFromTheFirstPage() async {
        // The fill's ask for walk1 is refused for a role, the page by hand's for the link.
        PartialGraph.reset(tenantWithFreshLinks { [counter = Counter()] token in
            guard token == "walk1" else { return nil }
            return counter.next() == 1 ? (403, "{}") : Self.badRequest
        })
        await model.load()
        await settle { !model.isFilling }
        XCTAssertFalse(model.nextLinkRefused, "a role refused is not the link refused")
        await model.loadMore()
        XCTAssertEqual(model.failedRead, .nextPage)
        XCTAssertTrue(model.nextLinkRefused)

        let before = PartialGraph.requests.count
        await model.tryAgain()
        XCTAssertEqual(pagesRead(after: before), ["first", "walk2"], "not walk1 again")
        XCTAssertEqual(model.fill, .complete)
        XCTAssertNil(model.problemOverRows)
    }

    /// A passing failure is still carried on from its link: a 408 is a timeout.
    func testATimedOutLinkIsStillCarriedOnFrom() async {
        PartialGraph.reset(tenantWithFreshLinks { [counter = Counter()] token in
            token == "walk1" && counter.next() == 1 ? (408, "{}") : nil
        })
        await model.load()
        await settle { !model.isFilling }
        XCTAssertFalse(model.nextLinkRefused)
        let before = PartialGraph.requests.count
        await model.tryAgain()
        XCTAssertEqual(pagesRead(after: before), ["walk1"])
        XCTAssertEqual(model.fill, .complete)
    }

    /// (b): a refresh of the whole tenant whose later page fails. The list on screen is the
    /// whole tenant from before it, so search does not say "Not every device is loaded" or
    /// offer to load the rest; it says the refresh failed and the list is from before it.
    func testAFailedRefreshOfAWholeListSaysTheListIsFromBeforeIt() async {
        PartialGraph.reset(tenantWithFreshLinks { $0 == "walk2" ? (403, "{}") : nil })
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .complete)

        await model.load()
        XCTAssertEqual(model.fill, .refreshFailed)
        XCTAssertEqual(model.devices.map(\.id), ["m1", "m2"], "the list from before stays")
        XCTAssertEqual(model.problemOverRows, DeviceListModel.notAuthorizedLine)
        XCTAssertEqual(model.endOfListNote, "The refresh didn't finish, so this is the list from before it. The top of the list says why.")

        model.query = "5CG98"
        XCTAssertFalse(model.offersToLoadTheRest, "the whole tenant is here")
        XCTAssertEqual(model.partialSearchNote, DeviceListModel.refreshFailedNote)
        XCTAssertFalse(model.partialSearchNote?.contains("Not every device") ?? false)
        await settle { model.visibleDevices.map(\.id) == ["m2"] }
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(PartialGraph.count("$filter"), 0, "the list is whole, so Intune is not asked")

        let before = PartialGraph.requests.count
        await model.tryAgain()
        XCTAssertEqual(pagesRead(after: before), ["first", "walk3"], "Try again refreshes")
        XCTAssertEqual(model.fill, .complete)
        XCTAssertNil(model.partialSearchNote)
    }

    /// (b): the same when the refresh's first page fails.
    func testARefreshOfAWholeListWhoseFirstPageFailsSaysTheListIsFromBeforeIt() async {
        PartialGraph.reset { request, seen in
            let address = request.url?.absoluteString.removingPercentEncoding ?? ""
            if address.contains("$skiptoken=") { return (200, lastDevicePage) }
            if seen == 2 { return (403, "{}") }
            return (200, firstDevicePage)
        }
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .complete)
        await model.load()
        XCTAssertEqual(model.fill, .refreshFailed)
        XCTAssertEqual(model.partialSearchNote, DeviceListModel.refreshFailedNote)
    }

    /// A failed refresh of a list that was not whole still says devices are missing, which
    /// is true.
    func testAFailedRefreshOfAPartialListStillSaysNotEveryDeviceIsLoaded() async {
        PartialGraph.reset(tenantWithFreshLinks { _ in (403, "{}") })
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        await model.load()
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertTrue(model.partialSearchNote?.hasPrefix("Not every device is loaded") ?? false, model.partialSearchNote ?? "nil")
    }

    // MARK: Q17b: the session ends during the fill

    /// A list whose sign-in refuses the token requests `refusing` names, and the window's
    /// sign-in it is given, counted. The end its window has heard elsewhere is the test's
    /// own, none unless `windowEnd` says one: by default a list reads the process's session
    /// record (`SignInAgain.endHeardInProcess`), which every test in the process shares, and
    /// an end left there would turn the refusals that follow an end into the ended sentence
    /// (T3, L13's R1-1).
    private func list(refusing: [Int: AuthError], signIns: Counter? = nil,
                      windowEnd: @escaping @MainActor () -> SessionEndHeard? = { nil }) -> (DeviceListModel, KeptAuth) {
        let auth = KeptAuth()
        auth.refusing = refusing
        let model = DeviceListModel(
            inventory: DeviceInventoryService(auth: auth, pageSize: 1, fillPageSize: 1, session: PartialGraph.session()),
            signInAfterEnd: signIns.map { counter in { _ = counter.next() } })
        model.signInAgain.windowEnd = windowEnd
        return (model, auth)
    }

    /// Microsoft ends the session while the fill is out: its next page's token is refused.
    /// The fill stops at once, nothing is asked again, and the list says the ended sentence
    /// above the devices it has, with the window's sign-in in place of Try again. It was
    /// asked again three times, over 13 seconds, and said the connection had failed.
    func testAnEndedSessionDuringTheFillStopsItAndSaysSoWithSignIn() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let signIns = Counter()
        let (model, auth) = list(refusing: [2: .sessionEnded(.home)], signIns: signIns)
        await model.load()
        await settle { !model.isFilling }

        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertEqual(model.devices.map(\.id), ["m1"], "the first page stays")
        XCTAssertEqual(model.failedRead, .fill)
        XCTAssertEqual(model.problemOverRows, SessionStanding.endedSentence)
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertTrue(model.offersSignInAfterEnd, "Sign in, not Try again")
        XCTAssertFalse(model.signInAgain.offer.metChallenge)
        XCTAssertEqual(auth.scopes.count, 2, "the first page and the refused page, nothing asked again")
        XCTAssertEqual(PartialGraph.requests.count, 1, "the refused page was never sent")

        await model.signInAfterSessionEnded()
        XCTAssertEqual(signIns.next(), 2, "the window's sign-in, once")
    }

    /// The fill's ended session says what the first page says when it meets one.
    func testAnEndedSessionOnTheFirstPageSaysTheSameWithSignIn() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (model, _) = list(refusing: [1: .sessionEnded(.home)], signIns: Counter())
        await model.load()
        XCTAssertTrue(model.devices.isEmpty)
        XCTAssertEqual(model.errorMessage, SessionStanding.endedSentence)
        XCTAssertTrue(model.offersSignInAfterEnd)
        XCTAssertEqual(PartialGraph.requests.count, 0)
    }

    /// Without the window's sign-in (the demo), no Sign in is offered.
    func testWithoutTheWindowsSignInNoSignInIsOffered() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (model, _) = list(refusing: [2: .sessionEnded(.home)])
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.problemOverRows, SessionStanding.endedSentence)
        XCTAssertFalse(model.offersSignInAfterEnd)
    }

    /// Signed out during the fill: it stops at once and is not asked again, and the list
    /// says what a first page refused the same way says.
    func testASignOutDuringTheFillStopsItWithoutAskingAgain() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (model, auth) = list(refusing: [2: .noAccount], signIns: Counter())
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertEqual(model.problemOverRows, DeviceListModel.signedOutLine)
        XCTAssertFalse(model.offersSignInAfterEnd, "not an ended session")
        XCTAssertEqual(auth.scopes.count, 2)
        XCTAssertEqual(PartialGraph.requests.count, 1)
    }

    /// A passing failure is still asked again: the sign-in library's own failure, as a
    /// dropped connection arrives, is waited out and the fill finishes.
    func testAPassingSignInFailureDuringTheFillIsStillAskedAgain() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (model, auth) = list(refusing: [2: .underlying("The network connection was lost.")], signIns: Counter())
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.map(\.id), ["m1", "m2"])
        XCTAssertNil(model.problemOverRows)
        XCTAssertFalse(model.offersSignInAfterEnd)
        XCTAssertEqual(auth.scopes.count, 3, "asked again once")
    }

    // MARK: Q23 (17): a load a later one overtook

    nonisolated private static func isFirstPage(_ request: URLRequest) -> Bool {
        let address = request.url?.absoluteString.removingPercentEncoding ?? ""
        return !address.contains("$skiptoken=") && !address.contains("$filter")
    }

    private var heldCount: Int { PartialGraph.lock.withLock { PartialGraph.held.count } }

    /// M1b (3): a page asked for by hand that a refresh overtook is dropped by the inventory
    /// (CancellationError). The list says nothing about it, not its general failure line, and
    /// shows the refresh.
    func testAPageByHandThatARefreshOvertookSaysNothing() async {
        PartialGraph.reset(tenant(secondPage: { seen in seen == 1 ? (403, "{}") : (200, lastDevicePage) }))
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertTrue(model.hasMore)

        // The page by hand waits; the refresh's own pages answer.
        let pagesByLink = Counter()
        PartialGraph.lock.withLock {
            PartialGraph.holdWhen = { request in
                (request.url?.absoluteString.removingPercentEncoding ?? "").contains("$skiptoken=d2") && pagesByLink.next() == 1
            }
        }
        let byHand = Task { await model.loadMore() }
        await settle { heldCount == 1 }
        XCTAssertEqual(heldCount, 1, "the page by hand is out")
        await model.load()
        XCTAssertEqual(model.fill, .complete)
        PartialGraph.release()
        await byHand.value

        XCTAssertNil(model.errorMessage, "a dropped page is not a failure")
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(model.devices.map(\.id), ["m1", "m2"], "the refresh's list")
        XCTAssertEqual(model.fill, .complete)
    }

    /// Two refreshes at once, the first one's first page failing after the second one has
    /// answered: the list is the second one's, whole, with nothing said over it. The first
    /// one's failure, arriving last, set the fill and the error over the later answer.
    func testAnOvertakenLoadsFailureLeavesTheLaterLoadsList() async {
        PartialGraph.reset { request, seen in
            if Self.isFirstPage(request) { return seen == 2 ? (400, "{}") : (200, firstDevicePage) }
            return (200, lastDevicePage)
        }
        let firstPages = Counter()
        PartialGraph.lock.withLock {
            PartialGraph.holdWhen = { Self.isFirstPage($0) && firstPages.next() == 2 }
        }
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .complete)

        let overtaken = Task { await model.load() }
        await settle { heldCount == 1 }
        XCTAssertEqual(heldCount, 1, "the first refresh's first page is out")
        await model.load()
        XCTAssertEqual(model.fill, .complete)

        PartialGraph.release()
        await overtaken.value
        XCTAssertEqual(model.fill, .complete, "the later load's list, not a failed refresh")
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.devices.map(\.id), ["m1", "m2"])
    }

    /// Q23 item (30): the same with the two answers swapped. The first refresh's first page
    /// answers after the second refresh has failed: the list is the second one's, failed,
    /// with its line still said, and the first one starts no fill and writes nothing over it.
    func testAnOvertakenLoadsAnswerLeavesTheLaterLoadsFailure() async {
        PartialGraph.reset { request, seen in
            if Self.isFirstPage(request) { return seen == 3 ? (400, "{}") : (200, firstDevicePage) }
            return (200, lastDevicePage)
        }
        let firstPages = Counter()
        PartialGraph.lock.withLock {
            PartialGraph.holdWhen = { Self.isFirstPage($0) && firstPages.next() == 2 }
        }
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .complete)
        let requestsBefore = PartialGraph.requests.count

        let overtaken = Task { await model.load() }
        await settle { heldCount == 1 }
        XCTAssertEqual(heldCount, 1, "the first refresh's first page is out")
        await model.load()
        XCTAssertEqual(model.fill, .refreshFailed, "the later refresh failed")
        let failure = model.errorMessage
        XCTAssertNotNil(failure)

        PartialGraph.release()
        // A refresh returns once its fill is done, so this is after anything it would write.
        await overtaken.value
        XCTAssertEqual(model.fill, .refreshFailed, "the later load's failure, not the overtaken one's list")
        XCTAssertEqual(model.errorMessage, failure)
        XCTAssertEqual(model.failedRead, .firstPage)
        XCTAssertFalse(model.isFilling, "no fill started by the overtaken load")
        XCTAssertFalse(model.isLoading)
        XCTAssertEqual(model.devices.map(\.id), ["m1", "m2"], "the list from before both")
        XCTAssertEqual(PartialGraph.requests.count, requestsBefore + 2, "the two first pages and nothing after them")
    }

    /// Q23e review, suspected: two loads at once, the earlier one's first page answering after
    /// the later one's. The shared inventory cache holds the later load's devices only, with
    /// the later load's next-page state, and the overtaken first page writes nothing to it.
    func testAnOvertakenLoadsFirstPageWritesNothingToTheCache() async throws {
        let inventory = DeviceInventoryService(auth: KeptAuth(), pageSize: 1, fillPageSize: 1, session: PartialGraph.session())
        let model = DeviceListModel(inventory: inventory)
        // The earlier load's first page has a device and more to come; the later one's is a
        // different device and the whole tenant.
        PartialGraph.reset { request, seen in
            if Self.isFirstPage(request) { return seen == 1 ? (200, firstDevicePage) : (200, lastDevicePage) }
            return (200, #"{"value":[]}"#)
        }
        let firstPages = Counter()
        PartialGraph.lock.withLock {
            PartialGraph.holdWhen = { Self.isFirstPage($0) && firstPages.next() == 1 }
        }

        let overtaken = Task { await model.load() }
        await settle { heldCount == 1 }
        XCTAssertEqual(heldCount, 1, "the earlier load's first page is out")
        await model.load()
        XCTAssertEqual(model.devices.map(\.id), ["m2"])
        XCTAssertEqual(model.fill, .complete)

        PartialGraph.release()
        await overtaken.value
        try? await Task.sleep(for: .milliseconds(100))
        let cached = try await inventory.cachedDevices().map(\.id)
        XCTAssertEqual(cached, ["m2"], "the later load's devices, not the overtaken first page's")
        let more = try await inventory.hasMore()
        XCTAssertFalse(more, "the later load's next-page state, not the overtaken one's link")
        XCTAssertEqual(model.devices.map(\.id), ["m2"])
        XCTAssertEqual(model.fill, .complete)
    }

    /// L3 implementer's note: two loads that reach the inventory in the other order from the
    /// one they started in. The model takes the load that started last as the list's; the
    /// inventory takes the one that reached it last as the cache's. The inventory is kept
    /// busy reading a large first page while both loads wait for it, the earlier at low
    /// priority and the later at high, so the later one reaches it first. When both are done
    /// the list on screen and the cache under it are the same load's.
    func testTwoLoadsReachingTheInventoryInTheOtherOrderLeaveTheListAndTheCacheOnOneLoad() async throws {
        let auth = OrderingAuth()
        let inventory = DeviceInventoryService(auth: auth, pageSize: 1, fillPageSize: 1, session: PartialGraph.session())
        let model = DeviceListModel(inventory: inventory)
        let large = "{\"value\":[" + (1 ... 200_000).map { #"{"id":"o\#($0)","deviceName":"OCC-\#($0)"}"# }.joined(separator: ",") + "]}"
        PartialGraph.reset { request, seen in
            guard Self.isFirstPage(request) else { return (200, #"{"value":[]}"#) }
            switch seen {
            case 1: return (200, large)
            case 2: return (200, #"{"value":[{"id":"a1","deviceName":"LT-A-1"}]}"#)
            default: return (200, #"{"value":[{"id":"b1","deviceName":"LT-B-1"}]}"#)
            }
        }
        let firstPages = Counter()
        PartialGraph.lock.withLock {
            PartialGraph.holdWhen = { Self.isFirstPage($0) && firstPages.next() == 1 }
        }

        // A read that keeps the inventory busy once its large page arrives.
        let busy = Task.detached { _ = try? await inventory.loadFirstPage() }
        await settle { heldCount == 1 }
        XCTAssertEqual(heldCount, 1)
        PartialGraph.release()
        // Long enough for the page to reach the inventory, well short of the time it takes
        // to read it.
        try await Task.sleep(for: .milliseconds(100))

        var started: [String] = []
        let earlier = Task(priority: .background) {
            started.append("earlier")
            await LoadTag.$name.withValue("earlier") { await model.load() }
        }
        let later = Task(priority: .high) {
            started.append("later")
            await LoadTag.$name.withValue("later") { await model.load() }
        }
        // Waited for without awaiting the tasks, which would raise the earlier one's priority
        // to this test's own.
        await settle { auth.reached.count == 2 }
        await earlier.value
        await later.value
        await busy.value

        XCTAssertEqual(started, ["earlier", "later"], "the model counts the later load as the list's")
        XCTAssertEqual(auth.reached, ["later", "earlier"], "the later load reached the inventory first")
        let cached = try await inventory.cachedDevices().map(\.id)
        XCTAssertEqual(model.devices.count, 1, "one of the two loads' pages, not the large one")
        XCTAssertEqual(model.devices.map(\.id), cached, "the list on screen is the cache's load")
        let more = try await inventory.hasMore()
        XCTAssertEqual(model.hasMore, more)
    }

    /// A refresh started over a running fill, whose own first page fails: it is the latest
    /// load, so its failure is said, and the fill it stopped puts nothing back.
    func testARefreshOverARunningFillWhoseFirstPageFailsSaysSo() async {
        PartialGraph.reset { request, seen in
            if Self.isFirstPage(request) { return seen == 2 ? (403, "{}") : (200, firstDevicePage) }
            return (200, lastDevicePage)
        }
        let fillPages = Counter()
        PartialGraph.lock.withLock {
            PartialGraph.holdWhen = { !Self.isFirstPage($0) && fillPages.next() == 1 }
        }
        await model.load()
        await settle { heldCount == 1 }
        XCTAssertTrue(model.isFilling)

        await model.load()
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertEqual(model.failedRead, .firstPage)
        XCTAssertEqual(model.problemOverRows, DeviceListModel.notAuthorizedLine)

        PartialGraph.release()
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.fill, .incomplete(loaded: 1), "the stopped fill puts nothing back")
        XCTAssertEqual(model.devices.map(\.id), ["m1"])
        XCTAssertEqual(model.problemOverRows, DeviceListModel.notAuthorizedLine)
    }

    // MARK: Q23 (19): the sign-in's own refusals, in words

    /// Nobody signed in, or a token that needs a sign-in or a permission, on the first page
    /// or the fill: said for what it is. Each said "Check your connection".
    func testTheSignInsRefusalsSayWhatTheyMean() async {
        let cases: [(AuthError, String)] = [(.noAccount, DeviceListModel.signedOutLine),
                                            (.interactionRequired, DeviceListModel.needsSignInLine),
                                            (.consentRequired, DeviceListModel.needsSignInLine)]
        for (refusal, line) in cases {
            PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
            let (first, _) = list(refusing: [1: refusal], signIns: Counter())
            await first.load()
            XCTAssertEqual(first.errorMessage, line, "first page, \(refusal)")
            XCTAssertFalse(first.offersSignInAfterEnd, "\(refusal)")

            PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
            let (fill, _) = list(refusing: [2: refusal], signIns: Counter())
            await fill.load()
            await settle { !fill.isFilling }
            XCTAssertEqual(fill.problemOverRows, line, "fill, \(refusal)")
        }
    }

    /// T3 (L13's R1-1): Microsoft's end put into the process's shared session record, as a
    /// request anywhere in the process puts it there, does not change what the lists above
    /// say: `list(refusing:)` gives each its own window end. A list that reads the shared
    /// record, as the app's do, says the ended sentence for the same refusals, so the end
    /// put there is one a list would hear. The record's two kept values are put back after,
    /// and with them gone the shared record says no end, as before. Two things in memory are
    /// not put back, as neither has a way back: the process ledger's count of ended
    /// sessions, raised by one as a sign-out raises it (only taken with nobody signed in),
    /// and the record's note of the session it heard end, which says nothing once its answer
    /// is gone (`SessionEndRecord.endHeard(since:)` reads the answer first).
    func testAnEndInTheSharedSessionRecordDoesNotChangeTheseLists() async throws {
        let record = SessionEndRecord.standard
        let ledger = SharedSessionLedger.process
        try XCTSkipIf(ledger.anyoneActs || ledger.person != nil,
                      "someone is signed in in the test host, and their session is not ended for a test")
        // The record keeps its answer in the app's settings under these two names, the only
        // two an erase leaves; they are put back as they were.
        let names = ["sessionEnd.answer", "sessionEnd.actedOn"]
        XCTAssertTrue(names.allSatisfy(SessionEndRecord.outlastsAnErase), "the record's own names")
        let before = names.map { UserDefaults.standard.object(forKey: $0) }
        // An answer kept already would name the session ended below once put back, and the
        // process would say an end to every test after this one.
        try XCTSkipIf(before.contains { $0 != nil }, "the test host keeps a session end already")
        let endBefore = SignInAgain.endHeardInProcess()
        defer {
            for (name, value) in zip(names, before) {
                if let value { UserDefaults.standard.set(value, forKey: name) } else { UserDefaults.standard.removeObject(forKey: name) }
            }
        }

        XCTAssertTrue(record.keep(.ended, endingSession: ledger.ended))
        ledger.endSession()
        XCTAssertEqual(SignInAgain.endHeardInProcess(), .home, "the shared record holds an end")

        let cases: [(AuthError, String)] = [(.noAccount, DeviceListModel.signedOutLine),
                                            (.interactionRequired, DeviceListModel.needsSignInLine),
                                            (.consentRequired, DeviceListModel.needsSignInLine)]
        for (refusal, line) in cases {
            PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
            let (first, _) = list(refusing: [1: refusal], signIns: Counter())
            await first.load()
            XCTAssertEqual(first.errorMessage, line, "first page, \(refusal)")
            XCTAssertFalse(first.offersSignInAfterEnd, "\(refusal)")

            PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
            let (fill, _) = list(refusing: [2: refusal], signIns: Counter())
            await fill.load()
            await settle { !fill.isFilling }
            XCTAssertEqual(fill.problemOverRows, line, "fill, \(refusal)")
            XCTAssertFalse(fill.offersSignInAfterEnd, "fill, \(refusal)")

            // The same refusal, read through the shared record as the app's lists read it.
            PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
            let (shared, _) = list(refusing: [1: refusal], signIns: Counter(), windowEnd: SignInAgain.endHeardInProcess)
            await shared.load()
            XCTAssertEqual(shared.errorMessage, SessionStanding.endedSentence, "read through the shared record, \(refusal)")
            XCTAssertTrue(shared.offersSignInAfterEnd, "read through the shared record, \(refusal)")
        }

        // Put back: with the answer gone, the shared record says no end, as it did before,
        // though the ledger's count stays one higher.
        for (name, value) in zip(names, before) {
            if let value { UserDefaults.standard.set(value, forKey: name) } else { UserDefaults.standard.removeObject(forKey: name) }
        }
        XCTAssertEqual(SignInAgain.endHeardInProcess(), endBefore)
    }

    /// The read straight after an end finds nobody signed in, or a token that needs a
    /// permission: the list keeps the ended sentence and Sign in. It said "You're signed
    /// out" or the connection line, with Try again.
    func testAReadStraightAfterAnEndKeepsTheEndedSentence() async {
        for after in [AuthError.noAccount, .consentRequired] {
            PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
            let (model, _) = list(refusing: [2: .sessionEnded(.home), 3: after], signIns: Counter())
            await model.load()
            await settle { !model.isFilling }
            XCTAssertTrue(model.offersSignInAfterEnd)

            await model.load()
            XCTAssertEqual(model.problemOverRows, SessionStanding.endedSentence, "\(after)")
            XCTAssertTrue(model.offersSignInAfterEnd, "\(after): Sign in, not Try again")
        }
    }

    /// L5: an end heard in a customer says so, on the first page and in the fill, with Sign in
    /// as at home; and the read straight after it keeps the customer's sentence, not the
    /// home one.
    func testAnEndHeardInACustomerSaysSoAndKeepsSayingIt() async {
        let heard = SessionEndHeard.customer("contoso.com")
        let customer = SessionStanding.endedSentence(heard: heard)
        XCTAssertNotEqual(customer, SessionStanding.endedSentence)

        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (first, _) = list(refusing: [1: .sessionEnded(heard)], signIns: Counter())
        await first.load()
        XCTAssertEqual(first.errorMessage, customer)
        XCTAssertTrue(first.offersSignInAfterEnd)

        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (fill, _) = list(refusing: [2: .sessionEnded(heard), 3: .noAccount], signIns: Counter())
        await fill.load()
        await settle { !fill.isFilling }
        XCTAssertEqual(fill.problemOverRows, customer)
        XCTAssertTrue(fill.offersSignInAfterEnd)
        await fill.load()
        XCTAssertEqual(fill.problemOverRows, customer, "the end seen again is the customer's")
        XCTAssertTrue(fill.offersSignInAfterEnd)

        XCTAssertEqual(DeviceListModel.describe(AuthError.sessionEnded(heard)), customer)
        XCTAssertEqual(DeviceListModel.describe(AuthError.sessionEnded(.customer(nil))), SessionStanding.endedInCustomerSentence)
        XCTAssertEqual(DeviceListModel.describe(AuthError.sessionEnded(.home)), SessionStanding.endedSentence)
        XCTAssertEqual(DeviceListModel.outcome(for: AuthError.sessionEnded(heard)), .notAuthorized, "the report names no customer")
    }

    /// Not after an answer: once a read has answered, nobody signed in is said as itself.
    func testNobodySignedInAfterAnAnswerIsSaidAsItself() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (model, _) = list(refusing: [2: .sessionEnded(.home), 5: .noAccount], signIns: Counter())
        await model.load()
        await settle { !model.isFilling }
        await model.load()
        await settle { !model.isFilling }
        XCTAssertNil(model.problemOverRows, "answered")
        await model.load()
        XCTAssertEqual(model.problemOverRows, DeviceListModel.signedOutLine)
        XCTAssertFalse(model.offersSignInAfterEnd)
    }

    /// The diagnostics report records the sign-in's refusals by what they were, as an
    /// activation's are. They were all unknown.
    func testTheDiagnosticsOutcomeNamesTheSignInsRefusal() {
        for refusal in [AuthError.noAccount, .interactionRequired, .consentRequired, .sessionEnded(.home), .userCancelled, .tenantMismatch] {
            XCTAssertEqual(DeviceListModel.outcome(for: refusal), AppRootModel.outcome(for: refusal), "\(refusal)")
        }
        XCTAssertEqual(DeviceListModel.outcome(for: AuthError.noAccount), .missingIdentifier)
        XCTAssertEqual(DeviceListModel.outcome(for: AuthError.sessionEnded(.home)), .notAuthorized)
        XCTAssertEqual(DeviceListModel.outcome(for: AuthError.consentRequired), .consentRequired)
        XCTAssertEqual(DeviceListModel.outcome(for: InventoryError.throttled(retryAfter: nil)), .throttled)
    }

    /// A refresh after the ended sentence that answers clears it and the Sign in with it.
    func testAnAnsweredReadClearsTheEndedSentence() async {
        PartialGraph.reset(tenant(secondPage: { _ in (200, lastDevicePage) }))
        let (model, _) = list(refusing: [2: .sessionEnded(.home)], signIns: Counter())
        await model.load()
        await settle { !model.isFilling }
        XCTAssertTrue(model.offersSignInAfterEnd)
        await model.load()
        XCTAssertNil(model.problemOverRows)
        XCTAssertFalse(model.offersSignInAfterEnd)
        XCTAssertFalse(model.sessionEnded)
    }
}

/// Counts calls, for a stand-in that answers differently the first time.
/// Which load is asking, carried by each load's task, so the sign-in can tell them apart.
nonisolated private enum LoadTag {
    @TaskLocal static var name: String?
}

/// The sign-in a device list is built on, keeping the order the loads first asked it for
/// the account. A first-page load asks for it first, straight after the inventory has
/// counted the load, so this is the order the loads reached the inventory in.
nonisolated private final class OrderingAuth: AuthManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var order: [String] = []
    var reached: [String] { lock.withLock { order } }

    var currentAccount: AdminAccount? {
        get async {
            if let name = LoadTag.name { lock.withLock { if !order.contains(name) { order.append(name) } } }
            return AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1")
        }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func next() -> Int { lock.withLock { value += 1; return value } }
}
