import XCTest
import AuthKit
@testable import InventoryKit

/// Answers inventory requests from a script: the first page, then the pages its next links
/// name, each after an optional delay so a reset can land while one is out.
private final class InventoryStub: URLProtocol, @unchecked Sendable {
    struct Reply {
        var body: String
        var delay: TimeInterval = 0
        var status: Int = 200
        /// The connection fails this way instead of answering.
        var failure: URLError.Code? = nil
    }
    nonisolated(unsafe) static var replies: [Reply] = []
    /// Answers for any request whose decoded URL contains the key, ahead of `replies`, for
    /// requests sent at once in no fixed order.
    nonisolated(unsafe) static var byQuery: [String: Reply] = [:]
    nonisolated(unsafe) static var requested: [URL] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lock.lock()
        Self.requested.append(request.url!)
        let decoded = request.url?.absoluteString.removingPercentEncoding ?? ""
        let reply: Reply
        if let match = Self.byQuery.first(where: { decoded.contains($0.key) }) {
            reply = match.value
        } else {
            reply = Self.replies.isEmpty ? Reply(body: #"{"value":[]}"#) : Self.replies.removeFirst()
        }
        Self.lock.unlock()
        DispatchQueue.global().asyncAfter(deadline: .now() + reply.delay) { [self] in
            if let failure = reply.failure {
                client?.urlProtocol(self, didFailWithError: URLError(failure))
                return
            }
            let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
            client?.urlProtocolDidFinishLoading(self)
        }
    }
    override func stopLoading() {}

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [InventoryStub.self]
        return URLSession(configuration: config)
    }
}

private actor SwitchableAuth: AuthManaging {
    var operating: String
    init(operating: String) { self.operating = operating }
    func move(to tenant: String) { operating = tenant }
    var currentAccount: AdminAccount? {
        AdminAccount(id: "a.t", tenantId: "home", username: "admin@example.com")
    }
    var operatingTenantId: String? { operating }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "t" }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

final class DeviceInventoryServiceTests: XCTestCase {

    private let nextLink = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=p2"

    override func setUp() {
        InventoryStub.replies = []
        InventoryStub.byQuery = [:]
        InventoryStub.requested = []
    }

    private func page(_ ids: [String], next: String? = nil) -> String {
        let devices = ids.map { #"{"id":"\#($0)","deviceName":"\#($0)","operatingSystem":"Windows"}"# }
        let link = next.map { #","@odata.nextLink":"\#($0)""# } ?? ""
        return #"{"value":["# + devices.joined(separator: ",") + "]" + link + "}"
    }

    func test_theCacheIsKeyedByTheOperatingTenantNotTheHomeTenant() async throws {
        let auth = SwitchableAuth(operating: "Customer")
        let service = DeviceInventoryService(auth: auth, session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["d1", "d2"]))]
        try await service.loadFirstPage()
        let inCustomer = try await service.cachedDevices()
        XCTAssertEqual(inCustomer.map(\.id), ["d1", "d2"])

        await auth.move(to: "home")
        let atHome = try await service.cachedDevices()
        XCTAssertTrue(atHome.isEmpty, "the customer's devices are not the home tenant's")
    }

    func test_aPageThatLandsAfterAResetIsDropped() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["d1"], next: nextLink)),
                                 .init(body: page(["late"]), delay: 0.3)]
        try await service.loadFirstPage()
        let late = Task { try await service.loadNextPage() }
        try await Task.sleep(for: .milliseconds(50))
        await service.reset()
        do {
            _ = try await late.value
            XCTFail("expected the stale page to be dropped")
        } catch is CancellationError {
        }
        let devices = try await service.cachedDevices()
        XCTAssertTrue(devices.isEmpty)
        let more = try await service.hasMore()
        XCTAssertFalse(more)
    }

    func test_aFirstPageOvertakenByARefreshDoesNotReplaceIt() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["old"], next: nextLink), delay: 0.3),
                                 .init(body: page(["new"]))]
        let slow = Task { try await service.loadFirstPage() }
        try await Task.sleep(for: .milliseconds(50))
        try await service.loadFirstPage()
        _ = try await slow.value
        let devices = try await service.cachedDevices()
        XCTAssertEqual(devices.map(\.id), ["new"])
        let more = try await service.hasMore()
        XCTAssertFalse(more, "the overtaken load's next link is not kept either")
    }

    /// L3 implementer's note: a first-page load counted when its caller asked, before
    /// another, that reaches the inventory after the other has: the one asked for last is
    /// what the cache holds, as the device list takes it, though the other reached the
    /// inventory last and its page answered last.
    func test_aFirstPageAskedForEarlierButReachingTheInventoryLaterReplacesNothing() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["later"])),
                                 .init(body: page(["earlier"], next: nextLink))]
        let earlier = service.countFirstPage()
        let later = service.countFirstPage()
        try await service.loadFirstPage(counted: later)
        try await service.loadFirstPage(counted: earlier)
        let devices = try await service.cachedDevices()
        XCTAssertEqual(devices.map(\.id), ["later"], "the load asked for last")
        let more = try await service.hasMore()
        XCTAssertFalse(more, "and its next-page state, not the earlier one's link")
    }

    /// L3 review, R1-1: a next page that reaches the inventory after a refresh was counted
    /// and before the refresh reaches it is dropped, as one that started before the count is.
    func test_aNextPageStartedBetweenARefreshsCountAndItsArrivalIsDropped() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 100, fillPageSize: 100,
                                             session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["d1"], next: nextLink))]
        try await service.loadFirstPage()
        InventoryStub.replies = [.init(body: page(["stale"], next: nextLink + "3"), delay: 0.4),
                                 .init(body: page(["fresh"]))]
        let counted = service.countFirstPage()
        let stale = Task { try await service.loadNextPage() }
        try await Task.sleep(for: .milliseconds(50))
        try await service.loadFirstPage(counted: counted)
        do {
            _ = try await stale.value
            XCTFail("expected the old walk's page to be dropped")
        } catch is CancellationError {
        }
        let devices = try await service.cachedDevices()
        XCTAssertEqual(devices.map(\.id), ["fresh"])
        let more = try await service.hasMore()
        XCTAssertFalse(more, "the old walk's link does not replace the refresh's")
    }

    /// M1b (1): a next page that starts after a refresh reached the inventory and before the
    /// refresh wrote its page reads the old walk's link. It is dropped when it answers, so the
    /// old walk's page is not appended to the refresh's list and its link does not replace
    /// the refresh's.
    func test_aNextPageStartedBetweenARefreshsArrivalAndItsWriteIsDropped() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 100, fillPageSize: 100,
                                             session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["d1"], next: nextLink))]
        try await service.loadFirstPage()
        InventoryStub.replies = [.init(body: page(["fresh"]), delay: 0.3),
                                 .init(body: page(["stale"], next: nextLink + "3"), delay: 0.6)]
        let counted = service.countFirstPage()
        let refresh = Task { try await service.loadFirstPage(counted: counted) }
        // The refresh has reached the inventory and its page is out.
        try await Task.sleep(for: .milliseconds(100))
        let stale = Task { try await service.loadNextPage() }
        _ = try await refresh.value
        do {
            _ = try await stale.value
            XCTFail("expected the old walk's page to be dropped")
        } catch is CancellationError {
        }
        XCTAssertEqual(InventoryStub.requested.last?.absoluteString.removingPercentEncoding, nextLink,
                       "the next page read the old walk's link")
        let devices = try await service.cachedDevices()
        XCTAssertEqual(devices.map(\.id), ["fresh"])
        let more = try await service.hasMore()
        XCTAssertFalse(more, "the old walk's link does not replace the refresh's")
    }

    /// M1b (2): a load counted before another that arrives late, while a next page of the
    /// later walk is out, does not drop that page. Only the latest counted load moves what a
    /// next page is checked against.
    func test_anOvertakenLoadArrivingLateLeavesTheLaterWalksNextPageStanding() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 100, fillPageSize: 100,
                                             session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["later"], next: nextLink)),
                                 .init(body: page(["p2"]), delay: 0.4),
                                 .init(body: page(["earlier"], next: nextLink + "9"))]
        let earlier = service.countFirstPage()
        let later = service.countFirstPage()
        try await service.loadFirstPage(counted: later)
        let next = Task { try await service.loadNextPage() }
        // The next page is out when the earlier load arrives.
        try await Task.sleep(for: .milliseconds(100))
        try await service.loadFirstPage(counted: earlier)
        let returned = try await next.value
        XCTAssertEqual(returned?.devices.map(\.id), ["p2"], "the later walk's next page is returned")
        let devices = try await service.cachedDevices()
        XCTAssertEqual(devices.map(\.id), ["later", "p2"], "the later walk plus that page")
        let more = try await service.hasMore()
        XCTAssertFalse(more, "the earlier load's link is not kept")
    }

    /// And a load asked for before a reset writes nothing when it arrives after it.
    func test_aFirstPageAskedForBeforeAResetReplacesNothing() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["stale"], next: nextLink))]
        let asked = service.countFirstPage()
        await service.reset()
        try await service.loadFirstPage(counted: asked)
        let devices = try await service.cachedDevices()
        XCTAssertTrue(devices.isEmpty)
        let more = try await service.hasMore()
        XCTAssertFalse(more)
    }

    func test_aNextLinkToAnotherHostIsNeverFollowed() async throws {
        // Pages of one size, so the second page follows the first page's link.
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 100, fillPageSize: 100,
                                             session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["d1"], next: "https://graph.microsoft.com.example.net/v1.0/x"))]
        try await service.loadFirstPage()
        do {
            _ = try await service.loadNextPage()
            XCTFail("expected refusal")
        } catch {
            XCTAssertEqual(error as? InventoryError, .decodeFailure)
        }
        XCTAssertEqual(InventoryStub.requested.count, 1)
    }

    // MARK: - the large walk

    func test_afterASmallFirstPageTheFillWalksInLargePagesAndSkipsWhatIsShown() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        let second = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=big2"
        InventoryStub.replies = [
            .init(body: page(["d1", "d2"], next: nextLink)),
            .init(body: page(["d1", "d2", "d3", "d4"], next: second)),
            .init(body: page(["d5"])),
        ]
        let first = try await service.loadFirstPage()
        XCTAssertEqual(first.devices.map(\.id), ["d1", "d2"])

        let walkStart = try await service.loadNextPage()
        XCTAssertEqual(walkStart?.devices.map(\.id), ["d3", "d4"], "the devices already shown are not handed over twice")
        let startURL = InventoryStub.requested[1].absoluteString.removingPercentEncoding ?? ""
        XCTAssertTrue(startURL.contains("$top=1000"), startURL)
        XCTAssertFalse(startURL.contains("skiptoken"), "the large walk starts from the beginning, not from the small page's link")

        let last = try await service.loadNextPage()
        XCTAssertEqual(last?.devices.map(\.id), ["d5"])
        XCTAssertEqual(InventoryStub.requested[2].absoluteString, second)

        let all = try await service.cachedDevices()
        XCTAssertEqual(all.map(\.id), ["d1", "d2", "d3", "d4", "d5"])
        let more = try await service.hasMore()
        XCTAssertFalse(more)
        let none = try await service.loadNextPage()
        XCTAssertNil(none)
    }

    func test_theLargeWalksOwnNextLinkIsCheckedToo() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.replies = [
            .init(body: page(["d1"], next: nextLink)),
            .init(body: page(["d1", "d2"], next: "https://graph.microsoft.com.example.net/v1.0/x")),
        ]
        try await service.loadFirstPage()
        try await service.loadNextPage()
        do {
            _ = try await service.loadNextPage()
            XCTFail("expected refusal")
        } catch {
            XCTAssertEqual(error as? InventoryError, .decodeFailure)
        }
        XCTAssertEqual(InventoryStub.requested.count, 2)
    }

    func test_aFirstPageThatIsEverythingStartsNoWalk() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.replies = [.init(body: page(["d1", "d2"]))]
        try await service.loadFirstPage()
        let more = try await service.hasMore()
        XCTAssertFalse(more)
        let next = try await service.loadNextPage()
        XCTAssertNil(next)
        XCTAssertEqual(InventoryStub.requested.count, 1)
    }

    // MARK: - asking Graph directly

    func test_aLookupKeepsOnlyRealMatchesWhateverGraphSendsBack() async throws {
        // A filter Graph does not understand can come back ignored, with the first devices
        // of the tenant. Those are not matches and must not appear as if they were.
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.byQuery = [
            "deviceName eq": .init(body: page(["LT-FIELD-207", "WS-1"])),
            "serialNumber eq": .init(body: page(["WS-2"])),
            "startswith": .init(body: page(["LT-FIELD-207", "WS-3"])),
        ]
        let found = await service.lookup("lt-field-207")
        XCTAssertEqual(found.map(\.id), ["LT-FIELD-207"], "one copy, and nothing that does not match")
    }

    func test_aRefusedStartsWithIsNotAskedAgain() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        InventoryStub.byQuery = ["startswith": .init(body: "{}", status: 400)]
        _ = await service.lookup("WS")
        let firstRound = InventoryStub.requested.filter { ($0.absoluteString.removingPercentEncoding ?? "").contains("startswith") }
        XCTAssertEqual(firstRound.count, 1)

        InventoryStub.requested = []
        _ = await service.lookup("WS")
        let secondRound = InventoryStub.requested.map { $0.absoluteString.removingPercentEncoding ?? "" }
        XCTAssertFalse(secondRound.contains { $0.contains("startswith") }, "refused once, not tried again this session")
        XCTAssertTrue(secondRound.contains { $0.contains("deviceName eq 'WS'") })
    }

    func test_aLookupQuotesWhatWasTyped() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), session: InventoryStub.session())
        _ = await service.lookup("o'brien")
        let urls = InventoryStub.requested.map { $0.absoluteString.removingPercentEncoding ?? "" }
        XCTAssertTrue(urls.contains { $0.contains("deviceName eq 'o''brien'") }, urls.joined(separator: "\n"))
    }
    // MARK: - what a phone's connection does to the fill (second review, R2-2)

    private func fillCountingCutOffs(_ service: DeviceInventoryService) async -> (InventoryFill.Outcome, [TimeInterval], Int) {
        let waits = WaitLog()
        let cutOffs = WaitLog()
        let outcome = await InventoryFill.run(service, sleep: { await waits.add($0) },
                                              onCutOff: { _ in await cutOffs.add(0) }, onPage: { _, _ in })
        return (outcome, await waits.all, await cutOffs.all.count)
    }

    private func fill(_ service: DeviceInventoryService) async -> (InventoryFill.Outcome, [TimeInterval]) {
        let waits = WaitLog()
        let outcome = await InventoryFill.run(service, sleep: { await waits.add($0) }, onPage: { _, _ in })
        return (outcome, await waits.all)
    }

    func test_aDroppedConnectionInTheFillIsAskedForAgain() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             session: InventoryStub.session())
        let third = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=p3"
        InventoryStub.replies = [
            .init(body: page(["d1", "d2"], next: nextLink)),
            .init(body: "", failure: .networkConnectionLost),
            .init(body: page(["d3", "d4"], next: third)),
            .init(body: "", failure: .timedOut),
            .init(body: page(["d5"])),
        ]
        try await service.loadFirstPage()
        let (outcome, waits) = await fill(service)
        XCTAssertEqual(outcome, .complete)
        XCTAssertEqual(waits.count, 2, "one wait for each failure")
        let all = try await service.cachedDevices()
        XCTAssertEqual(all.map(\.id), ["d1", "d2", "d3", "d4", "d5"])
    }

    func test_aBodyCutOffInTheFillIsAskedForAgain() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             session: InventoryStub.session())
        InventoryStub.replies = [
            .init(body: page(["d1", "d2"], next: nextLink)),
            .init(body: #"{"value":[{"id":"d3","deviceNa"#),
            .init(body: page(["d3"])),
        ]
        try await service.loadFirstPage()
        let (outcome, waits) = await fill(service)
        XCTAssertEqual(outcome, .complete)
        XCTAssertEqual(waits.count, 1)
        let all = try await service.cachedDevices()
        XCTAssertEqual(all.map(\.id), ["d1", "d2", "d3"])
    }

    func test_aConnectionThatKeepsDroppingStopsTheFillWithWhatIsLoaded() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             session: InventoryStub.session())
        InventoryStub.replies = [InventoryStub.Reply(body: page(["d1", "d2"], next: nextLink))]
            + Array(repeating: InventoryStub.Reply(body: "", failure: .notConnectedToInternet), count: FillRetry.maxAttempts)
        try await service.loadFirstPage()
        let (outcome, waits) = await fill(service)
        // With the URL system's code since loop task 36: offline, from the real service.
        XCTAssertEqual(outcome, .failed(.transport(status: -1), urlErrorCode: -1009))
        XCTAssertEqual(waits.count, FillRetry.maxAttempts - 1)
        let all = try await service.cachedDevices()
        XCTAssertEqual(all.map(\.id), ["d1", "d2"])
        let more = try await service.hasMore()
        XCTAssertTrue(more, "the manual load more stays")
    }

    func test_aCancelledRequestIsACancellationNotAFailure() {
        XCTAssertEqual(InventoryFill.failure(from: URLError(.cancelled)), .cancelled)
        XCTAssertEqual(InventoryFill.failure(from: URLError(.networkConnectionLost)), .transport(status: -1))
        XCTAssertEqual(InventoryFill.failure(from: CocoaError(.propertyListReadCorrupt)), .transport(status: -1))
    }

    /// Loop task 32: the device list asks the same mapping for a first page or a page by hand,
    /// which can end in a cancelled task as well as a cancelled request. Both are a
    /// cancellation.
    func test_aCancelledTaskIsACancellationToo() {
        XCTAssertEqual(InventoryFill.failure(from: CancellationError()), .cancelled)
    }

    /// Loop task 33, replacing loop task 32's "a page cancelled under the fill stops it as
    /// cancelled": a page whose request is cut off while the fill's own task is not
    /// cancelled is a passing failure, asked again after a wait, and the fill completes. The
    /// cut-off is handed on once.
    func test_aPageCutOffUnderALiveFillIsAskedAgainAndTheFillCompletes() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             session: InventoryStub.session())
        InventoryStub.replies = [
            .init(body: page(["d1", "d2"], next: nextLink)),
            .init(body: "", failure: .cancelled),
            .init(body: page(["d3"])),
        ]
        try await service.loadFirstPage()
        let (outcome, waits, cutOffs) = await fillCountingCutOffs(service)
        XCTAssertEqual(outcome, .complete)
        XCTAssertEqual(waits.count, 1, "asked again after one wait")
        XCTAssertEqual(cutOffs, 1)
        let all = try await service.cachedDevices()
        XCTAssertEqual(all.map(\.id), ["d1", "d2", "d3"])
    }

    /// Loop task 33: a page cut off every time it is asked ends the fill as cut off, not as
    /// a failure and not as cancelled, with what was loaded kept and the next link kept, so
    /// running the fill again carries on from there. One cut-off handed on for the page, not
    /// one per attempt.
    func test_aPageCutOffEveryTimeEndsTheFillCutOffAndItCarriesOnAfter() async throws {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             session: InventoryStub.session())
        InventoryStub.replies = [InventoryStub.Reply(body: page(["d1", "d2"], next: nextLink))]
            + Array(repeating: InventoryStub.Reply(body: "", failure: .cancelled), count: FillRetry.maxAttempts)
            + [InventoryStub.Reply(body: page(["d3"]))]
        try await service.loadFirstPage()
        let (outcome, waits, cutOffs) = await fillCountingCutOffs(service)
        XCTAssertEqual(outcome, .cutOff)
        XCTAssertNil(outcome.failure, "not a failure")
        XCTAssertEqual(waits.count, FillRetry.maxAttempts - 1)
        XCTAssertEqual(cutOffs, 1, "once for the page")
        let loaded = try await service.cachedDevices()
        XCTAssertEqual(loaded.map(\.id), ["d1", "d2"])
        let more = try await service.hasMore()
        XCTAssertTrue(more)

        let (again, _, _) = await fillCountingCutOffs(service)
        XCTAssertEqual(again, .complete)
        let all = try await service.cachedDevices()
        XCTAssertEqual(all.map(\.id), ["d1", "d2", "d3"])
    }

    /// Loop task 33: the session ended (a sign-out or a switch) and its connection was
    /// invalidated. A request started on it would stop the app, and the list from before can
    /// still be running a fill that asks a cut-off page again. Closed first, the inventory
    /// sends nothing more: the fill ends `cancelled` at once, with no wait and no cut-off
    /// handed on, and a first page asked for afterwards fails as `InventoryClosed` without a
    /// request.
    func test_aClosedInventorySendsNothingOnItsInvalidatedConnection() async throws {
        let session = InventoryStub.session()
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             session: session)
        InventoryStub.replies = [.init(body: page(["d1", "d2"], next: nextLink))]
        try await service.loadFirstPage()
        let sent = InventoryStub.lock.withLock { InventoryStub.requested.count }

        service.close()
        session.invalidateAndCancel()
        // A switch: the session's stop, at once, with no wait on a session that is gone and
        // no cut-off recorded (first review, R1-1, R1-3).
        let (outcome, waits, cutOffs) = await fillCountingCutOffs(service)
        XCTAssertEqual(outcome, .cancelled)
        XCTAssertEqual(waits, [])
        XCTAssertEqual(cutOffs, 0)
        do {
            try await service.loadFirstPage()
            XCTFail("a closed inventory sends no first page either")
        } catch {
            XCTAssertTrue(error is InventoryClosed, "\(error)")
            XCTAssertEqual(InventoryFill.failure(from: error), .cancelled)
        }
        XCTAssertEqual(InventoryStub.lock.withLock { InventoryStub.requested.count }, sent, "nothing sent after the close")
    }

    /// Loop task 33's first review, R1-1: a sign-out as the app does it. The account goes
    /// first, then the inventory is closed and its connection invalidated, with a fill page
    /// in flight. The page the invalidation cuts off is the session's stop: the fill ends
    /// `cancelled` at once, with no cut-off recorded, no wait, no further token asked for,
    /// and never `consentRequired` from finding nobody signed in.
    func test_aSignOutWithAFillPageInFlightStopsTheFill() async throws {
        let auth = LeavingAuth()
        let session = InventoryStub.session()
        let service = DeviceInventoryService(auth: auth, pageSize: 2, fillPageSize: 2, session: session)
        InventoryStub.replies = [
            .init(body: page(["d1", "d2"], next: nextLink)),
            .init(body: "", delay: 0.3, failure: .cancelled),
        ]
        try await service.loadFirstPage()
        let tokensBefore = await auth.tokens
        let waits = WaitLog()
        let cutOffs = WaitLog()
        let fill = Task {
            await InventoryFill.run(service, sleep: { await waits.add($0) },
                                    onCutOff: { _ in await cutOffs.add(0) }, onPage: { _, _ in })
        }
        while InventoryStub.lock.withLock({ InventoryStub.requested.count }) < 2 {
            try await Task.sleep(for: .milliseconds(10))
        }
        await auth.leave()
        service.close()
        session.invalidateAndCancel()
        let outcome = await fill.value
        XCTAssertEqual(outcome, .cancelled)
        let waited = await waits.all
        XCTAssertEqual(waited, [])
        let cut = await cutOffs.all.count
        XCTAssertEqual(cut, 0)
        let tokensAfter = await auth.tokens
        XCTAssertEqual(tokensAfter, tokensBefore + 1, "only the page in flight asked for a token")
        XCTAssertEqual(InventoryStub.lock.withLock { InventoryStub.requested.count }, 2)
    }

    /// Loop task 35: the inventory sends through the session's connection, as the app builds
    /// it. When the session ends (a sign-out or a switch: the app ends the connection, then
    /// resets the inventory), the inventory is closed without its own `close()`, sends
    /// nothing on the invalidated URLSession, and its cache of the organization left is
    /// empty and not readable.
    func test_theSessionsEndClosesTheInventoryAndTheResetEmptiesItsCache() async throws {
        let connection = SessionConnection(InventoryStub.session())
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             connection: connection)
        InventoryStub.replies = [.init(body: page(["d1", "d2"], next: nextLink)), .init(body: page(["d3"]))]
        try await service.loadFirstPage()
        let held = await service.cachedTenantCount
        XCTAssertEqual(held, 1)
        let sent = InventoryStub.lock.withLock { InventoryStub.requested.count }

        connection.end()
        await service.reset()

        let left = await service.cachedTenantCount
        XCTAssertEqual(left, 0, "nothing of the organization left stays in memory")
        do {
            _ = try await service.loadNextPage()
            XCTFail("a closed inventory sends no next page")
        } catch {
            XCTAssertTrue(error is InventoryClosed, "\(error)")
        }
        do {
            _ = try await service.cachedDevices()
            XCTFail("the cache of the organization left is not readable")
        } catch {
            XCTAssertTrue(error is InventoryClosed, "\(error)")
        }
        let (outcome, waits) = await fill(service)
        XCTAssertEqual(outcome, .cancelled)
        XCTAssertEqual(waits, [])
        XCTAssertEqual(InventoryStub.lock.withLock { InventoryStub.requested.count }, sent, "nothing sent after the end")
    }

    /// Loop task 35: a fill page out when the session's connection ends is the session's
    /// stop, as with `close()` (loop task 33): no wait, no cut-off, nothing more sent.
    func test_aFillPageOutWhenTheConnectionEndsStopsTheFill() async throws {
        let connection = SessionConnection(InventoryStub.session())
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             connection: connection)
        InventoryStub.replies = [
            .init(body: page(["d1", "d2"], next: nextLink)),
            .init(body: page(["d3"]), delay: 2),
        ]
        try await service.loadFirstPage()
        let waits = WaitLog()
        let cutOffs = WaitLog()
        let fill = Task {
            await InventoryFill.run(service, sleep: { await waits.add($0) },
                                    onCutOff: { _ in await cutOffs.add(0) }, onPage: { _, _ in })
        }
        while InventoryStub.lock.withLock({ InventoryStub.requested.count }) < 2 {
            try await Task.sleep(for: .milliseconds(10))
        }
        connection.end()
        let outcome = await fill.value
        XCTAssertEqual(outcome, .cancelled)
        let waited = await waits.all
        XCTAssertEqual(waited, [])
        let cut = await cutOffs.all.count
        XCTAssertEqual(cut, 0)
        XCTAssertEqual(InventoryStub.lock.withLock { InventoryStub.requested.count }, 2)
    }

    /// Loop task 32: the service lets the URL system's error out as it came. The Mac's list
    /// and the search across organizations word a failure from it, so the device list maps
    /// it where it records it rather than here.
    func test_aFirstPageCutOffLetsTheURLErrorOut() async {
        let service = DeviceInventoryService(auth: SwitchableAuth(operating: "t"), pageSize: 2, fillPageSize: 2,
                                             session: InventoryStub.session())
        InventoryStub.replies = [.init(body: "", failure: .networkConnectionLost)]
        do {
            try await service.loadFirstPage()
            XCTFail("the first page should fail")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .networkConnectionLost)
            XCTAssertEqual(InventoryFill.failure(from: error), .transport(status: -1))
        }
    }
}

/// Signed in until `leave()`, as a sign-out takes the account before the session ends.
private actor LeavingAuth: AuthManaging {
    private var signedIn = true
    private(set) var tokens = 0
    func leave() { signedIn = false }
    var currentAccount: AdminAccount? {
        signedIn ? AdminAccount(id: "a.t", tenantId: "home", username: "admin@example.com") : nil
    }
    var operatingTenantId: String? { "t" }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        tokens += 1
        guard signedIn else { throw AuthError.noAccount }
        return "t"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

private actor WaitLog {
    private(set) var all: [TimeInterval] = []
    func add(_ wait: TimeInterval) { all.append(wait) }
}
