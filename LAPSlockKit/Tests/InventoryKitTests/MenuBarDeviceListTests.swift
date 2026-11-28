import XCTest
import AuthKit
@testable import InventoryKit

// Q17: the Mac menu bar app's device list carries on from where a failed read stopped, reads
// from the first page when Graph refused the next-page link or the first page failed, reads
// from the first page on a refresh, and offers to load the rest for part of a serial on a
// list that stopped short. The Mac app has no test bundle; `MacModel.loadDevices` hands its
// reads to `MenuBarDeviceList`, which these run.

/// Pages scripted by number, with the next-page link kept on a failure, as Graph's is.
private actor PagedInventory: DeviceInventoryProviding {
    private let pages: [[ManagedDeviceSummary]]
    /// Errors to throw, by the 1-based page being fetched, each used once.
    private var failures: [Int: [Error]]
    private var cursor = 0
    private(set) var firstPageReads = 0
    /// The 1-based page numbers asked for after the first, in order.
    private(set) var nextPagesAsked: [Int] = []

    init(pages: [[ManagedDeviceSummary]], failures: [Int: [Error]] = [:]) {
        self.pages = pages
        self.failures = failures
    }

    func fail(page: Int, with error: Error) { failures[page, default: []].append(error) }

    private func failure(for page: Int) -> Error? {
        guard var queue = failures[page], !queue.isEmpty else { return nil }
        let error = queue.removeFirst()
        failures[page] = queue
        return error
    }

    func loadFirstPage() async throws -> DevicePage {
        firstPageReads += 1
        if let error = failure(for: 1) { throw error }
        cursor = 1
        return DevicePage(devices: pages.first ?? [], nextLink: cursor < pages.count ? "next" : nil)
    }

    func loadNextPage() async throws -> DevicePage? {
        guard cursor > 0, cursor < pages.count else { return nil }
        nextPagesAsked.append(cursor + 1)
        if let error = failure(for: cursor + 1) { throw error }
        let page = pages[cursor]
        cursor += 1
        return DevicePage(devices: page, nextLink: cursor < pages.count ? "next" : nil)
    }

    func cachedDevices() async throws -> [ManagedDeviceSummary] { Array(pages.prefix(cursor).joined()) }
    func hasMore() async throws -> Bool { cursor > 0 && cursor < pages.count }
    func reset() async { cursor = 0 }
}

@MainActor
final class MenuBarDeviceListTests: XCTestCase {

    private func device(_ name: String) -> ManagedDeviceSummary {
        ManagedDeviceSummary(id: name, entraDeviceId: nil, deviceName: name, platform: .windows)
    }

    /// Three pages of two devices each.
    private func threePages() -> [[ManagedDeviceSummary]] {
        [[device("A1"), device("A2")], [device("B1"), device("B2")], [device("C1"), device("C2")]]
    }

    private func names(_ list: MenuBarDeviceList) -> [String] { list.devices.map(\.deviceName) }

    func testTryAgainAfterAFailedPageCarriesOnFromItsLink() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [3: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        do {
            try await list.refresh { _ in true }
            XCTFail("page 3 fails")
        } catch {}
        XCTAssertTrue(list.unfinished)
        XCTAssertFalse(list.readsFromTheStart)
        XCTAssertEqual(names(list), ["A1", "A2", "B1", "B2"], "what was loaded is kept")

        try await list.carryOn { _ in true }
        let firstPageReads = await inventory.firstPageReads
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(firstPageReads, 1, "Try again does not read the tenant again from the top")
        XCTAssertEqual(asked, [2, 3, 3], "it asks for the page that failed, from its link")
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(names(list), ["A1", "A2", "B1", "B2", "C1", "C2"])
    }

    func testALinkGraphRefusedIsReadFromTheStart() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [3: [InventoryError.transport(status: 400)]])
        let list = MenuBarDeviceList(inventory: inventory)
        do {
            try await list.refresh { _ in true }
            XCTFail("page 3 is refused")
        } catch {}
        XCTAssertTrue(list.unfinished)
        XCTAssertTrue(list.readsFromTheStart, "a lasting 4xx for the link itself")

        try await list.carryOn { _ in true }
        let firstPageReads = await inventory.firstPageReads
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(firstPageReads, 2, "the refused link is not asked for again")
        XCTAssertEqual(asked, [2, 3, 2, 3])
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(names(list), ["A1", "A2", "B1", "B2", "C1", "C2"])
    }

    func testAPassingFailureOfTheLinkIsNotReadFromTheStart() async {
        for error: Error in [InventoryError.transport(status: 408), InventoryError.throttled(retryAfter: nil),
                             InventoryError.notAuthorized, AuthError.sessionEnded, URLError(.timedOut)] {
            let inventory = PagedInventory(pages: threePages(), failures: [2: [error]])
            let list = MenuBarDeviceList(inventory: inventory)
            try? await list.refresh { _ in true }
            XCTAssertTrue(list.unfinished, "\(error)")
            XCTAssertFalse(list.readsFromTheStart, "\(error) carries on from the link")
        }
    }

    func testAFailedFirstPageIsReadAgainFromTheStart() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [1: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        do {
            try await list.refresh { _ in true }
            XCTFail("the first page fails")
        } catch {}
        XCTAssertTrue(list.readsFromTheStart)
        try await list.carryOn { _ in true }
        let firstPageReads = await inventory.firstPageReads
        XCTAssertEqual(firstPageReads, 2)
        XCTAssertEqual(list.devices.count, 6)
    }

    func testARefreshReadsFromTheStart() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [3: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        try? await list.refresh { _ in true }
        XCTAssertTrue(list.unfinished)

        try await list.refresh { _ in true }
        let firstPageReads = await inventory.firstPageReads
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(firstPageReads, 2, "Refresh reads the first page even with a link to carry on from")
        XCTAssertEqual(asked, [2, 3, 2, 3])
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(list.devices.count, 6)
    }

    /// A refresh of a whole list whose first page fails keeps the list from before, which is
    /// still whole, so no Load the rest is offered over it.
    func testARefreshOfAWholeListThatFailsAtOnceLeavesItWhole() async throws {
        let inventory = PagedInventory(pages: threePages())
        let list = MenuBarDeviceList(inventory: inventory)
        try await list.refresh { _ in true }
        XCTAssertFalse(list.unfinished)
        await inventory.fail(page: 1, with: InventoryError.serviceUnavailable(status: 503))
        do {
            try await list.refresh { _ in true }
            XCTFail("the refresh's first page fails")
        } catch {}
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(list.devices.count, 6)
        XCTAssertFalse(loadTheRest("5CD12", list))
    }

    func testAStoppedReadShowsNothingMore() async throws {
        let inventory = PagedInventory(pages: threePages())
        let list = MenuBarDeviceList(inventory: inventory)
        var calls = 0
        try await list.refresh { _ in calls += 1; return false }
        XCTAssertEqual(calls, 1)
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(asked, [], "a session let go of asks for no more pages")
    }

    /// The controls with nothing else in play: no error line unless `failed`, a list on
    /// screen, nothing reading, no challenge met.
    private func controls(_ query: String = "", _ list: MenuBarDeviceList, failed: Bool = true, loading: Bool = false,
                          metChallenge: Bool = false) -> MenuBarDeviceList.Controls {
        MenuBarDeviceList.controls(failed: failed, query: query, unfinished: list.unfinished, loading: loading,
                                   hasDevices: !list.devices.isEmpty, metChallenge: metChallenge)
    }

    private func loadTheRest(_ query: String, _ list: MenuBarDeviceList, loading: Bool = false,
                             metChallenge: Bool = false) -> Bool {
        controls(query, list, loading: loading, metChallenge: metChallenge).loadTheRest
    }

    func testPartOfASerialOnAListThatStoppedShortOffersTheRest() async {
        let inventory = PagedInventory(pages: threePages(), failures: [2: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        XCTAssertFalse(loadTheRest("5CD12", list), "nothing read yet is not a list that stopped short")
        try? await list.refresh { _ in true }
        XCTAssertTrue(loadTheRest("5CD12", list))
        XCTAssertFalse(loadTheRest("5CD12", list, loading: true), "not while a read is running")
        XCTAssertFalse(loadTheRest("LAPTOP-ABC", list), "a device name is not part of a serial")
        XCTAssertFalse(loadTheRest("5C", list))
    }

    /// Q17 review R1-1 and R1-2: once the read met a claims challenge (offered, with
    /// Microsoft, or still refused), neither Try again nor Load the rest is offered, as on the
    /// iPhone. Reading again without the sign-in meets the same challenge, and a read sent
    /// while Microsoft's prompt is open would run beside it.
    func testNoReadAgainIsOfferedOnceTheReadMetAChallenge() async {
        let inventory = PagedInventory(pages: threePages(), failures: [2: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        try? await list.refresh { _ in true }
        XCTAssertTrue(list.unfinished)

        let met = controls("5CD12", list, metChallenge: true)
        XCTAssertFalse(met.tryAgain, "Sign in again, not Try again")
        XCTAssertFalse(met.loadTheRest, "not beside Sign in again or Microsoft's prompt")

        let notMet = controls("5CD12", list)
        XCTAssertTrue(notMet.tryAgain)
        XCTAssertTrue(notMet.loadTheRest)
        XCTAssertFalse(controls("5CD12", list, failed: false).tryAgain, "no Try again with no error line")
    }

    /// Q17 review R1-3: while a carry-on or a refresh runs over a list already on screen, the
    /// error line from before stays and both buttons go, so the controls say a read is running.
    func testAReadOverAListOnScreenSaysItIsReading() async {
        let inventory = PagedInventory(pages: threePages(), failures: [2: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        XCTAssertFalse(controls("", list, loading: true).reading,
                       "with nothing on screen the Mac shows Reading devices in place of the list")
        try? await list.refresh { _ in true }

        let running = controls("5CD12", list, loading: true)
        XCTAssertTrue(running.reading)
        XCTAssertFalse(running.tryAgain)
        XCTAssertFalse(running.loadTheRest)
        XCTAssertFalse(controls("5CD12", list).reading, "nothing is reading")
    }
}
