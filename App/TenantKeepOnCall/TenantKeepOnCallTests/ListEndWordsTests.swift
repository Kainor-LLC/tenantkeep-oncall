import XCTest
import AuthKit
import InventoryKit
@testable import TenantKeepOnCall

// Loop C4 (After 2.1, item 10, from loop 38's review). With nothing typed, a device list left
// incomplete with no Load more, as after a refresh over a part list was cut off, says at its
// end that it is partial and that a pull to refresh reads the rest. The two no-match lines
// that had no test by value, the lookup line and the one where no more pages meet a problem
// above the rows, are asserted word for word. These run the list's model against an
// inventory that fails each read as a test says.

/// Device pages from a script, each later page failing as the test says, and a lookup that
/// can be held until the test lets it answer.
private actor EndWordsInventory: DeviceInventoryProviding {
    private let pages: [[ManagedDeviceSummary]]
    private var cursor = 0
    private var firstPageFailures: [Error] = []
    private var pageFailures: [Int: [Error]] = [:]
    private var holdLookup = false
    private var heldLookup: CheckedContinuation<Void, Never>?

    init(pages: [[ManagedDeviceSummary]]) { self.pages = pages }

    func failTheFirstPage(with error: Error) { firstPageFailures.append(error) }
    /// Fail the 1-based page `page`, once for each call.
    func fail(page: Int, with error: Error) { pageFailures[page, default: []].append(error) }
    func holdTheNextLookup() { holdLookup = true }
    var isHoldingALookup: Bool { heldLookup != nil }
    func releaseTheLookup() {
        heldLookup?.resume()
        heldLookup = nil
    }

    func loadFirstPage() async throws -> DevicePage {
        if !firstPageFailures.isEmpty { throw firstPageFailures.removeFirst() }
        cursor = 1
        return DevicePage(devices: pages.first ?? [], nextLink: cursor < pages.count ? "next" : nil)
    }

    func loadNextPage() async throws -> DevicePage? {
        guard cursor > 0, cursor < pages.count else { return nil }
        if var queue = pageFailures[cursor + 1], !queue.isEmpty {
            let error = queue.removeFirst()
            pageFailures[cursor + 1] = queue
            throw error
        }
        let page = pages[cursor]
        cursor += 1
        return DevicePage(devices: page, nextLink: cursor < pages.count ? "next" : nil)
    }

    func cachedDevices() async throws -> [ManagedDeviceSummary] { Array(pages.prefix(cursor).joined()) }
    func hasMore() async throws -> Bool { cursor > 0 && cursor < pages.count }
    func reset() async { cursor = 0 }

    func lookup(_ query: String) async -> [ManagedDeviceSummary] {
        if holdLookup {
            holdLookup = false
            await withCheckedContinuation { heldLookup = $0 }
        }
        return []
    }
}

private func device(_ name: String) -> ManagedDeviceSummary {
    ManagedDeviceSummary(id: name, entraDeviceId: nil, deviceName: name, platform: .windows)
}

@MainActor
private func settle(until done: () async -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while await !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

/// The list's model with waits to ask again that return at once.
@MainActor
private func listModel(_ inventory: EndWordsInventory) -> DeviceListModel {
    DeviceListModel(inventory: inventory, retryWait: { _ in })
}

@MainActor
final class ListEndWordsTests: XCTestCase {

    private static let pullToRefresh = "Not every device is loaded. Pull down on the list to refresh it and load every device."
    private static let loadMoreLine = "Not every device is loaded yet. Clear the search and load more, then search again."

    /// A list of two pages whose second page is cut off every time it is asked, loaded and
    /// then refreshed: the refresh's own fill is cut off too, so the list stops at one device
    /// with no more pages to load and no Load more row.
    private func cutOffRefreshOverAPartList() async -> (EndWordsInventory, DeviceListModel) {
        let inventory = EndWordsInventory(pages: [[device("a")], [device("b")]])
        for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.cancelled)) }
        let model = listModel(inventory)
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertTrue(model.hasMore, "Load more stands at the end of the list")
        XCTAssertNil(model.partialListEndNote, "Load more says the list goes on")

        for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.cancelled)) }
        // A refresh returns when its fill has stopped.
        await model.load()
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertFalse(model.hasMore, "no Load more row")
        XCTAssertNil(model.endOfListNote)
        return (inventory, model)
    }

    /// Item 1. With nothing typed, the end of that list says it is partial and that a pull
    /// to refresh reads the rest. Not while searching, where the search notes say it, and
    /// not once the pull to refresh has read the whole tenant.
    func testACutOffRefreshOverAPartListSaysAtItsEndThatItIsPartial() async {
        let (_, model) = await cutOffRefreshOverAPartList()
        XCTAssertNil(model.errorMessage, "nothing failed, so nothing is said above the rows")
        XCTAssertEqual(model.partialListEndNote, Self.pullToRefresh)

        model.query = "zzz"
        XCTAssertNil(model.partialListEndNote, "a search says it beneath its results")
        model.query = ""
        XCTAssertEqual(model.partialListEndNote, Self.pullToRefresh)

        // The pull to refresh it names does read the rest.
        await model.load()
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"])
        XCTAssertNil(model.partialListEndNote)
    }

    /// A whole list says nothing new at its end.
    func testAWholeListSaysNothingNewAtItsEnd() async {
        let inventory = EndWordsInventory(pages: [[device("a")], [device("b")]])
        let model = listModel(inventory)
        await model.load()
        await settle { model.fill == .complete }
        XCTAssertFalse(model.hasMore)
        XCTAssertNil(model.partialListEndNote)
        XCTAssertNil(model.endOfListNote)
    }

    /// Item 2, the lookup line. A search with no match on a list that stopped short asks
    /// Intune directly, and while it does the no-match line says so; once Intune has answered
    /// with nothing, the line goes back to how the rest is loaded.
    func testANoMatchWhileIntuneIsAskedSaysSo() async {
        let inventory = EndWordsInventory(pages: [[device("a")], [device("b")]])
        for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.cancelled)) }
        let model = listModel(inventory)
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))

        await inventory.holdTheNextLookup()
        model.query = "zzz"
        await settle { await inventory.isHoldingALookup }
        XCTAssertTrue(model.isLookingUp)
        XCTAssertEqual(model.noMatchNote, "Asking Intune directly for an exact match.")

        await inventory.releaseTheLookup()
        await settle { !model.isLookingUp }
        XCTAssertFalse(model.isLookingUp)
        XCTAssertEqual(model.noMatchNote, Self.loadMoreLine)
    }

    /// Item 2, no more pages before a problem above the rows. After the cut-off refresh, a
    /// second refresh whose first page fails says what went wrong above the devices, and
    /// there are still no more pages: the no-match line says a pull to refresh reads the
    /// rest, as does the end of the list, rather than pointing at the top of the list.
    func testANoMatchWithNoMorePagesAndAProblemAboveSaysPullToRefresh() async {
        let (inventory, model) = await cutOffRefreshOverAPartList()
        await inventory.failTheFirstPage(with: InventoryError.notAuthorized)
        await model.load()
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertFalse(model.hasMore)
        XCTAssertNotNil(model.problemOverRows)
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertNil(model.endOfListNote)
        XCTAssertEqual(model.partialListEndNote, Self.pullToRefresh)

        model.query = "zzz"
        XCTAssertEqual(model.noMatchNote, Self.pullToRefresh)
    }
}
