import XCTest
import AuthKit
import InventoryKit
import SignInTriageKit
@testable import TenantKeepOnCall

// The fourth pre-submission review, S5, S6 and N7: the device list and People while a read
// is overtaken. S5: a page asked for by hand (Load more, or Load the rest) in the gap between
// a refresh's first page and its fill would page the refresh's walk beside the fill and lose
// a page from the refreshed list. S6: a fill that had just failed, still asking whether more
// remained when a refresh began, put its failure over the refresh. N7: a People page that
// landed after its fill was stopped joined the list. These run the screens' models against
// stand-ins whose answers a test holds, as an actor hop or a slow answer holds them.

/// Waits until `done`, and fails at the line that waited when three seconds pass first.
private func settle(until done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
    await waitFor(within: .seconds(3), file: file, line: line, done)
}

/// Waits until `done`, at most `limit`, and never fails: for a test that waits to see that
/// something does not happen, so the limit passing is what it expects.
private func pause(for limit: Duration, until done: () -> Bool) async {
    await pauseUntil(within: limit, done)
}

/// Pages one device each, with a next-page link kept on a failure, as Graph's is. A call to
/// `hasMore()` can be held until `release()`, without heeding cancellation, as an answer
/// still on its way back holds a caller that was cancelled meanwhile.
private actor HeldInventory: DeviceInventoryProviding {
    private let pages: [[ManagedDeviceSummary]]
    private var cursor = 0
    /// Errors for the 1-based page asked for, each used once.
    private var failures: [Int: [Error]] = [:]
    /// Hold the next `hasMore()`.
    private var holdNext = false
    /// Hold the first `hasMore()` after a page fails.
    private var holdAfterAFailure = false
    /// Hold the next page once it is read, before it is handed back.
    private var holdPage = false
    /// Errors for the first page, each used once.
    private var firstPageFailures: [Error] = []
    private var held: CheckedContinuation<Void, Never>?
    /// The 1-based pages asked for after the first, in order.
    private(set) var nextPagesAsked: [Int] = []

    init(pages: [[ManagedDeviceSummary]]) { self.pages = pages }

    var isHolding: Bool { held != nil }
    func fail(page: Int, with error: Error) { failures[page, default: []].append(error) }
    func holdTheNextHasMore() { holdNext = true }
    func holdTheHasMoreAfterAFailure() { holdAfterAFailure = true }
    func holdTheNextPage() { holdPage = true }
    func failTheFirstPage(with error: Error) { firstPageFailures.append(error) }
    func release() {
        held?.resume()
        held = nil
    }

    func loadFirstPage() async throws -> DevicePage {
        if !firstPageFailures.isEmpty { throw firstPageFailures.removeFirst() }
        cursor = 1
        return DevicePage(devices: pages.first ?? [], nextLink: cursor < pages.count ? "next" : nil)
    }

    func loadNextPage() async throws -> DevicePage? {
        guard cursor > 0, cursor < pages.count else { return nil }
        nextPagesAsked.append(cursor + 1)
        if var queue = failures[cursor + 1], !queue.isEmpty {
            let error = queue.removeFirst()
            failures[cursor + 1] = queue
            if holdAfterAFailure {
                holdAfterAFailure = false
                holdNext = true
            }
            throw error
        }
        let page = pages[cursor]
        cursor += 1
        if holdPage {
            holdPage = false
            await withCheckedContinuation { held = $0 }
        }
        return DevicePage(devices: page, nextLink: cursor < pages.count ? "next" : nil)
    }

    func cachedDevices() async throws -> [ManagedDeviceSummary] { Array(pages.prefix(cursor).joined()) }

    func hasMore() async throws -> Bool {
        if holdNext {
            holdNext = false
            await withCheckedContinuation { held = $0 }
        }
        // Read once the answer is let go, as the inventory answers from where its walk is.
        return cursor > 0 && cursor < pages.count
    }

    func reset() async { cursor = 0 }
}

private func device(_ name: String) -> ManagedDeviceSummary {
    ManagedDeviceSummary(id: name, entraDeviceId: nil, deviceName: name, platform: .windows)
}

@MainActor
final class DeviceListDuringRefreshTests: XCTestCase {

    /// A list that stopped short on its second page: the first device on screen, more to read.
    private func stoppedShort(_ inventory: HeldInventory) async -> DeviceListModel {
        await inventory.fail(page: 2, with: InventoryError.notAuthorized)
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertTrue(model.hasMore)
        return model
    }

    private func waitForTheHold(_ inventory: HeldInventory, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(3), file: file, line: line) { await inventory.isHolding }
    }

    /// S5: Load more tapped while a refresh has its first page and is asking whether more
    /// remains. It read the refresh's next page beside the fill, into the list the refresh
    /// then replaced, so the refreshed list lacked that page and said it was complete.
    func testLoadMoreDuringARefreshsGapPagesNothing() async {
        let inventory = HeldInventory(pages: [[device("a")], [device("b")], [device("c")]])
        let model = await stoppedShort(inventory)

        await inventory.holdTheNextHasMore()
        let refresh = Task { await model.load() }
        await waitForTheHold(inventory)
        let asked = await inventory.nextPagesAsked

        await model.loadMore()
        let askedByHand = await inventory.nextPagesAsked
        XCTAssertEqual(askedByHand, asked, "Load more read no page while the refresh was out")

        await inventory.release()
        await refresh.value
        XCTAssertEqual(model.devices.map(\.id), ["a", "b", "c"], "the refreshed list has every page")
        XCTAssertEqual(model.fill, .complete)
        let fillsPages = await inventory.nextPagesAsked
        XCTAssertEqual(Array(fillsPages.dropFirst(asked.count)), [2, 3], "the refresh's fill read each page once")
    }

    /// S5, the same gap reached through Load the rest (a search for part of a serial on a
    /// list that stopped short), which carries the fill on: it started a second fill on the
    /// refresh's walk.
    func testLoadTheRestDuringARefreshsGapStartsNoFill() async {
        let inventory = HeldInventory(pages: [[device("a")], [device("b")], [device("c")]])
        let model = await stoppedShort(inventory)

        await inventory.holdTheNextHasMore()
        let refresh = Task { await model.load() }
        await waitForTheHold(inventory)
        let asked = await inventory.nextPagesAsked

        await model.resumeFill()
        let afterResume = await inventory.nextPagesAsked
        XCTAssertEqual(afterResume, asked, "Load the rest read no page while the refresh was out")

        await inventory.release()
        await refresh.value
        XCTAssertEqual(model.devices.map(\.id), ["a", "b", "c"])
        XCTAssertEqual(model.fill, .complete)
        let fillsPages = await inventory.nextPagesAsked
        XCTAssertEqual(Array(fillsPages.dropFirst(asked.count)), [2, 3])
    }

    /// S6: a fill that failed, still asking whether more remained when a pull to refresh
    /// began, put its failure and its Try again over the refreshed list.
    func testAFillThatFailedSaysNothingOverARefreshThatStartedAfterIt() async {
        let inventory = HeldInventory(pages: [[device("a")], [device("b")]])
        await inventory.fail(page: 2, with: InventoryError.notAuthorized)
        await inventory.holdTheHasMoreAfterAFailure()
        let model = DeviceListModel(inventory: inventory)

        await model.load()
        await waitForTheHold(inventory)
        XCTAssertTrue(model.isFilling, "the fill has failed and is asking whether more remains")
        XCTAssertNil(model.errorMessage)

        await model.load()
        XCTAssertEqual(model.fill, .complete, "the refresh read the whole tenant")
        XCTAssertNil(model.errorMessage)

        await inventory.release()
        // The stopped fill has nothing to wait on after its answer: anything it would say is
        // said at once.
        await pause(for: .milliseconds(500)) { model.errorMessage != nil }
        XCTAssertNil(model.errorMessage, "the stopped fill's failure is not said over the refresh")
        XCTAssertNil(model.problemOverRows)
        XCTAssertNotEqual(model.failedRead, .fill)
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"])
    }

    /// R1-1: a refresh's fill that failed recorded the failure before writing it, and a
    /// refresh that started in that await was written over: the old failure and its Try
    /// again stayed above the refreshed list. The await is one hop to the recorder, so this
    /// lets the held fill go and starts the next refresh after each of 0 to 12 yields,
    /// which crosses that hop.
    func testARefreshsFailedFillSaysNothingOverARefreshThatStartedAsItFinished() async {
        for yields in 0...12 {
            let inventory = HeldInventory(pages: [[device("a")], [device("b")]])
            let model = DeviceListModel(inventory: inventory)
            await model.load()
            await settle { model.fill == .complete }
            XCTAssertEqual(model.devices.map(\.id), ["a", "b"])

            await inventory.fail(page: 2, with: InventoryError.notAuthorized)
            await inventory.holdTheHasMoreAfterAFailure()
            let failing = Task { await model.load() }
            await waitForTheHold(inventory)

            await inventory.release()
            for _ in 0..<yields { await Task.yield() }
            await model.load()
            await failing.value

            XCTAssertNil(model.errorMessage, "after \(yields) yields: the failed refresh is not said over the one after it")
            XCTAssertEqual(model.fill, .complete, "after \(yields) yields")
            XCTAssertEqual(model.devices.map(\.id), ["a", "b"], "after \(yields) yields")
        }
    }

    /// R1-1, the page itself: a fill's page that landed after a refresh had stopped the fill
    /// joined the list and set the fill running again. When that refresh's first page then
    /// failed, the list said it was still loading with no fill running, and Load more and
    /// Load the rest refused while it did.
    func testADevicePageLandingAfterItsFillWasStoppedJoinsNothing() async {
        let inventory = HeldInventory(pages: [[device("a")], [device("b")], [device("c")]])
        await inventory.holdTheNextPage()
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await waitForTheHold(inventory)
        XCTAssertEqual(model.fill, .filling(loaded: 1))

        // A pull to refresh stops the fill, and its first page fails.
        await inventory.failTheFirstPage(with: InventoryError.notAuthorized)
        await model.load()
        XCTAssertNotNil(model.errorMessage)
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))

        await inventory.release()
        // Nothing waits after the page: it would join at once.
        await pause(for: .milliseconds(500)) { model.devices.count > 1 || model.isFilling }
        XCTAssertEqual(model.devices.map(\.id), ["a"], "the stopped fill's page joined nothing")
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertFalse(model.isFilling)
    }

    /// R2's review, R2-1: a load checked that it was still the latest after its first page,
    /// then recorded the page before writing it. A second load that started in that await
    /// took the list for empty, a first load, and stopped nothing, and the first then wrote
    /// its page and started a fill on the second's walk. Here the second load's first page
    /// fails, so any device past the first, or a fill still running, is the first load's
    /// fill paging after the second began. The await is one hop to the recorder, so this
    /// lets the held first load go and starts the second after each of 0 to 12 yields. The
    /// first load's fill is held on its first page until the second has answered, so it
    /// cannot finish before the second begins.
    func testAFirstLoadWritesNothingOnALoadThatStartedAsItsPageLanded() async {
        for yields in 0...12 {
            let inventory = HeldInventory(pages: [[device("a")], [device("b")], [device("c")]])
            let model = DeviceListModel(inventory: inventory)
            await inventory.holdTheNextHasMore()
            let first = Task { await model.load() }
            await waitForTheHold(inventory)

            await inventory.failTheFirstPage(with: InventoryError.notAuthorized)
            await inventory.holdTheNextPage()
            await inventory.release()
            for _ in 0..<yields { await Task.yield() }
            await model.load()
            await first.value

            // A fill the first load started reaches its held page in a few hops.
            let deadline = ContinuousClock.now + .milliseconds(200)
            while await !inventory.isHolding, ContinuousClock.now < deadline {
                try? await Task.sleep(for: .milliseconds(5))
            }
            await inventory.release()
            // A fill left running would page the rest in at once.
            await pause(for: .milliseconds(300)) { model.devices.count > 1 }
            XCTAssertLessThanOrEqual(model.devices.count, 1, "after \(yields) yields: no fill paged after the second load began")
            XCTAssertFalse(model.isFilling, "after \(yields) yields")
            XCTAssertNotNil(model.errorMessage, "after \(yields) yields: the second load's failure is what the list says")
        }
    }

    /// R2's implementer note: a first page with no devices and a next link leaves the list
    /// empty with its fill running, and Check again is then a first load, not a refresh. It
    /// stopped the fill and, when its own first page failed, left the fill saying it was
    /// still loading, which kept Load more and Load the rest refusing.
    func testAFirstLoadThatFailsOverARunningFillLeavesNothingLoading() async {
        let inventory = HeldInventory(pages: [[], [device("b")], [device("c")]])
        await inventory.holdTheNextPage()
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await waitForTheHold(inventory)
        XCTAssertTrue(model.devices.isEmpty)
        XCTAssertEqual(model.fill, .filling(loaded: 0))

        await inventory.failTheFirstPage(with: InventoryError.notAuthorized)
        await model.load()
        XCTAssertNotNil(model.errorMessage)
        XCTAssertFalse(model.isFilling, "the stopped fill is not said to be loading")
        XCTAssertEqual(model.fill, .incomplete(loaded: 0))

        await inventory.release()
        await pause(for: .milliseconds(500)) { !model.devices.isEmpty || model.isFilling }
        XCTAssertTrue(model.devices.isEmpty, "the stopped fill's page joined nothing")
        XCTAssertFalse(model.isFilling)
    }
}

/// The directory, whose first read can be held until `release()`, without heeding
/// cancellation, so its page lands after the fill that asked for it was stopped.
private actor HeldDirectory: SignInTriageProviding {
    private var holdFirstRead = false
    private var held: CheckedContinuation<Void, Never>?
    private var reads = 0

    var isHolding: Bool { held != nil }
    func holdTheFirstRead() { holdFirstRead = true }
    func release() {
        held?.resume()
        held = nil
    }

    func searchUsers(prefix: String) async throws -> [DirectoryUser] { [] }
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent] { [] }
    func directoryPage(after next: URL?) async throws -> DirectoryPage {
        reads += 1
        if reads == 1, holdFirstRead {
            await withCheckedContinuation { held = $0 }
            return DirectoryPage(users: [DirectoryUser(id: "u-al", displayName: "Al Abbott", userPrincipalName: "al@c.example")], next: nil)
        }
        return DirectoryPage(users: [DirectoryUser(id: "u-bo", displayName: "Bo Berg", userPrincipalName: "bo@c.example")], next: nil)
    }
}

@MainActor
final class PeopleFillCancellationTests: XCTestCase {

    /// N7: a page that lands after its fill was stopped by a newer read joins nothing. It was
    /// added to the list the newer read had made, as Groups already refuses (GroupsView).
    func testAPageLandingAfterItsFillWasStoppedJoinsNothing() async {
        let directory = HeldDirectory()
        await directory.holdTheFirstRead()
        let model = PeopleDirectoryModel(provider: directory)

        model.loadIfNeeded()
        let deadline = ContinuousClock.now + .seconds(3)
        while await !directory.isHolding, ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }

        // A newer read stops the first and reads the directory itself.
        model.retry()
        await settle { model.fill == .complete }
        XCTAssertEqual(model.entries.map(\.id), ["u-bo"])

        await directory.release()
        // Nothing waits after the page: it would join at once.
        await pause(for: .milliseconds(500)) { model.entries.count > 1 }
        XCTAssertEqual(model.entries.map(\.id), ["u-bo"], "the stopped fill's page joined nothing")
        XCTAssertEqual(model.fill, .complete)
    }
}
