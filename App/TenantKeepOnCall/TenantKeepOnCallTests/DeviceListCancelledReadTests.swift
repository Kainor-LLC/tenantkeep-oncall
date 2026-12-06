import XCTest
import AuthKit
import CredentialKit
import InventoryKit
import DiagnosticsKit
@testable import TenantKeepOnCall

// Loop task 32. On TestFlight 2.1 (17), at the first launch under Intune app protection, the
// SDK had the app sign in to TenantKeep App Protection and restart: the device list's first
// page was cut off and recorded as unknown, and the list said "Couldn't load devices" for a
// read nobody had failed. The inventory lets the URL system's error, and a cancelled task, out
// as they came; the background fill already took a cancelled request as a cancellation and
// anything else as a transport failure (`InventoryFill.failure(from:)`), and the list now
// records and shows them by the same meaning. These run the list's model against an
// inventory that fails each read as a test says.

/// Device pages from a script, each read failing as the test says, once.
private actor ScriptedInventory: DeviceInventoryProviding {
    private var pages: [[ManagedDeviceSummary]]
    private var cursor = 0
    private var firstPageFailures: [Error] = []
    /// Failures for the 1-based page asked for after the first, each used once.
    private var pageFailures: [Int: [Error]] = [:]
    private var holdPage = false
    private var held: CheckedContinuation<Void, Never>?

    init(pages: [[ManagedDeviceSummary]]) { self.pages = pages }

    func failTheFirstPage(with error: Error) { firstPageFailures.append(error) }
    /// The tenant as later reads find it: a refresh's walk then brings devices the list from
    /// before it does not have, so a page of that walk paged into it is seen.
    func change(to newPages: [[ManagedDeviceSummary]]) { pages = newPages }
    func fail(page: Int, with error: Error) { pageFailures[page, default: []].append(error) }
    /// Hold the next page after the first until `release()`, as a slow answer is held.
    func holdTheNextPage() { holdPage = true }
    var isHolding: Bool { held != nil }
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
        if holdPage {
            holdPage = false
            await withCheckedContinuation { held = $0 }
        }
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

/// The events this process's recorder holds now, by id, to count from.
private func recordedSoFar() async -> Set<UUID> {
    Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
}

/// The outcomes recorded for `operation` after `before`, oldest first. The recorder is shared
/// by every test and its rings drop their oldest, so each test counts only the events it
/// made, by id rather than by position.
private func recorded(_ operation: DiagnosticOperation, after before: Set<UUID>) async -> [DiagnosticOutcome] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.operation == operation }.map(\.outcome)
}

/// The list's own words for a read that failed without a typed error: unchanged by task 32.
private let connectionLine = "Couldn't load devices. Check your connection and try again."

@MainActor
final class DeviceListCancelledReadTests: XCTestCase {

    /// The defect itself: a first page cut off by a cancelled request, or a cancelled task,
    /// is recorded as the cancellation it was and says nothing on the list. It was recorded
    /// as unknown and said "Couldn't load devices" with Try again. On a list with nothing on
    /// it yet the screen stays loading: it does not say the tenant has no devices (R1-1).
    func testACancelledFirstPageIsRecordedAsCancelledAndSaysNothing() async {
        for cancellation: Error in [URLError(.cancelled), CancellationError(), InventoryError.cancelled] {
            let inventory = ScriptedInventory(pages: [[device("a")]])
            await inventory.failTheFirstPage(with: cancellation)
            let model = DeviceListModel(inventory: inventory)
            let before = await recordedSoFar()
            await model.load()

            let outcomes = await recorded(.deviceListFirstPage, after: before)
            XCTAssertEqual(outcomes, [.userCancelled], "\(cancellation)")
            XCTAssertNil(model.errorMessage, "no error line, so no Try again: \(cancellation)")
            XCTAssertNil(model.problemOverRows, "\(cancellation)")
            XCTAssertFalse(model.sessionEnded, "\(cancellation)")
            XCTAssertEqual(model.fill, .idle, "the fill as it was: \(cancellation)")
            XCTAssertTrue(model.devices.isEmpty, "\(cancellation)")
            XCTAssertFalse(model.isLoading, "\(cancellation)")
            XCTAssertEqual(model.screen, .loading, "not No managed devices: \(cancellation)")
        }
    }

    /// The screen after a cancelled first page is still the screen's to change: the next load
    /// answers and the list shows, and a tenant that really has no devices then says so.
    func testAfterACancelledFirstPageTheNextLoadOwnsTheScreen() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: URLError(.cancelled))
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        XCTAssertEqual(model.screen, .loading)

        await model.load()
        XCTAssertEqual(model.screen, .list)

        let none = ScriptedInventory(pages: [[]])
        await none.failTheFirstPage(with: URLError(.cancelled))
        let emptyModel = DeviceListModel(inventory: none)
        await emptyModel.load()
        XCTAssertEqual(emptyModel.screen, .loading)
        await emptyModel.load()
        XCTAssertEqual(emptyModel.screen, .empty, "the tenant answered with no devices")
    }

    /// A first page that failed for real, then Try again cut off: the failure and its Try
    /// again are still on the screen, as they were.
    func testACancelledTryAgainOnAnEmptyListKeepsTheFailure() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: URLError(.networkConnectionLost))
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        XCTAssertEqual(model.screen, .failed(connectionLine))

        await inventory.failTheFirstPage(with: URLError(.cancelled))
        await model.tryAgain()
        XCTAssertEqual(model.screen, .failed(connectionLine))
        XCTAssertEqual(model.failedRead, .firstPage)
    }

    /// A refresh cut off the same way leaves the list from before it, whole, with nothing
    /// said: not "The refresh didn't finish".
    func testACancelledRefreshLeavesTheListAsItWas() async {
        let inventory = ScriptedInventory(pages: [[device("a"), device("b")]])
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        XCTAssertEqual(model.fill, .complete)

        await inventory.failTheFirstPage(with: URLError(.cancelled))
        let before = await recordedSoFar()
        await model.load()
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"])
        XCTAssertEqual(model.fill, .complete, "not refreshFailed")
        XCTAssertNil(model.errorMessage)
        XCTAssertNil(model.partialSearchNote)
        XCTAssertNil(model.endOfListNote)
        XCTAssertEqual(model.screen, .list)
        let outcomes = await recorded(.deviceListFirstPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
    }

    /// R1-2 (a). A pull to refresh over the whole tenant is paging its walk when a second
    /// load stops it and that load's first page is cancelled. The list from before the
    /// refresh stays, said as a refresh that did not finish over a list that had every
    /// device, not as devices missing, and nothing pages the stopped refresh's walk into it:
    /// Load more is not offered and asks for nothing.
    func testACancelledLoadOverARunningRefreshDoesNotPageItsWalkIntoTheList() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await settle { model.fill == .complete }
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"])

        // The tenant has changed: the refresh's walk would bring x.
        await inventory.change(to: [[device("a")], [device("x")]])
        await inventory.holdTheNextPage()
        let refresh = Task { await model.load() }
        await settle { await inventory.isHolding }
        XCTAssertEqual(model.fill, .refreshing(loaded: 1))

        await inventory.failTheFirstPage(with: URLError(.cancelled))
        await model.load()
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.fill, .refreshFailed, "not Not every device is loaded")
        XCTAssertEqual(model.partialSearchNote, DeviceListModel.refreshFailedNote)
        XCTAssertFalse(model.isFilling, "nothing left saying it is still loading")
        XCTAssertFalse(model.hasMore, "no Load more row to page by itself")
        XCTAssertFalse(model.offersToLoadTheRest)

        // With the refresh's next page still held, a page by hand would read x.
        await model.loadMore()
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"], "nothing from the refresh's walk")

        await inventory.release()
        await refresh.value
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"], "the stopped refresh adds nothing")
        XCTAssertNil(model.errorMessage)
    }

    /// R1-2 (b). A refresh's later page failed for real: the line above the devices, Try
    /// again, and the note at the end in place of Load more. Try again cut off leaves all of
    /// that as it was, so nothing pages the failed refresh's walk by itself.
    func testACancelledTryAgainAfterAFailedRefreshKeepsTheFailure() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await settle { model.fill == .complete }

        await inventory.change(to: [[device("a")], [device("x")]])
        // A lasting refusal stops the fill at once, with no wait to ask again.
        await inventory.fail(page: 2, with: InventoryError.notAuthorized)
        await model.load()
        XCTAssertEqual(model.fill, .refreshFailed)
        XCTAssertEqual(model.failedRead, .firstPage)
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertTrue(model.hasMore)
        let line = model.problemOverRows
        let note = model.endOfListNote
        XCTAssertNotNil(line)
        XCTAssertNotNil(note, "the note stands where Load more would page by itself")

        await inventory.failTheFirstPage(with: URLError(.cancelled))
        await model.tryAgain()
        XCTAssertEqual(model.problemOverRows, line, "the failure and its Try again stay")
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertEqual(model.endOfListNote, note, "still no Load more row")
        XCTAssertEqual(model.failedRead, .firstPage, "Try again still reads the tenant again")
        XCTAssertEqual(model.fill, .refreshFailed)
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"])
    }

    /// A first load cancelled while it had stopped a fill still reading leaves no "still
    /// loading" behind, with no fill running, and says nothing.
    func testACancelledFirstPageOverARunningFillDoesNotSayItIsStillLoading() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        await inventory.holdTheNextPage()
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await settle { await inventory.isHolding }
        XCTAssertTrue(model.isFilling)

        await inventory.failTheFirstPage(with: URLError(.cancelled))
        await model.load()
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.devices.map(\.id), ["a"])

        await inventory.release()
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.devices.map(\.id), ["a"], "the stopped fill adds nothing")
        XCTAssertNil(model.errorMessage)
    }

    /// Any other error of the URL system is a transport failure: recorded as one, and the
    /// list says what it said before, with Try again.
    func testADroppedConnectionOnTheFirstPageIsATransportErrorWithTheSameLine() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: URLError(.networkConnectionLost))
        let model = DeviceListModel(inventory: inventory)
        let before = await recordedSoFar()
        await model.load()

        let outcomes = await recorded(.deviceListFirstPage, after: before)
        XCTAssertEqual(outcomes, [.transportError])
        XCTAssertEqual(model.errorMessage, connectionLine)
        XCTAssertEqual(model.screen, .failed(connectionLine))
        XCTAssertEqual(model.failedRead, .firstPage, "Try again reads the first page")
        XCTAssertFalse(model.sessionEnded, "Try again, not Sign in")

        // Try again answers.
        await model.tryAgain()
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.devices.map(\.id), ["a"])
    }

    /// A page asked for by hand, cut off: recorded as cancelled, nothing said, the list and
    /// its fill state kept. A dropped connection there says the connection line and is a
    /// transport error.
    func testAPageByHandCancelledSaysNothingAndADroppedOneSaysTheLine() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")], [device("c")]])
        // A lasting refusal stops the fill at once, with no wait to ask again.
        await inventory.fail(page: 2, with: InventoryError.notAuthorized)
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertTrue(model.hasMore)

        await inventory.fail(page: 2, with: URLError(.cancelled))
        var before = await recordedSoFar()
        await model.loadMore()
        var outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
        XCTAssertNil(model.errorMessage)
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertEqual(model.devices.map(\.id), ["a"])
        XCTAssertTrue(model.hasMore)

        await inventory.fail(page: 2, with: URLError(.networkConnectionLost))
        before = await recordedSoFar()
        await model.loadMore()
        outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [.transportError])
        XCTAssertEqual(model.problemOverRows, connectionLine)
        XCTAssertEqual(model.failedRead, .nextPage)
    }

    /// The fill, as Load the rest runs it: a page whose request is cancelled under it stops
    /// it as InventoryFill always has, with nothing said; the list records the read as
    /// cancelled rather than nothing, and is not left saying it is still loading (R1-6).
    func testAFillPageCancelledSaysNothingAndIsRecordedAsCancelled() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        await inventory.fail(page: 2, with: URLError(.cancelled))
        let before = await recordedSoFar()
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await settle { await !recorded(.deviceListNextPage, after: before).isEmpty }
        let outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
        XCTAssertNil(model.errorMessage)
        XCTAssertNil(model.problemOverRows)
        XCTAssertEqual(model.devices.map(\.id), ["a"])
        XCTAssertEqual(model.fill, .incomplete(loaded: 1), "stopped short, not still loading")
        XCTAssertFalse(model.isFilling)
    }

    /// R1-4. A refresh's fill whose page is cancelled under it records the read as
    /// cancelled, says nothing, and keeps the list from before the refresh.
    func testARefreshFillPageCancelledIsRecordedAsCancelled() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        let model = DeviceListModel(inventory: inventory)
        await model.load()
        await settle { model.fill == .complete }

        await inventory.change(to: [[device("a")], [device("x")]])
        await inventory.fail(page: 2, with: URLError(.cancelled))
        let before = await recordedSoFar()
        // A refresh returns when its fill has stopped.
        await model.load()
        let outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"], "the list from before the refresh")
        XCTAssertEqual(model.fill, .refreshFailed)
        XCTAssertFalse(model.isFilling)
        XCTAssertFalse(model.hasMore, "the refresh's walk is not paged into the list")
    }

    /// The mapping by value: what the fill means by a failure the inventory let out as it
    /// came is what the list records, and the sign-in's refusals stay the sign-in's.
    func testTheListRecordsWhatTheFillMeans() {
        XCTAssertEqual(DeviceListModel.outcome(for: URLError(.cancelled)), .userCancelled)
        XCTAssertEqual(DeviceListModel.outcome(for: CancellationError()), .userCancelled)
        XCTAssertEqual(DeviceListModel.outcome(for: URLError(.networkConnectionLost)), .transportError)
        XCTAssertEqual(DeviceListModel.outcome(for: URLError(.timedOut)), .transportError)
        XCTAssertEqual(DeviceListModel.outcome(for: InventoryError.decodeFailure), .decodeFailure)
        XCTAssertEqual(DeviceListModel.outcome(for: AuthError.consentRequired), .consentRequired)
        XCTAssertTrue(DeviceListModel.isCancellation(URLError(.cancelled)))
        XCTAssertTrue(DeviceListModel.isCancellation(CancellationError()))
        XCTAssertFalse(DeviceListModel.isCancellation(URLError(.networkConnectionLost)))
        XCTAssertFalse(DeviceListModel.isCancellation(AuthError.userCancelled), "the sign-in's own, not a read's")
        XCTAssertEqual(DeviceListModel.describe(URLError(.networkConnectionLost)), connectionLine, "the line, unchanged")
    }

    /// R1-3. The device page's reveals and key reads: CredentialKit's readers let the URL
    /// system's error out as it came, and it was recorded as unknown. Now by the same meaning
    /// as the list; CredentialKit's own errors keep theirs.
    func testTheDevicePageRecordsWhatTheFillMeans() {
        XCTAssertEqual(DeviceDetailModel.outcome(for: URLError(.cancelled)), .userCancelled)
        XCTAssertEqual(DeviceDetailModel.outcome(for: CancellationError()), .userCancelled)
        XCTAssertEqual(DeviceDetailModel.outcome(for: URLError(.networkConnectionLost)), .transportError)
        XCTAssertEqual(DeviceDetailModel.outcome(for: URLError(.notConnectedToInternet)), .transportError)
        XCTAssertEqual(DeviceDetailModel.outcome(for: CredentialError.notAuthorized), .notAuthorized)
        XCTAssertEqual(DeviceDetailModel.outcome(for: CredentialError.decodeFailure), .decodeFailure)
    }
}
