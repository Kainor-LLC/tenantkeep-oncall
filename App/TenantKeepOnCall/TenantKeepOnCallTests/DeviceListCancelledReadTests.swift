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
//
// Loop task 33. A read cut off while its own task is still running, and still the list's, is
// asked again under the fill's retry rules (`FillRetry`): the first page, a refresh's first
// page and every fill page. A read whose own task was cancelled says nothing, as loop task
// 32 made it; those tests run the read in a task cancelled before it starts.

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
            // A refresh may have read the rest of the walk meanwhile.
            guard cursor < pages.count else { return nil }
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

/// The events recorded for `operation` after `before`, oldest first.
private func recordedEvents(_ operation: DiagnosticOperation, after before: Set<UUID>) async -> [DiagnosticEvent] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.operation == operation }
}

/// The list's own words for a read that failed without a typed error: unchanged by task 32.
private let connectionLine = "Couldn't load devices. Check your connection and try again."

/// The waits the list asked for before asking a read again, returned at once.
private actor Waits {
    private(set) var all: [TimeInterval] = []
    func add(_ wait: TimeInterval) { all.append(wait) }
}

/// The list's model with waits that return at once, counted in `waits`.
@MainActor
private func listModel(_ inventory: ScriptedInventory, waits: Waits = Waits()) -> DeviceListModel {
    DeviceListModel(inventory: inventory, retryWait: { await waits.add($0) })
}

/// Runs `read` in a task cancelled before it starts: the read's own task stopped, as when
/// the view goes away, rather than a request cut off under a read still running (loop task
/// 33).
@MainActor
private func withItsTaskCancelled(_ read: @escaping @MainActor () async -> Void) async {
    let task = Task { @MainActor in await read() }
    task.cancel()
    await task.value
}

@MainActor
final class DeviceListCancelledReadTests: XCTestCase {

    /// Loop task 32, as loop task 33 leaves it: a first page cancelled with its load's own
    /// task (the view went away) is recorded as the cancellation it was and says nothing on
    /// the list. On a list with nothing on it yet the screen stays loading: it does not say
    /// the tenant has no devices (R1-1). A request cut off under a load still running is
    /// asked again instead (the two tests after this one).
    func testACancelledFirstPageIsRecordedAsCancelledAndSaysNothing() async {
        for cancellation: Error in [URLError(.cancelled), CancellationError(), InventoryError.cancelled] {
            let inventory = ScriptedInventory(pages: [[device("a")]])
            await inventory.failTheFirstPage(with: cancellation)
            let waits = Waits()
            let model = listModel(inventory, waits: waits)
            let before = await recordedSoFar()
            await withItsTaskCancelled { await model.load() }
            let waited = await waits.all
            XCTAssertTrue(waited.isEmpty, "a stopped load is not asked again: \(cancellation)")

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

    /// Loop task 33, item 0: a first page whose request is cut off while its load is still
    /// running, and still the list's, is asked again after a wait, and the list shows. The
    /// cut-off is recorded once, then the answer.
    func testAFirstPageCutOffUnderALiveLoadIsAskedAgainAndAnswers() async {
        for cancellation: Error in [URLError(.cancelled), CancellationError(), InventoryError.cancelled] {
            let inventory = ScriptedInventory(pages: [[device("a")]])
            await inventory.failTheFirstPage(with: cancellation)
            let waits = Waits()
            let model = listModel(inventory, waits: waits)
            let before = await recordedSoFar()
            await model.load()

            let waited = await waits.all
            XCTAssertEqual(waited.count, 1, "asked again once: \(cancellation)")
            XCTAssertEqual(model.devices.map(\.id), ["a"], "\(cancellation)")
            XCTAssertEqual(model.screen, .list, "\(cancellation)")
            XCTAssertNil(model.errorMessage, "\(cancellation)")
            XCTAssertEqual(model.fill, .complete, "\(cancellation)")
            let outcomes = await recorded(.deviceListFirstPage, after: before)
            XCTAssertEqual(outcomes, [.userCancelled, .success], "\(cancellation)")
        }
    }

    /// Loop task 33, item 0 (loop task 32's second review, R2-1): a first page cut off every
    /// time it is asked, on an empty list, says the connection line with Try again, as build
    /// 17 did, rather than "Loading devices" with nothing running and no control. Recorded
    /// once, as the cancellation it was. A tenant with no devices is not said to have none
    /// from a read that returned nothing.
    func testAFirstPageCutOffEveryTimeSaysTheConnectionLineRecordedOnce() async {
        for pages in [[[device("a")]], [[]]] as [[[ManagedDeviceSummary]]] {
            let inventory = ScriptedInventory(pages: pages)
            for _ in 0..<FillRetry.maxAttempts { await inventory.failTheFirstPage(with: URLError(.cancelled)) }
            let waits = Waits()
            let model = listModel(inventory, waits: waits)
            let before = await recordedSoFar()
            await model.load()

            let waited = await waits.all
            XCTAssertEqual(waited.count, FillRetry.maxAttempts - 1, "the fill's retry rules")
            XCTAssertEqual(model.screen, .failed(connectionLine), "not loading, not No managed devices")
            XCTAssertEqual(model.failedRead, .firstPage, "Try again reads the first page")
            XCTAssertFalse(model.sessionEnded, "Try again, not Sign in")
            XCTAssertFalse(model.isLoading)
            XCTAssertEqual(model.fill, .idle)
            let outcomes = await recorded(.deviceListFirstPage, after: before)
            XCTAssertEqual(outcomes, [.userCancelled], "once, as the cancellation")

            await model.tryAgain()
            XCTAssertNil(model.errorMessage)
            XCTAssertEqual(model.screen, pages[0].isEmpty ? .empty : .list, "the tenant's answer, once it answers")
        }
    }

    /// Loop task 33, item 0: a refresh's first page cut off every time keeps the list from
    /// before it and says what a failed refresh of that list says, with Try again reading
    /// the tenant again. Recorded once.
    func testARefreshFirstPageCutOffEveryTimeKeepsTheListAndSaysTheRefreshFailed() async {
        let inventory = ScriptedInventory(pages: [[device("a"), device("b")]])
        let model = listModel(inventory)
        await model.load()
        XCTAssertEqual(model.fill, .complete)

        for _ in 0..<FillRetry.maxAttempts { await inventory.failTheFirstPage(with: URLError(.cancelled)) }
        let before = await recordedSoFar()
        await model.load()
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"], "the list from before the refresh")
        XCTAssertEqual(model.fill, .refreshFailed, "a list that had every device")
        XCTAssertEqual(model.problemOverRows, connectionLine)
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertEqual(model.failedRead, .firstPage)
        XCTAssertEqual(model.partialSearchNote, DeviceListModel.refreshFailedNote)
        let outcomes = await recorded(.deviceListFirstPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
    }

    /// The screen after a cancelled first page is still the screen's to change: the next load
    /// answers and the list shows, and a tenant that really has no devices then says so.
    func testAfterACancelledFirstPageTheNextLoadOwnsTheScreen() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: URLError(.cancelled))
        let model = listModel(inventory)
        await withItsTaskCancelled { await model.load() }
        XCTAssertEqual(model.screen, .loading)

        await model.load()
        XCTAssertEqual(model.screen, .list)

        let none = ScriptedInventory(pages: [[]])
        await none.failTheFirstPage(with: URLError(.cancelled))
        let emptyModel = listModel(none)
        await withItsTaskCancelled { await emptyModel.load() }
        XCTAssertEqual(emptyModel.screen, .loading)
        await emptyModel.load()
        XCTAssertEqual(emptyModel.screen, .empty, "the tenant answered with no devices")
    }

    /// A first page that failed for real, then Try again cut off: the failure and its Try
    /// again are still on the screen, as they were.
    func testACancelledTryAgainOnAnEmptyListKeepsTheFailure() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: URLError(.networkConnectionLost))
        let model = listModel(inventory)
        await model.load()
        XCTAssertEqual(model.screen, .failed(connectionLine))

        await inventory.failTheFirstPage(with: URLError(.cancelled))
        await withItsTaskCancelled { await model.tryAgain() }
        XCTAssertEqual(model.screen, .failed(connectionLine))
        XCTAssertEqual(model.failedRead, .firstPage)
    }

    /// A refresh cut off the same way leaves the list from before it, whole, with nothing
    /// said: not "The refresh didn't finish".
    func testACancelledRefreshLeavesTheListAsItWas() async {
        let inventory = ScriptedInventory(pages: [[device("a"), device("b")]])
        let model = listModel(inventory)
        await model.load()
        XCTAssertEqual(model.fill, .complete)

        await inventory.failTheFirstPage(with: URLError(.cancelled))
        let before = await recordedSoFar()
        await withItsTaskCancelled { await model.load() }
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
        await withItsTaskCancelled { await model.load() }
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
        await withItsTaskCancelled { await model.tryAgain() }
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
        await withItsTaskCancelled { await model.load() }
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

    /// Loop task 33, item 1, replacing loop task 32's "a fill page cancelled stops the fill":
    /// a page cut off under a fill nobody stopped is asked again after a wait, and the fill
    /// completes. Recorded once, as loop task 32 recorded it; nothing said.
    func testAFillPageCutOffIsAskedAgainAndTheFillCompletes() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        await inventory.fail(page: 2, with: URLError(.cancelled))
        let waits = Waits()
        let before = await recordedSoFar()
        let model = listModel(inventory, waits: waits)
        await model.load()
        await settle { model.fill == .complete }
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"])
        XCTAssertNil(model.errorMessage)
        let waited = await waits.all
        XCTAssertEqual(waited.count, 1)
        let outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
    }

    /// Loop task 33, items 2, 4 and 5: a page cut off every time it is asked ends the fill
    /// short with nothing said: "Not every device is loaded", no error line, no Try again, not still loading.
    /// Recorded once for the page, not once per attempt. Load the rest then carries on from
    /// where it stopped.
    func testFillPagesCutOffEveryTimeEndAsNotFullyLoadedAndLoadTheRestWorks() async {
        for cancellation: Error in [URLError(.cancelled), CancellationError()] {
            let inventory = ScriptedInventory(pages: [[device("a")], [device("b")], [device("c")]])
            for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: cancellation) }
            let waits = Waits()
            let before = await recordedSoFar()
            let model = listModel(inventory, waits: waits)
            await model.load()
            await settle { !model.isFilling }

            XCTAssertEqual(model.fill, .incomplete(loaded: 1), "\(cancellation)")
            XCTAssertFalse(model.isFilling, "nothing says it is still loading: \(cancellation)")
            XCTAssertNil(model.errorMessage, "\(cancellation)")
            XCTAssertNil(model.problemOverRows, "\(cancellation)")
            XCTAssertNil(model.endOfListNote, "Load more stands at the end: \(cancellation)")
            XCTAssertTrue(model.hasMore, "\(cancellation)")
            XCTAssertTrue(model.partialSearchNote?.hasPrefix("Not every device is loaded (1 so far).") ?? false, "\(cancellation)")
            let waited = await waits.all
            XCTAssertEqual(waited.count, FillRetry.maxAttempts - 1, "\(cancellation)")
            let outcomes = await recorded(.deviceListNextPage, after: before)
            XCTAssertEqual(outcomes, [.userCancelled], "once for the page: \(cancellation)")

            model.query = "5CG12"
            XCTAssertTrue(model.offersToLoadTheRest, "\(cancellation)")
            await model.loadTheRest()
            XCTAssertEqual(model.fill, .complete, "\(cancellation)")
            XCTAssertEqual(model.devices.map(\.id), ["a", "b", "c"], "carried on from where it stopped: \(cancellation)")
            XCTAssertNil(model.errorMessage, "\(cancellation)")
        }
    }

    /// Loop task 33's first review, R1-1: a sign-out or a switch closes the session's
    /// inventory, and the fill page in flight fails as `InventoryClosed`. That is the
    /// session's stop, as a refresh's is: the fill is not asked again, says nothing, records
    /// nothing as a failure, and is not left saying it is still loading. Before, the page was
    /// waited on and asked again, and the next read found nobody signed in and said so.
    func testAFillPageOnAClosedInventoryStopsTheFillWithNothingSaidOrRecorded() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        await inventory.fail(page: 2, with: InventoryClosed())
        let waits = Waits()
        let before = await recordedSoFar()
        let model = listModel(inventory, waits: waits)
        await model.load()
        await settle { !model.isFilling }

        XCTAssertFalse(model.isFilling, "not left saying it is still loading")
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertNil(model.errorMessage)
        XCTAssertFalse(model.sessionEnded)
        let waited = await waits.all
        XCTAssertEqual(waited, [], "nothing asked again on a session that is gone")
        let outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [], "the stopped fill records nothing")
    }

    /// Loop task 33's first review, R1-1, for the first page: a first page on a closed
    /// inventory is the session's stop, never asked again, and says nothing; recorded once,
    /// as the cancellation it was, as loop task 32 records a stopped first page.
    func testAFirstPageOnAClosedInventoryIsNotAskedAgainAndSaysNothing() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: InventoryClosed())
        let waits = Waits()
        let model = listModel(inventory, waits: waits)
        let before = await recordedSoFar()
        await model.load()

        let waited = await waits.all
        XCTAssertEqual(waited, [], "not asked again")
        XCTAssertNil(model.errorMessage)
        XCTAssertTrue(model.devices.isEmpty)
        XCTAssertFalse(model.isLoading)
        XCTAssertEqual(model.screen, .loading, "stays loading, not No managed devices")
        XCTAssertEqual(model.fill, .idle)
        let outcomes = await recorded(.deviceListFirstPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
    }

    /// A fill stopped by a refresh, its own task cancelled, says nothing, records nothing and
    /// asks nothing again: the refresh owns the list.
    func testAFillStoppedByARefreshRecordsNothing() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        await inventory.holdTheNextPage()
        let waits = Waits()
        let model = listModel(inventory, waits: waits)
        await model.load()
        await settle { await inventory.isHolding }
        XCTAssertTrue(model.isFilling)

        let before = await recordedSoFar()
        // The refresh stops the held fill first; its own first page and fill then answer.
        let refresh = Task { await model.load() }
        await settle { model.fill != .filling(loaded: 1) }
        await inventory.release()
        await refresh.value
        await settle { model.fill == .complete }
        XCTAssertEqual(model.fill, .complete)
        XCTAssertNil(model.errorMessage)
        let outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [], "the stopped fill records nothing")
        let waited = await waits.all
        XCTAssertTrue(waited.isEmpty, "nothing asked again")
    }

    /// R1-4, as loop task 33 leaves it: a refresh's fill page cut off once is asked again and
    /// the refresh completes, replacing the list.
    func testARefreshFillPageCutOffOnceIsAskedAgainAndTheRefreshCompletes() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        let model = listModel(inventory)
        await model.load()
        await settle { model.fill == .complete }

        await inventory.change(to: [[device("a")], [device("x")]])
        await inventory.fail(page: 2, with: URLError(.cancelled))
        let before = await recordedSoFar()
        await model.load()
        XCTAssertEqual(model.devices.map(\.id), ["a", "x"], "the refreshed tenant")
        XCTAssertEqual(model.fill, .complete)
        XCTAssertNil(model.errorMessage)
        let outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
    }

    /// Loop task 33, item 3: a refresh's fill whose page is cut off every time keeps the list
    /// from before the refresh and says what a failed refresh of that list says, with no
    /// error line and nothing of the refresh's walk paged into it. Recorded once.
    func testARefreshFillPageCutOffEveryTimeKeepsTheListFromBefore() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        let model = listModel(inventory)
        await model.load()
        await settle { model.fill == .complete }

        await inventory.change(to: [[device("a")], [device("x")]])
        for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.cancelled)) }
        let before = await recordedSoFar()
        // A refresh returns when its fill has stopped.
        await model.load()
        let outcomes = await recorded(.deviceListNextPage, after: before)
        XCTAssertEqual(outcomes, [.userCancelled])
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"], "the list from before the refresh")
        XCTAssertEqual(model.fill, .refreshFailed)
        XCTAssertEqual(model.partialSearchNote, DeviceListModel.refreshFailedNote)
        XCTAssertFalse(model.isFilling)
        XCTAssertFalse(model.hasMore, "the refresh's walk is not paged into the list")
        await model.loadMore()
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"], "nothing from the refresh's walk")
    }

    // MARK: - the URL system's code (loop task 36)

    /// A dropped connection on the first page records -1005 with its transport error, and
    /// the report's line for it says so, beside the endpoint.
    func testADroppedFirstPageRecordsItsURLCodeAndTheReportLineShowsIt() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: URLError(.networkConnectionLost))
        let model = DeviceListModel(inventory: inventory)
        let before = await recordedSoFar()
        await model.load()

        let events = await recordedEvents(.deviceListFirstPage, after: before)
        XCTAssertEqual(events.map(\.outcome), [.transportError])
        XCTAssertEqual(events.map(\.urlErrorCode), [-1005])
        let line = events.first?.reportLine ?? ""
        XCTAssertTrue(line.contains("  deviceListFirstPage  transportError  urlError=-1005  endpoint=/v1.0/deviceManagement/managedDevices  ms="), line)
        XCTAssertEqual(model.errorMessage, connectionLine, "the list's words, unchanged")
    }

    /// A first page cut off under a live load records -999, once, then the answer.
    func testAFirstPageCutOffRecordsMinus999() async {
        let inventory = ScriptedInventory(pages: [[device("a")]])
        await inventory.failTheFirstPage(with: URLError(.cancelled))
        let model = listModel(inventory)
        let before = await recordedSoFar()
        await model.load()
        let events = await recordedEvents(.deviceListFirstPage, after: before)
        XCTAssertEqual(events.map(\.outcome), [.userCancelled, .success])
        XCTAssertEqual(events.map(\.urlErrorCode), [-999, nil])
    }

    /// A page by hand that times out records -1001; a refusal Graph answered records none.
    func testAPageByHandRecordsItsURLCode() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")], [device("c")]])
        await inventory.fail(page: 2, with: InventoryError.notAuthorized)
        let model = DeviceListModel(inventory: inventory)
        let before = await recordedSoFar()
        await model.load()
        await settle { !model.isFilling }
        var events = await recordedEvents(.deviceListNextPage, after: before)
        XCTAssertEqual(events.map(\.outcome), [.notAuthorized])
        XCTAssertEqual(events.map(\.urlErrorCode), [nil])

        await inventory.fail(page: 2, with: URLError(.timedOut))
        let again = await recordedSoFar()
        await model.loadMore()
        events = await recordedEvents(.deviceListNextPage, after: again)
        XCTAssertEqual(events.map(\.outcome), [.transportError])
        XCTAssertEqual(events.map(\.urlErrorCode), [-1001])
    }

    /// The fill: a page cut off records -999 as it happens, and a page dropped on every
    /// attempt ends the fill recorded with -1005.
    func testTheFillRecordsTheURLCodeOfACutOffAndOfTheFailureItEndsOn() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")], [device("c")]])
        await inventory.fail(page: 2, with: URLError(.cancelled))
        for _ in 1..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.networkConnectionLost)) }
        let model = listModel(inventory)
        let before = await recordedSoFar()
        await model.load()
        await settle { !model.isFilling }

        let events = await recordedEvents(.deviceListNextPage, after: before)
        XCTAssertEqual(events.map(\.outcome), [.userCancelled, .transportError])
        XCTAssertEqual(events.map(\.urlErrorCode), [-999, -1005])
        XCTAssertEqual(model.devices.map(\.id), ["a"])
    }

    /// Every read through the shared Graph client records the code its call record carries.
    func testAGraphReadRecordsTheCodeItsCallRecordCarries() {
        let record = GraphCallRecord(template: "/security/alerts_v2", version: .v1_0, method: .get,
                                     httpStatus: nil, durationMs: 12, retries: 0, urlErrorCode: -1009)
        let event = GraphDiagnostics.event(for: record)
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.urlErrorCode, -1009)
        XCTAssertTrue(event.reportLine.hasSuffix("  graphRead  transportError  urlError=-1009  endpoint=/v1.0/security/alerts_v2  ms=12"), event.reportLine)
        let answered = GraphCallRecord(template: "/security/alerts_v2", version: .v1_0, method: .get,
                                       httpStatus: 503, durationMs: 12, retries: 1)
        XCTAssertNil(GraphDiagnostics.event(for: answered).urlErrorCode)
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

    // MARK: - what a search with no match says (loop task 38, part A)

    private static let partlyLoaded = "Not every device is loaded (1 so far). Search also asks Microsoft for an exact device name, serial number or sign-in address, or a device name that starts with what you type."
    private static let loadMoreLine = "Not every device is loaded yet. Clear the search and load more, then search again."

    /// The fill stopped short with Load more at the end of the list: the no-match line tells
    /// the person to clear the search and load more, in the words it always had, and the
    /// other lines keep theirs.
    func testANoMatchWhereLoadMoreIsOfferedKeepsItsWords() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.cancelled)) }
        let model = listModel(inventory)
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertTrue(model.hasMore, "Load more stands at the end of the list")
        XCTAssertNil(model.endOfListNote)
        XCTAssertNil(model.problemOverRows)

        model.query = "zzz"
        XCTAssertEqual(model.noMatchNote, Self.loadMoreLine)
        XCTAssertEqual(model.partialSearchNote, Self.partlyLoaded)
        model.query = "5CG12"
        XCTAssertTrue(model.offersToLoadTheRest)
        XCTAssertEqual(DeviceListModel.serialNote,
                       "Not every device is loaded, and Intune finds a serial number only when all of it is typed. Load the rest to search every serial number.")
    }

    /// Loop 32's review, R2-3: a refresh over a partly loaded list whose fill is cut off every
    /// time leaves that list with no more pages to load, so no Load more row and no Load the
    /// rest. The no-match line said "Clear the search and load more"; it now says a pull to
    /// refresh reads the rest. No other line on the list tells the person to load more.
    func testANoMatchAfterARefreshOverAPartListWasCutOffSaysPullToRefresh() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.cancelled)) }
        let model = listModel(inventory)
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))

        for _ in 0..<FillRetry.maxAttempts { await inventory.fail(page: 2, with: URLError(.cancelled)) }
        // A refresh returns when its fill has stopped.
        await model.load()
        XCTAssertEqual(model.fill, .incomplete(loaded: 1), "the state still exists")
        XCTAssertFalse(model.hasMore, "no Load more row")
        XCTAssertNil(model.errorMessage)
        XCTAssertNil(model.endOfListNote)

        model.query = "zzz"
        XCTAssertEqual(model.noMatchNote,
                       "Not every device is loaded. Pull down on the list to refresh it and load every device.")
        XCTAssertEqual(model.partialSearchNote, Self.partlyLoaded)
        model.query = "5CG12"
        XCTAssertFalse(model.offersToLoadTheRest, "no Load the rest, and so no serial line")

        // A pull to refresh does read the rest.
        model.query = ""
        await model.load()
        XCTAssertEqual(model.fill, .complete)
        XCTAssertEqual(model.devices.map(\.id), ["a", "b"])
        model.query = "zzz"
        XCTAssertNil(model.noMatchNote)
    }

    /// The fill failed for real: the line above the devices says why, with Try again, and the
    /// end of the list says so in place of Load more. The no-match line points there rather
    /// than at a Load more row that is not offered.
    func testANoMatchAfterAFailedFillPointsToTheLineAboveTheDevices() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        await inventory.fail(page: 2, with: InventoryError.notAuthorized)
        let model = listModel(inventory)
        await model.load()
        await settle { !model.isFilling }
        XCTAssertEqual(model.fill, .incomplete(loaded: 1))
        XCTAssertTrue(model.hasMore)
        XCTAssertNotNil(model.problemOverRows)
        XCTAssertEqual(model.endOfListNote, "Loading stopped at 1 device. The top of the list says why.")

        model.query = "zzz"
        XCTAssertEqual(model.problemPlace, .aboveRows)
        XCTAssertEqual(model.noMatchNote,
                       "Not every device is loaded. The top of the list says why loading stopped.")
        XCTAssertEqual(model.partialSearchNote, Self.partlyLoaded)
    }

    /// Outside a list that stopped short there is no such line: a whole list, one still
    /// loading, and one whose refresh failed say their own.
    func testANoMatchNoteOnlyWhereTheListStoppedShort() async {
        let inventory = ScriptedInventory(pages: [[device("a")], [device("b")]])
        let model = listModel(inventory)
        await model.load()
        await settle { model.fill == .complete }
        model.query = "zzz"
        XCTAssertNil(model.noMatchNote)
        XCTAssertNil(model.partialSearchNote)
    }
}
