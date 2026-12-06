import XCTest
import AuthKit
@testable import InventoryKit

/// An inventory whose pages are scripted, including which page throttles or fails.
///
/// Mirrors the real service's contract exactly where it matters for the fill: `hasMore`
/// reflects an unconsumed next page, `loadNextPage` returns nil when exhausted, and a
/// failing page does NOT advance the cursor, so a retry re-fetches the same page, as it
/// would against Graph.
private actor ScriptedInventory: DeviceInventoryProviding {
    private let pages: [[ManagedDeviceSummary]]
    /// Errors to throw, keyed by the 1-based index of the page being fetched. Each entry is
    /// consumed once, so a page can be made to throttle once and then succeed.
    private var failures: [Int: [Error]]
    /// Sleep before each page, so a cancellation test has a suspension point to land on.
    private let latency: Duration

    private(set) var loaded: [ManagedDeviceSummary] = []
    private var cursor = 0
    private(set) var fetches = 0

    init(pages: [[ManagedDeviceSummary]], failures: [Int: [InventoryError]] = [:], latency: Duration = .zero) {
        self.init(pages: pages, errors: failures.mapValues { $0.map { $0 as Error } }, latency: latency)
    }

    /// Any error, as the service lets the URL system's own out as it came.
    init(pages: [[ManagedDeviceSummary]], errors: [Int: [Error]], latency: Duration = .zero) {
        self.pages = pages
        self.failures = errors
        self.latency = latency
    }

    func loadFirstPage() async throws -> DevicePage {
        loaded = pages.first ?? []
        cursor = 1
        return DevicePage(devices: loaded, nextLink: cursor < pages.count ? "next" : nil)
    }

    func loadNextPage() async throws -> DevicePage? {
        guard cursor < pages.count else { return nil }
        fetches += 1
        if latency != .zero { try await Task.sleep(for: latency) }
        let index = cursor + 1
        if var queue = failures[index], !queue.isEmpty {
            let error = queue.removeFirst()
            failures[index] = queue
            throw error
        }
        let page = pages[cursor]
        loaded.append(contentsOf: page)
        cursor += 1
        return DevicePage(devices: page, nextLink: cursor < pages.count ? "next" : nil)
    }

    func cachedDevices() async throws -> [ManagedDeviceSummary] { loaded }
    func hasMore() async throws -> Bool { cursor < pages.count }
    func reset() async { loaded = []; cursor = 0 }
}

/// Collects what the fill reports after each page: how many it added, and the total.
private actor PageLog {
    private(set) var added: [Int] = []
    private(set) var counts: [Int] = []
    func record(_ devices: [ManagedDeviceSummary], _ total: Int) {
        added.append(devices.count)
        counts.append(total)
    }
}

final class InventoryFillTests: XCTestCase {

    private func page(_ n: Int, of size: Int = 3) -> [ManagedDeviceSummary] {
        (0..<size).map { i in
            ManagedDeviceSummary(
                id: "p\(n)-\(i)", entraDeviceId: "e-\(n)-\(i)",
                deviceName: "WS-\(n)-\(i)", platform: .windows)
        }
    }

    private func inventory(pages: Int, failures: [Int: [InventoryError]] = [:], latency: Duration = .zero) async throws -> ScriptedInventory {
        let scripted = ScriptedInventory(
            pages: (1...pages).map { page($0) }, failures: failures, latency: latency)
        _ = try await scripted.loadFirstPage()
        return scripted
    }

    func test_fillsEveryRemainingPageAndReportsRunningTotals() async throws {
        let inv = try await inventory(pages: 4)
        let log = PageLog()

        let outcome = await InventoryFill.run(inv) { await log.record($0, $1) }

        XCTAssertEqual(outcome, .complete)
        // First page was 3; each subsequent page hands over only what it added, so the
        // list merges a page instead of re-sorting everything, and says the total so far.
        let added = await log.added
        XCTAssertEqual(added, [3, 3, 3])
        let counts = await log.counts
        XCTAssertEqual(counts, [6, 9, 12])
        let loaded = await inv.loaded.count
        XCTAssertEqual(loaded, 12, "the whole tenant is now searchable")
    }

    func test_nothingToDoWhenTheFirstPageWasTheOnlyPage() async throws {
        let inv = try await inventory(pages: 1)
        let log = PageLog()
        let outcome = await InventoryFill.run(inv) { await log.record($0, $1) }
        XCTAssertEqual(outcome, .complete)
        let counts = await log.counts
        XCTAssertTrue(counts.isEmpty, "no page, no callback — the UI must not flicker a loading state")
    }

    func test_stopsAtTheCapAndSaysSo() async throws {
        // 10 pages of 3 available, cap at 12 devices: the first page and 3 more. The
        // outcome MUST be capped, not complete: the search UI shows "not all loaded" off
        // this distinction.
        let inv = try await inventory(pages: 10)
        let outcome = await InventoryFill.run(inv, maxDevices: 12) { _, _ in }
        XCTAssertEqual(outcome, .capped)
        let fetches = await inv.fetches
        XCTAssertEqual(fetches, 3, "exactly the cap, no more")
        let more = try await inv.hasMore()
        XCTAssertTrue(more, "manual load-more must still be possible afterwards")
    }

    func test_aTenantOfExactlyTheCapIsCompleteNotCapped() async throws {
        // Reaching the cap is not the same as being cut off by it.
        let inv = try await inventory(pages: 4)
        let outcome = await InventoryFill.run(inv, maxDevices: 12) { _, _ in }
        XCTAssertEqual(outcome, .complete)
    }

    func test_oneThrottleIsWaitedOutAndTheFillContinues() async throws {
        // Retry-After of zero so the test does not actually wait. The page that throttled
        // is fetched again and succeeds; nothing is skipped or duplicated.
        let inv = try await inventory(pages: 4, failures: [2: [.throttled(retryAfter: 0)]])
        let log = PageLog()
        let outcome = await InventoryFill.run(inv, sleep: { _ in }) { await log.record($0, $1) }
        XCTAssertEqual(outcome, .complete)
        let counts = await log.counts
        XCTAssertEqual(counts, [6, 9, 12], "the throttled page was retried, not skipped")
    }

    /// Two throttles, a dropped connection and a 503 across a fill used to end it at the
    /// second. Each page is asked for again, and the fill finishes with nothing skipped.
    func test_throttlesAndPassingFailuresAcrossAFillAreRetriedAndItFinishes() async throws {
        let inv = try await inventory(pages: 5, failures: [
            2: [.throttled(retryAfter: 0)],
            3: [.throttled(retryAfter: 0), .transport(status: -1)],
            4: [.serviceUnavailable(status: 503)],
        ])
        let log = PageLog()
        let outcome = await InventoryFill.run(inv, sleep: { _ in }) { await log.record($0, $1) }
        XCTAssertEqual(outcome, .complete)
        let counts = await log.counts
        XCTAssertEqual(counts, [6, 9, 12, 15], "every page once, in order")
    }

    /// A throttled tenant is asked again only after the time Graph named.
    func test_aThrottledPageWaitsAtLeastAsLongAsGraphAsked() async throws {
        let inv = try await inventory(pages: 3, failures: [2: [.throttled(retryAfter: 12)]])
        let waits = PageLog()
        let outcome = await InventoryFill.run(inv, sleep: { await waits.record([], Int($0)) }) { _, _ in }
        XCTAssertEqual(outcome, .complete)
        let waited = await waits.counts
        XCTAssertEqual(waited.count, 1)
        XCTAssertTrue((12...13).contains(waited[0]), "\(waited)")
    }

    /// Graph asking for more than a minute wants the tenant left alone: stop, keep
    /// everything, leave load-more.
    func test_aWaitLongerThanAMinuteStopsTheFillAndKeepsWhatLoaded() async throws {
        let inv = try await inventory(pages: 5, failures: [3: [.throttled(retryAfter: 300)]])
        let outcome = await InventoryFill.run(inv, sleep: { _ in XCTFail("no wait this long is honoured") }) { _, _ in }
        XCTAssertEqual(outcome, .failed(.throttled(retryAfter: 300)))
        let loaded = await inv.loaded.count
        XCTAssertEqual(loaded, 6, "page 2 landed before the stop")
    }

    func test_aPageThatFailsFourTimesStopsTheFillWithoutLosingPages() async throws {
        let inv = try await inventory(pages: 5, failures: [3: Array(repeating: .serviceUnavailable(status: 503), count: 4)])
        let log = PageLog()
        let outcome = await InventoryFill.run(inv, sleep: { _ in }) { await log.record($0, $1) }
        XCTAssertEqual(outcome, .failed(.serviceUnavailable(status: 503)))
        let counts = await log.counts
        XCTAssertEqual(counts, [6], "the page before the failure was delivered")
        let loaded = await inv.loaded.count
        XCTAssertEqual(loaded, 6)
    }

    /// A refusal is not going to change, so it is not asked for again.
    func test_aRefusalStopsTheFillAtOnce() async throws {
        let inv = try await inventory(pages: 5, failures: [3: [.notAuthorized]])
        let outcome = await InventoryFill.run(inv, sleep: { _ in XCTFail("a refusal is not waited on") }) { _, _ in }
        XCTAssertEqual(outcome, .failed(.notAuthorized))
    }

    func test_cancellationStopsPagingPromptly() async throws {
        // Refresh, sign-out and tenant switch all cancel the fill. It must notice at the
        // next suspension point rather than finishing a 50-page run nobody wants.
        let inv = try await inventory(pages: 50, latency: .milliseconds(20))
        let task = Task { await InventoryFill.run(inv) { _, _ in } }
        try await Task.sleep(for: .milliseconds(50))
        task.cancel()
        let outcome = await task.value
        XCTAssertEqual(outcome, .cancelled)
        let fetches = await inv.fetches
        XCTAssertLessThan(fetches, 10, "cancelled after a handful of pages, not fifty")
    }

    /// Loop task 33: a page cut off under a fill nobody stopped is asked again, as a dropped
    /// connection is, and each page cut off is handed on once, not once per attempt.
    func test_cutOffPagesAreAskedAgainAndHandedOnOncePerPage() async throws {
        let inv = try await inventory(pages: 4, failures: [2: [.cancelled, .cancelled], 3: [.cancelled]])
        let log = PageLog()
        let waits = PageLog()
        let cutOffs = PageLog()
        let outcome = await InventoryFill.run(inv, sleep: { await waits.record([], Int($0)) },
                                              onCutOff: { _ in await cutOffs.record([], 0) }) { await log.record($0, $1) }
        XCTAssertEqual(outcome, .complete)
        let counts = await log.counts
        XCTAssertEqual(counts, [6, 9, 12], "every page once, in order")
        let waited = await waits.counts.count
        XCTAssertEqual(waited, 3, "one wait for each attempt cut off")
        let handedOn = await cutOffs.counts.count
        XCTAssertEqual(handedOn, 2, "once for page two, once for page three")
    }

    /// Loop task 36: the URL system's code reaches the caller, for the diagnostics report. A
    /// page cut off hands on -999, and a page that ends the fill on a dropped connection ends
    /// it with -1005; what the fill does is unchanged.
    func test_theFillHandsOnTheURLSystemsCode() async throws {
        let dropped = Array(repeating: URLError(.networkConnectionLost) as Error, count: FillRetry.maxAttempts - 1)
        let inv = ScriptedInventory(pages: (1...3).map { page($0) },
                                    errors: [2: [URLError(.cancelled)] + dropped])
        _ = try await inv.loadFirstPage()
        let cutOffs = PageLog()
        let outcome = await InventoryFill.run(inv, sleep: { _ in },
                                              onCutOff: { await cutOffs.record([], $0 ?? 0) }) { _, _ in }
        XCTAssertEqual(outcome, .failed(.transport(status: -1), urlErrorCode: -1005))
        XCTAssertEqual(outcome.urlErrorCode, -1005)
        XCTAssertEqual(outcome.failure as? InventoryError, .transport(status: -1))
        let codes = await cutOffs.counts
        XCTAssertEqual(codes, [-999])

        // A cancelled task is a cut-off with no URL code, and an InventoryError carries none.
        let quiet = ScriptedInventory(pages: (1...3).map { page($0) },
                                      errors: [2: [CancellationError()] + Array(repeating: InventoryError.serviceUnavailable(status: 503) as Error, count: FillRetry.maxAttempts - 1)])
        _ = try await quiet.loadFirstPage()
        let none = PageLog()
        let ended = await InventoryFill.run(quiet, sleep: { _ in },
                                            onCutOff: { await none.record([], $0 ?? 0) }) { _, _ in }
        XCTAssertEqual(ended, .failed(.serviceUnavailable(status: 503)))
        XCTAssertNil(ended.urlErrorCode)
        let handed = await none.counts
        XCTAssertEqual(handed, [0], "handed on once, with no code")
    }

    /// Loop task 33: the fill's own task cancelled while a page is out still ends it as
    /// cancelled at once: not asked again, and no cut-off handed on.
    func test_theFillsOwnCancellationIsNotACutOff() async throws {
        let inv = try await inventory(pages: 50, latency: .milliseconds(20))
        let cutOffs = PageLog()
        let task = Task {
            await InventoryFill.run(inv, sleep: { _ in XCTFail("a stop is not waited out") },
                                    onCutOff: { _ in await cutOffs.record([], 0) }) { _, _ in }
        }
        try await Task.sleep(for: .milliseconds(50))
        task.cancel()
        let outcome = await task.value
        XCTAssertEqual(outcome, .cancelled)
        let handedOn = await cutOffs.counts.count
        XCTAssertEqual(handedOn, 0)
    }

    /// Loop task 33: cut-offs and passing failures on one page share its four attempts, and
    /// the fill ends on the last one's reason: a real failure is said as before.
    func test_aPageCutOffThenDroppedEndsOnTheDroppedConnection() async throws {
        let inv = try await inventory(pages: 3, failures: [2: [.cancelled, .transport(status: -1), .transport(status: -1), .transport(status: -1)]])
        let outcome = await InventoryFill.run(inv, sleep: { _ in }) { _, _ in }
        XCTAssertEqual(outcome, .failed(.transport(status: -1)))
        let loaded = await inv.loaded.count
        XCTAssertEqual(loaded, 3)
    }

    /// V2.1-PLAN.md, item 2 (b): a fill that stopped at the cap, run again, carries on from
    /// where it stopped and loads another cap's worth. It counted what was loaded against the
    /// same cap and stopped at once, having asked for nothing.
    func test_aCappedFillRunAgainCarriesOnFromWhereItStopped() async throws {
        let inv = try await inventory(pages: 10)
        let first = await InventoryFill.run(inv, maxDevices: 12) { _, _ in }
        XCTAssertEqual(first, .capped)
        let log = PageLog()
        let again = await InventoryFill.run(inv, maxDevices: 12) { await log.record($0, $1) }
        XCTAssertEqual(again, .capped, "another cap's worth, with more still to come")
        let counts = await log.counts
        XCTAssertEqual(counts, [15, 18, 21, 24], "pages five to eight, after the four already loaded")
        let fetches = await inv.fetches
        XCTAssertEqual(fetches, 7, "nothing asked for twice")
    }

    /// Whether a search may be part of a serial, for the offer to load the rest (item 2 (c)).
    func test_partOfASerialIsLettersAndDigitsWithADigitOrDigitsAndHyphens() {
        for serial in ["5CG", "5cg12", "C02XK1", " PF3ABC12 ", "F4GZ1234ABCD", "0000-0013-3482", "2711-9077"] {
            XCTAssertTrue(DeviceSearch.looksLikePartOfASerial(serial), serial)
        }
        for other in ["", "5C", "ABC", "LT-FIELD-207", "jane@contoso.com", "raj patel", "Ünï123", "PC 01", "LT-207", "---"] {
            XCTAssertFalse(DeviceSearch.looksLikePartOfASerial(other), other)
        }
    }

    /// Which failures mean Graph refused the next-page link itself, so carrying on reads
    /// from the first page (Q16): a lasting 4xx, not a timeout, a role, throttling or a
    /// challenge.
    func test_aLastingFourHundredRefusesTheLinkAndNothingElseDoes() {
        for status in [400, 404, 410, 422, 499] {
            XCTAssertTrue(InventoryError.transport(status: status).refusesTheLink, String(status))
        }
        let others: [InventoryError] = [
            .transport(status: 408), .transport(status: -1), .transport(status: 302), .transport(status: 500),
            .notAuthorized, .consentRequired, .throttled(retryAfter: 5), .serviceUnavailable(status: 503),
            .decodeFailure, .cancelled
        ]
        for error in others {
            XCTAssertFalse(error.refusesTheLink, String(describing: error))
        }
    }

    func test_theDefaultCapIsFiftyThousandDevices() {
        // In devices, not pages, so the page size cannot quietly change it. Pinned so that
        // a change is a deliberate decision with this test in front of it.
        XCTAssertEqual(InventoryFill.defaultMaxDevices, 50_000)
    }
}
