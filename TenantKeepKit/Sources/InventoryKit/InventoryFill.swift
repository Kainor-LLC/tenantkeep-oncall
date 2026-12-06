import Foundation
import AuthKit

// Filling the inventory to completion, so search covers the whole tenant.
//
// The bug this fixes: search is client-side over the pages loaded so far, because Graph's
// `managedDevices` has no usable server-side name search (`$filter` supports `eq` and a
// little `startswith`, no `contains`, and `$search` is unsupported on the resource). On a
// tenant large enough that the administrator has not scrolled to the end, searching for a
// device that EXISTS returned nothing, and that never read as "still loading", it read as
// "this app cannot find my machine". It got worse the bigger the customer.
//
// THE SHAPE. The first page renders immediately, then this pages onward in the background,
// in larger pages, until exhausted or capped, and each page's new devices are merged into
// the list as it lands. The UI says "still loading" while it runs, because the actual defect
// was that an empty result during a partial load was a lie.
//
// One pager at a time. `DeviceInventoryService` is an actor, but `loadNextPage` reads the
// next link, suspends on the fetch, then appends, so two concurrent callers read the same
// link and append the same page twice. While a fill is running it must be the only thing
// paging; the list model enforces that by making its manual "load more" a no-op meanwhile.

public enum InventoryFill {

    /// Devices before stopping, not pages: a cap in pages meant whatever the page size
    /// made it, and at 50 pages of 100 a 20,000-device tenant was a quarter searchable.
    /// Beyond this the search UI says "not all loaded", and the list asks Graph directly.
    public static let defaultMaxDevices = 50_000

    public enum Outcome: Sendable, Equatable {
        /// Every page loaded. Search results are complete.
        case complete
        /// Stopped at the cap with pages remaining. Search is NOT complete, and the UI
        /// must say so rather than showing an empty result as if it were an answer.
        case capped
        /// The fill's own task was cancelled: the caller stopped it, as a refresh does. Or
        /// the inventory's session ended under it (`InventoryClosed`), as a sign-out or a
        /// switch ends it.
        case cancelled
        /// A page's request kept being cut off under the fill (cancelled while the fill's own
        /// task was not, as at the Intune App SDK's restart) until its retries ran out. Not a
        /// failure and not the caller's stop: everything loaded is kept, and running the fill
        /// again carries on from the same next link (loop task 33).
        case cutOff
        /// A page failed after its retries. Everything loaded so far is kept and usable.
        /// `urlErrorCode` is the URL system's code when the last attempt failed with one
        /// (-1005 a dropped connection, -1001 a timeout), for the diagnostics report: the
        /// `InventoryError` alone says only that the connection failed.
        case failed(InventoryError, urlErrorCode: Int? = nil)
        /// The sign-in refused a page's token: the session ended, nobody is signed in, or it
        /// needs a prompt or a permission. Never asked again, and handed on as the sign-in
        /// said it, the error a first page meets the same way, so the list says what it says
        /// there. Everything loaded so far is kept.
        case signInRefused(AuthError)
    }

    /// Pages onward from wherever `inventory` currently is, calling `onPage` after every
    /// page with the devices that page added and how many are loaded in all, so the caller
    /// merges a page rather than re-sorting everything as results arrive.
    ///
    /// Expects `loadFirstPage` to have been called already: the first page is what the user
    /// is looking at, and it is fetched on the foreground path with its own error handling.
    ///
    /// A page that fails for a passing reason (a dropped connection, a 5xx, a 429) is asked
    /// for again, as `FillRetry` says: up to three more times, waiting as long as Graph
    /// asked, and stopping instead when Graph asks for longer than a minute. A page that
    /// fails four times, or for a lasting reason, stops the fill: whatever is loaded stays,
    /// the manual "load more" remains, and search says it is incomplete. A token the sign-in
    /// refused stops it at once (`signInRefused`).
    ///
    /// A page whose request is cut off (`URLError.cancelled`, a `CancellationError`, or the
    /// inventory's own `cancelled`) is told apart by the fill's own task. Cancelled, the
    /// caller stopped the fill (a refresh or a new load cancels it before anything else) and
    /// it ends `cancelled` at once. Not cancelled, something else cut the request off under a
    /// fill nobody stopped, and the page is a passing failure like a dropped connection,
    /// asked again under the same `FillRetry` rules; its retries used up on a cut-off end
    /// the fill `cutOff`. Swift sets a task's cancellation only when that task, or one it
    /// belongs to, is cancelled, and never clears it, while cancelling a URL request or
    /// invalidating its session does not touch it, so the flag answers which one happened.
    /// `onCutOff` is called once for each page cut off, the first time, not once per retry,
    /// with the URL system's code when the cut-off was one (-999), nil for a cancelled task.
    /// A read of an inventory whose session has ended (`InventoryClosed`, after a sign-out or
    /// a switch) is a stop as well, whatever the task: it ends `cancelled` at once, with no
    /// `onCutOff` and no wait.
    ///
    /// Run again after it stopped, it carries on from the inventory's next link, never the
    /// first page. After stopping at the cap it is given another cap's worth, so asking for
    /// the rest of a capped list loads more (V2.1-PLAN.md, item 2): it used to count what
    /// was loaded against the same cap and stop again at once, having loaded nothing.
    public static func run(
        _ inventory: any DeviceInventoryProviding,
        maxDevices: Int = defaultMaxDevices,
        sleep: @Sendable (TimeInterval) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
        onCutOff: @Sendable (_ urlErrorCode: Int?) async -> Void = { _ in },
        onPage: @Sendable (_ added: [ManagedDeviceSummary], _ total: Int) async -> Void
    ) async -> Outcome {
        var total = (try? await inventory.cachedDevices().count) ?? 0
        let cap = total >= maxDevices ? total + maxDevices : maxDevices
        var failures = 0
        // Whether this page's cut-off has been handed to `onCutOff` yet.
        var cutOffSaid = false

        while total < cap {
            if Task.isCancelled { return .cancelled }
            do {
                guard try await inventory.hasMore() else { return .complete }
                guard let page = try await inventory.loadNextPage() else { return .complete }
                failures = 0
                cutOffSaid = false
                total += page.devices.count
                await onPage(page.devices, total)
            } catch let refusal as AuthError where Self.stopsTheFill(refusal) {
                // Before Q17b these became a transport failure and were asked again three
                // times, and the list said the connection had failed.
                return .signInRefused(refusal)
            } catch is InventoryClosed {
                // The inventory's session ended (a sign-out or a switch closed it): a stop,
                // as the fill's own task cancelled is, not a cut-off to ask again. Before
                // this, the page cut off by the close was waited on and asked again, and the
                // next read found nobody signed in and said so (loop task 33's first review,
                // R1-1).
                return .cancelled
            } catch {
                // A dropped connection, a timeout or a body cut off arrives as the URL
                // system's own error, or as a body that does not parse, never as an
                // InventoryError. Each is as passing as a 5xx. Before the second review
                // (R2-2, 2026-11-24) these ended the fill on the first one.
                let failure = (error as? InventoryError) ?? Self.failure(from: error)
                let cutOff = failure == .cancelled
                if cutOff {
                    // Stopped by its caller: nothing more to do. Otherwise the request was cut
                    // off under a fill nobody stopped, and it passes (loop task 33).
                    if Task.isCancelled { return .cancelled }
                    if !cutOffSaid {
                        cutOffSaid = true
                        await onCutOff(Self.urlErrorCode(of: error))
                    }
                }
                failures += 1
                guard let problem = cutOff ? .transient : failure.fillRetryProblem,
                      let wait = FillRetry.wait(after: problem, failures: failures) else {
                    // The last attempt's reason is the one the fill ends on.
                    return cutOff ? .cutOff : .failed(failure, urlErrorCode: Self.urlErrorCode(of: error))
                }
                do {
                    try await sleep(wait)
                } catch {
                    return .cancelled
                }
            }
        }

        // At the cap. Only "capped" if something actually remains, a tenant of exactly
        // maxDevices devices is complete, not cut off.
        let more = (try? await inventory.hasMore()) ?? true
        return more ? .capped : .complete
    }

    /// Whether the sign-in's refusal of a page's token stops the fill. Every one does but
    /// `underlying`, which is the sign-in library's own failure, a dropped connection among
    /// them, and is asked again as a transport failure, as before.
    static func stopsTheFill(_ refusal: AuthError) -> Bool {
        if case .underlying = refusal { return false }
        return true
    }

    /// The URL system's code for an error that is a `URLError`: a number only. Nil for any
    /// other error. The diagnostics report allowlists it again.
    static func urlErrorCode(of error: Error) -> Int? {
        (error as? URLError)?.code.rawValue
    }

    /// What a failure that is not an `InventoryError` means to the fill: a cancelled
    /// request or task is a cancellation, and anything else (the URL system's errors, a body
    /// that does not parse) is a transport failure, which the fill asks again for.
    ///
    /// Public so the device list records a first page or a page by hand that failed this way
    /// by the same meaning, rather than as unknown (loop task 32): the service lets these
    /// out as they are, and the Mac's list and the search across organizations word them
    /// from that. To the fill a cancellation is a request cut off or its own stop, which it
    /// tells apart by its own task (loop task 33).
    public static func failure(from error: Error) -> InventoryError {
        if error is InventoryClosed { return .cancelled }
        if let url = error as? URLError, url.code == .cancelled { return .cancelled }
        if error is CancellationError { return .cancelled }
        return .transport(status: -1)
    }
}


extension InventoryFill.Outcome {
    /// The error the fill stopped on, nil when it did not stop on one.
    public var failure: Error? {
        switch self {
        case .failed(let error, _): return error
        case .signInRefused(let refusal): return refusal
        case .complete, .capped, .cancelled, .cutOff: return nil
        }
    }

    /// The URL system's code the fill stopped on, nil when it did not stop on one.
    public var urlErrorCode: Int? {
        if case .failed(_, let code) = self { return code }
        return nil
    }
}

extension InventoryError {
    /// A refusal of the request rather than of the person: a 400, 404 or other 4xx that is
    /// not a timeout, as for a next-page link Graph no longer takes. Asking for that link
    /// again fails the same way, so carrying on reads the tenant again from the first page,
    /// as People does. A role (401, 403), throttling (429) and a claims challenge have their
    /// own cases, and a 408 is a timeout, which passes.
    public var refusesTheLink: Bool {
        if case .transport(let status) = self { return (400..<500).contains(status) && status != 408 }
        return false
    }

    /// Whether a fill should ask for the page again: throttling, a dropped connection or a
    /// 5xx. A refusal (consent, a role, a malformed request) is not going to change.
    var fillRetryProblem: FillRetry.Problem? {
        switch self {
        case .throttled(let retryAfter):              return .throttled(retryAfter: retryAfter)
        case .serviceUnavailable:                     return .transient
        case .transport(let status) where status < 0 || status >= 500: return .transient
        default:                                      return nil
        }
    }
}
