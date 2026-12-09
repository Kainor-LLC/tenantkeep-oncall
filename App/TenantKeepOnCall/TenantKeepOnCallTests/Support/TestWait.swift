import XCTest

// The app tests' one wait on a condition (T4, 2026-12-08, from L2b's review).
//
// Every file had its own `settle`, and most returned silently at their deadline, so a wait
// that never held showed up as a confusing assertion further on, or as a hang. Each copy now
// calls `waitFor`, with the deadline it had, and the test fails at the line that waited.
//
// `pauseUntil` is the other kind, kept apart on purpose: a pause that may end early, for a
// test that waits to see that nothing happens, where reaching the deadline is the expected
// outcome and the assertions after it say what should be true.

/// Waits, a little at a time, until `done` holds. Fails the test at the caller's `file` and
/// `line` when `limit` passes first. `meanwhile` runs between one look and the next (a window
/// laid out, the run loop turned), before each pause of `step`.
func waitFor(within limit: Duration = .seconds(3),
             every step: Duration = .milliseconds(5),
             file: StaticString = #filePath, line: UInt = #line,
             meanwhile: () -> Void = {},
             _ done: () async -> Bool) async {
    if await pauseUntil(within: limit, every: step, meanwhile: meanwhile, done) { return }
    XCTFail("waited \(limit) and what the test waits for never held", file: file, line: line)
}

/// Waits, a little at a time, until `done` holds or `limit` passes, and says which. Never
/// fails a test: for a wait where the deadline passing is what the test expects.
@discardableResult
func pauseUntil(within limit: Duration,
                every step: Duration = .milliseconds(5),
                meanwhile: () -> Void = {},
                _ done: () async -> Bool) async -> Bool {
    let deadline = ContinuousClock.now + limit
    while ContinuousClock.now < deadline {
        if await done() { return true }
        meanwhile()
        try? await Task.sleep(for: step)
    }
    return await done()
}
