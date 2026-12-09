import XCTest

// The app tests' one wait, tested on its own (T5, from T4's review, R1-2 and R1-5). Every
// app test that waits on a condition goes through `waitFor` or `pauseUntil`
// (Support/TestWait.swift); if `waitFor` stopped failing at its deadline, every one of those
// waits would run out silently again, with nothing red. These hold what it does: fail at the
// caller's file and line when the condition never holds, stay quiet when it does, never fail
// from `pauseUntil`, and stop at once in a cancelled task.

@MainActor
final class TestWaitTests: XCTestCase {

    /// Expects a failure from this test at `line` of this file whose words contain `words`:
    /// the test fails if none is recorded. XCTExpectFailure takes every failure that matches,
    /// so two at that line would pass too; it does not count them. Any failure that does not
    /// match is an unexpected failure.
    private func expectOneFailure(at line: Int, saying words: String) {
        let options = XCTExpectedFailure.Options()
        options.issueMatcher = { issue in
            guard let location = issue.sourceCodeContext.location else { return false }
            return location.fileURL.lastPathComponent == "TestWaitTests.swift"
                && location.lineNumber == line
                && issue.compactDescription.contains(words)
        }
        XCTExpectFailure("the wait fails at the line that waited", options: options)
    }

    func testAWaitThatNeverHoldsFailsAtTheLineThatWaited() async {
        let waitLine = #line + 2
        expectOneFailure(at: waitLine, saying: "never held")
        await waitFor(within: .milliseconds(100)) { false }
    }

    func testAWaitThatNeverHoldsFailsAtTheLineItIsHanded() async {
        let handedLine: UInt = 4242
        expectOneFailure(at: Int(handedLine), saying: "never held")
        await waitFor(within: .milliseconds(100), line: handedLine) { false }
    }

    func testAWaitThatHoldsReturnsWithNoFailure() async {
        var looks = 0
        var between = 0
        let started = ContinuousClock.now
        await waitFor(within: .seconds(3), meanwhile: { between += 1 }) {
            looks += 1
            return looks == 3
        }
        XCTAssertEqual(looks, 3, "it stops looking once the condition holds")
        XCTAssertEqual(between, 2, "what runs meanwhile runs between one look and the next")
        XCTAssertLessThan(ContinuousClock.now - started, .seconds(1))
    }

    func testAPauseThatRunsOutSaysSoAndNeverFails() async {
        let started = ContinuousClock.now
        let held = await pauseUntil(within: .milliseconds(150)) { false }
        XCTAssertFalse(held)
        XCTAssertGreaterThanOrEqual(ContinuousClock.now - started, .milliseconds(150), "it waited its whole limit")
    }

    func testAPauseThatHoldsSaysSoEarly() async {
        let started = ContinuousClock.now
        let held = await pauseUntil(within: .seconds(5)) { true }
        XCTAssertTrue(held)
        XCTAssertLessThan(ContinuousClock.now - started, .seconds(1))
    }

    /// R1-5: a cancelled sleep returns at once, so a wait in a cancelled task spun to its
    /// deadline. It now stops at once, here cancelled while it waits.
    func testAPauseInACancelledTaskStopsAtOnce() async {
        let pause = Task { () -> (Bool, Duration) in
            let started = ContinuousClock.now
            let held = await pauseUntil(within: .seconds(10)) { false }
            return (held, ContinuousClock.now - started)
        }
        try? await Task.sleep(for: .milliseconds(100))
        pause.cancel()
        let (held, took) = await pause.value
        XCTAssertFalse(held)
        XCTAssertLessThan(took, .seconds(5), "a cancelled pause does not run to its ten-second limit")
    }

    /// R1-5, for `waitFor`: in a cancelled task it stops at once and still fails at the line
    /// that waited, saying it was cancelled.
    func testAWaitInACancelledTaskStopsAtOnceAndFails() async {
        let waitLine = #line + 4
        expectOneFailure(at: waitLine, saying: "cancelled")
        let wait = Task { () -> Duration in
            let started = ContinuousClock.now
            await waitFor(within: .seconds(10)) { false }
            return ContinuousClock.now - started
        }
        try? await Task.sleep(for: .milliseconds(100))
        wait.cancel()
        let took = await wait.value
        XCTAssertLessThan(took, .seconds(5), "a cancelled wait does not run to its ten-second limit")
    }
}
