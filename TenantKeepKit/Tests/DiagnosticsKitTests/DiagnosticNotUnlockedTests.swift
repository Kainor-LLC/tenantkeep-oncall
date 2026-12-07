import XCTest
@testable import DiagnosticsKit

/// Loop task 46: background work that did not start because the phone had not been unlocked
/// since it restarted is recorded as its own outcome. It is a failure, so it is kept in the
/// failure ring and named in the summary, and the report says it in those words rather than
/// as a sign-in or connection problem.
final class DiagnosticNotUnlockedTests: XCTestCase {

    func test_aSkipBeforeTheFirstUnlockIsReportedAsItself() async {
        let recorder = DiagnosticsRecorder()
        await recorder.record(.tokenSilent, .notUnlockedSinceRestart)
        let events = await recorder.recentEvents()
        XCTAssertEqual(events.count, 1)
        XCTAssertEqual(events.first?.outcome, .notUnlockedSinceRestart)
        XCTAssertTrue(events.first?.reportLine.contains("tokenSilent  notUnlockedSinceRestart") ?? false,
                      events.first?.reportLine ?? "")

        let report = await recorder.buildReport(
            environment: DiagnosticEnvironment(appVersion: "2.1", buildNumber: "20", osVersion: "27.1", deviceModel: "iPhone", tenantId: nil),
            includeTenantId: false)
        XCTAssertTrue(report.contains("Failure summary: 1 failure of 1 kind"), report)
        XCTAssertTrue(report.contains("notUnlockedSinceRestart"), report)
    }

    func test_theOutcomeKeepsItsNameWhenEncoded() throws {
        XCTAssertEqual(DiagnosticOutcome.notUnlockedSinceRestart.rawValue, "notUnlockedSinceRestart")
        let data = try JSONEncoder().encode(DiagnosticOutcome.notUnlockedSinceRestart)
        XCTAssertEqual(try JSONDecoder().decode(DiagnosticOutcome.self, from: data), .notUnlockedSinceRestart)
    }
}
