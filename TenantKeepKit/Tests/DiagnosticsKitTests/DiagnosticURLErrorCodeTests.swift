import XCTest
@testable import DiagnosticsKit

// Loop task 36. A network failure was recorded as `transportError` with no detail, so a report
// could not say whether the phone was offline (-1009), the connection dropped (-1005), the
// request timed out (-1001) or it was cut off (-999). The event now carries the URL system's
// code, a number in the range NSURLErrorDomain uses and nothing else, and the report shows it
// as `urlError=` on the event line and in the failure summary. These pin it by value.

final class DiagnosticURLErrorCodeTests: XCTestCase {

    private let environment = DiagnosticEnvironment(
        appVersion: "2.1", buildNumber: "18", osVersion: "iOS 27.1",
        deviceModel: "iPhone18,1", tenantId: nil)

    private func dropped(_ code: Int? = -1005) -> DiagnosticEvent {
        DiagnosticEvent(operation: .deviceListFirstPage, outcome: .transportError,
                        endpointTemplate: DiagnosticEndpoint.managedDevicesList,
                        durationMs: 42, urlErrorCode: code)
    }

    private func time(_ event: DiagnosticEvent) -> String {
        ISO8601DateFormatter().string(from: event.timestamp)
    }

    // MARK: - the allowlist

    func test_theEventKeepsOnlyCodesInTheURLSystemsRange() {
        for kept in [-1, -999, -1001, -1005, -1009, -1200, -3007, -3999] {
            XCTAssertEqual(dropped(kept).urlErrorCode, kept, String(kept))
        }
        for refused in [0, 1, 200, 403, 50002, -4000, -50002, Int.min, Int.max] {
            XCTAssertNil(dropped(refused).urlErrorCode, String(refused))
        }
        XCTAssertNil(dropped(nil).urlErrorCode)
    }

    func test_theCodeIsReadFromAURLErrorAndNothingElse() {
        XCTAssertEqual(DiagnosticEvent.urlErrorCode(of: URLError(.networkConnectionLost)), -1005)
        XCTAssertEqual(DiagnosticEvent.urlErrorCode(of: URLError(.notConnectedToInternet)), -1009)
        XCTAssertEqual(DiagnosticEvent.urlErrorCode(of: URLError(.timedOut)), -1001)
        XCTAssertEqual(DiagnosticEvent.urlErrorCode(of: URLError(.cancelled)), -999)
        // The same error as Foundation hands it over, and one that carries it underneath.
        XCTAssertEqual(DiagnosticEvent.urlErrorCode(of: NSError(domain: NSURLErrorDomain, code: -1005)), -1005)
        let wrapped = NSError(domain: "MSALErrorDomain", code: -50000,
                              userInfo: [NSUnderlyingErrorKey: NSError(domain: NSURLErrorDomain, code: -1001)])
        XCTAssertEqual(DiagnosticEvent.urlErrorCode(of: wrapped), -1001)
        // Any other error's code is not a URL code, whatever its number.
        XCTAssertNil(DiagnosticEvent.urlErrorCode(of: NSError(domain: "MSALErrorDomain", code: -1005)))
        XCTAssertNil(DiagnosticEvent.urlErrorCode(of: CancellationError()))
        XCTAssertNil(DiagnosticEvent.urlErrorCode(of: NSError(domain: NSURLErrorDomain, code: 5)))
    }

    // MARK: - the report

    func test_theEventLineShowsTheCodeAfterTheStatusAndBeforeTheEndpoint() {
        let event = dropped()
        XCTAssertEqual(event.reportLine,
                       time(event) + "  deviceListFirstPage  transportError  urlError=-1005  endpoint=/v1.0/deviceManagement/managedDevices  ms=42")
    }

    func test_anEventWithoutACodeReadsAsBefore() {
        let event = dropped(nil)
        XCTAssertEqual(event.reportLine,
                       time(event) + "  deviceListFirstPage  transportError  endpoint=/v1.0/deviceManagement/managedDevices  ms=42")
        let http = DiagnosticEvent(operation: .graphRead, outcome: .throttled, httpStatus: 429,
                                   endpointTemplate: DiagnosticEndpoint.managedDevicesList)
        XCTAssertEqual(http.reportLine,
                       time(http) + "  graphRead  throttled  http=429  endpoint=/v1.0/deviceManagement/managedDevices")
    }

    func test_theSummaryGroupsByCodeAndShowsIt() async {
        let r = DiagnosticsRecorder()
        await r.record(dropped(-1005))
        await r.record(dropped(-1009))
        await r.record(dropped(-1005))
        await r.record(dropped(nil))
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let summary = report.split(separator: "\n").map(String.init)
            .filter { $0.hasPrefix("[G") || $0.hasPrefix("== Failure summary") }
            .map { line -> String in
                guard let newest = line.range(of: "  newest=") else { return line }
                return String(line[..<newest.lowerBound])
            }
        XCTAssertEqual(summary, [
            "== Failure summary: 4 failures of 3 kinds, most frequent first ==",
            "[G1] 2x  deviceListFirstPage  transportError  urlError=-1005  endpoint=/v1.0/deviceManagement/managedDevices",
            "[G2] 1x  deviceListFirstPage  transportError  endpoint=/v1.0/deviceManagement/managedDevices",
            "[G3] 1x  deviceListFirstPage  transportError  urlError=-1009  endpoint=/v1.0/deviceManagement/managedDevices",
        ])
        // The event lines carry it too, newest first.
        let events = report.split(separator: "\n").map(String.init).filter { $0.hasPrefix("[F") }
        XCTAssertEqual(events.count, 4)
        XCTAssertFalse(events[0].contains("urlError="), events[0])
        XCTAssertTrue(events[1].contains("  transportError  urlError=-1005  endpoint="), events[1])
        XCTAssertTrue(events[2].contains("  transportError  urlError=-1009  endpoint="), events[2])
        // The safety sentence is unchanged and still above the events.
        XCTAssertTrue(report.contains("\n" + DiagnosticReportText.safetySentence + "\n"))
    }

    // MARK: - coding

    /// An event encoded before the field existed decodes, with no code; one with a code
    /// survives a round trip.
    func test_anEventEncodedWithoutTheFieldStillDecodes() throws {
        let event = dropped()
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(event)) as? [String: Any])
        XCTAssertEqual(object["urlErrorCode"] as? Int, -1005)
        let back = try JSONDecoder().decode(DiagnosticEvent.self, from: JSONEncoder().encode(event))
        XCTAssertEqual(back.urlErrorCode, -1005)
        XCTAssertEqual(back.reportLine, event.reportLine)

        object.removeValue(forKey: "urlErrorCode")
        let old = try JSONDecoder().decode(DiagnosticEvent.self, from: JSONSerialization.data(withJSONObject: object))
        XCTAssertNil(old.urlErrorCode)
        XCTAssertEqual(old.outcome, .transportError)
        XCTAssertEqual(old.durationMs, 42)
    }
}
