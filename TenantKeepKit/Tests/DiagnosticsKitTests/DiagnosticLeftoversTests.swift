import XCTest
import AuthKit
@testable import DiagnosticsKit

// C10c, the diagnostics leftovers DiagnosticsKit holds. By value:
//
// 1. Folding repeats (decided by Connor 2026-12-09): identical events in a row are one entry
//    with the count and the first and last time; older, different events stay. A run, a run
//    broken by a different event, and the email's limit reached with and without folding.
// 3. A demo mark on an event, its line and the summary (C10b review R1-5).
// 4. The share action's name as a parameter of the email body (C10b review R2-2).
// 5. The token request note carries the whole detail of its own request's failure, which
//    the Mac's session line reads (C10b review R2-1); the Mac's use is in TenantKeepMacTests.

final class DiagnosticLeftoversTests: XCTestCase {

    private let environment = DiagnosticEnvironment(
        appVersion: "2.2", buildNumber: "1", osVersion: "macOS 27.1", deviceModel: "Mac15,3", tenantId: nil)

    /// 2026-12-09T08:10:00Z.
    private let t0 = Date(timeIntervalSince1970: 1_796_803_800)

    private func lines(_ text: String) -> [String] {
        text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    }

    /// `event` recorded at `date`: the type sets its own time, so the encoded form is used.
    private func at(_ date: Date, _ event: DiagnosticEvent) throws -> DiagnosticEvent {
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(event)) as? [String: Any])
        object["timestamp"] = date.timeIntervalSinceReferenceDate
        return try JSONDecoder().decode(DiagnosticEvent.self, from: JSONSerialization.data(withJSONObject: object))
    }

    private func offline(ms: Int? = nil, correlation: String? = nil, demo: Bool = false) -> DiagnosticEvent {
        DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, durationMs: ms,
                        correlationId: correlation, urlErrorCode: -1009, demo: demo)
    }

    private func iso(_ date: Date) -> String { ISO8601DateFormatter().string(from: date) }

    private func report(_ events: [DiagnosticEvent], folding: Bool, capacity: Int = 250) async -> String {
        let recorder = DiagnosticsRecorder(capacity: capacity)
        for event in events { await recorder.record(event) }
        return await recorder.buildReport(environment: environment, includeTenantId: false, foldingRepeats: folding)
    }

    // MARK: - 1. folding

    func test_aRunOfRepeatsIsOneEntryWithTheCountAndTheFirstAndLastTime() async throws {
        let first = t0
        let last = t0.addingTimeInterval(6 * 3600 + 45 * 60)
        XCTAssertEqual(iso(last), "2026-12-09T14:55:00Z")
        var events: [DiagnosticEvent] = []
        for i in 0..<212 {
            let when = i == 211 ? last : first.addingTimeInterval(Double(i) * 60)
            let correlation = "00000000-0000-4000-8000-" + String(repeating: "0", count: 9) + String(1000 + i).suffix(3)
            events.append(try at(when, offline(ms: i, correlation: correlation)))
        }

        let all = lines(await report(events, folding: true))
        let failures = all.filter { $0.hasPrefix("[F") }

        // The newest's duration and correlation ID.
        XCTAssertEqual(failures, [
            "[F1] 2026-12-09T08:10:00Z to 2026-12-09T14:55:00Z, 212 times  tokenSilent  transportError  urlError=-1009  ms=211"
                + "  correlation-id=00000000-0000-4000-8000-000000000211"
        ])
        // The summary and the heading still count each one.
        XCTAssertTrue(all.contains { $0.hasPrefix("[G1] 212x  tokenSilent  transportError  urlError=-1009  newest=") },
                      all.joined(separator: "\n"))
        XCTAssertTrue(all.contains("== Recent events: 212 failures in 1 line of max 250, 0 successes of max 250 =="),
                      all.joined(separator: "\n"))
    }

    func test_aRepeatBrokenByADifferentEventIsTwoRunsAndTheOtherStays() async throws {
        let refused = DiagnosticEvent(operation: .graphRead, outcome: .notAuthorized, httpStatus: 403,
                                      endpointTemplate: "/v1.0/users")
        let events = [
            try at(t0, offline()), try at(t0.addingTimeInterval(60), offline()),
            try at(t0.addingTimeInterval(120), refused),
            try at(t0.addingTimeInterval(180), offline()), try at(t0.addingTimeInterval(240), offline()),
            try at(t0.addingTimeInterval(300), offline()),
        ]

        let failures = lines(await report(events, folding: true)).filter { $0.hasPrefix("[F") }

        XCTAssertEqual(failures, [
            "[F1] 2026-12-09T08:13:00Z to 2026-12-09T08:15:00Z, 3 times  tokenSilent  transportError  urlError=-1009",
            "[F2] 2026-12-09T08:12:00Z  graphRead  notAuthorized  http=403  endpoint=/v1.0/users",
            "[F3] 2026-12-09T08:10:00Z to 2026-12-09T08:11:00Z, 2 times  tokenSilent  transportError  urlError=-1009",
        ])
    }

    func test_aSuccessBetweenTwoIdenticalFailuresDoesNotPartThem() async throws {
        let events = [
            try at(t0, offline()),
            try at(t0.addingTimeInterval(60), DiagnosticEvent(operation: .graphRead, outcome: .success)),
            try at(t0.addingTimeInterval(120), offline()),
        ]
        let all = lines(await report(events, folding: true))
        XCTAssertEqual(all.filter { $0.hasPrefix("[F") },
                       ["[F1] 2026-12-09T08:10:00Z to 2026-12-09T08:12:00Z, 2 times  tokenSilent  transportError  urlError=-1009"])
        XCTAssertEqual(all.filter { $0.hasPrefix("[S") }, ["[S1] 2026-12-09T08:11:00Z  graphRead  success"])
    }

    func test_identicalMeansTheSameKindOutcomeAndCodes() {
        func key(_ e: DiagnosticEvent) -> DiagnosticReportText.FoldKey? { DiagnosticReportText.FoldKey(e) }
        let base = offline()
        XCTAssertNotNil(key(base))
        // Only the time, the duration, the request id and the correlation ID may differ.
        XCTAssertEqual(key(base), key(offline(ms: 40, correlation: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")))
        XCTAssertEqual(key(base), key(DiagnosticEvent(operation: .tokenSilent, outcome: .transportError,
                                                      graphRequestId: "11111111-2222-4333-8444-555555555555", urlErrorCode: -1009)))
        // Anything else parts them.
        let different: [DiagnosticEvent] = [
            DiagnosticEvent(operation: .signIn, outcome: .transportError, urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .userCancelled, urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, urlErrorCode: -1005),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, httpStatus: 503, urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, endpointTemplate: "/v1.0/x", urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, devicePlatform: "macOS", urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, msalErrorCode: -50000, urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, aadErrorCode: "AADSTS50076", urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, oauthError: "invalid_grant", urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, brokerInvolved: false, urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, graphErrorCode: "InvalidRequest", urlErrorCode: -1009),
            DiagnosticEvent(operation: .tokenSilent, outcome: .transportError, urlErrorCode: -1009, sentToGraph: false),
            DiagnosticEvent(operation: .signIn, outcome: .registrationRefused, registrationRefusal: .notAllowedOnReadApp([])),
            offline(demo: true),
        ]
        for event in different {
            XCTAssertNotEqual(key(base), key(event), event.reportLine)
        }
        // A line that names a client's call is never folded.
        XCTAssertNil(key(DiagnosticEvent(operation: .graphRead, outcome: .throttled, graphCallId: 4)))
        XCTAssertNil(key(DiagnosticEvent(operation: .graphRead, outcome: .throttled, outcomeOfGraphCall: 4)))
    }

    func test_linesThatNameACallAreNeverFolded() async throws {
        let events = try (0..<3).map {
            try at(t0.addingTimeInterval(Double($0)), DiagnosticEvent(operation: .graphRead, outcome: .throttled, httpStatus: 429,
                                                                      endpointTemplate: "/v1.0/users", graphCallId: 100 + $0))
        }
        let failures = lines(await report(events, folding: true)).filter { $0.hasPrefix("[F") }
        XCTAssertEqual(failures.count, 3)
        XCTAssertFalse(failures.contains { $0.contains(" times  ") })
    }

    func test_withoutFoldingTheReportIsAsBefore() async throws {
        let events = try (0..<5).map { try at(t0.addingTimeInterval(Double($0) * 60), offline()) }
        let all = lines(await report(events, folding: false))
        XCTAssertEqual(all.filter { $0.hasPrefix("[F") }.count, 5)
        XCTAssertFalse(all.contains { $0.contains(" times  ") })
    }

    /// The phone's Diagnostics page and Send Feedback, and the Mac, all call `buildReport`
    /// with no folding argument, so the phone and the Mac read the same (C10c R1-1).
    func test_aReportBuiltAsThePhoneBuildsItFoldsARun() async throws {
        let recorder = DiagnosticsRecorder()
        for i in 0..<120 { await recorder.record(try at(t0.addingTimeInterval(Double(i) * 60), offline())) }
        let text = await recorder.buildReport(environment: environment, includeTenantId: false)
        XCTAssertEqual(lines(text).filter { $0.hasPrefix("[F") },
                       ["[F1] 2026-12-09T08:10:00Z to 2026-12-09T10:09:00Z, 120 times  tokenSilent  transportError  urlError=-1009"])
        XCTAssertEqual(DiagnosticReportText.emailBody(fromFullReport: text, eventLimit: 40)
                        .split(separator: "\n").filter { $0.hasPrefix("[F") }.count, 1)
    }

    /// The email keeps 40 entries. Folded, 45 repeats and 5 different failures are 6 entries,
    /// under the limit; unfolded, the same 50 are trimmed to 40.
    func test_theEmailLimitReachedWithAndWithoutFolding() async throws {
        var events: [DiagnosticEvent] = []
        for i in 0..<45 { events.append(try at(t0.addingTimeInterval(Double(i)), offline(ms: i))) }
        for i in 0..<5 {
            events.append(try at(t0.addingTimeInterval(Double(100 + i)),
                                 DiagnosticEvent(operation: .graphRead, outcome: .throttled, httpStatus: 429,
                                                 endpointTemplate: "/v1.0/x\(i)")))
        }

        let folded = await report(events, folding: true)
        let foldedBody = DiagnosticReportText.trimmedForEmail(folded, eventLimit: 40)
        XCTAssertEqual(foldedBody, folded, "nothing trimmed")
        XCTAssertEqual(lines(foldedBody).filter { $0.hasPrefix("[F") }.count, 6)
        XCTAssertTrue(foldedBody.contains(", 45 times  tokenSilent"))

        let unfolded = await report(events, folding: false)
        let unfoldedBody = DiagnosticReportText.trimmedForEmail(unfolded, eventLimit: 40)
        XCTAssertEqual(lines(unfoldedBody).filter { $0.hasPrefix("[F") }.count, 40)
        XCTAssertTrue(unfoldedBody.contains("[!] Trimmed for email: showing 40 of 50 failures"))

        // Folded and still past the limit: 45 different failures, then a run of 10.
        var many: [DiagnosticEvent] = []
        for i in 0..<45 {
            many.append(try at(t0.addingTimeInterval(Double(i)),
                               DiagnosticEvent(operation: .graphRead, outcome: .throttled, endpointTemplate: "/v1.0/y\(i)")))
        }
        for i in 0..<10 { many.append(try at(t0.addingTimeInterval(Double(200 + i)), offline())) }
        let body = DiagnosticReportText.trimmedForEmail(await report(many, folding: true), eventLimit: 40)
        XCTAssertEqual(lines(body).filter { $0.hasPrefix("[F") }.count, 40)
        // 40 entries kept: the run of 10 and 39 others, 49 failures of the 55 the full report's
        // heading counts in its 46 lines. The body's heading counts what the body carries
        // (C10d R1-4), and the trimmed line how many there were.
        XCTAssertTrue(body.contains("== Recent events: 49 failures in 40 lines of max 250, 0 successes of max 250 =="), body)
        XCTAssertFalse(body.contains("55 failures in 46 lines"), body)
        XCTAssertTrue(body.contains("[!] Trimmed for email: showing 49 of 55 failures and 0 of 0 successes"), body)
        XCTAssertTrue(lines(body).first { $0.hasPrefix("[F1] ") }?.contains(", 10 times  tokenSilent") ?? false, body)
    }

    /// A run longer than the ring (C10c R2-1): the ring folds it as it fills, so the entry has
    /// every event's count and the first one's time.
    func test_aRunLongerThanTheRingKeepsItsCountAndFirstTime() async throws {
        let events = try (0..<15).map { try at(t0.addingTimeInterval(Double($0)), offline()) }
        let all = lines(await report(events, folding: true, capacity: 10))
        XCTAssertEqual(all.filter { $0.hasPrefix("[F") },
                       ["[F1] 2026-12-09T08:10:00Z to 2026-12-09T08:10:14Z, 15 times  tokenSilent  transportError  urlError=-1009"])
        XCTAssertTrue(all.contains("== Recent events: 15 failures in 1 line of max 10, 0 successes of max 10 =="),
                      all.joined(separator: "\n"))
        XCTAssertTrue(all.contains { $0.hasPrefix("[G1] 15x  tokenSilent  transportError  urlError=-1009  newest=2026-12-09T08:10:14Z") },
                      all.joined(separator: "\n"))
    }

    /// C10b's review R1-4, as the phone and the Mac record it (a recorder of the default size):
    /// one different failure, then 212 identical offline failures. The different one stays,
    /// and the run says 212 times from the first one's time (C10c R2-1).
    func test_anOlderDifferentFailureOutlivesARunLongerThanTheRing() async throws {
        let refused = DiagnosticEvent(operation: .signIn, outcome: .notAuthorized, aadErrorCode: "AADSTS50076")
        let recorder = DiagnosticsRecorder()
        await recorder.record(try at(t0.addingTimeInterval(-60), refused))
        for i in 0..<212 {
            await recorder.record(try at(t0.addingTimeInterval(i == 211 ? 6 * 3600 + 45 * 60 : Double(i) * 60), offline()))
        }

        let all = lines(await recorder.buildReport(environment: environment, includeTenantId: false))
        XCTAssertEqual(all.filter { $0.hasPrefix("[F") }, [
            "[F1] 2026-12-09T08:10:00Z to 2026-12-09T14:55:00Z, 212 times  tokenSilent  transportError  urlError=-1009",
            "[F2] 2026-12-09T08:09:00Z  signIn  notAuthorized  aad=AADSTS50076",
        ])
        XCTAssertTrue(all.contains("== Failure summary: 213 failures of 2 kinds, most frequent first =="), all.joined(separator: "\n"))
        XCTAssertTrue(all.contains { $0.hasPrefix("[G1] 212x  tokenSilent  transportError  urlError=-1009  newest=") })
        XCTAssertTrue(all.contains { $0.hasPrefix("[G2] 1x  signIn  notAuthorized  aad=AADSTS50076  newest=") })
        XCTAssertTrue(all.contains("== Recent events: 213 failures in 2 lines of max 150, 0 successes of max 50 =="),
                      all.joined(separator: "\n"))

        // Without the report's folding, each entry the ring holds is a line: the run is 149 of
        // them, the oldest of which is the part the ring folded, and the sign-in failure is last.
        // The heading counts those lines (C10d).
        let unfoldedAll = lines(await recorder.buildReport(environment: environment, includeTenantId: false, foldingRepeats: false))
        XCTAssertTrue(unfoldedAll.contains("== Recent events: 213 failures in 150 lines of max 150, 0 successes of max 50 =="),
                      unfoldedAll.joined(separator: "\n"))
        let unfolded = unfoldedAll.filter { $0.hasPrefix("[F") }
        XCTAssertEqual(unfolded.count, 150)
        XCTAssertEqual(unfolded.last, "[F150] 2026-12-09T08:09:00Z  signIn  notAuthorized  aad=AADSTS50076")
        XCTAssertTrue(unfolded[148].hasPrefix("[F149] 2026-12-09T08:10:00Z to 2026-12-09T09:13:00Z, 64 times  tokenSilent"),
                      unfolded[148])
        let total = unfolded.reduce(0) { $0 + DiagnosticReportText.foldedCount(of: $1) }
        XCTAssertEqual(total, 213)

        // The email keeps 40 entries and both failures, and counts the run's events.
        let body = DiagnosticReportText.emailBody(fromFullReport: all.joined(separator: "\n"), eventLimit: 40)
        XCTAssertEqual(lines(body).filter { $0.hasPrefix("[F") }.count, 2)
        XCTAssertFalse(body.contains("[!] Trimmed for email"))
    }

    /// Until a ring is full it keeps each event as its own entry; a full ring with no two
    /// identical neighbours drops its oldest, as before.
    func test_aRingUnderItsSizeKeepsEachEventAndOneWithNoRepeatsDropsTheOldest() async throws {
        let recorder = DiagnosticsRecorder(capacity: 10)
        for i in 0..<10 { await recorder.record(try at(t0.addingTimeInterval(Double(i)), offline())) }
        let kept = await recorder.recentEvents()
        XCTAssertEqual(kept.count, 10)
        XCTAssertEqual(Set(kept.map(\.id)).count, 10)

        let distinct = DiagnosticsRecorder(capacity: 10)
        for i in 0..<11 {
            await distinct.record(try at(t0.addingTimeInterval(Double(i)),
                                         DiagnosticEvent(operation: .graphRead, outcome: .throttled, endpointTemplate: "/v1.0/d\(i)")))
        }
        let left = await distinct.recentEvents().map(\.endpointTemplate)
        XCTAssertEqual(left, (1..<11).map { "/v1.0/d\($0)" })
    }

    /// The successes' ring folds the same way.
    func test_theSuccessesRingFoldsARunToo() async throws {
        let recorder = DiagnosticsRecorder()
        for i in 0..<60 {
            await recorder.record(try at(t0.addingTimeInterval(Double(i) * 60),
                                         DiagnosticEvent(operation: .graphRead, outcome: .success, endpointTemplate: "/v1.0/admin/serviceAnnouncement")))
        }
        let all = lines(await recorder.buildReport(environment: environment, includeTenantId: false))
        XCTAssertEqual(all.filter { $0.hasPrefix("[S") },
                       ["[S1] 2026-12-09T08:10:00Z to 2026-12-09T09:09:00Z, 60 times  graphRead  success  endpoint=/v1.0/admin/serviceAnnouncement"])
        XCTAssertTrue(all.contains("== Recent events: 0 failures of max 150, 60 successes in 1 line of max 50 =="),
                      all.joined(separator: "\n"))
    }

    /// The heading's count agrees with the list under it (C10d, C10c-b's review R3-4): it says
    /// how many lines the list shows and how many events those lines stand for, whether the
    /// report folds or not, and whether the ring folded or not.
    func test_theHeadingCountsTheLinesTheListShows() async throws {
        let refused = DiagnosticEvent(operation: .signIn, outcome: .notAuthorized, aadErrorCode: "AADSTS50076")
        let small = DiagnosticsRecorder(capacity: 10)
        await small.record(try at(t0, refused))
        for i in 0..<25 { await small.record(try at(t0.addingTimeInterval(Double(60 + i)), offline())) }
        for i in 0..<3 {
            await small.record(try at(t0.addingTimeInterval(Double(120 + i)),
                                      DiagnosticEvent(operation: .graphRead, outcome: .success, endpointTemplate: "/v1.0/s")))
        }

        for folding in [true, false] {
            let all = lines(await small.buildReport(environment: environment, includeTenantId: false, foldingRepeats: folding))
            let failures = all.filter { $0.hasPrefix("[F") }
            let successes = all.filter { $0.hasPrefix("[S") }
            let failureEvents = failures.reduce(0) { $0 + DiagnosticReportText.foldedCount(of: $1) }
            let successEvents = successes.reduce(0) { $0 + DiagnosticReportText.foldedCount(of: $1) }
            XCTAssertEqual(failureEvents, 26)
            XCTAssertEqual(successEvents, 3)
            let heading = try XCTUnwrap(all.first { $0.hasPrefix("== Recent events: ") })
            func part(_ events: Int, _ listed: Int, _ word: String) -> String {
                listed == events
                    ? "\(events) \(word) of max 10"
                    : "\(events) \(word) in \(listed) \(listed == 1 ? "line" : "lines") of max 10"
            }
            XCTAssertEqual(heading, "== Recent events: \(part(failureEvents, failures.count, "failures")), "
                           + "\(part(successEvents, successes.count, "successes")) ==", "folding \(folding)")
            XCTAssertFalse(heading.contains("entries"), heading)
        }
        // Folded: the run is one line beside the sign-in failure. Not folded: the ring's ten
        // entries, the run in nine of them.
        let folded = lines(await small.buildReport(environment: environment, includeTenantId: false))
        XCTAssertTrue(folded.contains("== Recent events: 26 failures in 2 lines of max 10, 3 successes in 1 line of max 10 =="),
                      folded.joined(separator: "\n"))
        let plain = lines(await small.buildReport(environment: environment, includeTenantId: false, foldingRepeats: false))
        XCTAssertTrue(plain.contains("== Recent events: 26 failures in 10 lines of max 10, 3 successes of max 10 =="),
                      plain.joined(separator: "\n"))
    }

    // MARK: - 3. the demo mark

    func test_aDemoEventSaysSoOnItsLineAndInTheSummary() async {
        let demo = DiagnosticEvent(operation: .roleActivation, outcome: .badRequest, httpStatus: 400, demo: true)
        let live = DiagnosticEvent(operation: .roleActivation, outcome: .badRequest, httpStatus: 400)
        XCTAssertEqual(demo.demo, true)
        XCTAssertNil(live.demo)
        XCTAssertTrue(demo.reportLine.hasSuffix("  roleActivation  badRequest  http=400  demo=yes"), demo.reportLine)
        XCTAssertFalse(live.reportLine.contains("demo"))

        let recorder = DiagnosticsRecorder()
        await recorder.record(demo)
        await recorder.record(live)
        let text = await recorder.buildReport(environment: environment, includeTenantId: false)
        XCTAssertTrue(text.contains("2 failures of 2 kinds"), text)
        XCTAssertTrue(text.contains("[G1] 1x  roleActivation  badRequest  http=400  newest="), text)
        XCTAssertTrue(text.contains("[G2] 1x  roleActivation  badRequest  http=400  demo=yes  newest="), text)
    }

    func test_markedDemoKeepsTheEventAndOnlyMarksIt() async {
        let event = DiagnosticEvent(operation: .graphRead, outcome: .throttled, httpStatus: 429)
        let marked = event.markedDemo()
        XCTAssertEqual(marked.id, event.id)
        XCTAssertEqual(marked.timestamp, event.timestamp)
        XCTAssertEqual(marked.reportLine, event.reportLine + "  demo=yes")
        XCTAssertNil(event.markedDemo(false).demo)
        // The recorder's convenience call marks it too.
        let recorder = DiagnosticsRecorder()
        await recorder.record(.deviceListFirstPage, .success, demo: true)
        await recorder.record(.deviceListFirstPage, .success)
        let recorded = await recorder.recentEvents()
        XCTAssertEqual(recorded.map(\.demo), [true, nil])
    }

    func test_anEventEncodedBeforeTheMarkDecodesAsLive() throws {
        var object = try XCTUnwrap(JSONSerialization.jsonObject(
            with: JSONEncoder().encode(DiagnosticEvent(operation: .signIn, outcome: .userCancelled, demo: true))) as? [String: Any])
        XCTAssertEqual(object["demo"] as? Bool, true)
        object["demo"] = nil
        let decoded = try JSONDecoder().decode(DiagnosticEvent.self, from: JSONSerialization.data(withJSONObject: object))
        XCTAssertNil(decoded.demo)
        // A live event carries no field at all.
        let live = try XCTUnwrap(JSONSerialization.jsonObject(
            with: JSONEncoder().encode(DiagnosticEvent(operation: .signIn, outcome: .userCancelled))) as? [String: Any])
        XCTAssertNil(live["demo"])
    }

    /// Demo data sent nothing to Graph, so a live call's request id is never put on its line.
    func test_aDemoFailureTakesNoGraphRequestId() async {
        GraphResponseTracer.shared.recordFailure(requestId: "11111111-2222-4333-8444-555555555555", httpStatus: 503)
        defer { GraphResponseTracer.shared.clear() }
        let recorder = DiagnosticsRecorder()
        await recorder.record(DiagnosticEvent(operation: .graphRead, outcome: .serviceUnavailable, httpStatus: 503, demo: true))
        await recorder.record(DiagnosticEvent(operation: .graphRead, outcome: .serviceUnavailable, httpStatus: 503))
        let recorded = await recorder.recentEvents()
        XCTAssertNil(recorded[0].graphRequestId)
        XCTAssertEqual(recorded[1].graphRequestId, "11111111-2222-4333-8444-555555555555")
    }

    // MARK: - 4. the share action's name

    func test_theTrimmedLineNamesTheActionItIsGiven() async throws {
        let events = try (0..<5).map {
            try at(t0.addingTimeInterval(Double($0)),
                   DiagnosticEvent(operation: .graphRead, outcome: .throttled, endpointTemplate: "/v1.0/z\($0)"))
        }
        let full = await report(events, folding: false)

        let mac = DiagnosticReportText.emailBody(fromFullReport: full, eventLimit: 2, fullReportAction: "Copy Diagnostic Report")
        XCTAssertTrue(mac.contains("[!] Trimmed for email: showing 2 of 5 failures and 0 of 0 successes, newest first. Use Copy Diagnostic Report for the complete list."), mac)
        XCTAssertFalse(mac.contains("Share full report"))

        let phone = DiagnosticReportText.emailBody(fromFullReport: full, eventLimit: 2)
        XCTAssertTrue(phone.contains("newest first. Use Share full report for the complete list."), phone)
        XCTAssertEqual(DiagnosticReportText.phoneFullReportAction, "Share full report")
    }

    // MARK: - 5. the token request note

    func test_theNoteCarriesItsOwnRequestsDetail() {
        let note = TokenRequestNote()
        XCTAssertNil(note.detail)
        XCTAssertNil(note.urlErrorCode)
        let detail = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS50076",
                                       correlationId: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", urlErrorCode: -1009)
        note.noteFailure(detail)
        XCTAssertEqual(note.detail, detail)
        XCTAssertEqual(note.urlErrorCode, -1009, "the Graph call's code, as before")

        // A code alone, as before, notes no detail.
        let codeOnly = TokenRequestNote()
        codeOnly.noteFailure(urlErrorCode: -1005)
        XCTAssertEqual(codeOnly.urlErrorCode, -1005)
        XCTAssertNil(codeOnly.detail)
    }
}
