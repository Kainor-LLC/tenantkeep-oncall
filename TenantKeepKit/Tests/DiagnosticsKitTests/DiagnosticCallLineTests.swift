import XCTest
import AuthKit
@testable import DiagnosticsKit

// C2, MASTER-TODO "After 2.1" item 18f, decided by Connor on 2026-12-07: one failure, one
// outcome. A screen's line for a read is the outcome and carries what the shared Graph client
// saw; the client's line for that call is listed under it, pointing at it, and counted as
// neither a failure nor a success, so the failure summary counts the failure once. The two
// lines are recorded from different tasks, so either can arrive first. Pinned by value on the
// report text.

final class DiagnosticCallLineTests: XCTestCase {

    private let environment = DiagnosticEnvironment(
        appVersion: "2.2", buildNumber: "1", osVersion: "iOS 27.1",
        deviceModel: "iPhone18,1", tenantId: nil)

    private static let requestId = "11111111-2222-3333-4444-555555555555"
    private static let screenEndpoint = "/v1.0/identity/conditionalAccess/policies"
    private static let callEndpoint = "/v1.0/identity/conditionalAccess/policies?select=all"

    private func time(_ event: DiagnosticEvent) -> String {
        ISO8601DateFormatter().string(from: event.timestamp)
    }

    /// The report from the failure summary to its end.
    private func fromSummary(_ report: String) -> [String] {
        let lines = report.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard let start = lines.firstIndex(where: { $0.hasPrefix("== Failure summary") }) else { return [] }
        return Array(lines[start...])
    }

    /// The client's line for a call, as the app makes it from the call's record.
    private func clientLine(_ outcome: DiagnosticOutcome, http: Int?, urlError: Int? = nil, call: Int,
                            requestId: String? = nil, sent: Bool? = nil) -> DiagnosticEvent {
        DiagnosticEvent(operation: .graphRead, outcome: outcome, httpStatus: http, graphRequestId: requestId,
                        endpointTemplate: Self.callEndpoint, durationMs: 40, urlErrorCode: urlError,
                        graphCallId: call, sentToGraph: sent)
    }

    /// A screen's line that is the outcome of `call`, carrying what the client saw.
    private func screenLine(_ outcome: DiagnosticOutcome, http: Int?, urlError: Int? = nil, call: Int,
                            requestId: String? = nil, sent: Bool? = nil) -> DiagnosticEvent {
        DiagnosticEvent(operation: .graphRead, outcome: outcome, httpStatus: http, graphRequestId: requestId,
                        endpointTemplate: Self.screenEndpoint, durationMs: 45, urlErrorCode: urlError,
                        outcomeOfGraphCall: call, sentToGraph: sent)
    }

    /// A 401 with a claims challenge, the client's line first: one failure of one kind, the
    /// screen's line with the status and the request id, and the client's under it.
    func testAClaimsChallengeIsOneFailureWithTheClientsLineUnderIt() async {
        let r = DiagnosticsRecorder()
        let client = clientLine(.notAuthorized, http: 401, call: 7, requestId: Self.requestId)
        let screen = screenLine(.claimsChallenge, http: 401, call: 7, requestId: Self.requestId)
        await r.record(client)
        await r.record(screen)
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        XCTAssertEqual(fromSummary(report), [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  claimsChallenge  http=401  endpoint=" + Self.screenEndpoint + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  claimsChallenge  http=401  endpoint=" + Self.screenEndpoint
                + "  ms=45  graph-request-id=" + Self.requestId,
            "[>F1] " + time(client) + "  graphRead  call-for=F1  http=401  endpoint=" + Self.callEndpoint
                + "  ms=40  graph-request-id=" + Self.requestId,
        ])
    }

    /// A 200 that would not decode, the screen's line first: the client's success is listed
    /// under the failure and is not counted as a success.
    func testADecodeFailureIsOneFailureAndTheAnswerIsNotASuccess() async {
        let r = DiagnosticsRecorder()
        let screen = screenLine(.decodeFailure, http: 200, call: 8, requestId: Self.requestId)
        let client = clientLine(.success, http: 200, call: 8)
        await r.record(screen)
        await r.record(client)
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        XCTAssertEqual(fromSummary(report), [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  decodeFailure  http=200  endpoint=" + Self.screenEndpoint + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  decodeFailure  http=200  endpoint=" + Self.screenEndpoint
                + "  ms=45  graph-request-id=" + Self.requestId,
            "[>F1] " + time(client) + "  graphRead  call-for=F1  http=200  endpoint=" + Self.callEndpoint + "  ms=40",
        ])
        let events = await r.recentEvents()
        XCTAssertEqual(events.map(\.id), [screen.id], "the client's line is under the screen's, not an event of its own")
        let under = await r.calls(under: screen.id)
        XCTAssertEqual(under.map(\.id), [client.id])
    }

    /// A token the sign-in refused: never sent, said on the screen's line and in the summary,
    /// with the client's line under it.
    func testATokenRefusedBeforeSendingIsOneFailureSaidAsNotSent() async {
        let r = DiagnosticsRecorder()
        let client = clientLine(.consentRequired, http: nil, call: 9, sent: false)
        let screen = screenLine(.consentRequired, http: nil, call: 9, sent: false)
        await r.record(client)
        await r.record(screen)
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        XCTAssertEqual(fromSummary(report), [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  consentRequired  sent=no  endpoint=" + Self.screenEndpoint + "  newest=" + time(screen),
            "",
            "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
            "== Failures, newest first ==",
            "[F1] " + time(screen) + "  graphRead  consentRequired  sent=no  endpoint=" + Self.screenEndpoint + "  ms=45",
            "[>F1] " + time(client) + "  graphRead  call-for=F1  sent=no  endpoint=" + Self.callEndpoint + "  ms=40",
        ])
    }

    /// A dropped connection, the code on both lines: one kind, where the screen's line
    /// without the code and the client's with it were two (item 8).
    func testADroppedConnectionIsOneKindInTheSummary() async {
        let r = DiagnosticsRecorder()
        let client = clientLine(.transportError, http: nil, urlError: -1005, call: 10)
        let screen = screenLine(.transportError, http: nil, urlError: -1005, call: 10)
        await r.record(screen)
        await r.record(client)
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        XCTAssertEqual(Array(fromSummary(report).prefix(2)), [
            "== Failure summary: 1 failure of 1 kind, most frequent first ==",
            "[G1] 1x  graphRead  transportError  urlError=-1005  endpoint=" + Self.screenEndpoint + "  newest=" + time(screen),
        ])
    }

    /// A client's line that no screen's line names stays an event of its own, counted.
    func testAClientLineNoScreenNamesStaysItsOwnFailure() async {
        let r = DiagnosticsRecorder()
        await r.record(clientLine(.serviceUnavailable, http: 500, call: 11))
        await r.record(screenLine(.serviceUnavailable, http: 500, call: 12))
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        XCTAssertEqual(fromSummary(report).first, "== Failure summary: 2 failures of 2 kinds, most frequent first ==")
        XCTAssertFalse(report.contains("[>"), report)
    }

    /// The email trim keeps a call line with the line it is listed under and does not count
    /// it as an event.
    func testTheEmailTrimKeepsCallLinesWithTheirLineAndDoesNotCountThem() async {
        let r = DiagnosticsRecorder()
        await r.record(DiagnosticEvent(operation: .graphRead, outcome: .success, httpStatus: 200, durationMs: 1))
        await r.record(clientLine(.notAuthorized, http: 401, call: 13))
        let screen = screenLine(.claimsChallenge, http: 401, call: 13)
        await r.record(screen)
        let full = await r.buildReport(environment: environment, includeTenantId: false)
        let trimmed = DiagnosticReportText.trimmedForEmail(full, eventLimit: 1)
        let lines = trimmed.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        XCTAssertTrue(lines.contains("[!] Trimmed for email: showing 1 of 1 failures and 0 of 1 successes, newest first. Use Share full report for the complete list."), trimmed)
        guard let owner = lines.firstIndex(where: { $0.hasPrefix("[F1] ") }) else { return XCTFail(trimmed) }
        XCTAssertTrue(lines[owner + 1].hasPrefix("[>F1] "), trimmed)
        XCTAssertFalse(lines.contains { $0.hasPrefix("[S") }, trimmed)
    }

    /// A screen's line pushed out of its ring takes its call line and its waiting claim with
    /// it, so a client's line arriving afterwards is an event of its own.
    func testALineLeavingItsRingTakesItsCallsWithIt() async {
        let r = DiagnosticsRecorder(failureCapacity: 10, successCapacity: 10)
        let screen = screenLine(.claimsChallenge, http: 401, call: 20)
        await r.record(screen)
        // Ten different lines: a full ring folds identical ones rather than let a line go (C10c).
        for i in 0..<10 {
            await r.record(DiagnosticEvent(operation: .graphRead, outcome: .throttled, httpStatus: 429, endpointTemplate: "/v1.0/f\(i)"))
        }
        await r.record(clientLine(.notAuthorized, http: 401, call: 20))
        let calls = await r.calls(under: screen.id)
        XCTAssertTrue(calls.isEmpty)
        let events = await r.recentEvents()
        XCTAssertEqual(events.last?.graphCallId, 20, "recorded as its own line")
    }

    /// A line that names a call is not given a request id from the last-seen box: the call's
    /// own, or its lack of one, is the call's.
    func testALineNamingACallTakesNoRequestIdFromTheTracer() {
        GraphResponseTracer.shared.recordFailure(requestId: Self.requestId, httpStatus: 503)
        defer { GraphResponseTracer.shared.clear() }
        let unnamed = DiagnosticEvent(operation: .graphRead, outcome: .consentRequired)
        XCTAssertEqual(DiagnosticsRecorder.withGraphRequestId(unnamed).graphRequestId, Self.requestId,
                       "the box has an id it would give a line that names no call")
        let screen = screenLine(.consentRequired, http: nil, call: 30, sent: false)
        let client = clientLine(.consentRequired, http: nil, call: 30, sent: false)
        XCTAssertNil(DiagnosticsRecorder.withGraphRequestId(screen).graphRequestId)
        XCTAssertNil(DiagnosticsRecorder.withGraphRequestId(client).graphRequestId)
    }

    // MARK: L6: one failure that was more than one call

    /// A session Microsoft ended, heard by one read while the read beside it found nobody
    /// signed in: one failure of one kind, both client lines listed under the screen's line
    /// and neither counted, the screen's line carrying the first call's fields only. In each
    /// order the three lines can arrive (C2's third review, R3-1).
    func testALineNamingTwoCallsListsBothUnderItInAnyOrder() async {
        for order in [[0, 1, 2], [1, 0, 2], [1, 2, 0], [2, 0, 1]] {
            let r = DiagnosticsRecorder()
            let heard = clientLine(.notAuthorized, http: nil, call: 40, sent: false)
            let beside = clientLine(.consentRequired, http: nil, call: 41, sent: false)
            let screen = DiagnosticEvent(operation: .graphRead, outcome: .notAuthorized, endpointTemplate: Self.screenEndpoint,
                                         durationMs: 45, outcomeOfGraphCall: 40, outcomeOfOtherGraphCalls: [41],
                                         sentToGraph: false)
            let lines = [heard, beside, screen]
            for index in order { await r.record(lines[index]) }
            let report = await r.buildReport(environment: environment, includeTenantId: false)
            let under = await r.calls(under: screen.id)
            XCTAssertEqual(Set(under.map(\.id)), [heard.id, beside.id], "\(order)")
            let callLines = under.map {
                "[>F1] " + time($0) + "  graphRead  call-for=F1  sent=no  endpoint=" + Self.callEndpoint + "  ms=40"
            }
            XCTAssertEqual(fromSummary(report), [
                "== Failure summary: 1 failure of 1 kind, most frequent first ==",
                "[G1] 1x  graphRead  notAuthorized  sent=no  endpoint=" + Self.screenEndpoint + "  newest=" + time(screen),
                "",
                "== Recent events: 1 failures of max 150, 0 successes of max 50 ==",
                "== Failures, newest first ==",
                "[F1] " + time(screen) + "  graphRead  notAuthorized  sent=no  endpoint=" + Self.screenEndpoint + "  ms=45",
            ] + callLines, "\(order)")
            XCTAssertFalse(report.contains("consentRequired"), "\(order)")
        }
    }

    /// A line naming two calls that leaves its ring takes both claims with it.
    func testALineNamingTwoCallsLeavingItsRingTakesBothClaims() async {
        let r = DiagnosticsRecorder(failureCapacity: 10, successCapacity: 10)
        let screen = DiagnosticEvent(operation: .graphRead, outcome: .notAuthorized, endpointTemplate: Self.screenEndpoint,
                                     outcomeOfGraphCall: 50, outcomeOfOtherGraphCalls: [51])
        await r.record(screen)
        // Ten different lines: a full ring folds identical ones rather than let a line go (C10c).
        for i in 0..<10 {
            await r.record(DiagnosticEvent(operation: .graphRead, outcome: .throttled, httpStatus: 429, endpointTemplate: "/v1.0/f\(i)"))
        }
        await r.record(clientLine(.notAuthorized, http: nil, call: 50))
        await r.record(clientLine(.consentRequired, http: nil, call: 51))
        let events = await r.recentEvents()
        XCTAssertEqual(events.suffix(2).map(\.graphCallId), [50, 51], "each recorded as its own line")
    }

    /// The other calls are kept only beside a first call, and never repeat it.
    func testOtherCallsAreKeptOnlyBesideAFirstCall() {
        XCTAssertNil(DiagnosticEvent(operation: .graphRead, outcome: .notAuthorized, outcomeOfOtherGraphCalls: [1]).outcomeOfOtherGraphCalls)
        XCTAssertNil(DiagnosticEvent(operation: .graphRead, outcome: .notAuthorized, outcomeOfGraphCall: 1,
                                     outcomeOfOtherGraphCalls: [1]).outcomeOfOtherGraphCalls)
        XCTAssertEqual(DiagnosticEvent(operation: .graphRead, outcome: .notAuthorized, outcomeOfGraphCall: 1,
                                       outcomeOfOtherGraphCalls: [1, 2]).outcomeOfOtherGraphCalls, [2])
    }

    /// `sent=no` is said only when the call was not sent; a true is not kept.
    func testSentIsSaidOnlyWhenNotSent() {
        let sent = DiagnosticEvent(operation: .graphRead, outcome: .transportError, sentToGraph: true)
        XCTAssertNil(sent.sentToGraph)
        XCTAssertFalse(sent.reportLine.contains("sent="))
    }
}
