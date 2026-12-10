import XCTest
@testable import DiagnosticsKit

// The report's shape, after a tester's emailed report arrived clipped after its first two
// events with its line breaks gone (2.0 (16), iPadOS 27.2.1). Events were listed oldest
// first and successes and failures interleaved, so the clipping removed every failure.
// These tests pin the fix by value: the failure summary sits above every event line,
// failures come before successes, each newest first, every line carries a marker that still
// separates entries when the lines run together, and the email path keeps all of that.

final class DiagnosticReportShapeTests: XCTestCase {

    private let environment = DiagnosticEnvironment(
        appVersion: "2.0", buildNumber: "16", osVersion: "iPadOS 27.2.1",
        deviceModel: "iPad16,3", tenantId: nil)

    private func lines(_ report: String) -> [String] {
        report.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    }

    /// Whether an event line carries this duration. Not a suffix test: the recorder may
    /// attach a Graph request id after it.
    private func took(_ line: String, _ ms: Int) -> Bool {
        line.hasSuffix("  ms=\(ms)") || line.contains("  ms=\(ms)  ")
    }

    private func reveal403() -> DiagnosticEvent {
        DiagnosticEvent(operation: .credentialReveal, outcome: .notAuthorized, httpStatus: 403,
                        endpointTemplate: DiagnosticEndpoint.deviceLocalCredentials,
                        graphErrorCode: "Authorization_RequestDenied")
    }

    private func tokenFailure() -> DiagnosticEvent {
        DiagnosticEvent(operation: .tokenSilent, outcome: .consentRequired,
                        msalErrorCode: -50002, aadErrorCode: "AADSTS65001",
                        oauthError: "interaction_required")
    }

    private func throttled() -> DiagnosticEvent {
        DiagnosticEvent(operation: .graphRead, outcome: .throttled, httpStatus: 429,
                        endpointTemplate: DiagnosticEndpoint.managedDevicesList)
    }

    /// The tester's report: 11 successes and 6 failures, a success first, interleaved.
    private func testersRecorder() async -> DiagnosticsRecorder {
        let r = DiagnosticsRecorder()
        let failuresInOrder = [reveal403(), throttled(), reveal403(), tokenFailure(), reveal403(), throttled()]
        // S S F S F S S F S F S S F S F S S: 11 successes, 6 failures, a success first.
        let isFailure = [false, false, true, false, true, false, false, true, false, true,
                         false, false, true, false, true, false, false]
        var f = 0
        for (i, failure) in isFailure.enumerated() {
            if failure {
                await r.record(failuresInOrder[f])
                f += 1
            } else {
                await r.record(.graphRead, .success, httpStatus: 200, durationMs: i)
            }
        }
        return r
    }

    // MARK: - summary

    func test_summaryGroupsByKindAndOrdersByCountWithCodes() async {
        let r = await testersRecorder()
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let summary = lines(report).filter { $0.hasPrefix("[G") || $0.hasPrefix("== Failure summary") }

        XCTAssertEqual(summary.count, 4)
        XCTAssertEqual(summary[0], "== Failure summary: 6 failures of 3 kinds, most frequent first ==")
        XCTAssertTrue(summary[1].hasPrefix(
            "[G1] 3x  credentialReveal  notAuthorized  http=403  endpoint=/v1.0/directory/deviceLocalCredentials/{entraDeviceId}  graph-error=Authorization_RequestDenied  newest="),
            summary[1])
        XCTAssertTrue(summary[2].hasPrefix(
            "[G2] 2x  graphRead  throttled  http=429  endpoint=/v1.0/deviceManagement/managedDevices  newest="),
            summary[2])
        XCTAssertTrue(summary[3].hasPrefix(
            "[G3] 1x  tokenSilent  consentRequired  aad=AADSTS65001  msal=-50002  oauth=interaction_required  newest="),
            summary[3])
    }

    func test_summaryNewestTimeIsTheNewestOccurrence() async {
        let r = DiagnosticsRecorder()
        await r.record(reveal403())
        try? await Task.sleep(nanoseconds: 1_100_000_000)
        let later = reveal403()
        await r.record(later)
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let g1 = lines(report).first { $0.hasPrefix("[G1]") } ?? ""
        XCTAssertTrue(g1.hasSuffix("newest=" + ISO8601DateFormatter().string(from: later.timestamp)), g1)
    }

    func test_summaryTieInCountPutsTheMoreRecentKindFirst() async {
        let r = DiagnosticsRecorder()
        await r.record(throttled())
        await r.record(reveal403())
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let groups = lines(report).filter { $0.hasPrefix("[G") }
        XCTAssertEqual(groups.count, 2)
        XCTAssertTrue(groups[0].contains("credentialReveal"), groups[0])
        XCTAssertTrue(groups[1].contains("graphRead"), groups[1])
    }

    func test_summaryIsCappedWithAndNMore() async {
        let r = DiagnosticsRecorder()
        let kinds: [DiagnosticOperation] = [.signIn, .tokenSilent, .tokenInteractive, .deviceListFirstPage,
                                            .deviceListNextPage, .credentialMetadata, .roleActivation]
        for (index, operation) in kinds.enumerated() {
            // Fewer of each later kind, so the order is known: signIn 7x down to roleActivation 1x.
            for _ in 0..<(kinds.count - index) {
                await r.record(operation, .serviceUnavailable, httpStatus: 503)
            }
        }
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let groups = lines(report).filter { $0.hasPrefix("[G") }
        XCTAssertEqual(groups.count, DiagnosticReportText.summaryGroupLimit + 1)
        XCTAssertTrue(groups[0].hasPrefix("[G1] 7x  signIn  serviceUnavailable  http=503"), groups[0])
        XCTAssertTrue(groups[4].hasPrefix("[G5] 3x  deviceListNextPage"), groups[4])
        XCTAssertEqual(groups[5], "[G+] and 2 more kinds (3 failures)")
        XCTAssertTrue(report.contains("== Failure summary: 28 failures of 7 kinds, most frequent first =="))
    }

    func test_noFailuresSaysSoInOneLine() async {
        let r = DiagnosticsRecorder()
        await r.record(.signIn, .success)
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let summary = lines(report).filter { $0.contains("Failure summary") }
        XCTAssertEqual(summary, ["== Failure summary: no failures recorded this session =="])
        XCTAssertFalse(report.contains("[G"))
        XCTAssertFalse(report.contains(DiagnosticReportText.failuresHeading))
    }

    // MARK: - order

    func test_eventsAreFailuresThenSuccessesEachNewestFirst() async {
        let r = DiagnosticsRecorder()
        await r.record(.signIn, .success, durationMs: 1)
        await r.record(.credentialReveal, .notAuthorized, durationMs: 2)
        await r.record(.graphRead, .success, durationMs: 3)
        await r.record(.graphRead, .throttled, durationMs: 4)
        await r.record(.graphRead, .success, durationMs: 5)
        // The two graphRead successes would fold into one entry; this pins the order of each event.
        let report = await r.buildReport(environment: environment, includeTenantId: false, foldingRepeats: false)
        let all = lines(report)
        let headerIndex = all.firstIndex { $0.hasPrefix("== Recent events") }!
        let events = Array(all[(headerIndex + 1)...])

        XCTAssertEqual(all[headerIndex], "== Recent events: 2 failures of max 150, 3 successes of max 50 ==")
        XCTAssertEqual(events.count, 7)
        XCTAssertEqual(events[0], "== Failures, newest first ==")
        XCTAssertTrue(events[1].hasPrefix("[F1] ") && events[1].contains("throttled") && took(events[1], 4), events[1])
        XCTAssertTrue(events[2].hasPrefix("[F2] ") && events[2].contains("notAuthorized") && took(events[2], 2), events[2])
        XCTAssertEqual(events[3], "== Successes, newest first ==")
        XCTAssertTrue(events[4].hasPrefix("[S1] ") && took(events[4], 5), events[4])
        XCTAssertTrue(events[5].hasPrefix("[S2] ") && took(events[5], 3), events[5])
        XCTAssertTrue(events[6].hasPrefix("[S3] ") && took(events[6], 1), events[6])
    }

    func test_summaryComesBeforeEveryEventLine() async {
        let r = await testersRecorder()
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let all = lines(report)
        let lastSummary = all.lastIndex { $0.hasPrefix("[G") }!
        let firstEvent = all.firstIndex { $0.hasPrefix("[F") || $0.hasPrefix("[S") }!
        XCTAssertLessThan(lastSummary, firstEvent)
    }

    // MARK: - clipping

    /// The tester's case: the mail app kept the start of the body and ran its lines
    /// together. Clipped just before the first event line, the summary and every failure
    /// kind are already there: the summary precedes every event by construction. The fixed
    /// length the tester saw is the next test.
    func test_aClippedEmailWithoutLineBreaksStillHoldsTheSummary() async {
        let r = await testersRecorder()
        let report = await r.buildReport(environment: environment, includeTenantId: false, foldingRepeats: false)
        let body = DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: 40)
        let runTogether = body.replacingOccurrences(of: "\n", with: "")
        let clipAt = runTogether.range(of: "[F1]")!.lowerBound
        let clipped = String(runTogether[..<clipAt])

        XCTAssertTrue(clipped.contains("Failure summary: 6 failures of 3 kinds"))
        XCTAssertTrue(clipped.contains("[G1] 3x  credentialReveal  notAuthorized  http=403"))
        XCTAssertTrue(clipped.contains("[G2] 2x  graphRead  throttled  http=429"))
        XCTAssertTrue(clipped.contains("[G3] 1x  tokenSilent  consentRequired  aad=AADSTS65001"))
        XCTAssertTrue(clipped.contains("6 failures of max 150, 11 successes of max 50"))

        // And the markers still separate the entries once the lines run together.
        XCTAssertEqual(runTogether.components(separatedBy: "[F").count - 1, 6)
        XCTAssertEqual(runTogether.components(separatedBy: "[S").count - 1, 11)
        XCTAssertEqual(runTogether.components(separatedBy: "[G").count - 1, 3)
    }

    /// A fixed length, about where the tester's body was cut (the old report's first two
    /// events ran to roughly 590 characters). In the emailed body the summary follows the
    /// header lines straight away, the safety sentence sits below it (loop 29), and the
    /// group lines leave out their newest times (Connor, 2026-12-05), so every kind of
    /// failure in the tester's shape, 6 failures of 3 kinds, survives whole with every code,
    /// whether the Tenant line says "not included" or carries the tenant ID.
    func test_anEmailClippedAt600CharactersStillNamesTheFailures() async {
        let r = await testersRecorder()
        let withTenant = DiagnosticEnvironment(
            appVersion: "2.0", buildNumber: "16", osVersion: "iPadOS 27.2.1",
            deviceModel: "iPad16,3", tenantId: "00000000-0000-0000-0000-000000000000")
        for (env, includeTenant) in [(environment, false), (withTenant, true)] {
            let report = await r.buildReport(environment: env, includeTenantId: includeTenant)
            XCTAssertEqual(report.contains("Tenant: 00000000-0000-0000-0000-000000000000"), includeTenant)
            let body = DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: 40)
            let clipped = String(body.replacingOccurrences(of: "\n", with: "").prefix(600))

            XCTAssertTrue(clipped.contains("== Failure summary: 6 failures of 3 kinds, most frequent first =="))
            XCTAssertTrue(clipped.contains(
                "[G1] 3x  credentialReveal  notAuthorized  http=403  endpoint=/v1.0/directory/deviceLocalCredentials/{entraDeviceId}  graph-error=Authorization_RequestDenied"),
                clipped)
            XCTAssertFalse(clipped.contains("[F1]"), "no event line fits in 600 characters, so the summary is all that survives")

            // Every summary group is named: marker, count, operation and outcome.
            let groups = lines(report).filter { $0.hasPrefix("[G") }
            XCTAssertEqual(groups.count, 3)
            for group in groups {
                let named = group.components(separatedBy: "  ").prefix(3).joined(separator: "  ")
                XCTAssertTrue(named.hasPrefix("[G") && named.split(separator: " ").count == 4, named)
                XCTAssertTrue(clipped.contains(named), "\(named) is cut: \(clipped)")
            }

            // Every group survives whole, every code included. The shared report's group
            // lines end with their newest time; the emailed ones leave it out.
            let emailedGroups = lines(body).filter { $0.hasPrefix("[G") }
            XCTAssertEqual(emailedGroups, [
                "[G1] 3x  credentialReveal  notAuthorized  http=403  endpoint=/v1.0/directory/deviceLocalCredentials/{entraDeviceId}  graph-error=Authorization_RequestDenied",
                "[G2] 2x  graphRead  throttled  http=429  endpoint=/v1.0/deviceManagement/managedDevices",
                "[G3] 1x  tokenSilent  consentRequired  aad=AADSTS65001  msal=-50002  oauth=interaction_required",
            ])
            for (group, emailed) in zip(groups, emailedGroups) {
                XCTAssertTrue(group.contains("  newest="), group)
                XCTAssertTrue(group.hasPrefix(emailed + "  newest="), group)
                XCTAssertTrue(clipped.contains(emailed), "\(emailed) is cut: \(clipped)")
            }
            for code in ["http=403", "graph-error=Authorization_RequestDenied", "http=429",
                         "aad=AADSTS65001", "msal=-50002", "oauth=interaction_required"] {
                XCTAssertTrue(clipped.contains(code), "\(code) is cut: \(clipped)")
            }

            // In the report's own order, with the safety sentence above the summary, the same
            // cut loses the second and third kinds: the move is what keeps them.
            let ownOrder = DiagnosticReportText.emailQuestion + "\n\n" + DiagnosticReportText.trimmedForEmail(report, eventLimit: 40)
            let ownOrderClipped = String(ownOrder.replacingOccurrences(of: "\n", with: "").prefix(600))
            XCTAssertFalse(ownOrderClipped.contains(groups[1]), ownOrderClipped)
            XCTAssertFalse(ownOrderClipped.contains(emailedGroups[1]), ownOrderClipped)
            XCTAssertFalse(ownOrderClipped.contains("[G3]"), ownOrderClipped)

            // Moved but with the newest times kept, the same cut loses the third kind's codes:
            // leaving the times out is what keeps them.
            let withTimes = DiagnosticReportText.emailQuestion + "\n\n"
                + DiagnosticReportText.summaryBeforeSafetySentence(DiagnosticReportText.trimmedForEmail(report, eventLimit: 40))
            let withTimesClipped = String(withTimes.replacingOccurrences(of: "\n", with: "").prefix(600))
            XCTAssertFalse(withTimesClipped.contains(emailedGroups[2]), withTimesClipped)
        }
    }

    // MARK: - mailto link

    /// The emailed body starts with a question, and an endpoint template can carry a query
    /// (`/v1.0/users?directory`). Neither `?` nor `+` may reach the link raw.
    func test_mailtoLinkEncodesEveryReservedCharacterAndDecodesBackToTheBody() async {
        let r = DiagnosticsRecorder()
        await r.record(.graphRead, .throttled, httpStatus: 429, endpointTemplate: "/v1.0/users?directory")
        await r.record(.graphRead, .success, httpStatus: 200)
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let body = DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: 40)
        XCTAssertTrue(body.contains("?") && body.contains("[G1]"))
        let withPlus = body + "  [G+] a+b"

        let subject = "TenantKeep On-Call diagnostic report (2.0)"
        guard let url = DiagnosticReportText.mailtoURL(address: "support@example.com", subject: subject, body: withPlus) else {
            return XCTFail("no URL")
        }
        let text = url.absoluteString
        XCTAssertTrue(text.hasPrefix("mailto:support@example.com?subject="), text)
        let query = String(text[text.index(after: text.firstIndex(of: "?")!)...])
        XCTAssertFalse(query.contains("?"), query)
        XCTAssertFalse(query.contains("+"), query)
        XCTAssertFalse(query.contains(" "), query)
        XCTAssertFalse(query.contains("\n"), query)

        let pairs = query.components(separatedBy: "&")
        XCTAssertEqual(pairs.count, 2, "the body's own characters must not add a field")
        XCTAssertEqual(pairs[0].dropFirst("subject=".count).removingPercentEncoding, subject)
        XCTAssertTrue(pairs[1].hasPrefix("body="))
        XCTAssertEqual(String(pairs[1].dropFirst("body=".count)).removingPercentEncoding, withPlus)
    }

    // MARK: - trimming for email

    /// Every event alike apart from its duration, so the reports built from it pass
    /// `foldingRepeats: false` to pin the list and the trim one event per line. Folding
    /// itself is pinned in DiagnosticLeftoversTests.
    private func recorder(failures: Int, successes: Int) async -> DiagnosticsRecorder {
        let r = DiagnosticsRecorder(failureCapacity: 200, successCapacity: 200)
        // Interleaved, so trimming by position in the old way would mix them.
        for i in 0..<max(failures, successes) {
            if i < successes { await r.record(.graphRead, .success, durationMs: 1000 + i) }
            if i < failures { await r.record(.graphRead, .throttled, durationMs: i) }
        }
        return r
    }

    func test_trimmingKeepsFailuresBeforeSuccessesAndSaysWhatItLeftOut() async {
        let r = await recorder(failures: 30, successes: 30)
        let report = await r.buildReport(environment: environment, includeTenantId: false, foldingRepeats: false)
            + "\n\nLast sign-in or token failure\n  auth=silent  msal=-50002"
        let trimmed = DiagnosticReportText.trimmedForEmail(report, eventLimit: 40)
        let all = lines(trimmed)

        let failures = all.filter { $0.hasPrefix("[F") }
        let successes = all.filter { $0.hasPrefix("[S") }
        XCTAssertEqual(failures.count, 30)
        XCTAssertEqual(successes.count, 10)
        XCTAssertTrue(failures.first!.hasPrefix("[F1] ") && took(failures.first!, 29), failures.first!)
        XCTAssertTrue(successes.first!.hasPrefix("[S1] ") && took(successes.first!, 1029), successes.first!)
        XCTAssertTrue(successes.last!.hasPrefix("[S10] ") && took(successes.last!, 1020), successes.last!)
        XCTAssertLessThan(all.lastIndex { $0.hasPrefix("[F") }!, all.firstIndex { $0.hasPrefix("[S") }!)

        XCTAssertTrue(all.contains("[!] Trimmed for email: showing 30 of 30 failures and 10 of 30 successes, newest first. Use Share full report for the complete list."))
        // The heading counts what the body carries (C10d R1-4); the trimmed line above says
        // how many there were, and the summary is untouched.
        XCTAssertTrue(trimmed.contains("== Recent events: 30 failures of max 200, 10 successes of max 200 =="), trimmed)
        XCTAssertFalse(trimmed.contains("30 successes of max 200"), trimmed)
        XCTAssertTrue(trimmed.contains("[G1] 30x  graphRead  throttled"))
        // What the app adds after the events is kept, at the end.
        XCTAssertTrue(trimmed.hasSuffix("\n\nLast sign-in or token failure\n  auth=silent  msal=-50002"))
    }

    func test_trimmingWithMoreFailuresThanTheLimitKeepsTheNewestFailuresOnly() async {
        let r = await recorder(failures: 50, successes: 5)
        let report = await r.buildReport(environment: environment, includeTenantId: false, foldingRepeats: false)
        let trimmed = DiagnosticReportText.trimmedForEmail(report, eventLimit: 40)
        let all = lines(trimmed)
        XCTAssertEqual(all.filter { $0.hasPrefix("[F") }.count, 40)
        XCTAssertEqual(all.filter { $0.hasPrefix("[S") }.count, 0)
        XCTAssertFalse(all.contains(DiagnosticReportText.successesHeading))
        XCTAssertTrue(took(all.filter { $0.hasPrefix("[F") }.last!, 10))
        XCTAssertTrue(all.contains("[!] Trimmed for email: showing 40 of 50 failures and 0 of 5 successes, newest first. Use Share full report for the complete list."))
    }

    func test_aReportWithinTheLimitIsNotTrimmed() async {
        let r = await testersRecorder()
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        XCTAssertEqual(DiagnosticReportText.trimmedForEmail(report, eventLimit: 40), report)
    }

    // MARK: - email body

    func test_emailBodyStartsWithTheQuestionThenABlankLine() async {
        let r = await testersRecorder()
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let body = DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: 40)
        XCTAssertTrue(body.hasPrefix("What were you doing? Write it here:\n\nTenantKeep On-Call diagnostic report\n"), body)
        XCTAssertFalse(report.contains("What were you doing"), "the shared report does not carry the question")
        XCTAssertFalse(body.contains("\u{2014}"))
    }

    /// The emailed body only: the header lines, then the summary, then the safety sentence
    /// word for word, then the events. Every other line is where the shared report has it.
    func test_emailBodyPutsTheSummaryBeforeTheSafetySentence() async {
        let r = await testersRecorder()
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let full = lines(report)
        let body = DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: 40)

        // The shared report keeps its order: header, sentence, summary, events.
        let sentenceInReport = full.firstIndex(of: DiagnosticReportText.safetySentence)!
        let summaryInReport = full.firstIndex { $0.hasPrefix("== Failure summary") }!
        XCTAssertEqual(sentenceInReport, 8)
        XCTAssertEqual(summaryInReport, sentenceInReport + 2)

        let header = Array(full[..<sentenceInReport])
        XCTAssertEqual(header.count, 8)
        XCTAssertEqual(header[0], "TenantKeep On-Call diagnostic report")
        XCTAssertTrue(header[1].hasPrefix("Generated: "))
        XCTAssertEqual(Array(header[2...]), ["", "App: 2.0 (16)", "OS: iPadOS 27.2.1", "Device: iPad16,3", "Tenant: not included", ""])
        let summary = Array(full[summaryInReport...(summaryInReport + 3)])
        XCTAssertEqual(full[summaryInReport + 4], "")
        let events = Array(full[(summaryInReport + 5)...])
        XCTAssertTrue(events[0].hasPrefix("== Recent events"), events[0])

        // The emailed group lines are the shared report's without their newest time.
        let pattern = "  newest=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
        XCTAssertTrue(summary[1...].allSatisfy { $0.range(of: pattern, options: .regularExpression) != nil }, "\(summary)")
        let emailedSummary = summary.map { $0.replacingOccurrences(of: pattern, with: "", options: .regularExpression) }
        XCTAssertEqual(emailedSummary[0], summary[0])
        XCTAssertFalse(emailedSummary.contains { $0.contains("newest=") })

        let expected = ["What were you doing? Write it here:", ""]
            + header + emailedSummary + [""]
            + [DiagnosticReportText.safetySentence, ""]
            + events
        XCTAssertEqual(lines(body), expected)
        XCTAssertEqual(DiagnosticReportText.safetySentence,
                       "This report contains no passwords, recovery keys, usernames, device names, or response data. It lists operation outcomes and Microsoft Graph request identifiers only.")
    }

    /// A trimmed email moves the summary too, and keeps the trimming note and the tail.
    func test_aTrimmedEmailBodyAlsoPutsTheSummaryFirst() async {
        let r = await recorder(failures: 50, successes: 5)
        let report = await r.buildReport(environment: environment, includeTenantId: false, foldingRepeats: false)
            + "\n\nLast sign-in or token failure\n  auth=silent  msal=-50002"
        let all = lines(DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: 40))
        let g1 = all.firstIndex { $0.hasPrefix("[G1] 50x") }!
        let sentence = all.firstIndex(of: DiagnosticReportText.safetySentence)!
        let device = all.firstIndex(of: "Tenant: not included")!
        XCTAssertEqual(all[device + 1], "")
        XCTAssertEqual(all[device + 2], "== Failure summary: 50 failures of 1 kind, most frequent first ==")
        XCTAssertEqual(g1, device + 3)
        XCTAssertEqual(all[g1 + 1], "")
        XCTAssertEqual(sentence, g1 + 2)
        XCTAssertEqual(all[sentence + 1], "")
        XCTAssertTrue(all[sentence + 2].hasPrefix("== Recent events"))
        XCTAssertTrue(all[sentence + 3].hasPrefix("[!] Trimmed for email"))
        XCTAssertEqual(Array(all.suffix(3)), ["", "Last sign-in or token failure", "  auth=silent  msal=-50002"])
    }

    // MARK: - typed fields only

    func test_onlyTypedFieldsReachTheSummaryAndTheEmail() async {
        let r = DiagnosticsRecorder()
        for _ in 0..<2 {
            await r.record(DiagnosticEvent(
                operation: .signIn, outcome: .unknown,
                graphRequestId: "admin@contoso.com",
                aadErrorCode: "AADSTS50076: redirect?code=SECRET",
                oauthError: "invalid_grant: user P@ssw0rd",
                correlationId: "DESKTOP-FRONT01",
                graphErrorCode: "Request denied for LapsAdmin"))
        }
        let report = await r.buildReport(environment: environment, includeTenantId: false)
        let body = DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: 1)
        for text in [report, body] {
            for needle in ["SECRET", "P@ssw0rd", "admin@contoso.com", "DESKTOP-FRONT01", "LapsAdmin", "redirect"] {
                XCTAssertFalse(text.contains(needle), "\"\(needle)\" must never reach the report")
            }
        }
        XCTAssertTrue(report.contains("[G1] 2x  signIn  unknown  newest="))

        // Every line below the safety sentence is a heading, a marked entry, or blank.
        let all = lines(report)
        let start = all.firstIndex { $0.hasPrefix("== Failure summary") }!
        for line in all[start...] {
            XCTAssertTrue(line.isEmpty || line.hasPrefix("==") || line.hasPrefix("[G")
                          || line.hasPrefix("[F") || line.hasPrefix("[S")
                          || line == DiagnosticReportText.noneRecorded, line)
        }
    }
}
