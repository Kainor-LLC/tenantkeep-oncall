import XCTest
import UniformTypeIdentifiers
import CoreTransferable
import DiagnosticsKit
@testable import TenantKeepOnCall

// "Send as" on the Diagnostics page (loop 29, DIAGNOSTICS-ATTACHMENT-PLAN.md): the report as
// email text, the default, or as a plain-text file through the share sheet. These run the
// file's own export and the choice by value.

final class DiagnosticsSendAsTests: XCTestCase {

    private func report() async -> String {
        let r = DiagnosticsRecorder()
        await r.record(.credentialReveal, .notAuthorized, httpStatus: 403,
                       endpointTemplate: DiagnosticEndpoint.deviceLocalCredentials)
        await r.record(.graphRead, .throttled, httpStatus: 429, endpointTemplate: "/v1.0/users?directory")
        await r.record(.graphRead, .success, httpStatus: 200)
        let env = DiagnosticEnvironment(appVersion: "2.1", buildNumber: "1", osVersion: "iOS 27.1",
                                        deviceModel: "iPhone18,1", tenantId: nil)
        // Non-ASCII on purpose, so a wrong encoding shows.
        return await r.buildReport(environment: env, includeTenantId: false) + "\n\nCafé, naïve, \u{2192}"
    }

    // MARK: - the file

    func test_theExportedDataIsTheQuestionThenTheFullReportAsUTF8() async throws {
        guard #available(iOS 18.2, *) else { throw XCTSkip("exported(as:) needs iOS 18.2") }
        let full = await report()
        let file = DiagnosticReportFile(report: full, generatedAt: Date())
        let data = try await file.exported(as: .plainText)

        let expected = DiagnosticReportText.emailQuestion + "\n\n" + full
        // The same words as the emailed question.
        XCTAssertTrue(expected.hasPrefix("What were you doing? Write it here:\n\nTenantKeep On-Call diagnostic report\n"))
        XCTAssertEqual(data, Data(expected.utf8))
        XCTAssertEqual(String(data: data, encoding: .utf8), expected)
        // The full report, not the email body: the file keeps the report's own order and
        // every event, and is not trimmed.
        XCTAssertNotEqual(String(data: data, encoding: .utf8),
                          DiagnosticReportText.emailBody(fromFullReport: full, eventLimit: 40))
        XCTAssertTrue(String(decoding: data, as: UTF8.self).hasSuffix(full))
    }

    func test_aLongReportIsNotTrimmedInTheFile() async throws {
        guard #available(iOS 18.2, *) else { throw XCTSkip("exported(as:) needs iOS 18.2") }
        let r = DiagnosticsRecorder(failureCapacity: 200, successCapacity: 200)
        // Each on its own endpoint, so no two are alike and none folds into another (C10c).
        for i in 0..<120 {
            await r.record(.graphRead, .throttled, httpStatus: 429, endpointTemplate: "/v1.0/users?page\(i)", durationMs: i)
        }
        let env = DiagnosticEnvironment(appVersion: "2.1", buildNumber: "1", osVersion: "iOS 27.1",
                                        deviceModel: "iPhone18,1", tenantId: nil)
        let full = await r.buildReport(environment: env, includeTenantId: false)
        let data = try await DiagnosticReportFile(report: full, generatedAt: Date()).exported(as: .plainText)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains("Trimmed for email"))
        XCTAssertEqual(text.components(separatedBy: "\n").filter { $0.hasPrefix("[F") }.count, 120)
    }

    func test_theFileIsExportedAsPlainTextOnly() throws {
        guard #available(iOS 18.2, *) else { throw XCTSkip("exportedContentTypes needs iOS 18.2") }
        let types = DiagnosticReportFile.exportedContentTypes()
        XCTAssertEqual(types, [.plainText])
        // public.plain-text carries its own extension, so a receiving app sees a .txt file.
        XCTAssertEqual(UTType.plainText.preferredFilenameExtension, "txt")
    }

    func test_theFileNameIsUTCWithNothingAFileSystemRejects() {
        // 2026-12-05 17:52:40 UTC, which is 11:52:40 in Chicago: the name must say 17.
        let date = Date(timeIntervalSince1970: 1_796_493_160)
        XCTAssertEqual(DiagnosticReportFile.fileName(at: date), "TenantKeep-diagnostics-20261205T175240Z.txt")

        let name = DiagnosticReportFile(report: "x", generatedAt: Date()).fileName
        XCTAssertNotNil(name.range(of: "^TenantKeep-diagnostics-[0-9]{8}T[0-9]{6}Z[.]txt$", options: .regularExpression), name)
        for rejected in [":", "/", "\\", " ", "?", "*", "<", ">", "|", "\""] {
            XCTAssertFalse(name.contains(rejected), "\(rejected) in \(name)")
        }
    }

    func test_theFileNameDoesNotFollowTheDevicesCalendarOrClock() {
        let date = Date(timeIntervalSince1970: 1_796_493_160)
        let before = NSTimeZone.default
        NSTimeZone.default = TimeZone(identifier: "Asia/Tokyo")!
        defer { NSTimeZone.default = before }
        XCTAssertEqual(DiagnosticReportFile.fileName(at: date), "TenantKeep-diagnostics-20261205T175240Z.txt")
    }

    func test_theFileNameTakesItsTimeFromTheReportsGeneratedLine() {
        // The report says 17:52:40 UTC; the date passed is a minute later and is not used.
        let report = "TenantKeep On-Call diagnostic report\nGenerated: 2026-12-05T17:52:40Z\n\nApp: 2.1 (1)"
        let later = Date(timeIntervalSince1970: 1_796_493_220)
        XCTAssertEqual(DiagnosticReportFile(report: report, generatedAt: later).fileName,
                       "TenantKeep-diagnostics-20261205T175240Z.txt")
        // A report with no Generated line falls back to the date given.
        XCTAssertEqual(DiagnosticReportFile(report: "no header", generatedAt: later).fileName,
                       "TenantKeep-diagnostics-20261205T175340Z.txt")
    }

    func test_aRealReportsFileNameMatchesItsGeneratedLine() async throws {
        let full = await report()
        let line = try XCTUnwrap(full.split(separator: "\n").first { $0.hasPrefix("Generated: ") })
        let stamp = String(line.dropFirst("Generated: ".count))
            .replacingOccurrences(of: "-", with: "").replacingOccurrences(of: ":", with: "")
        let file = DiagnosticReportFile(report: full, generatedAt: .distantPast)
        XCTAssertEqual(file.fileName, "TenantKeep-diagnostics-" + stamp + ".txt")
    }

    // MARK: - the footer (loop task 38, part C)

    /// Since loop task 36 the report also holds iOS's network error number: the footer names
    /// it in the privacy page's words, as examples rather than the whole list.
    func test_theFooterNamesTheNetworkErrorNumber() {
        XCTAssertEqual(SettingsDiagnosticsPage.whatItCollects,
                       "Collects what happened, not what you saw, such as operation outcomes, HTTP status codes, Microsoft Graph request IDs, and, when a request got no answer, the network error number iOS gave. It contains no passwords, recovery keys, usernames, device names, or response data. Those cannot be represented in the report at all.")
    }

    // MARK: - the choice

    func test_theChoiceStartsAsEmailText() {
        XCTAssertEqual(DiagnosticsSendChoice.initial, .emailText)
        XCTAssertEqual(DiagnosticsSendChoice.allCases, [.emailText, .fileAttachment])
        XCTAssertEqual(DiagnosticsSendChoice.allCases.map(\.label), ["Email text", "File attachment"])
    }

    func test_theChoiceChangesWhichControlIsOffered() {
        XCTAssertEqual(DiagnosticsSendChoice.emailText.primaryControl, .emailToSupport)
        XCTAssertEqual(DiagnosticsSendChoice.fileAttachment.primaryControl, .shareAsFile)

        XCTAssertEqual(DiagnosticsPrimaryControl.emailToSupport.title, "Email to support")
        XCTAssertEqual(DiagnosticsPrimaryControl.shareAsFile.title, "Share as a file")
        XCTAssertFalse(DiagnosticsPrimaryControl.emailToSupport.showsSupportAddress)
        XCTAssertTrue(DiagnosticsPrimaryControl.shareAsFile.showsSupportAddress)
    }

    // MARK: - the address

    // Loop 31: reports go to the support alias, not a personal address. The page's "Send it
    // to" row and Copy show DiagnosticsExport.supportAddress; "Email to support" opens the
    // link built here.
    func test_reportsGoToTheSupportAddress() throws {
        XCTAssertEqual(DiagnosticsExport.supportAddress, "support@kainor.com")
        let url = try XCTUnwrap(DiagnosticsExport.mailtoURL(subject: DiagnosticsExport.subject(appVersion: "2.1"),
                                                             body: "Body"))
        XCTAssertEqual(url.absoluteString,
                       "mailto:support@kainor.com?subject=TenantKeep%20On-Call%20diagnostic%20report%20%282.1%29&body=Body")
    }
}
