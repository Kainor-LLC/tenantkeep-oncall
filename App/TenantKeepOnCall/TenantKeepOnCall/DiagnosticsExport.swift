import Foundation
import UIKit
import CoreTransferable
import UniformTypeIdentifiers
import AuthKit
import DiagnosticsKit

// Packaging a diagnostic report for support.
//
// TWO EXPORT PATHS, on purpose:
//
//   1. Email (mailto:), what you asked for. Opens the default mail app with the address,
//      subject, and body prefilled. The catch is that mailto URLs have practical length
//      limits (a couple of thousand characters before iOS or the mail client truncates),
//      and a full 200-event report blows straight past that. So the emailed body starts
//      with a question for the sender, then carries the environment, the failure summary
//      and the most recent events, failures first, and says what it left out. A tester's
//      mail app once clipped the body after two events and dropped its line breaks, which
//      is why the summary sits above every event line and each line starts with a marker
//      (DiagnosticReportText in DiagnosticsKit says which).
//
//   2. Share sheet, carries the COMPLETE report with no length limit, and lets someone
//      put it in Slack, Teams, Files, or a ticket instead of email.
//
// Both are offered because the person hitting a bug isn't always the person who emails
// support, and silently truncating someone's evidence would be the wrong default.
//
//   3. File attachment (loop 29), chosen with "Send as" on the page. The share sheet gets
//      the full report as a .txt held in memory (DiagnosticReportFile), so a mail app has
//      nothing to clip. The share sheet cannot prefill a recipient in another app, so the
//      page shows the support address with a Copy control. The choice is not stored.

enum DiagnosticsExport {

    /// Where reports go: `DiagnosticReportText.supportAddress` in DiagnosticsKit, the one the
    /// Mac menu bar app uses too (C10a).
    static let supportAddress = DiagnosticReportText.supportAddress

    /// Events included in the emailed body. Enough to see a failure and what led to it,
    /// small enough to survive a mailto URL.
    static let emailedEventLimit = 40

    /// Environment facts. All non-identifying except the tenant id, which is opt-in.
    @MainActor
    static func environment(tenantId: String?) -> DiagnosticEnvironment {
        DiagnosticEnvironment(
            appVersion: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown",
            buildNumber: Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "unknown",
            osVersion: "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)",
            deviceModel: hardwareIdentifier(),
            tenantId: tenantId,
            registrations: registrations()
        )
    }

    /// Whose app registrations are in use, by kind only (A3, item 7): the source every
    /// request uses, why the organization's managed `signIn.` keys are refused when they
    /// are, and whether a change waits for a sign-out. No tenant or client ID.
    static func registrations(inUse: RegistrationsInUse = .standard,
                              managed: ManagedSignIn = ManagedConfigStore.managedSignIn(),
                              entered: any OrganizationRegistrationStoring = OrganizationRegistrationStore.standard) -> DiagnosticRegistrations {
        DiagnosticRegistrations(inUse: inUse.source, managed: managed,
                                wanted: .choosing(managed: managed, entered: entered.load()))
    }

    /// The machine identifier ("iPhone16,1"), which is more useful for triage than the
    /// marketing name and doesn't identify a person.
    ///
    /// On the simulator `uname` returns the HOST architecture ("arm64"), which is both
    /// useless for triage and misleading, it looks like a device model. The simulator
    /// exposes the model it is pretending to be in an environment variable, so use that
    /// and label it plainly.
    static func hardwareIdentifier() -> String {
        let env = ProcessInfo.processInfo.environment
        if let simulated = env["SIMULATOR_MODEL_IDENTIFIER"] {
            return "\(simulated) (Simulator)"
        }

        var info = utsname()
        uname(&info)
        let raw = withUnsafePointer(to: &info.machine) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
        if raw.isEmpty { return "unknown" }
        // Belt and braces: a bare architecture string means we're not on real hardware.
        if raw == "arm64" || raw == "x86_64" {
            return "\(raw) (Simulator)"
        }
        return raw
    }

    /// Builds a `mailto:` URL with the report prefilled.
    /// Returns nil if the URL can't be formed, so the caller can fall back to sharing.
    /// The encoding lives in DiagnosticsKit, where a test checks it by value.
    static func mailtoURL(subject: String, body: String) -> URL? {
        DiagnosticReportText.mailtoURL(address: supportAddress, subject: subject, body: body)
    }

    static func subject(appVersion: String) -> String {
        "TenantKeep On-Call diagnostic report (\(appVersion))"
    }

    /// The body for the email path: the question for the sender, a blank line, then the
    /// report trimmed for a mailto link. The shared and previewed report is not changed.
    static func emailBody(_ full: String, limit: Int = emailedEventLimit) -> String {
        DiagnosticReportText.emailBody(fromFullReport: full, eventLimit: limit)
    }

    /// Trims a report to `limit` events, failures before successes, and states plainly
    /// what was left out, so nobody reading it assumes they have the whole picture.
    static func trimmedForEmail(_ full: String, limit: Int = emailedEventLimit) -> String {
        DiagnosticReportText.trimmedForEmail(full, eventLimit: limit)
    }
}

// MARK: - send as

/// How the report is sent: today's mailto text, or a file through the share sheet. Kept
/// in the page's state only, so it is "Email text" every time the page opens. Nothing
/// stores it.
nonisolated enum DiagnosticsSendChoice: String, CaseIterable, Identifiable {
    case emailText
    case fileAttachment

    /// What the page starts with.
    static let initial: DiagnosticsSendChoice = .emailText

    var id: Self { self }

    var label: String {
        switch self {
        case .emailText: "Email text"
        case .fileAttachment: "File attachment"
        }
    }

    /// The main control the page offers for this choice.
    var primaryControl: DiagnosticsPrimaryControl {
        switch self {
        case .emailText: .emailToSupport
        case .fileAttachment: .shareAsFile
        }
    }
}

/// The page's main sending control.
nonisolated enum DiagnosticsPrimaryControl: Equatable {
    /// Opens the mail app with the trimmed body in a mailto link.
    case emailToSupport
    /// Opens the share sheet with the full report as a .txt file.
    case shareAsFile

    var title: String {
        switch self {
        case .emailToSupport: "Email to support"
        case .shareAsFile: "Share as a file"
        }
    }

    var systemImage: String {
        switch self {
        case .emailToSupport: "envelope"
        case .shareAsFile: "doc.text"
        }
    }

    /// The share sheet cannot prefill a recipient, so the address is shown to copy.
    var showsSupportAddress: Bool { self == .shareAsFile }
}

/// The report as a plain-text file for the share sheet. The bytes are handed over from
/// memory; the app writes no file. iOS may keep its own copy for the app it is shared to.
///
/// The text is the sender's question, a blank line, then the full report exactly as
/// "Share full report" carries it, in the report's own order: a file has no length limit,
/// so there is nothing to move up for a clip.
nonisolated struct DiagnosticReportFile: Transferable, Equatable {
    let text: String
    let fileName: String

    /// The name takes its time from the report's own `Generated:` line, so the two always
    /// agree; `generatedAt` is used only for a report that has no such line.
    init(report: String, generatedAt: Date) {
        text = DiagnosticReportText.emailQuestion + "\n\n" + report
        fileName = Self.fileName(at: Self.generatedTime(in: report) ?? generatedAt)
    }

    /// The time on the report's `Generated: <ISO 8601>` line, if it has one.
    static func generatedTime(in report: String) -> Date? {
        let prefix = "Generated: "
        guard let line = report.split(separator: "\n").first(where: { $0.hasPrefix(prefix) }) else {
            return nil
        }
        return ISO8601DateFormatter().date(from: String(line.dropFirst(prefix.count)))
    }

    /// `TenantKeep-diagnostics-20261205T175240Z.txt`: UTC, digits and letters only around
    /// the hyphens, so no file system rejects it (no colon, slash or space).
    static func fileName(at date: Date) -> String {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
        return "TenantKeep-diagnostics-" + formatter.string(from: date) + ".txt"
    }

    var data: Data { Data(text.utf8) }

    static var transferRepresentation: some TransferRepresentation {
        // Plain text (extension txt), so a receiving app takes it as a .txt attachment. The
        // bytes are UTF-8.
        DataRepresentation(exportedContentType: .plainText) { file in
            file.data
        }
        .suggestedFileName { file in file.fileName }
    }
}
