import Foundation
import UIKit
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

enum DiagnosticsExport {

    /// Where reports go. Change this alongside any support address change on the site.
    static let supportAddress = "connor@kainor.com"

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
            tenantId: tenantId
        )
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
