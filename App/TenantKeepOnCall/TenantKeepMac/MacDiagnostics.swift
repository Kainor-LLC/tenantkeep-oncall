import AppKit
import AuthKit
import DiagnosticsKit
import PrivilegedAccessKit

// The Mac menu bar app's diagnostic report (C10b): the same DiagnosticsKit report the
// iPhone builds, from the same mappers (C10a), offered from two menu items, Copy Diagnostic
// Report and Email to Support.
//
// What the Mac keeps: the events `MacModel` records, in `DiagnosticsRecorder`'s rings in
// this process's memory, never on disk, gone when the app quits. Nothing leaves the Mac
// except a report the person copies or emails. The report never carries the tenant ID: the
// Mac has no switch to include it, as the iPhone's Diagnostics page has, so the line reads
// "Tenant: not included". Whose app registrations are in use is said by kind only
// (`DiagnosticRegistrations`), never an ID.

nonisolated enum MacDiagnostics {

    /// Events in the emailed body, as on the iPhone (`DiagnosticsExport.emailedEventLimit`).
    static let emailedEventLimit = 40

    /// The report's first line on the Mac. DiagnosticsKit writes the iPhone app's name there.
    static let reportTitle = "TenantKeep Menu Bar diagnostic report"
    static let phoneReportTitle = "TenantKeep On-Call diagnostic report"

    static var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
    }

    /// Environment facts: the app's version and build, the macOS version and the Mac's model
    /// identifier ("Mac15,3"), which says which hardware and identifies nobody. No tenant ID.
    static func environment(registrations: DiagnosticRegistrations?) -> DiagnosticEnvironment {
        DiagnosticEnvironment(
            appVersion: appVersion,
            buildNumber: Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "unknown",
            osVersion: osVersion(ProcessInfo.processInfo.operatingSystemVersion),
            deviceModel: hardwareModel(),
            tenantId: nil,
            registrations: registrations)
    }

    static func osVersion(_ version: OperatingSystemVersion) -> String {
        "macOS \(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
    }

    /// `hw.model`, the Mac's model identifier. "unknown" when it cannot be read.
    static func hardwareModel() -> String {
        var size = 0
        guard sysctlbyname("hw.model", nil, &size, nil, 0) == 0, size > 0 else { return "unknown" }
        var bytes = [CChar](repeating: 0, count: size)
        guard sysctlbyname("hw.model", &bytes, &size, nil, 0) == 0 else { return "unknown" }
        let model = String(cString: bytes)
        return model.isEmpty ? "unknown" : model
    }

    static func subject(appVersion: String) -> String {
        "TenantKeep Menu Bar diagnostic report (\(appVersion))"
    }

    /// The full report: DiagnosticsKit's, never with the tenant ID, under the Mac's title,
    /// with the last sign-in or token failure's allowlisted fields after it, as the iPhone
    /// adds them.
    static func report(from recorder: DiagnosticsRecorder, environment: DiagnosticEnvironment,
                       lastAuthFailure: AuthFailureDetail?) async -> String {
        var text = await recorder.buildReport(environment: environment, includeTenantId: false)
        if text.hasPrefix(phoneReportTitle) {
            text = reportTitle + text.dropFirst(phoneReportTitle.count)
        }
        if let lastAuthFailure {
            text += "\n\nLast sign-in or token failure\n  \(lastAuthFailure.reportFragment)"
        }
        return text
    }

    /// The `mailto:` link to support with the report trimmed for a link, as the iPhone's
    /// Email to support sends it. Nil when no link can be made.
    static func emailURL(report: String, appVersion: String) -> URL? {
        DiagnosticReportText.mailtoURL(
            address: DiagnosticReportText.supportAddress, subject: subject(appVersion: appVersion),
            body: emailBody(report: report))
    }

    /// The iPhone's sentence on a trimmed body names its Share full report button, which the
    /// Mac does not have. The Mac's names its own menu item instead.
    static let phoneFullReportSentence = "Use Share full report for the complete list."
    static let fullReportSentence = "Use Copy Diagnostic Report for the complete list."

    /// The emailed body: DiagnosticsKit's, trimmed to `emailedEventLimit` events, with the
    /// trimmed line naming the Mac's menu item.
    static func emailBody(report: String) -> String {
        DiagnosticReportText.emailBody(fromFullReport: report, eventLimit: emailedEventLimit)
            .replacingOccurrences(of: phoneFullReportSentence, with: fullReportSentence)
    }

    /// What the menu says after Copy Diagnostic Report.
    static let copiedLine = "Diagnostic report copied. It holds no passwords, keys or tokens."
    /// What the menu says when no mail app took the link. The report is copied instead.
    static var noMailLine: String {
        "No mail app opened, so the report is copied. Paste it into an email to " + DiagnosticReportText.supportAddress + "."
    }

    /// The line for the silent token request the session line makes (`MacModel.checkSession()`),
    /// when it failed with `error`, and `kept`, what the sign-in manager kept for its last
    /// failure, read after this one. The kept detail is used only when a silent token request
    /// kept it (`.tokenSilent`), so a sign-in's or an activation's earlier code is never put on
    /// this line, and not for `noAccount`, which is thrown before any request is made. A
    /// failure of the sign-in library held only as text with the URL system's code kept is a
    /// transport error with that code, as a tenant switch's is (`tenantSwitchEvent`).
    static func sessionTokenEvent(for error: Error, kept: AuthFailureDetail?) -> DiagnosticEvent {
        guard let auth = error as? AuthError else {
            return SignInDiagnostics.event(
                .tokenSilent, SignInDiagnostics.outcome(ofSignInOrConnection: error) ?? .unknown,
                detail: nil, urlErrorCode: DiagnosticEvent.urlErrorCode(of: error))
        }
        let detail = (kept?.step == .tokenSilent && auth != .noAccount) ? kept : nil
        let code = SignInDiagnostics.urlErrorCode(for: auth, kept: detail, from: [.tokenSilent])
        return SignInDiagnostics.event(
            .tokenSilent, SignInDiagnostics.outcome(for: auth, urlErrorCode: code), detail: detail, urlErrorCode: code)
    }

    /// The session check's answer, recorded when it was anything but a session that still
    /// stands (`SignInDiagnostics.outcome(forSessionStanding:)`), and handed on unchanged.
    static func recordingSessionCheck(_ check: @escaping @Sendable () async -> SessionStanding,
                                      into recorder: DiagnosticsRecorder) -> @Sendable () async -> SessionStanding {
        {
            let standing = await check()
            if let outcome = SignInDiagnostics.outcome(forSessionStanding: standing) {
                await recorder.record(DiagnosticEvent(operation: .tokenSilent, outcome: outcome))
            }
            return standing
        }
    }
}

/// A role activation's reader and sender, recording a failed activation as the iPhone does
/// (`ActivationDiagnostics.event(forThrown:...)`): the outcome, Graph's status and code, the
/// sign-in's allowlisted detail and the URL system's code. Never the role, the
/// justification or the duration. The error is thrown on unchanged, so what the menu says
/// is what it said before.
nonisolated struct MacActivationRecording: PrivilegedAccessProviding {
    let inner: any PrivilegedAccessProviding
    let recorder: DiagnosticsRecorder
    /// What the sign-in manager kept for its last failure, read when an activation fails.
    let detail: @Sendable () async -> AuthFailureDetail?

    func eligibleAccess() async throws -> [EligibleAccess] {
        try await inner.eligibleAccess()
    }

    func policy(for access: EligibleAccess) async -> ActivationPolicy {
        await inner.policy(for: access)
    }

    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?,
                  duration: String, policy: ActivationPolicy?) async throws -> ActivationOutcome {
        let capture = URLErrorCodeCapture()
        do {
            return try await URLErrorCodeCapture.$current.withValue(capture) {
                try await inner.activate(access, justification: justification, ticketNumber: ticketNumber,
                                         duration: duration, policy: policy)
            }
        } catch {
            await recorder.record(ActivationDiagnostics.event(
                forThrown: error, activationPath: access.activationPath, detail: await detail(), capturedCode: capture.code))
            throw error
        }
    }

    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        try await inner.status(ofRequest: requestId, for: access)
    }
}
