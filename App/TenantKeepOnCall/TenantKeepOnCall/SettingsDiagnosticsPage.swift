import SwiftUI
import AuthKit
import DiagnosticsKit
import ManagedConfigKit

/// The diagnostics report: gather, read, then email or share. "Send as" picks the main
/// control: the mailto text (the default) or the full report as a file through the share
/// sheet. The choice lives in this page's state only, so it is "Email text" each time the
/// page opens.
struct SettingsDiagnosticsPage: View {
    /// Tenant id of the signed-in account, offered as an opt-in field in the report.
    let tenantId: String?
    /// The most recent MSAL failure, allowlisted, read at export time.
    var lastAuthFailure: (() async -> AuthFailureDetail?)? = nil
    /// Demo data: Send Feedback's My Requests shows its sample.
    var isDemo = false

    @State private var includeTenantId = false
    @State private var report: String?
    @State private var reportGeneratedAt = Date()
    @State private var sendChoice = DiagnosticsSendChoice.initial
    @State private var copiedSupportAddress = false
    @State private var isBuildingReport = false
    @State private var showingReport = false
    @State private var mailError: String?
    @Environment(\.openURL) private var openURL

    var body: some View {
        Form {
            diagnosticsSection
            Section {
                NavigationLink {
                    SendFeedbackView(lastAuthFailure: lastAuthFailure, isDemo: isDemo)
                } label: {
                    Label("Send Feedback", systemImage: "bubble.left.and.text.bubble.right")
                }
                .accessibilityHint("Send Kainor a bug, a feature request, a question or a security problem, with this report if you choose.")
            }
        }
        .navigationTitle("Diagnostics")
        // On the page, not the Section, for the same reason as the role activation sheet.
        .sheet(isPresented: $showingReport) {
            reportPreview
        }
    }

    /// The footer's first paragraph: examples of what the report holds, not the whole list,
    /// in the privacy page's words for the network error number (loop task 38, part C).
    static let whatItCollects = "Collects what happened, not what you saw, such as operation outcomes, HTTP status codes, Microsoft Graph request IDs, and, when a request got no answer, the network error number iOS gave. It contains no passwords, recovery keys, usernames, device names, or response data. Those cannot be represented in the report at all."

    // MARK: - diagnostics

    private var diagnosticsSection: some View {
        Section {
            Toggle("Include tenant ID", isOn: $includeTenantId)
                .disabled(tenantId == nil)

            Button {
                Task { await buildReport() }
            } label: {
                if isBuildingReport {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("Gathering…")
                    }
                } else {
                    Label("Gather diagnostics", systemImage: "stethoscope")
                }
            }
            .disabled(isBuildingReport)

            if let report {
                Picker("Send as", selection: $sendChoice) {
                    ForEach(DiagnosticsSendChoice.allCases) { choice in
                        Text(choice.label).tag(choice)
                    }
                }
                .accessibilityHint("Choose whether the report goes as email text or as a file attachment.")

                primaryControl(sendChoice.primaryControl, report: report)

                if let mailError, sendChoice.primaryControl == .emailToSupport {
                    Text(mailError)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                // Share carries the complete report with no length limit.
                ShareLink(item: report) {
                    Label("Share full report", systemImage: "square.and.arrow.up")
                }
                Button {
                    showingReport = true
                } label: {
                    Label("Review before sending", systemImage: "doc.text.magnifyingglass")
                }
            }
        } footer: {
            VStack(alignment: .leading, spacing: 8) {
                Text(Self.whatItCollects)
                Text("Kept in memory only and cleared when the app closes, so reproduce the problem first, then gather.")
                Text("Sent as a file, the report goes from memory straight to the app you choose, and TenantKeep On-Call saves no file of its own. iOS and that app may keep a copy.")
            }
        }
    }

    /// The main control for the chosen way of sending. Email first, since that is the path
    /// most people take; the file goes through the share sheet, which cannot fill in a
    /// recipient, so the support address is shown under it with a Copy control.
    @ViewBuilder
    private func primaryControl(_ control: DiagnosticsPrimaryControl, report: String) -> some View {
        switch control {
        case .emailToSupport:
            Button {
                emailReport(report)
            } label: {
                Label(control.title, systemImage: control.systemImage)
            }
        case .shareAsFile:
            ShareLink(
                item: DiagnosticReportFile(report: report, generatedAt: reportGeneratedAt),
                preview: SharePreview("TenantKeep diagnostic report")
            ) {
                Label(control.title, systemImage: control.systemImage)
            }
        }
        if control.showsSupportAddress {
            Button {
                UIPasteboard.general.string = DiagnosticsExport.supportAddress
                copiedSupportAddress = true
            } label: {
                LabeledContent {
                    Text(copiedSupportAddress ? "Copied" : "Copy")
                        .foregroundStyle(.tint)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Send it to")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Text(DiagnosticsExport.supportAddress)
                    }
                }
                // The whole row is the control, including the gap before "Copy".
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Copy support address, \(DiagnosticsExport.supportAddress)")
            .accessibilityValue(copiedSupportAddress ? "Copied" : "")
        }
    }

    /// Let people read exactly what they're about to send. For an audience that audits
    /// source code, "trust us, it's redacted" is the wrong posture.
    private var reportPreview: some View {
        NavigationStack {
            ScrollView {
                Text(report ?? "")
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
            }
            .navigationTitle("Diagnostic report")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { showingReport = false }
                }
            }
        }
    }

    /// Opens the default mail client with the report prefilled. Reports failure rather
    /// than doing nothing: on the simulator (and on a device with no mail account) there
    /// is nothing to open, and a silent no-op looks like a broken button.
    private func emailReport(_ report: String) {
        mailError = nil
        guard let url = DiagnosticsExport.mailtoURL(
            subject: DiagnosticsExport.subject(appVersion: SettingsView.versionString),
            body: DiagnosticsExport.emailBody(report)
        ) else {
            mailError = "Couldn't build the email. Use Share full report instead."
            return
        }
        openURL(url) { accepted in
            if !accepted {
                mailError = "No mail app is set up on this device. Use Share full report instead, or send it to \(DiagnosticsExport.supportAddress)."
            }
        }
    }

    private func buildReport() async {
        isBuildingReport = true
        defer { isBuildingReport = false }
        let env = DiagnosticsExport.environment(tenantId: tenantId)
        var text = await DiagnosticsRecorder.shared.buildReport(
            environment: env,
            includeTenantId: includeTenantId && tenantId != nil
        )
        // The single most useful line for an auth problem. `reportFragment` is fixed keys
        // and allowlisted values only; there is no free text for a description to hide in.
        if let detail = await lastAuthFailure?() {
            text += "\n\nLast sign-in or token failure\n  \(detail.reportFragment)"
        }
        // Where the organization's two configuration channels disagree. Fixed words and a
        // key name only: no value, so neither tenant ID enters the report.
        let clashes = ManagedConfigStore.read().reportLines
        if !clashes.isEmpty {
            text += "\n\n" + clashes.joined(separator: "\n")
        }
        // Failed sends from Send Feedback, by kind and HTTP status only.
        let feedbackFailures = await FeedbackFailureLog.shared.reportLines()
        if !feedbackFailures.isEmpty {
            text += "\n\n" + feedbackFailures.joined(separator: "\n")
        }
        report = text
        reportGeneratedAt = Date()
        copiedSupportAddress = false
    }
}
