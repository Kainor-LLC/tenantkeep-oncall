import AppKit
import SwiftUI
import Security
import DiagnosticsKit
import FeedbackKit

// Send Feedback in the Mac menu bar app (loop F6b, after F6a's FeedbackKit). A bug, a feature
// request, a question or a security problem, with the diagnostic report attached for a bug,
// in a window of its own opened from the menu.
//
// Email only, in this build. Every call to Kainor's feedback service carries an App Attest
// assertion (`FeedbackSender`), and the service takes the Mac's app ID
// (`feedback/function/AppAttest.cs`, `KainorAppIds`). What the Mac lacks is the App Attest
// entitlement, `com.apple.developer.devicecheck.appattest-environment`, which the iPhone app
// carries set to production for a release build (`TK_APP_ATTEST_ENVIRONMENT`) and the Mac's
// entitlements file does not; the service in Azure refuses App Attest's development
// environment. The entitlements are Connor's, so sending from the app waits on that decision.
// What Apple says is not settled either: the macOS SDK's header for
// `DCAppAttestService.isSupported` says it is false "from an app running on a Mac device"
// (MacOSX27.2.sdk), yet it answered true in the unsigned Mac test host on macOS 27.2 (F6b).
// Until then the Mac sends nothing to the service: no request from the app, no My Requests,
// no Find My Requests and no Notify me of replies, each a call the service refuses without
// an assertion (and push would need the Mac's own topic and push entitlement besides,
// `feedback/README.md`). A request goes from the person's own mail app to Kainor's support
// address, and Kainor answers the address it comes from. No reply email is asked for, as on
// the iPhone when it offers email only.
//
// What this builds on is FeedbackKit's: the kinds, the limits, the draft and the reasons. The
// email is the Mac's own, beside `MacDiagnostics`, as the iPhone keeps `FeedbackEmail` beside
// `DiagnosticsExport`. Nothing here is written anywhere: the draft and the report are in this
// window's memory only, and go when it closes.

/// The Mac's feedback Keychain item, `com.kainor.tenantkeep.menubar.feedback` (decided by
/// Connor 2026-12-09, F6b): the iPhone's seventh item's contents and rules
/// (`FeedbackKeychainRecord`, `KeychainFeedbackStore`), after first unlock, this device only,
/// never synchronized. While the Mac is email only nothing writes it; an organization's erase
/// removes it all the same (`MacModel.erase()`), so one a later build kept does not outlast
/// the person.
nonisolated protocol MacFeedbackItem: Sendable {
    /// Removes the item. True when it was removed or was not there.
    func erase() -> Bool
}

extension KeychainFeedbackStore: MacFeedbackItem {
    /// The Mac's item. Not the iPhone's, `com.kainor.tenantkeep.oncall.feedback`.
    nonisolated static let menuBarService = "com.kainor.tenantkeep.menubar.feedback"

    nonisolated static var menuBar: KeychainFeedbackStore { KeychainFeedbackStore(service: menuBarService) }

    nonisolated func erase() -> Bool {
        let status = SecItemDelete(baseQuery as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

/// The email a request goes as, and the words around it.
nonisolated enum MacFeedback {
    /// Why the window offers email: the organization's `feedback.disabled` first, as on the
    /// iPhone (`FeedbackRoute.decide`), and otherwise this build, which carries neither the
    /// service's address nor the App Attest entitlement.
    static func reason(feedbackDisabled: Bool) -> FeedbackEmailReason {
        feedbackDisabled ? .organizationTurnedOff : .notInThisBuild
    }

    static func subject(kind: FeedbackKind, appVersion: String) -> String {
        "TenantKeep Menu Bar feedback: " + kind.label + " (" + appVersion + ")"
    }

    /// The kind, the person's text, and the report trimmed for a mailto link when attached.
    static func body(_ draft: FeedbackDraft) -> String {
        var body = "Kind: " + draft.kind.label + "\n\n" + draft.text
        if let report = report(draft) {
            body += "\n\n" + report
        }
        return body
    }

    /// The report as the email carries it: trimmed to the events Email to Support sends, the
    /// trimmed line naming Copy Diagnostic Report, or nil when not attached.
    static func report(_ draft: FeedbackDraft) -> String? {
        draft.sentReport.map {
            DiagnosticReportText.trimmedForEmail($0, eventLimit: MacDiagnostics.emailedEventLimit,
                                                 fullReportAction: MacDiagnostics.fullReportAction)
        }
    }

    static func emailURL(_ draft: FeedbackDraft, appVersion: String) -> URL? {
        DiagnosticReportText.mailtoURL(address: DiagnosticReportText.supportAddress,
                                       subject: subject(kind: draft.kind, appVersion: appVersion), body: body(draft))
    }

    static let windowTitle = "Send Feedback"
    static let previewTitle = "This Is What the Email Holds"
    /// The iPhone's words (`SendFeedbackModel.doNotInclude`).
    static let doNotInclude = "Don't include passwords, keys, or the names of people, devices or organizations."
    /// The iPhone's words for an email (`SendFeedbackModel.alsoSentByEmail`).
    static let alsoSentByEmail = "Your mail app opens with this filled in, and you can change it there before sending. It goes from your own email address, so Kainor answers that address. No reply token and no App Attest proof go with an email."
    static let reportFooter = "Recent sign-in and read outcomes from this Mac, kept in memory only. Never a password, a key, a token or the tenant ID."
    static var noMailLine: String {
        "No mail app opened, so the email is copied. Paste it into an email to " + DiagnosticReportText.supportAddress + "."
    }
    static var noLinkLine: String {
        "Couldn't build the email, so it is copied. Paste it into an email to " + DiagnosticReportText.supportAddress + "."
    }
}

/// One Send Feedback window's request. Held in memory only, never stored and never logged.
@MainActor
@Observable
final class MacFeedbackModel {
    nonisolated deinit {} // app-test-check.sh

    var kind: FeedbackKind = .bug {
        didSet { if kind != oldValue { attachReport = kind.attachesReportByDefault } }
    }
    var text = ""
    /// On for a bug, off for the rest, until the person changes it.
    var attachReport = FeedbackKind.bug.attachesReportByDefault
    /// The diagnostic report, built when the window opens (`MacModel.diagnosticReport()`).
    private(set) var report: String?

    /// The organization's `feedback.disabled`, read each time it is asked.
    @ObservationIgnored private let feedbackDisabled: @MainActor () -> Bool

    init(feedbackDisabled: @escaping @MainActor () -> Bool) {
        self.feedbackDisabled = feedbackDisabled
    }

    func setReport(_ report: String) { self.report = report }

    var reason: FeedbackEmailReason { MacFeedback.reason(feedbackDisabled: feedbackDisabled()) }

    /// No reply email: an email is answered at the address it comes from.
    var draft: FeedbackDraft {
        FeedbackDraft(kind: kind, text: text, report: attachReport ? report : nil, email: "")
    }

    /// Whether Email instead is offered: some text within the limit, and the report built when
    /// it is to be attached, so it is never left out by being late.
    var canEmail: Bool {
        let draft = draft
        return !draft.textIsEmpty && !draft.textIsTooLong && !(attachReport && report == nil)
    }

    var countLine: String {
        draft.textIsTooLong
            ? "Over the limit of \(FeedbackLimits.textCharacters.formatted()) characters."
            : "\(text.count.formatted()) of \(FeedbackLimits.textCharacters.formatted()) characters"
    }

    /// What the preview lists, in the order the email holds them.
    func previewFields(appVersion: String) -> [(title: String, value: String)] {
        let draft = draft
        return [("To", DiagnosticReportText.supportAddress),
                ("Subject", MacFeedback.subject(kind: draft.kind, appVersion: appVersion)),
                ("Kind", draft.kind.label),
                ("Text", draft.text),
                ("Diagnostic Report", MacFeedback.report(draft) ?? "Not attached")]
    }

    /// Email instead: the mail app with the request filled in. When no link can be made or no
    /// mail app takes it, the email's body is copied and the window says so. Nil when the
    /// mail app opened, and when nothing may be sent yet.
    func email(appVersion: String, open: (URL) -> Bool, pasteboard: NSPasteboard) -> String? {
        guard canEmail else { return nil }
        let draft = draft
        if let url = MacFeedback.emailURL(draft, appVersion: appVersion) {
            if open(url) { return nil }
            copy(MacFeedback.body(draft), to: pasteboard)
            return MacFeedback.noMailLine
        }
        copy(MacFeedback.body(draft), to: pasteboard)
        return MacFeedback.noLinkLine
    }

    private func copy(_ text: String, to pasteboard: NSPasteboard) {
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
    }
}

extension MacModel {
    /// A Send Feedback window's request, reading this Mac's `feedback.disabled` as it stands
    /// each time.
    func makeFeedbackModel() -> MacFeedbackModel {
        MacFeedbackModel(feedbackDisabled: { [weak self] in self?.policyNow().feedbackDisabled ?? false })
    }
}

/// The one Send Feedback window. Its request goes with it when it closes, and it closes when
/// the session of the menu it was opened from ends (`MacModel.forgetSession()`: a sign-out,
/// Microsoft's end of the session, an erase), as the iPhone's does (A6d item 10).
@MainActor
enum MacFeedbackWindow {
    private static var window: NSWindow?
    private static var closing: NSObjectProtocol?
    /// The menu's model the window was opened from.
    private static weak var owner: MacModel?

    /// Whether the window is open.
    static var isOpen: Bool { window != nil }

    static func show(app: MacModel) {
        if let window {
            NSApp.activate()
            window.makeKeyAndOrderFront(nil)
            return
        }
        owner = app
        let view = MacSendFeedbackView(model: app.makeFeedbackModel(), buildReport: { [weak app] in
            await app?.diagnosticReport() ?? ""
        })
        let made = NSWindow(contentViewController: NSHostingController(rootView: view))
        made.title = MacFeedback.windowTitle
        made.isReleasedWhenClosed = false
        made.setContentSize(NSSize(width: 520, height: 640))
        made.center()
        closing = NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: made, queue: .main) { _ in
            MainActor.assumeIsolated { forget() }
        }
        window = made
        NSApp.activate()
        made.makeKeyAndOrderFront(nil)
    }

    /// Closes the window if it was opened from `app`'s menu: what was typed and the report go
    /// with it. A window opened from another model is left open.
    static func close(openedFrom app: MacModel) {
        guard let open = window, owner === app else { return }
        forget()
        open.close()
    }

    private static func forget() {
        if let closing { NotificationCenter.default.removeObserver(closing) }
        closing = nil
        window = nil
        owner = nil
    }
}

struct MacSendFeedbackView: View {
    @State private var model: MacFeedbackModel
    let buildReport: () async -> String
    @State private var sheet: Sheet?
    /// What the window says after Email instead, until the next.
    @State private var note: String?

    enum Sheet: String, Identifiable {
        case preview, report
        var id: String { rawValue }
    }

    init(model: MacFeedbackModel, buildReport: @escaping () async -> String) {
        _model = State(initialValue: model)
        self.buildReport = buildReport
    }

    var body: some View {
        Form {
            Section {
                Picker("Kind", selection: $model.kind) {
                    ForEach(FeedbackKind.allCases) { kind in
                        Text(kind.label).tag(kind)
                    }
                }
                .accessibilityHint("Choose whether this is a bug, a feature request, a question or a security problem.")
            } header: {
                Text("Request")
            }

            Section {
                Text(MacFeedback.doNotInclude)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                TextEditor(text: $model.text)
                    .frame(minHeight: 160)
                    .accessibilityLabel("Message")
                    .accessibilityHint(MacFeedback.doNotInclude)
            } header: {
                Text("Message")
            } footer: {
                Text(model.countLine)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            Section {
                Toggle("Attach diagnostic report", isOn: $model.attachReport)
                Button("Review the report") { sheet = .report }
                    .disabled(model.report == nil)
                    .accessibilityHint("Shows the diagnostic report in full. The email carries its most recent events.")
            } header: {
                Text("Diagnostic Report")
            } footer: {
                Text(MacFeedback.reportFooter)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            Section {
                Text(model.reason.line)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                HStack {
                    Button("Preview") { sheet = .preview }
                        .disabled(model.draft.textIsEmpty)
                        .accessibilityHint("Shows what the email holds.")
                    Button("Email instead") {
                        note = model.email(appVersion: MacDiagnostics.appVersion, open: { NSWorkspace.shared.open($0) },
                                           pasteboard: .general)
                    }
                    .disabled(!model.canEmail)
                    .accessibilityHint("Opens your mail app with this request, addressed to " + DiagnosticReportText.supportAddress + ".")
                }
                if let note {
                    Text(note)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Send")
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 460, minHeight: 560)
        .task {
            if model.report == nil { model.setReport(await buildReport()) }
        }
        .sheet(item: $sheet) { shown in
            switch shown {
            case .preview: preview
            case .report: reportView
            }
        }
    }

    private var preview: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(MacFeedback.previewTitle).font(.headline)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(model.previewFields(appVersion: MacDiagnostics.appVersion), id: \.title) { field in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(field.title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                            Text(field.value)
                                .font(field.title == "Diagnostic Report" ? .system(.caption, design: .monospaced) : .body)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    Text(MacFeedback.alsoSentByEmail)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            HStack {
                Spacer()
                Button("Done") { sheet = nil }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(minWidth: 480, minHeight: 480)
    }

    private var reportView: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Diagnostic Report").font(.headline)
            ScrollView {
                Text(model.report ?? "")
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Spacer()
                Button("Done") { sheet = nil }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(minWidth: 480, minHeight: 480)
    }
}
