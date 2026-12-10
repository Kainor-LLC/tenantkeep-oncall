import Foundation

// Send Feedback's email fallback (release 2.1, loop F3). What the phone sends to Kainor's feedback
// service is built in FeedbackKit (`FeedbackDraft`, `FeedbackSendBody`, loop F6a); the email
// stays here, beside `DiagnosticsExport`, which trims the report for a mailto link.

// MARK: - email, the fallback

enum FeedbackEmail {
    static func subject(kind: FeedbackKind, appVersion: String) -> String {
        "TenantKeep On-Call feedback: " + kind.label + " (" + appVersion + ")"
    }

    /// The email's body: the kind, the person's text, and the report trimmed for a mailto
    /// link when it is attached. The reply email is not repeated: the person sends this from
    /// their own address.
    static func body(_ draft: FeedbackDraft) -> String {
        var body = "Kind: " + draft.kind.label + "\n\n" + draft.text
        if let report = report(draft) {
            body += "\n\n" + report
        }
        return body
    }

    /// The report as the email carries it, trimmed for a mailto link, or nil when not attached.
    static func report(_ draft: FeedbackDraft) -> String? {
        draft.sentReport.map { DiagnosticsExport.trimmedForEmail($0) }
    }
}
