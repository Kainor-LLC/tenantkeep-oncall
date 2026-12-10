import Foundation
import CryptoKit
import Security

// Send Feedback (release 2.1, loop F3; FEEDBACK-PLAN.md in the private repository). What the
// phone sends to Kainor's feedback service, built by value so a test can read it.
//
// The service (`feedback/README.md`) takes `{"kind","text","report","email","token"}` at
// `POST /feedback`. `report` and `email` are left out when there is none. The reply email is
// only ever what the person typed: nothing here can read the signed-in account.

/// What a request is about, as the person picks it and as the service names it.
nonisolated enum FeedbackKind: String, CaseIterable, Identifiable, Sendable {
    case bug
    case feature
    case question
    case security

    var id: Self { self }

    var label: String {
        switch self {
        case .bug: "Bug"
        case .feature: "Feature request"
        case .question: "Question"
        case .security: "Security problem"
        }
    }

    /// Whether the diagnostic report starts attached. On for bugs only.
    var attachesReportByDefault: Bool { self == .bug }
}

/// The service's limits, as `feedback/README.md` gives them.
nonisolated enum FeedbackLimits {
    /// Characters as a person counts them (Swift's `String.count`).
    static let textCharacters = 5_000
    /// And UTF-16 units, so a text always fits in a GitHub issue.
    static let textUnits = 20_000
    /// The diagnostic report, in bytes of UTF-8.
    static let reportBytes = 204_800
    static let emailCharacters = 254
}

/// What the person wrote and chose. Held in memory only, never stored and never logged.
nonisolated struct FeedbackDraft: Equatable, Sendable {
    var kind: FeedbackKind
    var text: String
    /// The diagnostic report, when attached.
    var report: String?
    /// The reply email as typed; empty when none.
    var email: String

    /// The email as sent: trimmed, nil when empty.
    var sentEmail: String? {
        let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    var sentReport: String? {
        guard let report, !report.isEmpty else { return nil }
        return report
    }

    var textIsEmpty: Bool { text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    var textIsTooLong: Bool { text.count > FeedbackLimits.textCharacters || text.utf16.count > FeedbackLimits.textUnits }

    /// The same rule the service applies (`ValidEmail` in `FeedbackRequest.cs`), so a typo is
    /// caught here and not as a refused send. An empty field is fine: the email is optional.
    var emailIsAcceptable: Bool {
        guard let email = sentEmail else { return true }
        return Self.acceptable(email: email)
    }

    /// The service's `ValidEmail` for an address already trimmed: Send Feedback's reply email
    /// and Find my requests (loop F5) both check it before anything is sent.
    static func acceptable(email: String) -> Bool {
        if email.count > FeedbackLimits.emailCharacters { return false }
        if email.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) || $0 == "`" }) { return false }
        let parts = email.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else { return false }
        let domain = parts[1]
        return domain.contains(".") && !domain.hasPrefix(".") && !domain.hasSuffix(".")
    }

    var canSend: Bool { !textIsEmpty && !textIsTooLong && emailIsAcceptable }

    /// What tells a retry of the same request, so it goes with the same reply token (loop
    /// F3d), salted with that token (loop F3e, decided by Connor 2026-12-09): the SHA-256 of
    /// the token, the kind, the text with leading and trailing whitespace removed, and the
    /// reply email trimmed and lowercased, never any of them. A retyped draft that differs
    /// only in the whitespace around it, or the case of its email, matches; the same text
    /// under another token gives another value, so one table of guessed texts cannot be
    /// matched against every phone's item. The report is left out: a send can start before it
    /// has finished building, and it is built again at each launch, so a retry would otherwise
    /// never match. A hash kept by an earlier build was not salted, so it matches nothing and
    /// the next send gets a new token.
    func retryMatch(token: String) -> String {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let email = (sentEmail ?? "").lowercased()
        let parts = (try? JSONEncoder().encode([token, kind.rawValue, text, email])) ?? Data()
        return SHA256.hash(data: parts).map { String(format: "%02x", $0) }.joined()
    }
}

/// The body of `POST /feedback`, in the order the service's README writes it.
nonisolated struct FeedbackSendBody: Encodable, Equatable {
    let kind: String
    let text: String
    let report: String?
    let email: String?
    let token: String

    init(draft: FeedbackDraft, token: String) {
        kind = draft.kind.rawValue
        text = draft.text
        report = draft.sentReport
        email = draft.sentEmail
        self.token = token
    }

    /// The bytes sent, and the bytes the App Attest assertion signs. Encoded once, so the
    /// two are the same. A nil report or email is left out, not sent as null.
    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

nonisolated enum FeedbackToken {
    /// A new reply token: 32 random bytes, base64url without padding, 43 characters, as the
    /// service requires (at least 256 bits). Nil only when the system cannot give randomness.
    static func make() -> String? {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
        return base64URL(Data(bytes))
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// What App Attest signs for each call, as `feedback/README.md` gives it: the method and the
/// path, a line feed, then the signed bytes (the body, or the tokens header's value). `path`
/// is a `FeedbackPath`, without its leading slash, which is added here.
nonisolated enum FeedbackClientData {
    static func bytes(method: String, path: String, signed: Data) -> Data {
        Data((method + " /" + path + "\n").utf8) + signed
    }

    static func hash(method: String, path: String, signed: Data) -> Data {
        Data(SHA256.hash(data: bytes(method: method, path: path, signed: signed)))
    }

    /// The attestation's client data hash: SHA-256 of the challenge's UTF-8.
    static func challengeHash(_ challenge: String) -> Data {
        Data(SHA256.hash(data: Data(challenge.utf8)))
    }
}

// MARK: - where feedback goes

/// Why the screen offers email instead of sending from the app, in one line each.
nonisolated enum FeedbackEmailReason: Equatable, Sendable {
    /// `feedback.disabled` in the organization's managed configuration.
    case organizationTurnedOff
    /// The build carries no service address (`TKFeedbackServiceURL` is empty).
    case notInThisBuild
    /// `DCAppAttestService` is not supported here (the simulator, an older Mac).
    case attestUnsupported
    /// A send failed.
    case sendFailed(FeedbackFailure)

    var line: String {
        switch self {
        case .organizationTurnedOff:
            "Your organization has turned off sending feedback from the app, so email it to Kainor instead."
        case .notInThisBuild:
            "This build can't send feedback from the app, so email it to Kainor instead."
        case .attestUnsupported:
            "This device can't prove it's running the genuine app, which sending from the app needs, so email it to Kainor instead."
        case .sendFailed(let failure):
            failure.line
        }
    }
}

/// The two ways a request leaves the phone, for the preview: sent from the app, or emailed.
nonisolated enum FeedbackChannel: Equatable, Identifiable, Sendable {
    case app
    case email

    var id: Self { self }
}

/// Whether Send Feedback sends from the app or offers email only.
nonisolated enum FeedbackRoute: Equatable, Sendable {
    case inApp(URL)
    case emailOnly(FeedbackEmailReason)

    /// The organization's choice first, then the build, then the device.
    static func decide(feedbackDisabled: Bool, serviceAddress: String?, attestSupported: Bool) -> FeedbackRoute {
        if feedbackDisabled { return .emailOnly(.organizationTurnedOff) }
        guard let url = serviceURL(serviceAddress) else { return .emailOnly(.notInThisBuild) }
        guard attestSupported else { return .emailOnly(.attestUnsupported) }
        return .inApp(url)
    }

    /// The Info.plist key that holds the service's address. Empty until the service is
    /// published.
    static let infoKey = "TKFeedbackServiceURL"

    /// The service's base address from the setting: https, a host, no query, no fragment, no
    /// trailing slash. Nil when empty or anything else, including a build setting that was
    /// never expanded. A path is kept (`https://host/api` sends to `/api/feedback`): what App
    /// Attest signs is the service's route, `POST /feedback` and so on, never the address's
    /// path, because the service checks each assertion against its route as a fixed string
    /// (`FeedbackHandler.cs`, `"POST /feedback"` and `"GET /feedback/threads"`), wherever it
    /// is reached from.
    static func serviceURL(_ raw: String?) -> URL? {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty, !raw.contains("$(") else { return nil }
        guard let components = URLComponents(string: raw), components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty, components.query == nil, components.fragment == nil,
              components.user == nil, components.password == nil else { return nil }
        var trimmed = raw
        while trimmed.hasSuffix("/") { trimmed.removeLast() }
        return URL(string: trimmed)
    }

    /// The address in this build's Info.plist.
    static var bundledAddress: String? {
        Bundle.main.object(forInfoDictionaryKey: infoKey) as? String
    }
}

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
