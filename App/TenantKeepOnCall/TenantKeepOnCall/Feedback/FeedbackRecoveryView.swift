import SwiftUI
import Observation

// Find my requests (release 2.1, loop F5): on a new phone, or after the app was deleted, the
// person enters the email they gave with their requests, then the six-digit code Kainor's
// feedback service mails to it, and the requests come back into the seventh Keychain item
// with new reply tokens (`POST /feedback/recover/start` and `/finish`, `feedback/README.md`).
// The service keeps only a hash of each token, so it issues new ones: a phone that held the
// requests before can no longer check them.
//
// What is kept: the references, the new tokens and when each was sent, in the item that holds
// every request. The address and the code are never kept or recorded: they are in memory only
// while this screen is open, and a failure is recorded in diagnostics by kind and status.

/// One request the service found by email, with its new reply token.
nonisolated struct FeedbackRecoveredRequest: Equatable, Sendable {
    let reference: String
    let token: String
    let sent: Date

    /// The finish's answer, `{"requests":[{"reference","sent","token"}]}`. Nil when it is not
    /// that shape. A request whose reference or token is not in the form the service hands out
    /// is left out, so nothing else can reach the Keychain item or a request's path; one with
    /// no readable time is taken as sent `now`.
    static func parse(_ body: Data, now: Date) -> [FeedbackRecoveredRequest]? {
        guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let requests = object["requests"] as? [[String: Any]] else { return nil }
        return requests.compactMap { item in
            guard let reference = item["reference"] as? String, FeedbackReference.isValid(reference),
                  let token = item["token"] as? String, FeedbackRecoveredRequest.isToken(token) else { return nil }
            let sent = (item["sent"] as? String).flatMap(FeedbackTime.parse) ?? now
            return FeedbackRecoveredRequest(reference: reference, token: token, sent: sent)
        }
    }

    /// The service's rule for a reply token: base64url, 43 to 128 characters.
    static func isToken(_ token: String) -> Bool {
        (43...128).contains(token.count) && token.unicodeScalars.allSatisfy {
            ($0.isASCII && CharacterSet.alphanumerics.contains($0)) || $0 == "-" || $0 == "_"
        }
    }
}

/// Why finding requests by email did not go, by kind. The only thing recorded about it.
nonisolated enum FeedbackRecoveryFailure: String, CaseIterable, Sendable {
    /// The service has no mail sender yet (`503 recovery_unavailable`), or this build or
    /// organization does not send to the service.
    case notAvailable
    /// The service would not take the address (`400 bad_email`).
    case badEmail
    /// The code is wrong, expired, used or was never sent (`403 code_refused`).
    case codeRefused
    case attestRefused
    case rateLimited
    case network
    case service
    /// The Keychain item could not be read, so nothing was sent.
    case keychain
    /// The requests were found and given new tokens, but the Keychain item would not take them.
    case notKept

    var line: String {
        switch self {
        case .notAvailable: "Finding requests by email isn't available yet."
        case .badEmail: "That isn't an email address. Check it and try again."
        // The service answers a wrong, expired or used code and an address over the day's
        // limit alike, so the line is true for each (F5b review note R1-5).
        case .codeRefused: "That code wasn't accepted. Check it, or send a new code. If you've tried several times today, try again tomorrow."
        case .attestRefused: "The feedback service couldn't confirm this is the genuine app."
        case .rateLimited: "Too many tries for now. Wait a few minutes and try again."
        case .network: "The feedback service couldn't be reached. Check the connection and try again."
        case .service: "The feedback service couldn't finish just now. Try again shortly."
        case .keychain: "This phone couldn't read where it keeps your requests, so nothing was sent."
        case .notKept: "Your requests were found, but this phone couldn't keep them. Send a new code and try again."
        }
    }
}

nonisolated enum FeedbackRecoveryStart: Equatable, Sendable {
    /// The service took the address. It says the same whether or not any request has it.
    case asked
    case failed(FeedbackRecoveryFailure)
}

nonisolated enum FeedbackRecoveryFinish: Equatable, Sendable {
    /// The code was right: how many requests were found and kept.
    case recovered(Int)
    case failed(FeedbackRecoveryFailure)
}

/// The code as entered: six ASCII digits once spaces are taken out, or nil.
nonisolated enum FeedbackRecoveryCode {
    static let digits = 6

    static func normalized(_ entered: String) -> String? {
        let code = entered.filter { !$0.isWhitespace }
        guard code.count == digits, code.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return code
    }
}

/// What Find My Requests shows and does, run by the tests; the view only lays it out.
@MainActor
@Observable
final class FeedbackRecoveryModel {
    nonisolated deinit {} // DeinitPathTests

    enum Step: Equatable {
        case email
        case code
        /// The code was right: how many requests were found.
        case done(Int)
    }

    private(set) var step: Step = .email
    var email = ""
    var code = ""
    private(set) var working = false
    private(set) var failure: FeedbackRecoveryFailure?

    @ObservationIgnored private let inbox: FeedbackInbox

    init(inbox: FeedbackInbox) {
        self.inbox = inbox
    }

    private var trimmedEmail: String { email.trimmingCharacters(in: .whitespacesAndNewlines) }

    var canSendCode: Bool { !working && FeedbackDraft.acceptable(email: trimmedEmail) }
    var canFind: Bool { !working && FeedbackRecoveryCode.normalized(code) != nil }

    /// The line under the step's button: why the last try did not go, or nil.
    var line: String? { failure?.line }

    /// The footer of the code step.
    var codeExplanation: String {
        "If requests were sent with " + trimmedEmail + ", Kainor has emailed a six-digit code to it. It expires in 10 minutes. "
            + "Kainor never asks for this code by phone or by email reply."
    }

    static let emailExplanation = "Enter the email you gave when you sent your requests. If any were sent with it, Kainor emails you a code to enter here. "
        + "Requests sent without an email can't be found this way."

    /// What the last step says once the code was right.
    var doneLine: String {
        guard case .done(let found) = step else { return "" }
        switch found {
        case 0: return "No requests were found for that email."
        case 1: return "Found 1 request. It's in My Requests. A phone that had it before can no longer check it for replies."
        default: return "Found \(found) requests. They're in My Requests. A phone that had them before can no longer check them for replies."
        }
    }

    /// Asks the service to mail a code. On to the code step when it took the address.
    func sendCode() async {
        guard canSendCode else { return }
        working = true
        failure = nil
        let outcome = await inbox.startRecovery(email: trimmedEmail)
        working = false
        switch outcome {
        case .asked:
            code = ""
            step = .code
        case .failed(let why):
            failure = why
        }
    }

    /// Sends the code. On to the last step when it was right.
    func find() async {
        guard canFind, let entered = FeedbackRecoveryCode.normalized(code) else { return }
        working = true
        failure = nil
        let outcome = await inbox.finishRecovery(email: trimmedEmail, code: entered)
        working = false
        switch outcome {
        case .recovered(let found):
            code = ""
            step = .done(found)
        case .failed(let why):
            failure = why
        }
    }

    /// Back to the email, to correct it or ask again.
    func useAnotherEmail() {
        guard !working else { return }
        failure = nil
        code = ""
        step = .email
    }
}

/// Find My Requests: the email, then the code, then what was found.
struct FeedbackRecoveryView: View {
    @State private var model: FeedbackRecoveryModel

    init(inbox: FeedbackInbox) {
        _model = State(initialValue: FeedbackRecoveryModel(inbox: inbox))
    }

    var body: some View {
        @Bindable var model = model
        Form {
            switch model.step {
            case .email:
                Section {
                    TextField("Email", text: $model.email)
                        .textContentType(.emailAddress)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityLabel("Email you sent your requests with")
                } header: {
                    Text("Your Email")
                } footer: {
                    Text(FeedbackRecoveryModel.emailExplanation)
                }
                Section {
                    Button {
                        Task { await model.sendCode() }
                    } label: {
                        working(model.working, "Send code", systemImage: "envelope")
                    }
                    .disabled(!model.canSendCode)
                    .accessibilityHint("Asks Kainor to email a code to this address.")
                    failureLine
                }
            case .code:
                Section {
                    TextField("Six-digit code", text: $model.code)
                        .textContentType(.oneTimeCode)
                        .keyboardType(.numberPad)
                        .accessibilityLabel("Code from the email")
                } header: {
                    Text("Code")
                } footer: {
                    Text(model.codeExplanation)
                }
                Section {
                    Button {
                        Task { await model.find() }
                    } label: {
                        working(model.working, "Find requests", systemImage: "magnifyingglass")
                    }
                    .disabled(!model.canFind)
                    .accessibilityHint("Checks the code and brings back your requests.")
                    failureLine
                    Button("Use another email or send a new code") {
                        model.useAnotherEmail()
                    }
                    .disabled(model.working)
                }
            case .done:
                Section {
                    Text(model.doneLine)
                } header: {
                    Text("Done")
                }
            }
        }
        .navigationTitle("Find My Requests")
    }

    @ViewBuilder
    private var failureLine: some View {
        if let line = model.line {
            Text(line)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func working(_ working: Bool, _ title: String, systemImage: String) -> some View {
        if working {
            HStack(spacing: 8) {
                ProgressView()
                Text("Working…")
            }
        } else {
            Label(title, systemImage: systemImage)
        }
    }
}
