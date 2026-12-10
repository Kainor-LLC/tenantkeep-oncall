import SwiftUI
import Observation

// Find my requests (release 2.1, loop F5): the screen. What it shows and does is
// `FeedbackRecoveryModel`, in FeedbackKit (loop F6a), with the service's calls and the merge
// into the Keychain item.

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
