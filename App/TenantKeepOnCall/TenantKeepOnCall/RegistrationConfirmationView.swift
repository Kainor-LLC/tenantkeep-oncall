import SwiftUI
import AuthKit

// The confirmation screen for an organization's own app registrations (CUSTOM-APP-PLAN.md,
// A4, and the plan's section 3: no link or code saves anything without it). Typed entry and
// a link both end here. It shows the tenant and both IDs in full, says what confirming does,
// and saves only on the person's confirm, through `AppRootModel.changeOrganizationRegistration`,
// which signs out first, empties every sign-in cache and refuses with a reason the screen
// then says. Cancel saves nothing.

/// The screen's words and its one action, apart from the view so a test runs them.
@MainActor
@Observable
final class RegistrationConfirmation {
    nonisolated deinit {} // DeinitPathTests
    let registration: OrganizationRegistration
    @ObservationIgnored private let change: (OrganizationRegistration) async -> RegistrationChangeAnswer

    private(set) var isWorking = false
    /// Why the last confirm was refused, in plain words.
    private(set) var refusal: String?
    /// True once the configuration is saved and in use.
    private(set) var isDone = false

    init(registration: OrganizationRegistration,
         change: @escaping (OrganizationRegistration) async -> RegistrationChangeAnswer) {
        self.registration = registration
        self.change = change
    }

    /// Saves and puts in use the configuration shown. True when it was.
    @discardableResult
    func confirm() async -> Bool {
        guard !isWorking else { return false }
        isWorking = true
        refusal = nil
        // The window's change marks its own sign-out (`AppRootModel.isChangingRegistrations`),
        // so the unenrolment it makes keeps the app channel's `signIn.` keys and `tenant.pin`
        // (A6b, `AppChannelKeep`; per window since A6c item 3).
        let answer = await change(registration)
        isWorking = false
        refusal = answer.sentence
        isDone = answer == .changed
        return isDone
    }

    /// The rows shown, each in full: nothing shortened, so the person can compare every
    /// character with what their organization created.
    /// The app protection app (A6b) has a row only when the configuration names one: without
    /// one, app protection enrols through TenantKeep App Protection as before, which
    /// `whatHappensToAppProtection` says.
    var rows: [(label: String, value: String)] {
        [("Tenant", registration.tenant),
         ("Read app", registration.readClientId),
         ("Write app", registration.writeClientId ?? Self.noWriteApp)]
            + (registration.appProtectionClientId.map { [("App protection app", $0)] } ?? [])
    }

    static let noWriteApp = "None. Changes stay off."

    /// What happens to Intune app protection when the person confirms (A6b).
    var whatHappensToAppProtection: String {
        registration.appProtectionClientId == nil
            ? "Intune app protection, if your organization uses it, goes on through TenantKeep App Protection."
            : "Intune app protection, if your organization uses it, enrols again through your organization's app protection app."
    }

    /// What happens when the person confirms.
    static let whatHappens = [
        "Anyone signed in to TenantKeep on this device is signed out.",
        "TenantKeep empties its sign-in records on this device.",
        "The next sign-in goes to your organization's tenant, through these apps.",
        "Customer organizations are not available while these are in use.",
    ]

    /// What happens to the IDs at every sign-in (A5b, A5c item 6): `RegistrationChecks.afterSignIn`.
    static let checkedAtEverySignIn = "TenantKeep checks these IDs at every sign-in: that the apps are your organization's own, in the tenant you sign in to, and that the read app holds only what TenantKeep asks it for. If a check fails, you're signed out and told why."

    static let confirmTitle = "Use these app registrations"
}

struct RegistrationConfirmationView: View {
    @State private var model: RegistrationConfirmation
    let done: () -> Void
    let cancel: () -> Void

    init(model: RegistrationConfirmation, done: @escaping () -> Void, cancel: @escaping () -> Void) {
        _model = State(initialValue: model)
        self.done = done
        self.cancel = cancel
    }

    var body: some View {
        Form {
            Section {
                ForEach(model.rows, id: \.label) { row in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(row.label)
                            .font(.subheadline.weight(.semibold))
                        Text(row.value)
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .accessibilityElement(children: .combine)
                }
            } header: {
                Text("App Registrations")
            }
            Section {
                ForEach(RegistrationConfirmation.whatHappens + [model.whatHappensToAppProtection], id: \.self) { line in
                    Label(line, systemImage: "arrow.right.circle")
                        .font(.callout)
                }
            } header: {
                Text("When You Confirm")
            }
            Section {
                Label(RegistrationConfirmation.checkedAtEverySignIn, systemImage: "checkmark.shield")
                    .font(.callout)
            }
            Section {
                Button {
                    Task {
                        if await model.confirm() { done() }
                    }
                } label: {
                    HStack {
                        Text(RegistrationConfirmation.confirmTitle)
                            .fontWeight(.semibold)
                        if model.isWorking { Spacer(); ProgressView() }
                    }
                }
                .disabled(model.isWorking)
                .accessibilityHint("Signs out, empties the sign-in records and saves these app registrations")
                if model.isWorking {
                    Text("Signing out and emptying sign-in records. This can take up to 20 seconds.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if let refusal = model.refusal {
                    Label(refusal, systemImage: "exclamationmark.triangle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            }
        }
        .navigationTitle("Confirm App Registrations")
        .navigationBarTitleDisplayMode(.inline)
        .interactiveDismissDisabled(model.isWorking)
        // Pushed from typed entry: no way back while a confirm is working, as Cancel (R3-2).
        .navigationBarBackButtonHidden(model.isWorking)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel", action: cancel)
                    .disabled(model.isWorking)
            }
        }
    }
}

/// The sheet a window shows for `RegistrationScreen`: typed entry leading to the
/// confirmation screen, or the confirmation screen for a link.
struct RegistrationSheet: View {
    let screen: RegistrationScreen
    let change: (OrganizationRegistration) async -> RegistrationChangeAnswer
    let close: () -> Void

    @State private var typed: OrganizationRegistration?

    var body: some View {
        NavigationStack {
            switch screen {
            case .entry:
                RegistrationEntryView(proceed: { typed = $0 }, cancel: close)
                    .navigationDestination(item: $typed) { registration in
                        confirmation(registration)
                    }
            case .confirm(let registration):
                confirmation(registration)
            }
        }
    }

    private func confirmation(_ registration: OrganizationRegistration) -> some View {
        RegistrationConfirmationView(model: RegistrationConfirmation(registration: registration, change: change),
                                     done: close, cancel: close)
    }
}
