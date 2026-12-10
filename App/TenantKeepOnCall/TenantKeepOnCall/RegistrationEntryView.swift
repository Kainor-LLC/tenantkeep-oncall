import SwiftUI
import AuthKit

// Typed entry of an organization's own app registrations, from the sign-in screen's "Use
// your organization's own app registration" (CUSTOM-APP-PLAN.md, A4). Four fields: the
// tenant, the read app, and the write app and the app protection app (A6b), both optional. Each is checked by the rules
// a configuration from a link or from Intune passes (`OrganizationRegistration`, A1), and a
// field that fails says why under itself. Continue opens the confirmation screen; nothing is
// saved here.

/// What has been typed, and the A1 rules applied to it.
struct RegistrationEntry: Equatable {
    var tenant = ""
    var readClientId = ""
    var writeClientId = ""
    var appProtectionClientId = ""

    enum Field: Equatable {
        case tenant, read, write, appProtection
    }

    /// The configuration typed, entered in the app, or the first field that fails.
    func check() -> Result<OrganizationRegistration, OrganizationRegistration.Problem> {
        do {
            return .success(try OrganizationRegistration(tenant: tenant, readClientId: readClientId,
                                                         writeClientId: writeClientId,
                                                         appProtectionClientId: appProtectionClientId,
                                                         origin: .enteredInApp))
        } catch let problem as OrganizationRegistration.Problem {
            return .failure(problem)
        } catch {
            return .failure(.tenantNotRecognized)
        }
    }

    /// The app protection app's footer.
    static let appProtectionFooter = "Optional. The app Intune app protection uses, holding only DeviceManagementManagedApps.ReadWrite on Microsoft Mobile Application Management. Without one, app protection uses TenantKeep App Protection."

    /// The field a problem is in, so its sentence is shown under that field.
    static func field(of problem: OrganizationRegistration.Problem) -> Field {
        switch problem {
        case .tenantMissing, .tenantNotRecognized: .tenant
        case .readClientIdMissing, .readClientIdNotGUID: .read
        case .writeClientIdNotGUID, .writeClientIdSameAsRead: .write
        case .appProtectionClientIdNotGUID, .appProtectionClientIdSameAsAnother: .appProtection
        }
    }

    /// Each problem in plain words, for the entry and for a link that fails the same rules.
    static func sentence(for problem: OrganizationRegistration.Problem) -> String {
        switch problem {
        case .tenantMissing:
            "Enter your organization's tenant ID, or one of its domains."
        case .tenantNotRecognized:
            "The tenant must be your organization's tenant ID, from the Overview page in the Entra admin center, or one of its domains, such as contoso.com. common, organizations and consumers are not one organization."
        case .readClientIdMissing:
            "Enter the read app's Application (client) ID."
        case .readClientIdNotGUID:
            "The read app's ID isn't an Application (client) ID. Copy it from the app's Overview page in the Entra admin center."
        case .writeClientIdNotGUID:
            "The write app's ID isn't an Application (client) ID. Copy it from the app's Overview page in the Entra admin center, or leave it empty."
        case .writeClientIdSameAsRead:
            "The write app must be a different app from the read app, so that the read sign-in can't make changes."
        case .appProtectionClientIdNotGUID:
            "The app protection app's ID isn't an Application (client) ID. Copy it from the app's Overview page in the Entra admin center, or leave it empty."
        case .appProtectionClientIdSameAsAnother:
            "The app protection app must be a different app from the read app and the write app."
        }
    }
}

struct RegistrationEntryView: View {
    /// Opens the confirmation screen for a configuration that passes.
    let proceed: (OrganizationRegistration) -> Void
    let cancel: () -> Void

    @State private var entry = RegistrationEntry()
    /// Shown once Continue has been tried, and kept current as the fields change.
    @State private var problem: OrganizationRegistration.Problem?
    @State private var tried = false

    var body: some View {
        Form {
            Section {
                Text("Enter the IDs of the app registrations your organization created for TenantKeep. You'll see them again to confirm before anything changes.")
                    .font(.callout)
            }
            field(.tenant, title: "Tenant", prompt: "Tenant ID or domain", text: $entry.tenant,
                  footer: "The Directory (tenant) ID, or a domain such as contoso.com.")
            field(.read, title: "Read App", prompt: "Application (client) ID", text: $entry.readClientId,
                  footer: "Required. The app that holds TenantKeep's read permissions.")
            field(.write, title: "Write App", prompt: "Optional", text: $entry.writeClientId,
                  footer: "Optional. The app that holds the permissions for the changes you turn on. Without one, changes stay off.")
            field(.appProtection, title: "App Protection App", prompt: "Optional", text: $entry.appProtectionClientId,
                  footer: RegistrationEntry.appProtectionFooter)
        }
        .navigationTitle("Your Organization's Apps")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: entry) { _, now in
            guard tried else { return }
            if case .failure(let found) = now.check() { problem = found } else { problem = nil }
        }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel", action: cancel)
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Continue") {
                    tried = true
                    switch entry.check() {
                    case .success(let registration):
                        problem = nil
                        proceed(registration)
                    case .failure(let found):
                        problem = found
                    }
                }
                .accessibilityHint("Shows the app registrations to confirm before anything changes")
            }
        }
    }

    private func field(_ which: RegistrationEntry.Field, title: String, prompt: String, text: Binding<String>,
                       footer: String) -> some View {
        Section {
            TextField(prompt, text: text)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.asciiCapable)
                .font(.body.monospaced())
                .accessibilityLabel(title)
            if let problem, RegistrationEntry.field(of: problem) == which {
                Label(RegistrationEntry.sentence(for: problem), systemImage: "exclamationmark.triangle")
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
        } header: {
            Text(title)
        } footer: {
            Text(footer)
        }
    }
}
