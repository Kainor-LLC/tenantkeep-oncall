import SwiftUI
import AuthKit
import PlatformSecurity

// Build Spec §4, §8, the first screen anyone sees.
//
// The explainer is the sign-in screen, not a separate interstitial.
// An extra screen before a button gets skipped or resented. Here the same information
// is read while the person is deciding whether to tap, at zero added friction.
//
// This is also the rare product where a pre-auth explainer is worth the space:
//   * the entire audience is IT administrators, who read permission text
//   * the consent screen for an app that reads administrator passwords is alarming
//     without context, and an abandoned consent is a lost customer
//   * admin-ness can't be detected before sign-in, so the "you may need approval"
//     framing has to come first
//
// The copy states what the app can do and, more importantly, what it structurally
// cannot: there is no Kainor server in the credential path.

public struct SignInView: View {
    /// Called when the user taps the primary button.
    let onSignIn: () -> Void
    /// Non-nil when a previous attempt failed in a way the user can act on.
    let consentState: ConsentState?
    /// Shareable admin-approval link, when we have one to offer.
    let consentURL: URL?
    let isBusy: Bool
    /// Opens Settings without a session. Diagnostics live there, and a failed sign-in is
    /// exactly when somebody needs them, so the gear cannot be behind the sign-in.
    let onOpenSettings: (() -> Void)?
    /// The organization's own app registrations in use, shown so the person knows where the
    /// sign-in goes (A4). Nil with TenantKeep's.
    let organizationRegistration: OrganizationRegistration?
    /// Opens typed entry of the organization's own app registrations. Nil hides the button:
    /// in previews, and while the organization's Intune configuration manages the setting.
    let onUseOrganizationRegistration: (() -> Void)?
    /// What the button says while busy, when it is not a sign-in: a change of app
    /// registrations, which can wait up to 20 seconds for Microsoft (A4, from A3 R2-3).
    let busyTitle: String?
    @Environment(\.confirmMethod) private var confirm

    @State private var showingApprovalSheet = false

    public init(
        consentState: ConsentState? = nil,
        consentURL: URL? = nil,
        isBusy: Bool = false,
        onOpenSettings: (() -> Void)? = nil,
        organizationRegistration: OrganizationRegistration? = nil,
        onUseOrganizationRegistration: (() -> Void)? = nil,
        busyTitle: String? = nil,
        onSignIn: @escaping () -> Void
    ) {
        self.organizationRegistration = organizationRegistration
        self.onUseOrganizationRegistration = onUseOrganizationRegistration
        self.busyTitle = busyTitle
        self.consentState = consentState
        self.consentURL = consentURL
        self.isBusy = isBusy
        self.onOpenSettings = onOpenSettings
        self.onSignIn = onSignIn
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                header

                if let consentState, consentState != .granted {
                    consentBanner(consentState)
                }

                // Above what TenantKeep asks for, not below it, so an administrator sees the
                // approval for the organization without scrolling.
                approvalNote
                organizationRegistrationNote
                capabilities
                assurances

                Spacer(minLength: 8)
            }
            .padding(24)
        }
        .safeAreaInset(edge: .bottom) {
            // A bottom action bar has to stay legible when content scrolls under it, but
            // `.bar` reads as a grey slab pasted over the page. A fade into the page
            // background keeps the button readable without drawing a box around it.
            signInButton
                .padding(.horizontal, 24)
                .padding(.top, 20)
                .padding(.bottom, 24)
                .background {
                    LinearGradient(
                        colors: [Color(.systemBackground).opacity(0), Color(.systemBackground)],
                        startPoint: .top,
                        endPoint: .center
                    )
                    .ignoresSafeArea()
                }
        }
        .sheet(isPresented: $showingApprovalSheet) {
            AdminApprovalSheet(consentURL: consentURL)
        }
    }

    // MARK: - sections

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text("TenantKeep On-Call")
                    .font(.largeTitle.bold())
                Spacer()
                if let onOpenSettings {
                    Button(action: onOpenSettings) {
                        Image(systemName: "gearshape")
                            .font(.title3)
                    }
                    .accessibilityLabel("Settings")
                }
            }
            Text("LAPS passwords, BitLocker keys, sign-in problems, PIM roles and tenant health, from Entra ID and Intune to your phone.")
                .font(.body)
                .foregroundStyle(.secondary)
        }
        .padding(.top, 12)
    }

    private func consentBanner(_ state: ConsentState) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(state.title, systemImage: "exclamationmark.triangle.fill")
                .font(.headline)
                .foregroundStyle(.orange)
            Text(state.explanation)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            // No approval link for the organization's own app registrations (A4 R1-5). Where
            // their administrator grants consent is said once, in the section below, not here
            // as well (A5c item 6).
            if organizationRegistration == nil, let label = state.actionLabel {
                Button(label) { showingApprovalSheet = true }
                    .font(.subheadline.weight(.semibold))
            }
        }
        .padding(16)
        .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 12))
    }

    private var capabilities: some View {
        VStack(alignment: .leading, spacing: 14) {
            // True of `SignInScopes.all`, which the sign-in asks the read registration for
            // (`AppRegistration.read`, read-only), and of the requests made later: the
            // password or key read at the first reveal, each module's reads once it is
            // opened, and each kind of change through its own registration once its switch
            // is on. Change these words when any of that changes.
            Text("What TenantKeep Asks For")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            InfoRow(
                icon: "laptopcomputer.and.iphone",
                title: "Read your devices",
                detail: "At sign-in, your devices and which have a LAPS password, through an app that cannot change anything."
            )
            InfoRow(
                icon: "key.fill",
                title: "Passwords and keys when you reveal one",
                detail: "Asked for the first time you reveal a password or recovery key."
            )
            InfoRow(
                icon: "square.grid.2x2",
                title: "More only when you use it",
                detail: "Each module asks for its reads once you open it. Changes stay off until you turn them on in Settings."
            )
        }
    }

    private var assurances: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("How It Stays Safe")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            InfoRow(
                icon: "arrow.left.arrow.right",
                title: "Straight from Microsoft to your device",
                detail: "Requests go from this device to Microsoft Graph. Passwords and keys never pass through a Kainor server."
            )
            InfoRow(
                icon: "person.badge.key.fill",
                title: "Your roles still decide",
                detail: "TenantKeep acts as you, so it can do only what your roles allow, including roles activated through PIM."
            )
            InfoRow(
                icon: "doc.text.magnifyingglass",
                title: "Every reveal is audited",
                detail: "Each password or key you reveal is in your own tenant's audit log, as it would be from the admin center."
            )
            InfoRow(
                icon: confirm.symbol,
                title: confirm.title + " before every reveal",
                detail: "Passwords stay hidden until you confirm, auto-hide after a minute, and are cleared when the app leaves the foreground."
            )
        }
    }

    private var approvalNote: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("First Time in Your Organization?")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            if organizationRegistration != nil {
                // Under the organization's own app registrations there is no approval link
                // (A4 R1-5): Microsoft's approval page returns to an address those apps do not
                // list. Their administrator grants consent where the apps were created.
                Text(Self.organizationApprovalLine)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                Text("An Entra administrator approves TenantKeep once for everyone. If you're approving now, choose **Consent on behalf of your organization**. Without it, TenantKeep will work only for your own account and your team will be blocked.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                // The link this opens is the one the sheet shares: both are `consentURL`.
                if let consentURL {
                    OrganizationApprovalButton(url: consentURL)
                        .font(.subheadline.weight(.semibold))
                }
                Button("Send the approval link to an administrator") {
                    showingApprovalSheet = true
                }
                .font(.subheadline.weight(.semibold))
            }
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
    }

    /// Whose app registrations the sign-in goes through, when they are the organization's,
    /// and the way to enter the organization's own (A4).
    @ViewBuilder
    private var organizationRegistrationNote: some View {
        if let organizationRegistration {
            VStack(alignment: .leading, spacing: 8) {
                Text("Your Organization's App Registrations")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                Text(Self.organizationLine(organizationRegistration))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .padding(16)
            .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
        } else if let onUseOrganizationRegistration {
            Button(Self.useOrganizationTitle, action: onUseOrganizationRegistration)
                .font(.subheadline.weight(.semibold))
                .accessibilityHint("Enter the IDs of app registrations your organization created for TenantKeep")
        }
    }

    static let useOrganizationTitle = "Use your organization's own app registration"
    /// What the sign-in screen says in place of the approval link under the organization's
    /// own app registrations (A4 R1-5).
    static let organizationApprovalLine = "Your organization's Entra administrator grants consent to its own app registrations in the Microsoft Entra admin center, under App registrations, then each app's API permissions and Grant admin consent."
    /// What the button says while a change of app registrations waits.
    static let changingRegistrationsTitle = "Changing app registrations…"

    /// The line under the header, naming the tenant and where it was set.
    static func organizationLine(_ registration: OrganizationRegistration) -> String {
        let source = registration.origin == .managedConfiguration
            ? "Your organization set this through Intune."
            : "To go back to TenantKeep's, open Settings."
        return "Sign-in goes to " + registration.tenant + " through your organization's own app registrations. " + source
    }

    private var signInButton: some View {
        Button(action: onSignIn) {
            HStack {
                if isBusy {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: "person.crop.circle.badge.checkmark")
                }
                Text(isBusy ? (busyTitle ?? "Signing in…") : "Sign in with Microsoft")
                    .fontWeight(.semibold)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
        }
        .buttonStyle(.borderedProminent)
        .disabled(isBusy)
    }
}

// MARK: - supporting views

private struct InfoRow: View {
    let icon: String
    let title: String
    let detail: String

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: icon)
                .font(.title3)
                .frame(width: 28)
                .foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(detail).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}

/// Opens Microsoft's organization approval in Safari, through the system's `openURL`: not a
/// sign-in and not MSAL, so nothing in the app waits for it, and the person comes back to the
/// app on their own. The tour's last page and the sign-in screen both show it, with the link
/// `AppRootModel.readApprovalURL` gives: the read-only app with every permission On-Call asks
/// it for, BitLocker's two included, so an organization approved this way is never asked
/// again. None under the organization's own app registrations, where neither shows it.
struct OrganizationApprovalButton: View {
    /// What is said beside it on the tour.
    static let explanation = "For administrators: an Entra administrator can approve TenantKeep for the whole organization once, and then nobody is asked."
    static let title = "Approve for your organization"

    let url: URL
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button {
            openURL(url)
        } label: {
            Label(Self.title, systemImage: "building.2")
        }
        .accessibilityLabel(Self.title)
        .accessibilityHint("For an Entra administrator. Opens Microsoft's approval page in Safari.")
    }
}

/// Presents the forwardable approval request so an admin can hand it to whoever holds
/// Global Administrator or Privileged Role Administrator.
struct AdminApprovalSheet: View {
    let consentURL: URL?
    @Environment(\.dismiss) private var dismiss

    private var message: String {
        AdminConsentLink.requestMessage(consentURL: consentURL)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    Text("Approving TenantKeep")
                        .font(.title2.bold())

                    Text("TenantKeep needs a one-time approval from a Microsoft Entra administrator. Approving from the link below grants access for the whole organization.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    if let consentURL {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Approval link").font(.headline)
                            Text(consentURL.absoluteString)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(12)
                                .background(Color.secondary.opacity(0.08),
                                            in: RoundedRectangle(cornerRadius: 8))
                        }
                        ShareLink(item: consentURL, message: Text(message)) {
                            Label("Share with an administrator", systemImage: "square.and.arrow.up")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                        }
                        .buttonStyle(.borderedProminent)
                    } else {
                        // Without a resolved tenant we can't build a tenant-specific link,
                        // so hand over the message and let them sign in to resolve it.
                        ShareLink(item: message) {
                            Label("Share the request", systemImage: "square.and.arrow.up")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                        }
                        .buttonStyle(.borderedProminent)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Who can approve").font(.headline)
                        Text("Global Administrator or Privileged Role Administrator. TenantKeep reads devices, LAPS passwords and BitLocker keys, people and their sign-ins, policies, roles, service health and security. Microsoft Entra ID lets only an administrator approve permissions like these, so an ordinary user can't approve them.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(24)
            }
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

// MARK: - previews

#Preview("Sign in") {
    SignInView { }
}

#Preview("Approval required") {
    SignInView(
        consentState: .organizationApprovalRequired,
        consentURL: AdminConsentLink.url(registration: .read, tenant: "contoso.com", source: .kainor)
    ) { }
}

#Preview("Granted for one user only") {
    SignInView(
        consentState: .grantedForThisUserOnly,
        consentURL: AdminConsentLink.url(registration: .read, tenant: "contoso.com", source: .kainor)
    ) { }
}
