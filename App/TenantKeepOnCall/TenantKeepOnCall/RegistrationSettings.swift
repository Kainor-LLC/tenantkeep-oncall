import SwiftUI
import AuthKit
import DiagnosticsKit

/// What Settings needs to know about the app registrations, injected so Settings does not
/// know about the sign-in manager. Nil in demo mode and while signed out.
struct SettingsRegistrations {
    /// This install signed in before the split, and this has not moved to the read-only
    /// app yet: the person's own organization, or afterwards the customer being worked in.
    /// Nil when nothing is waiting.
    var waiting: ReadUpdate?
    /// The person is working in a customer organization, not their own.
    var awayFromHome = false
    /// How many customer organizations this person has saved. Each moves on its own, when
    /// its administrator approves, so a provider is told that none of them stops working.
    var customerCount: Int = 0
    /// Signs into the read-only app, in the organization `waiting` names. Nil on success,
    /// or a sentence to show.
    var finishReadUpgrade: () async -> String?
    /// The link that organization's administrator approves the read-only app with.
    var readConsentURL: URL?
    var writeRouteChoice: WriteRouteChoice
    var setWriteRouteChoice: (WriteRouteChoice) async -> Void
    /// Under the organization's own app registrations, while its write app has no service
    /// principal in its tenant yet: what the write switches say (A5 R1-2). Nil otherwise.
    var writeAppNote: String? = nil
}

/// Shown at the top of Settings while an install from before the split waits for an
/// organization to approve the read-only app: the person's own first, then each customer
/// in its own time.
struct ReadUpgradeSection: View {
    let registrations: SettingsRegistrations

    @State private var working = false
    @State private var message: String?

    private var forCustomer: Bool { registrations.waiting == .thisCustomer }

    var body: some View {
        Section {
            if forCustomer {
                Text("Your own organization has moved to the read-only TenantKeep app. This customer has not approved it yet, so here this device still uses the earlier sign-in. Everything you could do before still works.")
                    .font(.callout)
            } else {
                Text("TenantKeep now signs in through a read-only app, with separate apps for actions. Your organization has not approved the read-only app yet, so this device still uses the earlier sign-in. Everything you could do before still works.")
                    .font(.callout)
                if registrations.awayFromHome {
                    Text("Finish updating signs in to your own organization, not the customer you are working in. Your own organization moves first.")
                        .font(.callout)
                }
                if registrations.customerCount > 0 {
                    Label {
                        Text("You also work in customer organizations. Each one keeps the earlier sign-in until its own administrator approves the read-only app, so none of them stops working when you finish here.")
                    } icon: {
                        Image(systemName: "building.2")
                    }
                    .font(.callout)
                }
            }
            Button {
                Task {
                    working = true
                    message = await registrations.finishReadUpgrade()
                    working = false
                }
            } label: {
                HStack {
                    Text("Finish updating")
                    if working { Spacer(); ProgressView() }
                }
            }
            .disabled(working)
            if let url = registrations.readConsentURL {
                ShareLink(item: url) {
                    Label("Share the approval link", systemImage: "square.and.arrow.up")
                }
            }
            if let message {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Update Waiting")
        } footer: {
            if forCustomer {
                Text("This customer's Entra administrator approves the read-only app once, at tenantkeep.app/consent or with the link above. It moves the next time you switch to it, or when you choose Finish updating.")
            } else {
                Text("An Entra administrator approves the read-only app once, at tenantkeep.app/consent or with the link above. Then choose Finish updating.")
            }
        }
    }
}

/// Which app registration this organization's actions go through, for the rare case the
/// app cannot read it.
struct WriteRouteSection: View {
    let registrations: SettingsRegistrations

    @State private var choice: WriteRouteChoice = .automatic

    var body: some View {
        Section {
            Picker("Apps for actions", selection: $choice) {
                ForEach(WriteRouteChoice.allCases) { option in
                    Text(option.label).tag(option)
                }
            }
            .onChange(of: choice) { _, new in
                Task { await registrations.setWriteRouteChoice(new) }
            }
        } header: {
            Text("How Your Organization Approved Actions")
        } footer: {
            Text("An organization approves actions one of two ways: a separate app for each kind of action, or one app, TenantKeep Actions, for all of them. Automatic reads which it chose. Set it yourself only if TenantKeep cannot read it and a switch below says approval is needed when it is not.")
        }
        .onAppear { choice = registrations.writeRouteChoice }
    }
}

/// One line across the top of the app while the read-only app waits for approval.
struct ReadUpgradeBanner: View {
    var waiting: ReadUpdate = .ownOrganization

    var body: some View {
        Label(waiting == .thisCustomer
                ? "Update waiting: this customer needs to approve the new TenantKeep app. See Settings."
                : "Update waiting: your organization needs to approve the new TenantKeep app. See Settings.",
              systemImage: "arrow.triangle.2.circlepath.circle")
            .font(.footnote)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            // Opaque, so rows do not show through. A plain color already reaches past the
            // safe area at either side.
            .background(Color(.secondarySystemBackground))
            .accessibilityAddTraits(.isStaticText)
    }
}

/// What the read registration lacks in the person's own organization, for the banner above
/// the module list and the sheet it opens (V2.1-ITEM9-PLANS.md, part 9b). Built by the root
/// from `AppRootModel.missingReadAreas`; nil hides both. It says what is missing, never who
/// approved anything.
struct ReadApprovalNotice: Identifiable {
    let areas: [ReadPermissionArea]
    /// The read registration's approval link for the person's own organization, every
    /// permission On-Call asks it for (`AdminConsentLink.url(registration: .read, tenant:)`).
    let consentURL: URL?
    /// Hides the banner until the next launch or session.
    let dismiss: () -> Void

    var id: String { areas.map(\.rawValue).joined(separator: ",") }

    /// The banner's sentence: "Your organization hasn't approved BitLocker recovery keys for
    /// TenantKeep."
    var sentence: String { ReadPermissionCheck.sentence(for: areas) ?? "" }

    /// An area as a line of the sheet's list, its first letter capitalized: "Devices",
    /// "BitLocker recovery keys".
    static func listName(_ area: ReadPermissionArea) -> String {
        area.name.prefix(1).uppercased() + area.name.dropFirst()
    }

    #if DEBUG
    /// For `-TenantKeepShot read-approval` and `read-approval-sheet`, in demo data only: one
    /// area, as on the device check, and a link for no organization in particular.
    static let screenshotSample = ReadApprovalNotice(
        areas: [.bitLockerKeys],
        consentURL: AdminConsentLink.url(registration: .read, tenant: nil, source: .kainor),
        dismiss: {})
    #endif
}

/// One line across the top of the module list while the person's own organization has not
/// approved part of what TenantKeep reads. Tapping it opens `ReadApprovalSheet`; the cross
/// hides it for this launch.
struct ReadApprovalBanner: View {
    let notice: ReadApprovalNotice
    let open: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Button(action: open) {
                Label(notice.sentence, systemImage: "exclamationmark.shield")
                    .font(.footnote)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(notice.sentence)
            .accessibilityHint("Shows what is missing and how an administrator approves it")
            Button(action: notice.dismiss) {
                Image(systemName: "xmark")
                    .font(.footnote.weight(.semibold))
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .accessibilityLabel("Dismiss")
            .accessibilityHint("Hides this message until TenantKeep is opened again")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        // Opaque, as `ReadUpgradeBanner` is, so rows do not show through.
        .background(Color(.secondarySystemBackground))
    }
}

/// What the banner opens: the areas the organization has not approved, and the two ways to
/// the approval, Microsoft's page for an administrator holding this phone and the link to
/// send to one.
struct ReadApprovalSheet: View {
    let notice: ReadApprovalNotice
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    Text("Your organization hasn't approved these for TenantKeep, so it can't show them:")
                        .font(.body)
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(notice.areas, id: \.rawValue) { area in
                            Label(ReadApprovalNotice.listName(area), systemImage: "xmark.circle")
                                .font(.body.weight(.semibold))
                        }
                    }
                    Text("An Entra administrator approves them once for everyone in your organization. After that, the message at the top of the list goes away by itself.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if notice.consentURL == nil {
                        // No link: under the organization's own app registrations, whose
                        // approval page would return to an address they do not list. Where its
                        // administrator approves instead, as the sign-in screen says (A5c item 3).
                        Text(SignInView.organizationApprovalLine)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    if let url = notice.consentURL {
                        // The control the tour and the sign-in screen use: Microsoft's page,
                        // opened through the system.
                        OrganizationApprovalButton(url: url)
                            .font(.body.weight(.semibold))
                        ShareLink(item: url, message: Text(AdminConsentLink.requestMessage(consentURL: url, missing: notice.areas))) {
                            Label("Share with an administrator", systemImage: "square.and.arrow.up")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityHint("Sends the approval link and what it approves")
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(24)
            }
            .navigationTitle("Approval Needed")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

// MARK: - the organization's own app registrations (CUSTOM-APP-PLAN.md, A4)

/// Why a change of app registrations was refused (`AppRootModel.changeOrganizationRegistration`
/// and the change the organization's managed configuration asks for). Each case is one
/// reason the screens say in plain words, from A2 R2-3 and R3-1 and A3 R1-3.
enum RegistrationChangeRefusal: Equatable {
    /// The organization's Intune configuration sets the `signIn.` keys, which locks the
    /// setting.
    case managed
    /// Demo data is shown: it never uses, saves or clears an organization's registrations.
    case demo
    /// A sign-in or a session restore is under way, in this window or another.
    case underWay
    /// Someone is still signed in somewhere in the process: another window, or the
    /// background check's restore.
    case someoneSignedIn
    /// A token request was still with Microsoft after the wait, or began during it.
    case requestsStillOut
    /// The sign-in caches could not all be emptied.
    case cachesNotEmptied
    /// The configuration could not be kept on this device.
    case notSaved
    /// The sign-in system did not start.
    case unavailable

    var sentence: String {
        switch self {
        case .managed:
            "Your organization manages which app registrations TenantKeep uses, through Intune, so they can't be changed here."
        case .demo:
            "Demo data never uses an organization's app registrations. Leave demo data first."
        case .underWay:
            "A sign-in or a session restore is under way in TenantKeep. Try again when it has finished."
        case .someoneSignedIn:
            "Someone is still signed in to TenantKeep, in another window or in the background notification check. Sign out there, or try again in a moment."
        case .requestsStillOut:
            "TenantKeep was still waiting for Microsoft to answer an earlier request. Try again in a moment."
        case .cachesNotEmptied:
            "TenantKeep couldn't empty its sign-in records on this device. Try again. If it keeps happening, restart TenantKeep."
        case .notSaved:
            "TenantKeep couldn't save the app registrations on this device. Try again."
        case .unavailable:
            "TenantKeep's sign-in system didn't start. Reinstalling the app usually fixes this."
        }
    }
}

/// What a change of app registrations came to.
enum RegistrationChangeAnswer: Equatable {
    case changed
    /// Refused, and whether this window's person had already been signed out for it: the
    /// change signs out first, and some of its checks can refuse only after that.
    case refused(RegistrationChangeRefusal, signedOut: Bool)

    /// What the screen that asked for the change says, or nil when it was made.
    var sentence: String? {
        guard case .refused(let refusal, let signedOut) = self else { return nil }
        return (signedOut ? "You were signed out, but the app registrations were not changed. "
                          : "Nothing was changed. ") + refusal.sentence
    }

    /// What the sign-in screen says once after a change the organization's managed
    /// configuration asked for signed the person out: made (`refused` nil), or refused after
    /// the sign-out (A3 R1-3).
    static func managedChangeSignedOut(refused: RegistrationChangeRefusal?) -> String {
        let first = "Your organization changed which app registrations TenantKeep signs in through, so you were signed out."
        guard let refused else { return first + " Sign in again to continue." }
        return first + " The change couldn't be finished yet. " + refused.sentence
            + " TenantKeep tries again when you sign in."
    }
}

/// Whose app registrations are in use, for Settings (A4): the same three kinds the
/// diagnostics report names (`DiagnosticRegistrations.InUse`), whether the organization's
/// managed configuration locks the setting and why, and the way back to TenantKeep's for a
/// configuration saved in the app. Nil in demo mode.
struct AppRegistrationsSetting {
    let kind: DiagnosticRegistrations.InUse
    /// The organization's configuration in use, or nil for TenantKeep's.
    let organization: OrganizationRegistration?
    let managed: ManagedSignIn
    /// The configuration wanted is not yet the one in use: it is put in use after a
    /// sign-out.
    let changeWaiting: Bool
    /// Goes back to TenantKeep's registrations. Offered for one saved in the app, and for
    /// the organization's while only kept keys set them.
    var goBack: (() async -> RegistrationChangeAnswer)?
    /// The `signIn.` keys that set the registrations are only kept through an unenrolment
    /// (`ManagedConfigStore.signInOnlyKept`), and no policy delivers any now: they do not lock
    /// the setting (A6c item 1).
    let signInOnlyKept: Bool

    /// From the source in use, what the management channel says, and the source wanted, as
    /// the diagnostics report reads them, so the two cannot name different kinds.
    /// `signInOnlyKept` is the window's own reading (`AppRootModel.keptSignIn`, A6d item 2).
    init(inUse: RegistrationSource, managed: ManagedSignIn, wanted: RegistrationSource,
         signInOnlyKept: Bool,
         goBack: (() async -> RegistrationChangeAnswer)?) {
        let report = DiagnosticRegistrations(inUse: inUse, managed: managed, wanted: wanted)
        kind = report.inUse
        organization = inUse.organization
        self.managed = managed
        changeWaiting = report.changeWaiting
        self.signInOnlyKept = signInOnlyKept
        self.goBack = goBack
    }

    /// The line's value.
    var line: String {
        switch kind {
        case .kainors: "TenantKeep's"
        case .organizationsSaved: "Your organization's, saved on this device"
        case .organizationsManaged: "Your organization's, from Intune"
        }
    }

    var isLocked: Bool { managed.locks && !signInOnlyKept }

    /// Why the setting is locked, or nil when it is not.
    var lockReason: String? {
        guard isLocked else { return nil }
        switch managed {
        case .absent:
            return nil
        case .configured:
            return "Your organization sets these through Intune, so they can't be changed here."
        case .refused(let refusal):
            let why: String
            switch refusal {
            case .invalid: why = "a value in it is missing or not valid"
            case .clashesWithTenantPin: why = "its tenant is not the one TenantKeep is pinned to"
            case .settingsDisagree: why = "two of its policies set different values"
            }
            return "Your organization's Intune configuration names app registrations TenantKeep can't use, because "
                + why + ", so TenantKeep's are used. They can't be changed here."
        }
    }

    /// The way back is offered for a configuration saved in the app, and for the
    /// organization's while only kept keys set it, and never while the organization's policy
    /// manages the setting.
    var offersWayBack: Bool {
        !isLocked && goBack != nil && (kind == .organizationsSaved || (signInOnlyKept && kind == .organizationsManaged))
    }

    /// Said while only kept keys set the registrations (A6c item 1), or nil. Not while a
    /// change is still waiting (A6d item 3): the line says the kept keys are in use until the
    /// configuration is read again, and while a change waits they are not the ones in use, so
    /// only `changeWaitingLine` is said then.
    var keptLine: String? { signInOnlyKept && !changeWaiting ? Self.keptOnlyLine : nil }

    static let wayBackTitle = "Use TenantKeep's app registrations"
    static let wayBackQuestion = "Go back to TenantKeep's app registrations?"
    static let wayBackExplanation = "Anyone signed in to TenantKeep on this device is signed out and its sign-in records are emptied. The next sign-in goes through TenantKeep's apps, which your organization approves separately."
    static let wentBack = "The next sign-in uses TenantKeep's app registrations."
    static let changeWaitingLine = "Your organization changed this. The change is used once nobody is signed in."
    static let keptOnlyLine = "Your organization's Intune app configuration set these before you were signed out, and TenantKeep keeps them until it can read that configuration again. Until then they can be changed here."
}

/// The Settings line for whose app registrations are in use, the lock, and the way back.
struct AppRegistrationsSection: View {
    let setting: AppRegistrationsSetting

    @State private var askingToGoBack = false
    @State private var working = false
    @State private var message: String?
    @State private var wentBack = false

    var body: some View {
        Section {
            LabeledContent("In use", value: wentBack ? "TenantKeep's" : setting.line)
                .accessibilityElement(children: .combine)
            if let organization = setting.organization, !wentBack {
                LabeledContent("Tenant", value: organization.tenant)
                    .font(.footnote)
                    .textSelection(.enabled)
            }
            if let reason = setting.lockReason {
                Label(reason, systemImage: "lock.fill")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Locked. " + reason)
            }
            if let kept = setting.keptLine, !wentBack {
                Text(kept)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if setting.changeWaiting, !wentBack {
                Text(AppRegistrationsSetting.changeWaitingLine)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if setting.offersWayBack, !wentBack {
                Button {
                    askingToGoBack = true
                } label: {
                    HStack {
                        Text(AppRegistrationsSetting.wayBackTitle)
                        if working { Spacer(); ProgressView() }
                    }
                }
                .disabled(working)
                .accessibilityHint("Asks before signing out and going back to TenantKeep's app registrations")
            }
            if let message {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("App Registrations")
        } footer: {
            Text("Which Entra app registrations TenantKeep signs in through: TenantKeep's, or your organization's own.")
        }
        .confirmationDialog(AppRegistrationsSetting.wayBackQuestion, isPresented: $askingToGoBack,
                            titleVisibility: .visible) {
            Button(AppRegistrationsSetting.wayBackTitle, role: .destructive) {
                Task {
                    guard let goBack = setting.goBack else { return }
                    working = true
                    let answer = await goBack()
                    working = false
                    if answer == .changed {
                        wentBack = true
                        message = AppRegistrationsSetting.wentBack
                    } else {
                        message = answer.sentence
                    }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(AppRegistrationsSetting.wayBackExplanation)
        }
    }
}
