import SwiftUI
import AuthKit
import ActionGateKit
import PrivilegedAccessKit

// Just-in-time role activation.
//
// The moment this exists for: an administrator taps reveal, gets "your account doesn't hold
// a role that can read local administrator passwords", and is standing at a broken machine.
// Before this screen the only route was: walk away, find a desktop, open the portal,
// activate, walk back. This closes that loop without leaving the bench.
//
// Written for somebody who cannot ask for help. Like the tenant switcher, the end-to-end
// path depends on tenant policy nobody here can reproduce, approval requirements, MFA
// configuration, which roles are eligible, so failures have to explain themselves on
// screen.
//
// One rule above the rest: a pending approval must never look like success. If the
// tenant requires approval, activation creates a request and grants nothing. An
// administrator told "activated" who walks back to the machine and fails again has been
// actively misled, which is worse than a clear "waiting for approval".

struct PrivilegedAccessView: View {

    /// Device the user was trying to read, for a useful prefilled justification. The
    /// justification lands in the CUSTOMER's own audit log, so naming the device makes their
    /// log more useful, not less private. A `var` so the demo shell can open its column as a
    /// device's sheet (`asSheet(deviceName:)`).
    var deviceName: String?
    let loadEligible: () async -> Result<[EligibleAccess], PrivilegedAccessError>
    /// The access, justification, ticket, duration, and the policy already read for it,
    /// which the activation uses rather than reading it again.
    let activate: (EligibleAccess, String, String?, String, ActivationPolicy) async -> Result<ActivationOutcome, PrivilegedAccessError>
    /// Requests consent for the PIM scopes, returning a message on failure.
    ///
    /// Here rather than only in Settings because **consent is per-organization while the
    /// Settings toggle is per-install.** Somebody who works across tenants has the toggle
    /// on and no consent in the tenant they just signed into, and telling them to go
    /// toggle a switch off and on again is a puzzle, not an instruction.
    let requestConsent: (() async -> String?)?
    /// The tenant's activation rules for one piece of access. Never fails, an unreadable
    /// policy returns `.unknown` and the sheet behaves as it did before policies were read.
    let policy: (EligibleAccess) async -> ActivationPolicy
    /// Re-reads a request PIM already created, for the "Check again" button. Optional so a
    /// preview or a caller that cannot re-check simply does not offer one.
    var recheck: ((String, EligibleAccess) async -> Result<ActivationOutcome, PrivilegedAccessError>)?
    /// Demo data only: what is active now, listed above what can be activated, so the demo
    /// shows the roles it holds for the session and why its actions pass (C11-d item 1).
    var loadActive: (() async -> [DemoActiveAccess])? = nil
    /// After a read or Activate's own sign-in met Microsoft's end of the session: what the
    /// session check gives, the window's `signInAfterSessionEnded()`. The window ends, the
    /// sign-in screen says why, and a disabled or deleted account is erased. Nil where
    /// nobody can sign in, which then offers nothing. It was one interactive request for the
    /// read's scopes, which could only answer `noAccount`, since the session had ended where
    /// the refusal was heard (fix 8).
    var signInAfterEnd: (() async -> Void)?
    /// True when this is a column of the module shell rather than a sheet. A column has no
    /// Cancel or Done, the shell's navigation bar is already there, and a nested
    /// NavigationStack inside a collapsed split view is the one thing SwiftUI refuses.
    var isEmbedded: Bool = false
    /// Demo data: the closures are the demo provider's, which sends nothing. The screen says
    /// so where the live flow would ask Microsoft to sign in, and under the outcome.
    var isDemo: Bool = false
    /// Where the person came from, which decides what the screen says once something is
    /// activated. The module list unless a caller says otherwise, so a way in nobody named
    /// gets the words that send nobody back to a screen.
    var entry: ActivationEntry = .moduleList

    @Environment(\.dismiss) private var dismiss

    /// The shell's, for the module column, so a module switch keeps what was chosen and
    /// typed. Nil for a sheet, which keeps its own for as long as it is up.
    var state: ActivateFormState? = nil
    @StateModel private var ownState = ActivateFormState()
    private var s: ActivateFormState { state ?? ownState }

    /// This view, holding the form in `state`.
    func holding(_ state: ActivateFormState) -> PrivilegedAccessView {
        var copy = self
        copy.state = state
        return copy
    }

    /// This view as a sheet rather than a column, for the device or person it is opened
    /// from: the demo shell's way to give a demo device and person the demo column's own
    /// screen, with the same provider and closures, so it sends nothing.
    func asSheet(deviceName: String?) -> PrivilegedAccessView {
        var copy = self
        copy.isEmbedded = false
        copy.deviceName = deviceName
        copy.state = nil
        return copy
    }

    /// This view, opened from `entry`.
    func opened(from entry: ActivationEntry) -> PrivilegedAccessView {
        var copy = self
        copy.entry = entry
        return copy
    }

    /// The reads the form makes, handed to it so it holds the work and a test can run it.
    private var reads: ActivateFormReads {
        ActivateFormReads(eligible: loadEligible, policy: policy, recheck: recheck, active: loadActive)
    }

    private func load() async {
        await s.load(reads, defaultJustification: defaultJustification)
    }

    var body: some View {
        if isEmbedded {
            form
        } else {
            NavigationStack { form }
        }
    }

    private var form: some View {
        Form {
            switch s.phase {
            case .loading:
                Section { HStack { ProgressView(); Text("Checking what you can activate").padding(.leading, 6) } }
            case .ready, .activating:
                if let failure = s.failure { failureSection(failure) }
                if !s.activeNow.isEmpty { activeSection }
                if !s.eligible.isEmpty {
                    rolesSection
                    justificationSection
                    activateSection
                }
            case .finished:
                outcomeSection
                if isEmbedded { startOverSection }
            }
        }
        // The column carries the module's name, inline, as every other module's column
        // does. As a large "Activate Access" under the tab picker's inset, iOS 27 on iPhone
        // drew no title at all, only the back button (Connor's iPhone, 2026-12-01).
        .navigationTitle(isEmbedded ? AppModule.privilegedAccess.title : "Activate Access")
        .navigationBarTitleDisplayMode(isEmbedded ? .inline : .automatic)
        .toolbarBackground(.visible, for: .navigationBar)
        .toolbar {
            if !isEmbedded {
                ToolbarItem(placement: .confirmationAction) {
                    Button(s.phase == .finished ? "Done" : "Cancel") { dismiss() }
                }
            }
        }
        .task {
            if !s.hasLoaded { await load() }
            #if DEBUG
            await activateForScreenshot()
            #endif
        }
        .refreshable { await load() }
        .disabled(s.phase == .activating)
    }

    /// A column has no Done to tap, so the way back to the list of eligible access is a row.
    private var startOverSection: some View {
        Section {
            Button("Activate something else") {
                s.outcome = nil
                Task { await load() }
            }
        }
    }

    /// Demo data only: what is active now and when it ends, the roles held for the demo
    /// session among them (C11-d item 1).
    private var activeSection: some View {
        Section {
            ForEach(s.activeNow, id: \.name) { access in
                LabeledContent(access.name, value: "Ends " + SettingsView.relative(access.endsAt))
                    .accessibilityElement(children: .combine)
            }
        } header: {
            Text(Self.demoActiveHeader)
        } footer: {
            Text(Self.demoActiveFooter)
        }
    }

    /// The header and footer of the demo's active roles. The footer names no role and says
    /// nothing of what is not active, so it stays true of whatever the list holds: after an
    /// activation in the demo, and for the second sample customer (Q1 review R1-1).
    static let demoActiveHeader = "Active Now"
    static let demoActiveFooter = "Demo data: these are active in the demo now. A device or person action that needs one of them is allowed while it is active."

    // MARK: - choosing

    private var rolesSection: some View {
        Section {
            ForEach(s.eligible) { access in
                Button {
                    s.selected = access
                    Task { await s.loadPolicy(for: access, using: policy) }
                } label: {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(access.label)
                            Text(subtitle(for: access))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        if s.selected == access {
                            Image(systemName: "checkmark").foregroundStyle(Brand.accent)
                        }
                    }
                }
                .buttonStyle(.plain)
            }
        } header: {
            Text(s.eligible.count == 1 ? "Eligible access" : "Choose what to activate")
        }
    }

    /// Says what the entry is and, for a role, whether it can actually read a credential.
    ///
    /// Groups are never claimed to grant credential access, a group's id says nothing about
    /// which roles it carries, so promoting one would be a guess presented as fact.
    /// Says what the tenant actually requires, once its policy has been read, rather than
    /// hedging about what tenants generally require.
    private var reasonFooter: String {
        Self.reasonFooter(s.activePolicy, isDemo: isDemo)
    }

    /// Under Reason, for the policy read. In demo data nothing is sent, so nothing reaches an
    /// audit log and no organization's rules apply: the demo's own words, not the live ones.
    static func reasonFooter(_ policy: ActivationPolicy, isDemo: Bool) -> String {
        var parts = [isDemo
            ? "Demo mode: nothing is sent, so the reason is not recorded anywhere. With a real account it goes in your organization's own audit log alongside the activation."
            : "The reason is recorded in your organization's own audit log alongside the activation."]
        if policy.justificationRequired {
            parts.append(isDemo ? "The demo policy requires one." : "Your organization requires one.")
        }
        if policy.ticketRequired {
            parts.append(isDemo ? "The demo policy also requires a ticket number." : "Your organization also requires a ticket number.")
        }
        if let maximum = policy.maximumDuration, let hours = ActivationPolicy.hours(maximum) {
            parts.append((isDemo ? "The longest the demo policy permits is " : "The longest it permits is ")
                         + ActivationPolicy.label(hours: hours) + ".")
        }
        if policy.authenticationContextClaim != nil {
            parts.append(isDemo
                ? "It also requires you to verify your identity. This is demo data, so there is no sign-in prompt."
                : "It also requires you to verify your identity, so expect a sign-in prompt.")
        }
        return parts.joined(separator: " ")
    }

    private func subtitle(for access: EligibleAccess) -> String {
        switch access.kind {
        case .directoryRole:
            return access.canReadLocalCredentials
                ? "Directory role, can read local administrator passwords"
                : "Directory role"
        case .group(_, let accessId):
            // Ownership is not membership with extras. An owner of a role-assignable group
            // can change who is in it, which means granting that group's roles to other
            // people, a bigger thing than reading one password, and worth saying so rather
            // than leaving the difference to one word.
            return accessId == .owner
                ? "Group ownership, also lets you change who else is in this group"
                : "Group membership"
        }
    }

    private var justificationSection: some View {
        Section {
            TextField("Why you need this", text: Bindable(s).justification, axis: .vertical)
                .lineLimit(2...4)
            TextField("Ticket number (optional)", text: Bindable(s).ticket)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
            Picker("Activate for", selection: Bindable(s).duration) {
                ForEach(s.activePolicy.offeredDurations, id: \.iso) { option in
                    Text(option.label).tag(option.iso)
                }
            }
            .disabled(s.isLoadingPolicy)
        } header: {
            Text("Reason")
        } footer: {
            Text(reasonFooter)
        }
    }

    private var activateSection: some View {
        Section {
            Button {
                Task { await performActivation() }
            } label: {
                HStack {
                    if s.phase == .activating { ProgressView().padding(.trailing, 6) }
                    Text(s.phase == .activating ? "Activating…" : "Activate")
                }
            }
            .disabled(!s.canActivate)
            AwayTenantNote()
        } footer: {
            Text(isDemo ? Self.demoActivateFooter : Self.activateFooter)
        }
    }

    // MARK: - outcome, where over-promising is the danger

    @ViewBuilder
    private var outcomeSection: some View {
        switch s.outcome {
        case .activated(let until):
            Section {
                Label("Access activated", systemImage: "checkmark.seal.fill")
                    .foregroundStyle(Brand.accent)
                if let until {
                    LabeledContent("Expires", value: SettingsView.relative(until))
                }
            } footer: {
                Text(isDemo ? Self.demoActivatedFooter : entry.activatedFooter)
            }
        case .provisioning(let requestId, let until):
            // Accepted, nobody to chase. Not dressed as finished either: it is not usable
            // for a few seconds yet, and the reveal will still refuse until it is.
            Section {
                Label("Activating now", systemImage: "arrow.triangle.2.circlepath")
                    .foregroundStyle(Brand.accent)
                if let until {
                    LabeledContent("Expires", value: SettingsView.relative(until))
                }
                checkAgainButton(requestId)
            } header: {
                Text("Accepted, No Approval Needed")
            } footer: {
                Text(entry.provisioningFooter)
            }
        case .pendingApproval(let requestId):
            // Deliberately NOT dressed as success. No checkmark, no accent colour. And
            // reached ONLY for the two statuses that genuinely mean a person must decide, 
            // this screen once appeared for ordinary provisioning delays, which sent
            // somebody looking for an approver their tenant does not use.
            Section {
                Label("Waiting for approval", systemImage: "clock")
                    .foregroundStyle(.secondary)
                checkAgainButton(requestId)
            } header: {
                Text("Requested, Not Yet Active")
            } footer: {
                Text(entry.pendingApprovalFooter)
            }
        case .requested(let requestId, let status):
            // Honest about not knowing. Blaming an approver would be a guess, and so would
            // promising it is on its way.
            Section {
                Label("Requested", systemImage: "clock")
                    .foregroundStyle(.secondary)
                if let detail = Self.statusDetail(status) {
                    Text(detail).font(.footnote).foregroundStyle(.secondary)
                }
                checkAgainButton(requestId)
            } header: {
                Text("Requested, Not Yet Active")
            } footer: {
                Text("""
                    Microsoft created the request but has not reported it as active. If your \
                    organization requires approval, an approver has been notified. If it does \
                    not, this should become active shortly. Check again below.
                    """)
            }
        case .refused(let status):
            Section {
                Label("Activation refused", systemImage: "xmark.circle")
                    .foregroundStyle(.secondary)
                if let detail = Self.statusDetail(status) {
                    Text(detail).font(.footnote).foregroundStyle(.secondary)
                }
            } header: {
                Text("Nothing Was Activated")
            } footer: {
                Text("""
                    Microsoft created the request and then refused it, so nothing is active \
                    and waiting will not help. Usually that means an approver declined it, it \
                    was cancelled, or a policy in your organization blocked it.
                    """)
            }
        case nil:
            if let failure = s.failure { failureSection(failure) }
        }
    }

    /// Re-reads the request PIM already created, for somebody watching a screen that says
    /// "not yet".
    ///
    /// **A button rather than polling.** The wait is usually seconds, and a timer firing
    /// Graph calls at a screen nobody is looking at spends a customer's throttling budget to
    /// save a tap. This costs one request, only when asked for, and no new permission, it is
    /// a GET on the path the activation was POSTed to.
    ///
    /// Absent when there is no request id to read, which is also how the two settled outcomes
    /// avoid offering it: an active grant has nothing to check and a refusal will never change.
    @ViewBuilder
    private func checkAgainButton(_ requestId: String?) -> some View {
        if let requestId, recheck != nil, let access = s.selected {
            Button {
                Task { await s.recheck(requestId, for: access, reads) }
            } label: {
                HStack {
                    if s.isChecking { ProgressView().padding(.trailing, 6) }
                    Text(s.isChecking ? "Checking…" : "Check again")
                }
            }
            .disabled(s.isChecking)

            if s.lastCheckFailed {
                Text(s.recheckSignInLine.map { $0 + " The activation itself is unaffected." }
                     ?? "Couldn't reach Microsoft to check. The activation itself is unaffected.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                // The status read met a claims challenge: sign in, then check once more.
                SignInAgainButton(signIn: s.recheckSignIn)
                // Microsoft ended the session: what the session check gives.
                if s.recheckEndedScopes != nil { endedSignInButton }
            }
        }
    }

    /// After a read or Activate's own sign-in met Microsoft's end of the session: the
    /// sign-in, as the session check gives it, as the BitLocker list offers it (fix 5b).
    /// Not Sign in again, which asked for the read's scopes from a sign-in manager that acts
    /// as nobody (fix 8). Nothing where nobody can sign in.
    @ViewBuilder
    private var endedSignInButton: some View {
        if let signInAfterEnd {
            Button("Sign in") {
                Task { await s.signInAfterEnd(using: signInAfterEnd) }
            }
            .accessibilityHint("Goes to the sign-in screen, which says why, then opens Microsoft's sign-in.")
        }
    }

    /// Under Activate. With a real account, the step-up line.
    static let activateFooter = "Microsoft may ask you to sign in again. That is required: it will not grant privileged access unless you have verified your identity in this session."

    /// Under Activate in demo data, in place of the step-up line: nothing is sent, so nobody
    /// is asked to sign in.
    static let demoActivateFooter = "This is demo data, so nothing is sent to Microsoft and you are not asked to sign in. With a real account, Microsoft may ask you to sign in again before it grants privileged access."

    /// Under "Access activated" in demo data.
    static let demoActivatedFooter = DemoPrivilegedAccessProvider.nothingSentLine + " The access shows as active in the demo until the time above, and nothing in any organization changed."

    /// Under "Already active" in demo data, in place of the live words, which send the
    /// person back to a reveal or an action that a role refused.
    static let demoAlreadyActiveExplanation = "Demo mode: that access is already active in the demo, so there is nothing to do, and nothing was sent to Microsoft."

    /// Microsoft's own status word, shown only when there is one.
    ///
    /// Safe to display: it is a fixed Graph enumeration like `PendingScheduleCreation`, not
    /// anything about the tenant, the group or the user. Worth displaying because for a
    /// status this app does not recognise it is the one piece of information that explains
    /// the screen, and reading it off the phone beats collecting it.
    static func statusDetail(_ status: String) -> String? {
        let trimmed = status.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return "Microsoft reported: " + trimmed
    }

    @ViewBuilder
    private func failureSection(_ problem: PrivilegedFailure) -> some View {
        Section {
            Text(problem.title).font(.subheadline.weight(.semibold))
            Text(problem.isAlreadyActive
                 ? (isDemo ? Self.demoAlreadyActiveExplanation : entry.alreadyActiveExplanation)
                 : problem.explanation)
                .font(.footnote).foregroundStyle(.secondary)

            // Recoverable right here rather than by sending the user to Settings. Consent is
            // granted per organization, so an admin who works across tenants will meet this
            // every time they reach a new one, and it is a permission prompt away, not a
            // configuration change.
            if problem.isConsent, let requestConsent {
                ConsentRequestButton(request: requestConsent) { refusal in
                    if let refusal {
                        s.failure = PrivilegedFailure(consentDenied: refusal)
                    } else {
                        await load()
                    }
                }
            }
            // Reading what can be activated met a claims challenge: sign in, then read it
            // once more. The activation's own challenge is answered by the service, once.
            if problem.isSignInRenewal {
                SignInAgainButton(signIn: s.signInAgain)
            }
            // Reading what can be activated, or Activate's own sign-in, met a refused
            // refresh: Microsoft ended the session. What the session check gives.
            if problem.endedScopes != nil { endedSignInButton }
            // The first read of what can be activated was cut off: nothing is known yet, so
            // a way to read it again, beside pull to refresh (C3).
            if problem.isReadInterrupted {
                Button("Try again") { Task { await load() } }
            }
        } header: {
            Text(problem.header)
        }
    }

    // MARK: - actions

    private var defaultJustification: String {
        if let deviceName, !deviceName.isEmpty {
            return "Retrieving the local administrator password for \(deviceName)"
        }
        // From the module rather than from a device: the reason is whatever the shift
        // needs, and a LAPS-shaped default would be wrong more often than right.
        return isEmbedded ? "On-call work" : "Retrieving a local administrator password"
    }

    private func performActivation() async {
        await s.activate(using: activate)
    }

    #if DEBUG
    /// `-TenantKeepShot privileged-active`, in demo data only: chooses Cloud Device
    /// Administrator and taps Activate, for the screenshot of a demo activation. The demo
    /// provider's closures are the only ones this runs with.
    private func activateForScreenshot() async {
        // The module column only: a demo device's or person's sheet is the same screen and
        // must not activate by itself when opened.
        guard isDemo, isEmbedded, ScreenshotRoute.requestedInDemo == "privileged-active", s.outcome == nil else { return }
        guard let access = s.eligible.first(where: { $0.label == "Cloud Device Administrator" }) ?? s.eligible.first else { return }
        s.selected = access
        await s.loadPolicy(for: access, using: policy)
        s.duration = s.activePolicy.offeredDurations.last?.iso ?? s.duration
        // A reason, as a person would type one: the policy requires it, and Activate is
        // disabled without it. Tapped only when the button would be enabled.
        s.justification = "Device LT-FIELD-207 will not enroll"
        guard s.canActivate else { return }
        await performActivation()
    }
    #endif
}

extension PrivilegedAccessView {
    /// The module column in demo data: the same screen, rows, reason, ticket, duration and
    /// outcomes, with the demo provider behind every closure. Nothing here holds the live
    /// service, the window or a sign-in, so nothing can reach Microsoft: no consent to
    /// request, no sign-in after an end, and the step-up line says it is demo.
    static func demo(_ provider: DemoPrivilegedAccessProvider) -> PrivilegedAccessView {
        PrivilegedAccessView(
            deviceName: nil,
            loadEligible: {
                do { return .success(try await provider.eligibleAccess()) }
                catch let error as PrivilegedAccessError { return .failure(error) }
                catch { return .failure(.transport) }
            },
            activate: { access, justification, ticket, duration, policy in
                do {
                    return .success(try await provider.activate(
                        access, justification: justification, ticketNumber: ticket, duration: duration, policy: policy))
                } catch let error as PrivilegedAccessError {
                    return .failure(error)
                } catch {
                    return .failure(.transport)
                }
            },
            requestConsent: nil,
            policy: { await provider.policy(for: $0) },
            recheck: { requestId, access in
                do { return .success(try await provider.status(ofRequest: requestId, for: access)) }
                catch let error as PrivilegedAccessError { return .failure(error) }
                catch { return .failure(.transport) }
            },
            loadActive: { await provider.activeAccess() },
            signInAfterEnd: nil,
            isEmbedded: true,
            isDemo: true
        )
    }
}

/// The ways into Activate, each with what the screen says after an activation. A screen
/// that sent the person here to get a role tells them to go back and try again; the module
/// list and Settings sent nobody anywhere, so they say the access is active and stop there.
/// The Mac menu bar app and the watch have their own words and never show this screen.
enum ActivationEntry: Hashable, CaseIterable, Identifiable {
    /// Privileged Access opened from the module list: the module's own column.
    case moduleList
    /// "Activate a role now" in Settings, Actions and Permissions.
    case settings
    /// "Activate your role" under a reveal refused for a missing role, on a device's screen.
    case refusedReveal
    /// "Activate your role" in a device's actions.
    case deviceAction
    /// "Activate your role" in a person's actions, a leaver checklist step, or a leaver's
    /// device.
    case userAction

    var id: Self { self }

    /// The screen to go back to and try again, if one sent the person here.
    enum Return: Equatable { case reveal, action, none }

    var returnsTo: Return {
        switch self {
        case .refusedReveal: return .reveal
        case .deviceAction, .userAction: return .action
        case .moduleList, .settings: return .none
        }
    }

    /// Under "Access activated".
    var activatedFooter: String {
        let delay = "Microsoft can take a few seconds to apply a new role, so if it still refuses, wait a moment and retry."
        switch returnsTo {
        case .reveal: return "Go back and try the reveal again. " + delay
        case .action: return "Go back and try the action again. " + delay
        case .none: return "Your access is active. Microsoft can take a few seconds to apply a new role, so if something it allows is still refused, wait a moment and try again."
        }
    }

    /// Under "Activating now", accepted with nobody to approve.
    var provisioningFooter: String {
        let accepted = "Microsoft accepted the activation and is applying it now. Nobody has to approve anything. This usually takes a few seconds."
        switch returnsTo {
        case .reveal: return accepted + " Check again, or go back and try the reveal."
        case .action: return accepted + " Check again, or go back and try the action."
        case .none: return accepted + " Check again to see whether it is active."
        }
    }

    /// Under "Already active", when Activate is tapped on access that is already active.
    var alreadyActiveExplanation: String {
        let nothing = "That access is already active, so there is nothing to do."
        switch returnsTo {
        case .reveal: return nothing + " If the reveal is still refused, the role may not be one that can read local administrator passwords. Cloud Device Administrator is the least-privileged role that can."
        case .action: return nothing + " If the action is still refused, the role may not be one that allows it."
        case .none: return nothing
        }
    }

    /// Under "Waiting for approval".
    var pendingApprovalFooter: String {
        let waiting = "Your organization requires someone to approve this activation, so nothing has changed yet."
        let notified = " Approvers are usually notified by email straight away."
        switch returnsTo {
        case .reveal: return waiting + " You will not be able to read the password until it is approved." + notified
        case .action: return waiting + " You will not be able to run the action until it is approved." + notified
        case .none: return waiting + notified
        }
    }
}

/// What the Activate form has chosen, typed and been told. Outside the view so the module
/// column keeps it across module and tab switches, held by the shell; a sheet holds its
/// own for as long as it is up (OPTIMIZATION-PLAN.md, step H, UI-14).
@MainActor
@Observable
final class ActivateFormState {
    nonisolated deinit {} // DeinitPathTests
    enum Phase: Equatable {
        case loading
        case ready
        case activating
        case finished
    }

    var eligible: [EligibleAccess] = []
    var selected: EligibleAccess?
    var justification = ""
    var ticket = ""
    var phase: Phase = .loading
    var failure: PrivilegedFailure?
    var outcome: ActivationOutcome?
    var duration = ActivationRequest.defaultDuration
    var activePolicy: ActivationPolicy = .unknown
    var isLoadingPolicy = false
    var isChecking = false
    var lastCheckFailed = false
    /// Sign in again, for the eligible access read when Microsoft refused it with a claims
    /// challenge. The button hands it the read, so nothing here holds the view.
    let signInAgain = SignInAgain()
    /// Sign in again, for a request's status read, and what the screen says about it.
    let recheckSignIn = SignInAgain()
    var recheckSignInLine: String?
    /// Check again with nobody signed in in this window: shown with "The activation itself is
    /// unaffected." after it (Z1).
    static let recheckSignedOutLine = "You're signed out, so TenantKeep couldn't check."
    /// The status read met a refused refresh: its scopes. Set, the form offers what the
    /// session check gives.
    private(set) var recheckEndedScopes: [String]?
    /// Where the status read heard the end, for the sentence a reload keeps (L5).
    @ObservationIgnored private var recheckEndedHeard: SessionEndHeard = .home
    /// Set when the eligible access was first read, or its read failed, so a return to the
    /// column shows what was there rather than reading it again. Pull to refresh reads it
    /// again. A read that was cancelled does not count.
    var hasLoaded = false
    /// What the demo shows as active now, with when each ends (C11-d item 1). Empty for a
    /// live form, which is given no read of it.
    var activeNow: [DemoActiveAccess] = []
    @ObservationIgnored private var loads = LoadOrder()
    /// What the form said before the loads that are out, for a cancelled one to go back to.
    @ObservationIgnored private var beforeLoad: (phase: Phase, failure: PrivilegedFailure?, recheckEnded: [String]?) = (.loading, nil, nil)

    /// Everything the tenant's own policy requires, so Activate is not a button that fails.
    /// Never beside the ended sentence: once a read or Activate itself has heard that
    /// Microsoft ended the session, the way forward is the sign-in the session check gives,
    /// and Activate stays disabled until the window ends (Q6).
    var canActivate: Bool {
        guard selected != nil, phase != .activating, !isLoadingPolicy else { return false }
        guard !offersSignInAfterEnd else { return false }
        guard !justification.trimmingCharacters(in: .whitespaces).isEmpty else { return false }
        if activePolicy.ticketRequired, ticket.trimmingCharacters(in: .whitespaces).isEmpty {
            return false
        }
        return true
    }

    /// Activate: sends the chosen access with what was typed, through `send`, the view's
    /// `activate`. Here so a test can run what the form does with the answer (Q6).
    func activate(using send: (EligibleAccess, String, String?, String, ActivationPolicy) async -> Result<ActivationOutcome, PrivilegedAccessError>) async {
        guard let chosen = selected else { return }
        phase = .activating
        failure = nil

        let trimmedTicket = ticket.trimmingCharacters(in: .whitespaces)
        let result = await send(
            chosen,
            justification.trimmingCharacters(in: .whitespaces),
            trimmedTicket.isEmpty ? nil : trimmedTicket,
            duration,
            activePolicy)

        switch result {
        case .success(let value):
            outcome = value
            phase = .finished
        case .failure(let error):
            failure = PrivilegedFailure(error, activation: true)
            phase = .ready
        }
    }

    // MARK: - the reads, here so a test can run them (fix 2's last review, R4-1 and R4-2)

    /// Reads what can be activated. A claims challenge offers Sign in again, which reads
    /// it once more; a refused refresh says the session ended and offers what the session
    /// check gives (`offersSignInAfterEnd`).
    ///
    /// Once the form has heard that the session ended, from a read or from Activate's own
    /// sign-in, nobody is signed in for it any more: the window's session ends with it, and
    /// a later sign-in gets a new form. So a reload or a pull to refresh before the window
    /// ends, whose read can then only fail (no account to ask with, which reads as
    /// "Permission not granted yet" or a refusal), keeps the ended failure and its Sign in,
    /// rather than offering Request permission beside an Activate that can only fail. A
    /// status read's ended state is cleared with the failure, so the form never shows a
    /// disabled Activate with no Sign in beside it (Q6's review, R1-1 and R1-2).
    ///
    /// A load that was cancelled, or that a newer one overtook, shows nothing: the form goes
    /// back to what it said, unless another load is out or Activate has spoken since.
    func load(_ reads: ActivateFormReads, defaultJustification: String) async {
        if !loads.isLoading { beforeLoad = (phase, failure, recheckEndedScopes) }
        let endedBefore: PrivilegedAccessError? =
            beforeLoad.failure.flatMap { kept in kept.endedScopes.map { .sessionEnded(scopes: $0, heard: kept.endedHeard) } }
            ?? beforeLoad.recheckEnded.map { .sessionEnded(scopes: $0, heard: recheckEndedHeard) }
        let mine = loads.begin()
        phase = .loading
        failure = nil
        recheckEndedScopes = nil
        let read = await reads.eligible()
        guard loads.ended(mine) else {
            if !loads.isLoading, phase == .loading {
                phase = beforeLoad.phase
                failure = beforeLoad.failure
                recheckEndedScopes = beforeLoad.recheckEnded
            }
            return
        }
        switch read {
        case .success(let access):
            signInAgain.readAnswered()
            eligible = access
            // One option means no choice to make. Preselect it: an administrator at a
            // broken machine should not have to tap a list of one.
            selected = access.count == 1 ? access.first : nil
            justification = defaultJustification
            phase = .ready
            if let only = selected { await loadPolicy(for: only, using: reads.policy) }
        case .failure(.cancelled):
            if phase == .loading, let heard = signInAgain.windowEnd() {
                // Stopped, or cut off, after the window heard Microsoft's end with nobody
                // signed in since: no read can succeed, so not "cut off before Microsoft
                // answered ... Try again". The end, with Sign in, as when the read finds
                // nobody signed in (W1) and as the watch says it (L1).
                failure = PrivilegedFailure(endedBefore ?? .sessionEnded(scopes: PrivilegedAccessGraph.readScopes, heard: heard))
                phase = .ready
                break
            }
            // Cut off, or refused because the session ended. The form goes back to what it
            // said, as for a load the screen cancelled, unless Activate has spoken since, and
            // the next visit reads again (loop task 37). Never left saying it is checking. A
            // first read cut off, with nothing to go back to, says it was interrupted and
            // offers Try again: an empty form would read as nothing eligible (C3).
            if phase == .loading {
                phase = beforeLoad.phase == .loading ? .ready : beforeLoad.phase
                failure = beforeLoad.failure
                recheckEndedScopes = beforeLoad.recheckEnded
                if eligible.isEmpty, failure == nil, outcome == nil, recheckEndedScopes == nil {
                    failure = .readInterrupted
                }
            }
            return
        case .failure(let error):
            if let endedBefore {
                failure = PrivilegedFailure(endedBefore)
            } else if Self.readFollowsAnEnd(error), let heard = signInAgain.windowEnd() {
                // Nobody signed in after the window heard Microsoft's end elsewhere, which
                // the eligibility read reports as a permission not granted, or for no account
                // as a refusal (`PrivilegedAccessService.attemptList`): the end, with Sign in,
                // not "Permission not granted yet" (W1). A plain 401 was a refusal here until
                // Q1 and is its own status since, so it is matched too, as the watch matches
                // it (`WatchHandlers.followsAnEnd`).
                failure = PrivilegedFailure(.sessionEnded(scopes: PrivilegedAccessGraph.readScopes, heard: heard))
            } else if let line = signInAgain.readFailed(error, readAgain: { [weak self] in
                await self?.load(reads, defaultJustification: defaultJustification)
            }) {
                failure = PrivilegedFailure(signInLine: line)
            } else {
                failure = PrivilegedFailure(error)
            }
            phase = .ready
        }
        // Demo data only: the access active now, with when it ends, so the demo shows why
        // its device and person actions pass (C11-d item 1). The live form reads none.
        if let active = reads.active, phase == .ready { activeNow = await active() }
        // Not when the rules' read, above, was cut off: they are then unknown, not read.
        if !Task.isCancelled { hasLoaded = true }
    }

    /// A read's failure that, once the window has heard Microsoft's end, is the end: consent
    /// required, a refusal, a plain 401, or nobody signed in in this window (Z1: the root's
    /// read says that as `signInDidNotFinish(.noAccount)`, where it said `notAuthorized`), each
    /// what a read finds with nobody signed in.
    static func readFollowsAnEnd(_ error: PrivilegedAccessError) -> Bool {
        switch error {
        case .consentRequired, .notAuthorized, .serviceError(401, _), .signInDidNotFinish(.noAccount): return true
        default: return false
        }
    }

    /// Reads the policy for the chosen access and clamps the duration into it.
    ///
    /// Clamping matters as much as the picker: a duration chosen before the policy arrived
    /// could exceed it, and the request would be refused with a 400 that names no reason.
    func loadPolicy(for access: EligibleAccess, using policy: (EligibleAccess) async -> ActivationPolicy) async {
        isLoadingPolicy = true
        activePolicy = .unknown
        let read = await policy(access)
        // Another role was tapped while this one loaded. Its policy is the one that counts,
        // and its load clears the flag: a ticket rule or duration from this role must not
        // be applied to that one, or Activate enabled before its rules are known.
        guard selected?.id == access.id else { return }
        activePolicy = read
        let allowed = read.offeredDurations.map(\.iso)
        if !allowed.contains(duration) {
            duration = allowed.first ?? ActivationRequest.defaultDuration
        }
        // A tenant that requires a ticket should not offer an Activate button that fails, so
        // the requirement is reflected in the field's own validation.
        isLoadingPolicy = false
    }

    /// Check again: re-reads a request PIM already created. A failure is deliberately NOT
    /// the failure section: the activation itself did not fail, a status read did, and
    /// replacing the outcome with an error would throw away what is known about the request.
    func recheck(_ requestId: String, for access: EligibleAccess, _ reads: ActivateFormReads) async {
        guard let recheck = reads.recheck else { return }
        isChecking = true
        let before = (failed: lastCheckFailed, ended: recheckEndedScopes)
        lastCheckFailed = false
        recheckEndedScopes = nil
        switch await recheck(requestId, access) {
        case .success(let updated):
            outcome = updated
            recheckSignIn.readAnswered()
            recheckSignInLine = nil
        case .failure(.cancelled):
            // The status read was cut off, or refused because the session ended: nothing
            // to say, and the outcome stands (loop task 37). What the section said before
            // stands too, as `load` puts back what it cleared (review R2-2).
            lastCheckFailed = before.failed
            recheckEndedScopes = before.ended
        case .failure(let error):
            lastCheckFailed = true
            recheckSignInLine = recheckSignIn.readFailed(error, readAgain: { [weak self] in
                await self?.recheck(requestId, for: access, reads)
            })
            if recheckSignInLine == nil, case .sessionEnded(let scopes, let heard) = error {
                recheckSignInLine = SessionStanding.endedSentence(heard: heard)
                recheckEndedScopes = scopes
                recheckEndedHeard = heard
            }
            // A failure a read meets once the session has ended, after the window heard
            // Microsoft's end with nobody signed in since: the end, with what the session
            // check gives, as the read of what can be activated says it (Z2, from Z1's review,
            // R1-5), not that the person is signed out.
            if recheckSignInLine == nil, Self.readFollowsAnEnd(error), let heard = signInAgain.windowEnd() {
                recheckSignInLine = SessionStanding.endedSentence(heard: heard)
                recheckEndedScopes = PrivilegedAccessGraph.readScopes
                recheckEndedHeard = heard
            }
            // Nobody signed in in this window (`AppRootModel.recheckPrivilegedRequest`):
            // nothing was sent, said as that, not "Couldn't reach Microsoft" (Z1, from L8-c's
            // review, R1-3).
            if recheckSignInLine == nil, case .signInDidNotFinish(.noAccount) = error {
                recheckSignInLine = Self.recheckSignedOutLine
            }
        }
        isChecking = false
    }

    /// Whether a read here (what can be activated, a request's status) or Activate's own
    /// sign-in met Microsoft's end of the session, so the form offers what the session check
    /// gives. Never Sign in again, which is for a claims challenge (fix 8; Q6).
    var offersSignInAfterEnd: Bool { failure?.endedScopes != nil || recheckEndedScopes != nil }

    /// The control beside the ended sentence: `signIn` is the window's
    /// `signInAfterSessionEnded()`, which acts on the recorded end and never signs in over a
    /// live session. Nothing when neither a read here nor Activate's sign-in met the end.
    func signInAfterEnd(using signIn: () async -> Void) async {
        guard offersSignInAfterEnd else { return }
        await signIn()
    }
}

/// What the Activate form reads with: the view's closures, handed to the form so it holds
/// the work and a test can run it.
struct ActivateFormReads {
    let eligible: () async -> Result<[EligibleAccess], PrivilegedAccessError>
    let policy: (EligibleAccess) async -> ActivationPolicy
    var recheck: ((String, EligibleAccess) async -> Result<ActivationOutcome, PrivilegedAccessError>)?
    /// Demo data only: what is active now (`DemoPrivilegedAccessProvider.activeAccess()`).
    var active: (() async -> [DemoActiveAccess])? = nil
}

/// A failure in the user's terms, with what to do about it.
struct PrivilegedFailure: Equatable {

    /// Activate's one retry: TenantKeep asked Microsoft for a new sign-in with the claims, the
    /// request came back finished, the activation was sent once more, and Microsoft asked
    /// again, naming no policy. Not fix 2's `stillRefusedLine`, which says the person signed
    /// in again: on step 0's run D the broker answered with no sign-in sheet at all, so as far
    /// as the person could tell nobody signed in (fix 3's first review, R1-11).
    static let activationStillRefusedLine = "TenantKeep asked Microsoft for a new sign-in and sent the activation once more, and Microsoft still asked for one, so TenantKeep stopped. Nothing was activated. Sign out and sign in again, or ask an administrator."

    /// Activate stopped before it was sent, as when the session ended first (C3).
    static let activationNotSentLine = ActivationLines.activationNotSent

    /// The first read of what can be activated cut off before Microsoft answered (C3).
    static let readInterruptedLine = ActivationLines.readInterrupted

    /// The first read of what can be activated, cut off: said as interrupted, with Try again,
    /// never as an empty form (C3).
    static var readInterrupted: PrivilegedFailure {
        PrivilegedFailure(title: "The check was interrupted", explanation: readInterruptedLine, isReadInterrupted: true)
    }

    /// Activate's request cut off before Microsoft answered (loop task 37). The Mac says
    /// the same, from `ActivationLines` (L1).
    static let activationCutOffLine = ActivationLines.activationCutOff

    /// Why the sign-in Activate needed did not finish. Each says nothing was activated.
    static func activationSignIn(_ error: AuthError) -> String {
        switch error {
        case .userCancelled:
            return "The Microsoft sign-in was closed before it finished, so nothing was activated."
        case .differentAccount:
            return "Microsoft signed in a different account, so TenantKeep did not use it and removed it from this device. Nothing was activated."
        case .tenantMismatch:
            return "Microsoft answered for a different organization than the one you are working in, so TenantKeep did not use it. Nothing was activated."
        case .consentRequired:
            return "Microsoft stopped the sign-in: it said this organization hasn't given TenantKeep permission to activate roles. Nothing was activated. An Entra administrator can approve it."
        case .interactionRequired:
            return "TenantKeep couldn't show Microsoft's sign-in, so nothing was activated."
        case .sessionEnded(let heard):
            return SessionStanding.endedSentence(heard: heard) + " Nothing was activated."
        case .noAccount:
            return "You're signed out, so nothing was activated."
        // The sign-in manager refused a token through the organization's write app, which
        // the checks did not find set up: nothing reached Microsoft. Said in the write
        // switches' words, not as Microsoft's error (A5c item 5).
        // The organization's app registrations name no write app at all (A5e item 1): said
        // as plainly, not as Microsoft's error.
        case .underlying where WriteAppRefusal.line(for: error) != nil:
            return (WriteAppRefusal.line(for: error) ?? "") + " Nothing was activated."
        case .underlying:
            return "Microsoft stopped the sign-in with an error, so nothing was activated. That happens when an account is blocked from signing in, and when the connection drops. A diagnostics report from Settings carries Microsoft's error details."
        }
    }

    /// Appends Microsoft's own error code on its own line.
    ///
    /// A helper rather than an inline escape because writing Swift escape sequences through
    /// a text-processing step is how this file got mangled twice in one session, Python
    /// turns a backslash-n into a real newline and the string literal ends mid-sentence.
    /// Nothing here contains an escape for a tool to eat.
    static func codeSuffix(_ code: String) -> String {
        let blank = String(repeating: "\u{0A}", count: 2)
        return blank + "Microsoft's error code: " + code
    }

    let title: String
    let explanation: String
    /// True when a permission prompt is the fix, so the sheet can offer one inline.
    let isConsent: Bool
    /// True when reading what can be activated met a claims challenge, so the sheet offers
    /// Sign in again.
    var isSignInRenewal = false
    /// True for "Already active", whose explanation the form takes from the way it was
    /// opened, so only a refused reveal is told about a reveal.
    var isAlreadyActive = false
    /// The scopes of the request that met a refused refresh, a read's or Activate's own, so
    /// the sheet says the session ended and offers what the session check gives. Nil
    /// otherwise.
    var endedScopes: [String]?
    /// Where the end was heard, beside `endedScopes`, so a reload says the same (L5).
    var endedHeard: SessionEndHeard = .home
    /// True when the first read of what can be activated was cut off, so the form offers Try
    /// again (C3).
    var isReadInterrupted = false
    /// The section's header: "Activation Not Confirmed" over an activation cut off before
    /// Microsoft answered, which may have arrived (Connor, 2026-12-07); "Check Interrupted"
    /// over a first read of what can be activated cut off, when nothing was being activated
    /// (C3b, Connor 2026-12-07); also over Activate's connection failure and server error,
    /// which may have arrived too (Z2, from Z1's review, R1-6); "Couldn't Activate" for
    /// everything else.
    var header = "Couldn't Activate"

    private init(title: String, explanation: String, isReadInterrupted: Bool) {
        self.title = title
        self.explanation = explanation
        self.isConsent = false
        self.isReadInterrupted = isReadInterrupted
        if isReadInterrupted { header = "Check Interrupted" }
    }

    /// Reading what can be activated met a claims challenge. `line` says whether Sign in
    /// again is offered or was done and Microsoft still refused.
    init(signInLine line: String) {
        title = "Your sign-in needs renewing"
        explanation = line
        isConsent = false
        isSignInRenewal = true
    }

    /// Consent was requested and refused. Distinct from "not requested yet": the user has
    /// just been through a prompt, so repeating "request permission" would be a loop.
    init(consentDenied message: String) {
        title = "Permission wasn't granted"
        explanation = message
        isConsent = false
    }

    /// `activation` is true for Activate's own failure, false for a read's: a server error
    /// and a plain 401 say different things for the two (L8-c's review, R1-3, R1-4).
    init(_ error: PrivilegedAccessError, activation: Bool = false) {
        isConsent = (error == .consentRequired)
        switch error {
        case .noEligibleAccess:
            // Not an apology. This usually means their access is permanent rather than
            // PIM-managed, which is a fact about the tenant and not a problem.
            // The Mac says the same, from `ActivationLines` (L1).
            title = ActivationLines.nothingToActivateTitle
            explanation = ActivationLines.nothingToActivateExplanation
        case .consentRequired:
            title = "Permission not granted yet"
            explanation = "TenantKeep hasn't been granted permission in this organization yet. Consent is granted per organization, so signing in somewhere new needs it again. If Microsoft refuses, these are directory permissions and need an Entra administrator to approve them; an Intune Administrator cannot."
        case .alreadyActive:
            title = "Already active"
            // The form shows the words for the way it was opened in its place.
            explanation = ActivationEntry.refusedReveal.alreadyActiveExplanation
            isAlreadyActive = true
        case .signInRenewal:
            title = "Your sign-in needs renewing"
            explanation = SignInRenewal.needsRenewingLine
            isSignInRenewal = true
        case .sessionEnded(let scopes, let heard):
            // A read's refresh was refused: the session ended. Not a missing permission,
            // which is what this said until fix 3 (CAE-PLAN.md, section 6, finding 8).
            title = "Microsoft ended your sign-in"
            explanation = SessionStanding.endedSentence(heard: heard)
            endedScopes = scopes
            endedHeard = heard
        case .signInDidNotFinish(.noAccount) where !activation:
            // A read with nobody signed in in this window (`AppRootModel.loadEligibleAccess`):
            // nothing was sent, and nothing was being activated (Z1, from L8-c's review, R1-3).
            title = "You're signed out"
            explanation = ActivationLines.readSignedOut
        case .signInDidNotFinish(let why):
            // The sign-in Activate needed did not finish, so the request it was for was not
            // sent. It was "Couldn't reach Microsoft" until fix 3.
            title = "The sign-in didn't finish"
            explanation = Self.activationSignIn(why)
            // Microsoft refused the refresh Activate's sign-in sent: the session ended. The
            // form offers what the session check gives, as it does when a read hears it, and
            // not the sentence alone beside an enabled Activate (Q6).
            if let heard = why.sessionEndHeard {
                endedScopes = PrivilegedAccessGraph.activateScopes
                endedHeard = heard
            }
        case .claimsChallenge(let challenge) where challenge.asksForAuthenticationContext:
            // The service retries once, after a sign-in that finished. Reaching here means
            // the new sign-in still did not satisfy the authentication context the policy
            // asks for, which is a tenant policy matter and not something trying again will
            // fix.
            title = "Identity verification didn't satisfy your organization"
            explanation = """
                Microsoft requires you to verify your identity in this session before \
                granting privileged access, and the sign-in did not meet your \
                organization's requirement. This is usually a Conditional Access policy, \
                for example one demanding a compliant device or a stronger authentication \
                method than the one you used.
                """
        case .claimsChallenge:
            // After the one retry's sign-in finished, Microsoft asked again for a new
            // sign-in and named no policy: most often a token newer than a revoke, which a
            // sign-in handed back from before the revoke cannot give (CAE-PLAN.md, section
            // 6, findings 3 and 9). Not a Conditional Access refusal, which is what this
            // said until fix 3. Nothing is sent again.
            title = "Microsoft still asked for a new sign-in"
            explanation = Self.activationStillRefusedLine
        case .notAuthorized:
            title = "Microsoft refused the request"
            explanation = "The most likely reason is that these permissions have not been approved for your organization. They need an Entra administrator, and an Intune Administrator cannot grant them. A diagnostics report from Settings carries the Microsoft error code, which says exactly which."
        case .serviceError(401, let code):
            // No claims challenge came with it: the sign-in was not accepted, which is not a
            // missing permission. Worded as the watch and the Mac word it (L8-c's review,
            // R2-3, R1-4); it was "The most likely reason is that these permissions have not
            // been approved" until Q1. The explanation does not open with the title's clause
            // again (Z1, from Q1's review, R2-3).
            title = "Microsoft didn't accept the sign-in"
            explanation = (activation ? ActivationLines.activationSignInNotAcceptedUnderTitle : ActivationLines.readSignInNotAcceptedUnderTitle)
                + (code.map { PrivilegedFailure.codeSuffix($0) } ?? "")
        case .serviceError(let status, let code):
            // A server error is Microsoft not answering, not a refusal (L8-b's review, R1-4),
            // as the watch words it.
            title = status >= 500
                ? "Microsoft couldn't complete the request just now (HTTP \(status))"
                : "Microsoft refused the request (HTTP \(status))"
            let codeLine = code.map { PrivilegedFailure.codeSuffix($0) } ?? ""
            if status >= 500, activation {
                // A 502 or 504 can come back after the activation arrived: not "Nothing was
                // changed", and check before trying again, as the watch says (L8-c's review,
                // R1-3), under a header that says it is not known (Z2).
                header = "Activation Not Confirmed"
                explanation = ActivationLines.activationServerErrorExplanation
                    + " If it keeps happening, send a diagnostics report from Settings." + codeLine
            } else if status == 400 {
                // A 400 means the request was rejected, not that the service is down,
                // and the commonest reason by far is an activation longer than the
                // tenant PIM policy allows. Naming that first saves a support round trip.
                explanation = "Nothing was changed. The most likely reason is that the activation length exceeds what your organization allows. Try 1 hour. It can also mean the eligibility no longer exists, or that your organization requires a ticket number." + codeLine
            } else {
                explanation = "Nothing was changed. Try again shortly; if it persists, send a diagnostics report from Settings." + codeLine
            }
        case .transport:
            title = "Couldn't reach Microsoft"
            // Activate's connection can fail after the request left the phone: not "Nothing
            // was changed", and check before trying again (Z1). A read changed nothing.
            explanation = activation
                ? ActivationLines.activationConnectionFailed
                : "Check the connection and try again. Nothing was changed."
            if activation { header = "Activation Not Confirmed" }
        case .cancelled:
            // Activate's request was cut off before Microsoft answered, as at the Intune App
            // SDK's restart. A write that may have arrived: not "Nothing was changed", and
            // nothing here sends it again (loop task 37). A read cut off never reaches this:
            // the form says nothing for it.
            title = "The activation was interrupted"
            explanation = Self.activationCutOffLine
            header = "Activation Not Confirmed"
        case .notSent, .noObjectId:
            // Stopped before it was sent, as when the session ended first, or for an account
            // with no object ID (Z1): nothing reached Microsoft, so this says so, not that it
            // may have arrived (C3).
            title = "The activation wasn't sent"
            explanation = Self.activationNotSentLine
        case .decodeFailure:
            title = "Microsoft returned something unexpected"
            explanation = "Nothing was changed. Please report this with a diagnostics report from Settings."
        }
    }
}
