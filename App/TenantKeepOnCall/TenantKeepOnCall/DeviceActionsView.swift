import SwiftUI
import AuthKit
import ActionGateKit
import DeviceActionsKit
import PrivilegedAccessKit
import InventoryKit
import CredentialKit
import ManagedConfigKit
import PlatformSecurity

// Device actions on the device screen. Spec section 3.3 and section 4.
//
// Two sections under the credentials: Management, the record fields the list does not
// carry and whatever Intune still has in flight, and Actions, one row per action with a
// reason when it does not apply. Sync fires on the tap; the rest confirm. Every outcome
// is one of the gate's: requested, activate a role first, not authorized with activation
// offered, another sign-in step, or a typed failure. The last shift log line for the
// device sits under the actions so the admin sees what they already asked for.

@MainActor
@Observable
final class DeviceActionsModel {
    nonisolated deinit {} // DeinitPathTests
    private(set) var record: DeviceRecord?
    private(set) var isLoadingRecord = false
    private(set) var recordError: String?
    /// Sign in again, for a record read Microsoft refused with a claims challenge. Reads
    /// only: an action that meets a challenge is `.challenged`, answered once from its own tap.
    let signInAgain = SignInAgain()
    /// What else is read once Sign in again here has finished and the record is read again:
    /// on the device screen, its other reads waiting on a sign-in (`DeviceDetailModel.linked`).
    /// Nil on a person's screen.
    @ObservationIgnored var afterSignIn: (@MainActor () async -> Void)?
    private(set) var working: DeviceActionKind?
    private(set) var note: String?
    /// A retire or wipe undone in its ten seconds: said apart from `note`, so it is not
    /// shown with the success mark (Q23b review, R1-5).
    private(set) var cancelled: String?
    private(set) var errorMessage: String?
    /// An action that met Microsoft's end of the session at its token, with the line set for
    /// it (loop task 42c).
    private var writeEnd: WriteEnd?
    /// Where that end was heard, while its line is the one shown: the screen offers the
    /// window's sign-in beside it, as a read that met the end does. Nil otherwise.
    var writeEndHeard: SessionEndHeard? { writeEnd?.heard(whileShowing: errorMessage) }
    private(set) var eligibleForActivation: [EligibleAccess] = []
    /// An action Microsoft refused while the roles that could be activated were not read,
    /// with the line set for it (L5).
    private var unreadRoles: (kind: DeviceActionKind, line: String)?
    /// The action Try again starts again, from its confirmation, while that line is the one
    /// shown. Nil otherwise.
    var tryAgainKind: DeviceActionKind? {
        guard let unreadRoles, unreadRoles.line == errorMessage else { return nil }
        return unreadRoles.kind
    }
    /// A write that stopped for a sign-in step, with the moment the person confirmed it:
    /// the resume is sent only within `ResumeWindow` of then (V2.1-PLAN.md, item 5, D3).
    private(set) var pendingChallenge: (kind: DeviceActionKind, challenge: ClaimsChallenge, confirmedAt: Date)?
    /// The app went to the background while an action was being sent: a sign-in step it
    /// comes back with is dropped as one waiting then would have been (Q15b review, R1-1).
    @ObservationIgnored private var abandonedWhileWorking = false
    private(set) var lastEntry: ShiftLogEntry?
    var confirming: DeviceActionKind?
    /// The destructive tier's first step: the sheet asking for the device name.
    var destructive: DeviceActionKind?
    var typedName = ""
    /// The ten seconds between confirming and sending, with what is pending.
    private(set) var undoing: DeviceActionKind?
    private(set) var undoRemaining = 0
    @ObservationIgnored private var countdown: UndoCountdown?

    private(set) var target: DeviceActionTarget
    private let provider: any DeviceActionsProviding
    /// The app lock asked again before a retire or wipe. A stand-in only in the app's tests.
    private let authenticate: @Sendable (BiometricPurpose) async -> BiometricGateOutcome

    init(target: DeviceActionTarget, provider: any DeviceActionsProviding,
         authenticate: (@Sendable (BiometricPurpose) async -> BiometricGateOutcome)? = nil) {
        self.target = target
        self.provider = provider
        self.authenticate = authenticate ?? { await BiometricGate().authenticate(for: $0) }
    }

    /// Every action, less retire and wipe when the organization switched those off.
    var kinds: [DeviceActionKind] {
        let config = ManagedConfigStore.shared.config
        return DeviceActionKind.allCases.filter { !$0.isDestructive || !config.isDisabled("destructiveActions") }
    }

    func reason(for kind: DeviceActionKind) -> String? {
        kind.unavailableReason(for: target)
    }

    func load() async {
        isLoadingRecord = true
        recordError = nil
        defer { isLoadingRecord = false }
        lastEntry = await provider.lastLogEntry(managedDeviceId: target.managedDeviceId)
        guard !target.managedDeviceId.isEmpty else { return }
        do {
            let fetched = try await provider.record(managedDeviceId: target.managedDeviceId)
            record = fetched
            target.ownerType = fetched.managedDeviceOwnerType
            signInAgain.readAnswered()
        } catch {
            let line = signInAgain.readFailed(error) { [weak self] in
                await self?.load()
                await self?.afterSignIn?()
            }
            // After Microsoft's end, a read that finds nobody signed in says the end, not a
            // permission (M4's first review, R1-2).
            recordError = signInAgain.endedLine ?? line ?? Self.describe(error)
        }
    }

    /// The record read again after Sign in again in another section of the device screen,
    /// when it is waiting on a sign-in. Never an action.
    func readAgainIfWaiting() async {
        if signInAgain.offer.isOffered { await load() }
    }

    /// The tap. Sync runs; anything else asks first.
    func tapped(_ kind: DeviceActionKind) {
        // `kinds` leaves out retire and wipe when the organization switched them off, and
        // that has to hold for every screen that offers them, not only the one that lists
        // `kinds`. Nothing new starts while an action is counting down or being sent.
        guard kinds.contains(kind), reason(for: kind) == nil, working == nil, undoing == nil else { return }
        // An organization's strict policy moves every tier up one.
        let strict = ManagedConfigStore.read().confirmationLevel == .strict
        switch kind.tier.effective(strict: strict) {
        case .none:
            // The tap is the confirmation.
            let confirmedAt = Date()
            Task { await run(kind, confirmedAt: confirmedAt) }
        case .confirm:
            confirming = kind
            checkRolesAhead(kind)
        case .destructive:
            typedName = ""
            destructive = kind
            checkRolesAhead(kind)
        }
    }

    /// The role check, started as the confirmation opens (OPTIMIZATION-PLAN.md, step G).
    /// A role that is eligible but not active closes the confirmation and offers activation
    /// before the typed name and Face ID, rather than after the ten seconds. The check
    /// just before sending stays.
    private func checkRolesAhead(_ kind: DeviceActionKind) {
        Task { [weak self, provider, target] in
            let outcome = await provider.checkRoles(kind, on: target)
            guard case .needsActivation(let eligible)? = outcome,
                  let self, self.confirming == kind || self.destructive == kind else { return }
            self.confirming = nil
            self.destructive = nil
            self.note = nil
            self.cancelled = nil
            self.eligibleForActivation = eligible
            self.errorMessage = "Your role for this isn't active. Activate it first, then try again."
        }
    }

    /// The name typed back matches, ignoring case and the spaces around it.
    var typedNameMatches: Bool {
        typedName.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(target.deviceName) == .orderedSame
    }

    /// The destructive tier's second and third steps: the app lock asked again, even if it
    /// just passed, then ten seconds in which one tap undoes it. Only then the one send.
    func destructiveConfirmed(_ kind: DeviceActionKind) async {
        // One confirmation, one send. The sheet's button stays on screen while the sheet
        // closes, so a second tap arrives here after the first has cleared `destructive`.
        guard destructive == kind, undoing == nil, working == nil else { return }
        destructive = nil
        guard typedNameMatches else { return }
        typedName = ""
        errorMessage = nil
        note = nil
        cancelled = nil
        // A retire or wipe waiting on a sign-in step is dropped here, as a person's actions
        // drop theirs: its Continue sign-in during this countdown would send it beside this
        // one, or leave this one unsent with no word (Q9's review).
        pendingChallenge = nil
        switch await authenticate(.deviceAction(title: kind.title, device: target.deviceName)) {
        case .authenticated:
            break
        case .unavailable(let reason):
            errorMessage = reason
            return
        default:
            errorMessage = "Not confirmed. Nothing was sent."
            return
        }
        // Confirmed: the name typed back and the app lock passed. The undo window follows.
        let confirmedAt = Date()
        let countdown = UndoCountdown(key: target.managedDeviceId, seconds: Self.undoSeconds)
        self.countdown = countdown
        undoing = kind
        let proceed = await countdown.run { @MainActor [weak self] left in self?.undoRemaining = left }
        undoing = nil
        self.countdown = nil
        if proceed {
            await run(kind, confirmedAt: confirmedAt)
        } else {
            cancelled = kind.title + " cancelled. Nothing was sent."
        }
    }

    func undo() {
        guard let countdown else { return }
        Task { await countdown.undo() }
    }

    /// Ends the wait and sends, for an admin who is sure.
    func sendNow() {
        guard let countdown else { return }
        Task { await countdown.sendNow() }
    }

    /// Try again, after Microsoft refused an action whose activatable roles were not read:
    /// the action starts again exactly as a tap on its row does, through its tier's
    /// confirmation, the role check and every other step (L5). Sync, whose tap is its
    /// confirmation, is sent as the row's tap sends it; nothing else is sent from here.
    func tryAgain() {
        guard let kind = tryAgainKind else { return }
        tapped(kind)
    }

    /// Ten seconds, or longer in a DEBUG build launched with `-TenantKeepUndoSeconds N` so a
    /// slow automated pass can act inside the window. Never shorter than ten.
    static var undoSeconds: Int {
        #if DEBUG
        let args = CommandLine.arguments
        if let i = args.firstIndex(of: "-TenantKeepUndoSeconds"), i + 1 < args.count, let n = Int(args[i + 1]) {
            return max(UndoWindow.standardSeconds, n)
        }
        #endif
        return UndoWindow.standardSeconds
    }

    func confirmed(_ kind: DeviceActionKind) {
        // Not guarded on `confirming`: the system dialog may clear it through its binding
        // before this runs, and it calls its button once.
        guard working == nil, undoing == nil else { return }
        confirming = nil
        let confirmedAt = Date()
        Task { await run(kind, confirmedAt: confirmedAt) }
    }

    /// `confirmedAt` is the moment the person confirmed it, kept with a challenge it meets.
    func run(_ kind: DeviceActionKind, confirmedAt: Date) async {
        guard working == nil else { return }
        working = kind
        abandonedWhileWorking = false
        note = nil
        cancelled = nil
        errorMessage = nil
        eligibleForActivation = []
        pendingChallenge = nil
        defer { working = nil }
        await handle(await provider.run(kind, on: target), kind: kind, confirmedAt: confirmedAt)
    }


    /// Leaving the app drops a waiting sign-in step. The tap that sends should follow the
    /// confirmation it belongs to, not be found on the screen later with nothing asked.
    /// While an action is being sent, the drop is remembered and applied to a sign-in step
    /// the action comes back with.
    func abandonChallenge() {
        if working != nil { abandonedWhileWorking = true }
        guard pendingChallenge != nil else { return }
        pendingChallenge = nil
        errorMessage = Self.notSentLine
    }

    static let notSentLine = "Not sent. Start the action again when you are ready."

    /// The person's tap after a challenge, never automatic. Five minutes after the
    /// confirmation it sends nothing and says to start again, from the confirmation.
    /// Nothing is resumed while an undo countdown runs or another action is being sent.
    func continueSignIn() async {
        guard working == nil, undoing == nil, let pending = pendingChallenge else { return }
        working = pending.kind
        abandonedWhileWorking = false
        pendingChallenge = nil
        // The sign-in step's sentence goes, so a resume that is sent shows only its note.
        errorMessage = nil
        note = nil
        cancelled = nil
        defer { working = nil }
        await handle(await provider.resume(pending.kind, on: target, satisfying: pending.challenge, confirmedAt: pending.confirmedAt),
                     kind: pending.kind, confirmedAt: pending.confirmedAt)
    }

    private func handle(_ outcome: ActionOutcome, kind: DeviceActionKind, confirmedAt: Date) async {
        switch outcome {
        case .requested:
            note = kind.successCopy
            lastEntry = await provider.lastLogEntry(managedDeviceId: target.managedDeviceId)
            if let fetched = try? await provider.record(managedDeviceId: target.managedDeviceId) { record = fetched }
        case .needsActivation(let eligible):
            eligibleForActivation = eligible
            errorMessage = "Your role for this isn't active. Activate it, then try again."
        case .notAuthorized(let eligible, let read):
            eligibleForActivation = eligible
            if eligible.isEmpty, let line = read.refusedLine {
                // The roles that could be activated were not read, so nobody knows yet
                // whether the account can do this: said so, with Try again (L5).
                errorMessage = line
                unreadRoles = (kind, line)
            } else {
                errorMessage = eligible.isEmpty
                    ? "Your account can't do this. It needs a role such as Intune Administrator."
                    : "Your account can't do this yet. Activate an eligible role, then try again."
            }
        case .challenged:
            break
        case .failed(let failure):
            // Microsoft's end of the session says so, as a read that met it does, with the
            // window's sign-in beside it (loop task 42c).
            errorMessage = failure.description
            writeEnd = WriteEnd(failure, line: errorMessage)
        }
        if !outcome.isRequested {
            lastEntry = await provider.lastLogEntry(managedDeviceId: target.managedDeviceId)
        }
        // Last, after the log read, so Continue sign-in shows only once `working` is about
        // to clear and a tap on it can act. Leaving the app at any point while the action
        // was out, the log read included, drops it.
        if case .challenged(let challenge) = outcome {
            if abandonedWhileWorking {
                errorMessage = Self.notSentLine
            } else {
                pendingChallenge = (kind, challenge, confirmedAt)
                errorMessage = "Your organization requires another sign-in step for this action."
            }
        }
    }

    /// The account cannot read the record: the roles that can.
    static let notAuthorizedLine = "Your account can't read this device's management record. It needs an Intune role that can read managed devices, such as Read Only Operator or Help Desk Operator, or Intune Administrator or Global Reader in Entra ID."

    static func describe(_ error: Error) -> String {
        guard let e = error as? DeviceActionsError else { return "Couldn't read the management record." }
        switch e {
        case .consentRequired: return "This organization hasn't granted permission to read device management records."
        case .sessionEnded(let heard): return SessionStanding.endedSentence(heard: heard)
        case .signInRenewal:   return SignInRenewal.needsRenewingLine
        // A 401 or 403 without a claims challenge, which Intune answered an account with no
        // Intune role on step 0's first run (fix 3, CAE-PLAN.md, section 6, finding 6).
        case .notAuthorized:   return notAuthorizedLine
        case .transport(let status): return "Microsoft Graph returned an error (\(status)) reading the record."
        case .decodeFailure:   return "Microsoft Graph returned a record the app couldn't read."
        case .cancelled:       return "Cancelled."
        case .differentAccount: return GraphError.differentAccountLine
        }
    }
}

/// Owns the actions model for as long as the device screen is up, so a redraw above it
/// never replaces the model mid-countdown. Leaving the screen, or the app going to the
/// background, during the countdown cancels it: an action is sent only while its Undo is
/// on screen.
struct DeviceActionsContainer: View {
    @StateModel private var model: DeviceActionsModel
    var activate: (() -> Void)?
    @Environment(\.scenePhase) private var scenePhase

    init(make: @escaping () -> DeviceActionsModel, activate: (() -> Void)?) {
        _model = StateModel(wrappedValue: make())
        self.activate = activate
    }

    var body: some View {
        DeviceActionsSections(model: model, activate: activate)
            .task { await model.load() }
            // Not onDisappear here: a section in a List disappears when it scrolls off
            // screen, which is no reason to cancel. The device screen going away is, and
            // that cancels through PendingActions, see DeviceDetailView.
            .onChange(of: scenePhase) { _, phase in
                if phase == .background {
                    model.abandonChallenge()
                    Task { await PendingActions.shared.cancelAll() }
                }
            }
    }
}

/// Both sections, for the device screen's List.
struct DeviceActionsSections: View {
    let model: DeviceActionsModel
    /// Opens the PIM activation sheet. Nil where PIM is not opted in.
    var activate: (() -> Void)? = nil
    @Environment(\.awayTenant) private var awayTenant

    var body: some View {
        managementSection
        actionsSection
    }

    private var managementSection: some View {
        Section("Management") {
            if model.isLoadingRecord && model.record == nil {
                HStack(spacing: 10) {
                    ProgressView()
                    Text("Reading the management record…").font(.footnote).foregroundStyle(.secondary)
                }
            } else if let record = model.record {
                if let owner = DeviceRecord.words(record.managedDeviceOwnerType) {
                    LabeledContent("Ownership", value: owner)
                }
                if let enrollment = DeviceRecord.words(record.deviceEnrollmentType) {
                    LabeledContent("Enrollment", value: enrollment)
                }
                if let agent = DeviceRecord.words(record.managementAgent) {
                    LabeledContent("Managed by", value: agent)
                }
                if let profile = record.enrollmentProfileName, !profile.isEmpty {
                    LabeledContent("Enrollment profile", value: profile)
                }
                ForEach(record.pendingActions) { pending in
                    LabeledContent(pending.title + " pending", value: relative(pending.startDateTime))
                }
            } else if let error = model.recordError {
                Text(error).font(.footnote).foregroundStyle(.secondary)
                SignInAgainButton(signIn: model.signInAgain)
                SignInAfterEndButton(signIn: model.signInAgain)
            } else {
                Text("Not managed by Intune.").font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private var actionsSection: some View {
        Section {
            if let pending = model.undoing {
                undoRow(pending)
            }
            ForEach(model.kinds) { kind in
                actionRow(kind)
            }
            if let note = model.note {
                Label(note, systemImage: "checkmark.circle")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let cancelled = model.cancelled {
                Label(cancelled, systemImage: "arrow.uturn.backward.circle")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let error = model.errorMessage {
                Text(error).font(.footnote).foregroundStyle(.red)
                SignInAfterWriteEndButton(heard: model.writeEndHeard)
                    .font(.footnote.weight(.medium))
                if let kind = model.tryAgainKind {
                    Button {
                        model.tryAgain()
                    } label: {
                        Label("Try again", systemImage: "arrow.clockwise")
                            .font(.footnote.weight(.medium))
                    }
                    .disabled(model.working != nil || model.undoing != nil)
                    .accessibilityLabel("Try again: " + kind.title)
                }
            }
            if !model.eligibleForActivation.isEmpty, let activate {
                Button {
                    activate()
                } label: {
                    Label("Activate your role", systemImage: "person.badge.key")
                        .font(.footnote.weight(.medium))
                }
            }
            if model.pendingChallenge != nil {
                Button {
                    Task { await model.continueSignIn() }
                } label: {
                    Label("Continue sign-in and send: " + (model.pendingChallenge?.kind.title ?? "the action"), systemImage: "person.crop.circle.badge.checkmark")
                        .font(.footnote.weight(.medium))
                }
                .disabled(model.working != nil || model.undoing != nil)
            }
            if let entry = model.lastEntry {
                Text("Last from this app: " + entry.actionTitle + ", " + entry.outcome + ", " + relative(entry.at))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Actions")
        } footer: {
            Text("Each action is queued by Intune and runs at the device's next check-in. Every request is written to the shift log in Settings, and to your tenant's audit log by Microsoft. If a role has to be activated first, the app offers it, before the call when it can read your roles and after Microsoft refuses when it cannot.")
        }
    }

    private func undoRow(_ kind: DeviceActionKind) -> some View {
        UndoBar(title: kind.title + " " + model.target.deviceName, spokenAction: kind.title,
                remaining: model.undoRemaining, sendNow: { model.sendNow() }, undo: { model.undo() })
    }

    @ViewBuilder
    private func actionRow(_ kind: DeviceActionKind) -> some View {
        let reason = model.reason(for: kind)
        // Read here, so the row redraws when its own confirmation or name sheet is asked for.
        let confirming = model.confirming == kind
        let typingName = model.destructive == kind
        Button {
            model.tapped(kind)
        } label: {
            HStack {
                Label(kind.title, systemImage: kind.symbol)
                Spacer()
                if model.working == kind {
                    ProgressView()
                } else if let reason {
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                }
            }
        }
        .disabled(reason != nil || model.working != nil || model.undoing != nil)
        .foregroundStyle(reason == nil ? .primary : .secondary)
        .accessibilityLabel(kind.title)
        .accessibilityHint(reason ?? kind.confirmation)
        // On the row, so each action has one presenter of its own, anchored where it was
        // tapped. Attached to the Section they were copied onto every row of it, about ten
        // presenters raced for one sheet, and the first Retire or Wipe tap on a newly
        // opened device showed nothing (OPTIMIZATION-PLAN.md, step O2).
        .confirmationDialog(
            kind.title,
            isPresented: Binding(get: { confirming }, set: { if !$0, model.confirming == kind { model.confirming = nil } }),
            titleVisibility: .visible
        ) {
            Button(kind.title) { model.confirmed(kind) }
            Button("Cancel", role: .cancel) { model.confirming = nil }
        } message: {
            Text(confirmationMessage(kind.confirmation, awayTenant: awayTenant))
        }
        .sheet(isPresented: Binding(get: { typingName }, set: { if !$0, model.destructive == kind { model.destructive = nil } })) {
            DestructiveActionSheet(model: model, kind: kind)
        }
    }

    private func relative(_ date: Date?) -> String {
        guard let date else { return "" }
        // "in 0s" is what the formatter says for a moment ago, clock skew included.
        if abs(date.timeIntervalSinceNow) < 60 { return "just now" }
        return RelativeDates.abbreviated(date)
    }
}

/// Shown instead of the actions when the Settings toggle is off.
struct DeviceActionsDisabledSection: View {
    /// The organization switched device actions off in its app configuration policy, so
    /// there is no Settings switch to point at.
    var turnedOffByOrganization = ManagedConfigStore.shared.config.isDisabled("deviceActions")

    var body: some View {
        Section {
            Label {
                if turnedOffByOrganization {
                    Text("Your organization has turned off device actions in this app. Sync, restart, lock, locate and key rotation stay in the Intune admin center.")
                } else {
                    Text("Sync, restart, lock, locate and BitLocker key rotation are off until you turn on **Allow device actions** in Settings, under Actions and Permissions. Turning it on asks your organization for permission to modify devices; leaving it off keeps this app read-only.")
                }
            } icon: {
                Image(systemName: "lock.shield")
            }
            .font(.footnote)
        } header: {
            Text("Actions")
        }
    }
}

extension DeviceActionTarget {
    /// The inventory summary, as plain values for the actions module.
    init(summary: ManagedDeviceSummary) {
        let platform: Platform
        switch summary.platform {
        case .windows: platform = .windows
        case .macOS:   platform = .macOS
        default:
            let raw = (summary.operatingSystemRaw ?? "").lowercased()
            if raw.contains("ios") || raw.contains("ipad") { platform = .iOS }
            else if raw.contains("android") { platform = .android }
            else { platform = .other }
        }
        self.init(managedDeviceId: summary.id, deviceName: summary.deviceName, platform: platform, ownerType: nil,
                  hasEntraIdentity: summary.hasEntraDeviceIdentity)
    }
}

/// The destructive tier's first step: what the action does, in full, and the device's name
/// typed back before anything else can happen.
struct DestructiveActionSheet: View {
    @Bindable var model: DeviceActionsModel
    let kind: DeviceActionKind
    @Environment(\.dismiss) private var dismiss
    @Environment(\.confirmMethod) private var confirm
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(kind.confirmation)
                    AwayTenantNote()
                } header: {
                    Text(kind.title + " " + model.target.deviceName)
                }
                Section {
                    TextField(model.target.deviceName, text: $model.typedName)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .focused($focused)
                        .font(.body.monospaced())
                } header: {
                    Text("Type the Device Name to Continue")
                } footer: {
                    Text("Then \(confirm.name), then ten seconds in which you can undo, or send right away.")
                }
            }
            .navigationTitle(kind.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue", role: .destructive) {
                        Task { await model.destructiveConfirmed(kind) }
                    }
                    .disabled(!model.typedNameMatches)
                }
            }
            .onAppear { focused = true }
        }
        .presentationDetents([.medium, .large])
    }
}
