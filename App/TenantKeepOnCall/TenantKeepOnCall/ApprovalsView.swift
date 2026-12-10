import SwiftUI
import AuthKit
import ActionGateKit
import ApprovalsKit
import ManagedConfigKit
import PlatformSecurity

// PIM approvals, phase 4 step A: the Approvals tab of Privileged Access. Content column:
// requests waiting for the signed-in admin's decision, newest first. Detail column: one
// request with who, what, for how long, their justification and ticket, and Approve or Deny
// with a justification of your own. Each decision is a write through the gate, confirmed
// first. Under the organization's strict confirmation a denial asks for Face ID too, and an
// approval asks for the requester's name typed back, Face ID and the ten-second undo window
// (V2.1-PLAN.md, item 5, D4). The Apple Watch sends no approval under strict.

@MainActor
@Observable
final class ApprovalsModel {
    nonisolated deinit {} // DeinitPathTests
    private(set) var pending: [PendingApproval] = []
    private var loads = LoadOrder()
    var isLoading: Bool { loads.isLoading }
    /// A load ended by itself, answered or not. A cancelled one is no answer, so the list
    /// is not called empty for it, and the next visit loads.
    private(set) var loaded = false
    private(set) var errorMessage: String?
    private(set) var deciding: String?
    /// What a decision that was sent came to, shown with the success mark.
    private(set) var notes: [String: String] = [:]
    /// An approval undone in its window: nothing was sent, so it is not shown as a success.
    private(set) var cancelled: [String: String] = [:]
    private(set) var failures: [String: String] = [:]
    /// A decision that met Microsoft's end of the session at its token, by approval, with the
    /// line set for it (loop task 42c).
    private var writeEnds: [String: WriteEnd] = [:]

    /// Where that end was heard, while its line is the one shown for `id`: the screen offers
    /// the window's sign-in beside it, as a read that met the end does. Nil otherwise.
    func writeEndHeard(for id: String) -> SessionEndHeard? {
        writeEnds[id]?.heard(whileShowing: failures[id])
    }
    private(set) var decided: [PendingApproval] = []
    /// Sign in again, for a list Microsoft refused with a claims challenge.
    let signInAgain = SignInAgain()

    /// Approve under strict, its first step: the sheet asking for the requester's name, by
    /// the request's id.
    var typingName: String?
    var typedName = ""
    /// The ten seconds between an approval confirmed under strict and its send, by the
    /// request's id.
    private(set) var undoing: String?
    private(set) var undoRemaining = 0
    @ObservationIgnored private var countdown: UndoCountdown?

    private let provider: any ApprovalsProviding
    /// Face ID, or the app lock's fallback. A test hands in its own.
    private let authenticate: @Sendable (BiometricPurpose) async -> BiometricGateOutcome

    init(provider: any ApprovalsProviding, authenticate: (@Sendable (BiometricPurpose) async -> BiometricGateOutcome)? = nil) {
        self.provider = provider
        self.authenticate = authenticate ?? { await BiometricGate().authenticate(for: $0) }
    }

    func approval(_ id: String) -> PendingApproval? {
        pending.first { $0.id == id } ?? decided.first { $0.id == id }
    }

    func load() async {
        let mine = loads.begin()
        do {
            let read = try await provider.pending()
            // A cancelled read can answer with one of its two lists missing.
            guard loads.ended(mine) else { return }
            loaded = true
            pending = read
            errorMessage = nil
            signInAgain.readAnswered()
        } catch let error as ApprovalsError {
            guard loads.ended(mine) else { return }
            loaded = true
            let line = signInAgain.readFailed(error) { [weak self] in await self?.load() }
            // After Microsoft's end, a read that finds nobody signed in says the end, not a
            // permission (M4's first review, R1-2).
            errorMessage = signInAgain.endedLine ?? line ?? error.message
        } catch {
            guard loads.ended(mine) else { return }
            loaded = true
            errorMessage = ApprovalsError.unavailable.message
        }
    }

    var strict: Bool { ManagedConfigStore.shared.config.confirmationLevel == .strict }

    /// What a decision asks for, read from the organization's policy at the moment of asking,
    /// as the other writes read it (V2.1-PLAN.md, item 5, D4).
    func requirements(_ decision: ApprovalDecision) -> [ConfirmationRequirement] {
        decision.requirements(strict: ManagedConfigStore.read().confirmationLevel == .strict)
    }

    /// The decision sheet opened: my stage is found now, so the tap sends at once, and a
    /// request that no longer needs me says so before a reason is typed.
    func prepare(_ approval: PendingApproval) async {
        guard pending.contains(where: { $0.id == approval.id }) else { return }
        if let error = await provider.prepare(approval) { failures[approval.id] = error.message }
    }

    /// The tap on Approve or Deny. True when the confirmation sheet opens. An approval under
    /// strict opens the sheet asking for the requester's name instead, and this is false.
    func tapped(_ approval: PendingApproval, _ decision: ApprovalDecision) -> Bool {
        guard deciding == nil, undoing == nil, pending.contains(where: { $0.id == approval.id }) else { return false }
        guard requirements(decision).contains(.typedName) else { return true }
        typedName = ""
        typingName = approval.id
        return false
    }

    /// What is typed back matches what the sheet asks for (`PendingApproval.typedBack`: the
    /// requester's name, or when Graph named nobody, the role or group, or the word
    /// "approve"), ignoring case and the spaces around it.
    func typedNameMatches(_ approval: PendingApproval) -> Bool {
        typedName.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(approval.typedBack) == .orderedSame
    }

    /// An approval under strict, after the requester's name is typed back: Face ID even if
    /// the app lock just passed, then ten seconds in which one tap undoes it, then the one
    /// send through the gate. Returns true when sent.
    @discardableResult
    func typedNameConfirmed(_ approval: PendingApproval, justification: String) async -> Bool {
        // One confirmation, one send: the sheet's button stays on screen while it closes.
        guard typingName == approval.id, deciding == nil, undoing == nil else { return false }
        typingName = nil
        guard typedNameMatches(approval) else { return false }
        typedName = ""
        failures[approval.id] = nil
        notes[approval.id] = nil
        cancelled[approval.id] = nil
        guard await confirmedItIsYou(approval, .approve) else { return false }
        let countdown = UndoCountdown(key: approval.id, seconds: DeviceActionsModel.undoSeconds)
        self.countdown = countdown
        undoing = approval.id
        let proceed = await countdown.run { @MainActor [weak self] left in self?.undoRemaining = left }
        undoing = nil
        self.countdown = nil
        guard proceed else {
            cancelled[approval.id] = "Approval cancelled. Nothing was sent."
            return false
        }
        return await send(approval, .approve, justification: justification)
    }

    func undo() {
        guard let countdown else { return }
        Task { await countdown.undo() }
    }

    /// Ends the wait and sends, for an approver who is sure.
    func sendNow() {
        guard let countdown else { return }
        Task { await countdown.sendNow() }
    }

    /// The confirmation sheet's button. Face ID first under strict confirmation. An approval
    /// under strict is never sent from here: it asks for the name typed back and the undo
    /// window, through `typedNameConfirmed`. Returns true when sent.
    @discardableResult
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> Bool {
        guard deciding == nil, undoing == nil else { return false }
        failures[approval.id] = nil
        cancelled[approval.id] = nil
        let needs = requirements(decision)
        guard !needs.contains(.typedName) else {
            failures[approval.id] = "Your organization asks for " + Self.typedBackWhat(approval) + " typed back first. Nothing was sent."
            return false
        }
        if needs.contains(.appLockReprompt) {
            guard await confirmedItIsYou(approval, decision) else { return false }
        }
        return await send(approval, decision, justification: justification)
    }

    /// A decision cut off before it was sent: its lookup of the request's approval, a read
    /// that may have reached Microsoft, or the decision's own sign-in, closed. Either way the
    /// decision was not sent, which is what this says, not "Nothing was sent" (Z2, from Z1's
    /// review, R1-7). The Apple Watch says the same (`WatchHandlers.decide`).
    nonisolated static let decisionCancelledLine = "Cancelled. Your decision wasn't sent."

    /// What a failed decision says, on the phone and the wrist: the failure's own words, but
    /// for a decision cut off before it was sent (`decisionCancelledLine`).
    nonisolated static func line(for failure: ActionFailure) -> String {
        failure == .cancelled ? decisionCancelledLine : failure.description
    }

    /// What the strict approval asks to be typed back, in a sentence, as the sheet's header
    /// says it (`typedBackHeader`): the requester's name, or when Graph named nobody, the
    /// role's or the group's name, or the word approve (Q23b review, R1-2).
    static func typedBackWhat(_ approval: PendingApproval) -> String {
        if approval.requesterNamed { return "the requester's name" }
        if approval.targetNamed { return approval.kind == .role ? "the role's name" : "the group's name" }
        return "the word " + PendingApproval.typedBackWord
    }

    private func confirmedItIsYou(_ approval: PendingApproval, _ decision: ApprovalDecision) async -> Bool {
        switch await authenticate(.approval(approve: decision == .approve, requester: approval.requester)) {
        case .authenticated: return true
        case .unavailable(let reason): failures[approval.id] = reason
        default: failures[approval.id] = "Not confirmed. Nothing was sent."
        }
        return false
    }

    private func send(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> Bool {
        guard deciding == nil else { return false }
        deciding = approval.id
        defer { deciding = nil }
        let outcome = await provider.decide(approval, decision, justification: justification.trimmingCharacters(in: .whitespacesAndNewlines))
        switch outcome {
        case .requested:
            notes[approval.id] = decision == .approve
                ? "Approved. " + approval.requester + " can activate once every approver has agreed."
                : "Denied. " + approval.requester + " is told it was denied."
            pending.removeAll { $0.id == approval.id }
            decided.append(approval)
            return true
        case .needsActivation, .notAuthorized:
            failures[approval.id] = "Microsoft refused: your account isn't an approver for this request, or the role's policy changed."
        case .challenged:
            failures[approval.id] = "Microsoft wants a fresh sign-in step. Approve this one in the Entra admin center."
        case .failed(let failure):
            if case .refused(let reason) = failure { failures[approval.id] = reason } else { failures[approval.id] = Self.line(for: failure) }
            // Microsoft's end of the session says so, as a read that met it does, with the
            // window's sign-in beside it (loop task 42c).
            writeEnds[approval.id] = WriteEnd(failure, line: failures[approval.id])
        }
        return false
    }
}

extension PendingApproval {
    var requestedText: String? {
        requested.map { $0.formatted(.relative(presentation: .named)) }
    }
}

// MARK: - content column

struct ApprovalsListView: View {
    let model: ApprovalsModel
    let isDemo: Bool
    @Binding var selection: String?

    var body: some View {
        SelectionList(selection: $selection) {
            ScrollingSection(note: "Requests to activate a role or a PIM group where you are an approver. Your decision is recorded in the tenant's audit log as you.") {
                if !model.loaded {
                    HStack(spacing: 8) { ProgressView(); Text("Reading PIM requests").font(.footnote).foregroundStyle(.secondary) }
                } else if let error = model.errorMessage {
                    Label(error, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange)
                    SignInAgainButton(signIn: model.signInAgain)
                    SignInAfterEndButton(signIn: model.signInAgain)
                } else if model.pending.isEmpty {
                    Text("Nothing is waiting for your approval.").foregroundStyle(.secondary)
                } else {
                    ForEach(model.pending) { approval in
                        NavigationLink(value: approval.id) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(approval.requester).font(.body.weight(.medium))
                                Text(approval.targetLabel).font(.subheadline)
                                Text([approval.durationText, approval.requestedText.map { "asked " + $0 }].compactMap { $0 }.joined(separator: " · "))
                                    .font(.caption).rowSecondary()
                            }
                            .padding(.vertical, 2)
                            .legibleWhenSelected(approval.id == selection)
                            .accessibilityElement(children: .combine)
                        }
                    }
                }
            } header: {
                Text("Waiting for You")
            }
        }
        .refreshable { await model.load() }
        .task { if !model.loaded { await model.load() } }
    }
}

// MARK: - detail column

struct ApprovalDetailView: View {
    @Bindable var model: ApprovalsModel
    let approval: PendingApproval
    @Environment(\.confirmMethod) private var confirm
    @State private var justification = ""
    @State private var confirming: ApprovalDecision?
    @FocusState private var reasonFocused: Bool
    @Environment(\.awayTenant) private var awayTenant

    private var isPending: Bool { model.pending.contains { $0.id == approval.id } }
    private var justificationOK: Bool { justification.trimmingCharacters(in: .whitespacesAndNewlines).count >= 3 }

    var body: some View {
        Form {
            Section {
                LabeledContent("Who", value: approval.requester)
                if let upn = approval.requesterUPN { LabeledContent("Account", value: upn) }
                LabeledContent(approval.kind == .role ? "Role" : "Group", value: approval.target)
                if let access = approval.access { LabeledContent("As", value: access) }
                if let duration = approval.durationText { LabeledContent("For", value: duration) }
                if let asked = approval.requestedText { LabeledContent("Asked", value: asked) }
                if let ticket = approval.ticket { LabeledContent("Ticket", value: ticket) }
            } header: {
                Text("Request")
            }
            Section("Their Justification") {
                Text(approval.justification ?? "None given.")
                    .foregroundStyle(approval.justification == nil ? .secondary : .primary)
            }
            if let note = model.notes[approval.id] {
                Section { Label(note, systemImage: "checkmark.circle").foregroundStyle(.green) }
            }
            if let cancelled = model.cancelled[approval.id] {
                Section { Label(cancelled, systemImage: "arrow.uturn.backward.circle").foregroundStyle(.secondary) }
            }
            if let failure = model.failures[approval.id] {
                Section {
                    Label(failure, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).font(.footnote)
                    SignInAfterWriteEndButton(heard: model.writeEndHeard(for: approval.id))
                        .font(.footnote.weight(.medium))
                }
            }
            if isPending {
                Section {
                    TextField("Your reason, for the audit log", text: $justification, axis: .vertical)
                        .lineLimit(2...4)
                        .focused($reasonFocused)
                    HStack(spacing: 12) {
                        Button {
                            if model.tapped(approval, .approve) { confirming = .approve }
                        } label: {
                            Text("Approve").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        Button(role: .destructive) {
                            if model.tapped(approval, .deny) { confirming = .deny }
                        } label: {
                            Text("Deny").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                    .disabled(!justificationOK || model.deciding != nil || model.undoing != nil)
                    if model.undoing == approval.id {
                        UndoBar(title: "Approve " + approval.requester, spokenAction: "Approve",
                                remaining: model.undoRemaining, sendNow: { model.sendNow() }, undo: { model.undo() })
                    }
                    if model.deciding == approval.id {
                        HStack(spacing: 8) { ProgressView(); Text("Sending").font(.footnote).foregroundStyle(.secondary) }
                    }
                } header: {
                    Text("Your Decision")
                } footer: {
                    Text("A reason of at least three characters is required, as in the portal. " + (model.strict ? "Your organization also asks for \(confirm.name), and to approve, for the requester's name typed back and ten seconds in which you can undo." : ""))
                }
            }
        }
        .navigationTitle(approval.requester)
        .navigationBarTitleDisplayMode(.inline)
        // On iPhone the keyboard covers Approve and Deny while the reason is typed; Done
        // puts them back without a scroll.
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("Done") { reasonFocused = false }
            }
        }
        .task(id: approval.id) { await model.prepare(approval) }
        .sheet(isPresented: Binding(get: { model.typingName == approval.id }, set: { if !$0 { model.typingName = nil } })) {
            ApproveTypedNameSheet(model: model, approval: approval, justification: justification)
        }
        // An approval is sent only while its Undo is on screen.
        .onDisappear {
            let id = approval.id
            Task { await PendingActions.shared.cancel(id) }
        }
        .confirmationDialog(confirming.map { $0.title + " " + approval.requester + "?" } ?? "",
                            isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
                            titleVisibility: .visible) {
            if let decision = confirming {
                Button(decision.title, role: decision == .deny ? .destructive : nil) {
                    Task { await model.decide(approval, decision, justification: justification) }
                }
                Button("Cancel", role: .cancel) { confirming = nil }
            }
        } message: {
            Text(confirmationMessage(approval.requester + " for " + approval.targetLabel + (approval.durationText.map { ", " + $0 } ?? "") + ".",
                                     awayTenant: awayTenant))
        }
    }
}

/// An approval under strict, its first step: what approving does, and the requester's name
/// typed back before Face ID and the undo window.
struct ApproveTypedNameSheet: View {
    @Bindable var model: ApprovalsModel
    let approval: PendingApproval
    let justification: String
    @Environment(\.dismiss) private var dismiss
    @Environment(\.confirmMethod) private var confirm
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(approval.requester + " can activate " + approval.targetLabel + (approval.durationText.map { " for " + $0 } ?? "") + " once every approver has agreed.")
                    AwayTenantNote()
                } header: {
                    Text("Approve " + approval.requester)
                }
                Section {
                    TextField(approval.typedBack, text: $model.typedName)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .focused($focused)
                } header: {
                    Text(typedBackHeader)
                } footer: {
                    Text("Your organization asks for this. Then \(confirm.name), then ten seconds in which you can undo, or send right away.")
                }
            }
            .navigationTitle("Approve")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue") {
                        Task { await model.typedNameConfirmed(approval, justification: justification) }
                    }
                    .disabled(!model.typedNameMatches(approval))
                }
            }
            .onAppear { focused = true }
        }
        .presentationDetents([.medium, .large])
    }

    /// What the field asks for. Graph can send a request without the requester's name or
    /// address; the sheet then asks for the role or group, or for the word approve.
    private var typedBackHeader: String {
        if approval.requesterNamed { return "Type the Requester's Name to Continue" }
        if approval.targetNamed { return approval.kind == .role ? "Type the Role's Name to Continue" : "Type the Group's Name to Continue" }
        return "Type Approve to Continue"
    }
}
