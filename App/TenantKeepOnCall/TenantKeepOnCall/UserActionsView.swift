import SwiftUI
import AuthKit
import ActionGateKit
import UserActionsKit
import CredentialKit
import PlatformSecurity
import PrivilegedAccessKit
import ManagedConfigKit
import DeviceActionsKit

// User actions. Spec section 3.5. The detail page for a person in People.
//
// A sheet that owns its model for as long as it is up, so no redraw can replace it
// mid-countdown (the phase 3 step D lesson). Revoke, block, allow, confirm compromised and
// dismiss risk confirm once; removing every sign-in method is the destructive tier, the
// sign-in address typed back, Face ID, ten seconds to undo. The Temporary Access Pass is
// issued on the credential path: Face ID first, the pass held only in memory, shown with a
// timer and a clipboard that clears itself, wiped when the sheet goes or the app leaves the
// foreground, and never logged.

@MainActor
@Observable
final class UserActionsModel {
    nonisolated deinit {} // DeinitPathTests
    private(set) var working: UserActionKind?
    private(set) var note: String?
    /// A destructive action undone in its ten seconds, or a method wipe skipped after it
    /// removed some methods: said apart from `note`, so it is not shown with the success
    /// mark (Q23b review, R1-5; Q23e review, R1-4).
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
    private var unreadRoles: (kind: UserActionKind, line: String)?
    /// The action Try again starts again, from its confirmation, while that line is the one
    /// shown. Nil otherwise.
    var tryAgainKind: UserActionKind? {
        guard let unreadRoles, unreadRoles.line == errorMessage, messageKind == unreadRoles.kind else { return nil }
        return unreadRoles.kind
    }
    /// The action `note`, `errorMessage` and `eligibleForActivation` are about, so the
    /// leaver checklist can show them beside that step and no other.
    private(set) var messageKind: UserActionKind?
    /// A write that stopped for a sign-in step, with the moment the person confirmed it:
    /// the resume is sent only within `ResumeWindow` of then (V2.1-PLAN.md, item 5, D3).
    private(set) var pendingChallenge: (kind: UserActionKind, challenge: ClaimsChallenge, confirmedAt: Date)?
    /// A step whose waiting sign-in step was dropped because another action started, so
    /// the checklist says so beside it (Q9b review, R1-1). Cleared when that step starts
    /// again or is skipped.
    private(set) var droppedStep: UserActionKind?
    /// The app went to the background while a write was being sent: a sign-in step it
    /// comes back with is dropped as one waiting then would have been (Q15b review, R1-1).
    @ObservationIgnored private var abandonedWhileWorking = false
    /// The step was skipped in the checklist while its own write was being sent: a sign-in
    /// step that write comes back with is dropped, as a skip drops one already waiting.
    /// Only then: a step skipped earlier and run later from Actions keeps its sign-in step.
    @ObservationIgnored private var skippedWhileWorking = false
    private(set) var lastEntry: ShiftLogEntry?
    private(set) var wipeResult: AuthenticationWipeResult?
    /// Every method a wipe from this sheet removed, across a wipe and its resumes, for the
    /// summary of a step skipped after some were removed (Q9b review, R1-2).
    private(set) var methodsRemoved: [String] = []
    var confirming: UserActionKind?
    var destructive: UserActionKind?
    var typedUPN = ""
    private(set) var undoing: UserActionKind?
    private(set) var undoRemaining = 0
    /// The pass, while on screen. Masked text only ever leaves this through the copy button.
    /// For the leaver checklist: what each user action came to, and what was skipped.
    private(set) var results: [UserActionKind: LeaverStepStatus] = [:]
    var skipped: Set<LeaverStep> = []
    var deviceOutcomes: [String: LeaverDeviceOutcome] = [:]
    private(set) var devices: [UserDevice] = []
    private(set) var devicesError: String?
    private(set) var devicesLoaded = false
    /// Sign in again, for a device list Microsoft refused with a claims challenge. Reads
    /// only: an action that meets a challenge is `.challenged`, answered once from its own tap.
    let signInAgain = SignInAgain()
    private(set) var passVisible = false
    private(set) var passSecondsLeft = 0
    private var pass: SensitiveValue?
    @ObservationIgnored private var copied: String?
    @ObservationIgnored private var countdown: UndoCountdown?

    let target: UserActionTarget
    private let provider: any UserActionsProviding
    private let tapIssuer: any TemporaryAccessPassIssuing
    /// Face ID before a destructive action or a pass. A stand-in only in the app's tests, as
    /// the device actions' is.
    private let authenticate: @Sendable (BiometricPurpose) async -> BiometricGateOutcome
    static let passVisibleSeconds = 60

    init(target: UserActionTarget, provider: any UserActionsProviding, tapIssuer: any TemporaryAccessPassIssuing,
         authenticate: (@Sendable (BiometricPurpose) async -> BiometricGateOutcome)? = nil) {
        self.target = target
        self.provider = provider
        self.tapIssuer = tapIssuer
        self.authenticate = authenticate ?? { await BiometricGate().authenticate(for: $0) }
    }

    var kinds: [UserActionKind] { UserActionKind.allCases }

    func load() async {
        lastEntry = await provider.lastLogEntry(userId: target.userId)
    }

    func loadDevices() async {
        guard !devicesLoaded else { return }
        defer { devicesLoaded = true }
        do {
            devices = try await provider.devices(of: target)
            devicesError = nil
            signInAgain.readAnswered()
        } catch {
            let line = signInAgain.readFailed(error) { [weak self] in
                self?.devicesLoaded = false
                await self?.loadDevices()
            }
            // After Microsoft's end, a read that finds nobody signed in says the end, not a
            // permission (M4's first review, R1-2).
            devicesError = signInAgain.endedLine ?? line ?? Self.describeDevices(error)
        }
    }

    /// Why this person's devices could not be listed. Intune refusing the account names the
    /// roles that can read them, as the device list does (fix 3's first review, R1-10).
    static func describeDevices(_ error: Error) -> String {
        // Microsoft ended the session: the sentence every screen says for it (M4).
        if let heard = SessionEndHeard.carried(by: error) { return SessionStanding.endedSentence(heard: heard) }
        switch error as? GraphError {
        case .notAuthorized?, .unauthorized?:
            return "Couldn't list this person's devices. " + DeviceListModel.notAuthorizedLine
        default:
            return "Couldn't list this person's devices."
        }
    }

    func status(of step: LeaverStep) -> LeaverStepStatus {
        if skipped.contains(step) { return .skipped }
        if let kind = step.action { return results[kind] ?? .pending }
        if step == .devices {
            if devices.isEmpty && devicesError == nil { return .pending }
            return LeaverDeviceOutcome.status(of: Array(deviceOutcomes.values))
        }
        return .pending
    }

    /// What a leaver checklist step that runs a user action offers. A step whose own write
    /// stopped for a sign-in step offers Continue sign-in, which resumes that write under
    /// the five-minute rule (D3); before this the step went back to Run with no message,
    /// and Run met the same challenge again (second review, Can Wait). A done step offers
    /// nothing, so a challenge met elsewhere never sends it again.
    enum LeaverControl: Equatable {
        case none, run, retry, undoSkip, continueSignIn
    }

    func leaverControl(for step: LeaverStep) -> LeaverControl {
        guard let kind = step.action else { return .none }
        let status = status(of: step)
        switch status {
        case .done:    return .none
        case .skipped: return .undoSkip
        case .pending, .failed:
            if pendingChallenge?.kind == kind { return .continueSignIn }
            if case .failed = status { return .retry }
            return .run
        }
    }

    /// Said beside the step, and in Actions, when a write meets a sign-in step.
    static let challengeLine = "Microsoft wants a fresh sign-in step before changing this person's account."

    /// The note and the error beside a checklist step: the model's own, when they are about
    /// that step's action. A dropped sign-in step says so here, where before the step went
    /// back to Run with nothing said (Q9's review).
    func note(for step: LeaverStep) -> String? {
        guard let kind = step.action, messageKind == kind else { return nil }
        return note ?? cancelled
    }

    func error(for step: LeaverStep) -> String? {
        guard let kind = step.action else { return nil }
        if messageKind == kind { return errorMessage }
        if droppedStep == kind { return notSentLine(for: kind) }
        return nil
    }

    /// Where Microsoft's end was heard, when the line beside `step` is its action's write
    /// meeting it (loop task 42c): the checklist offers the window's sign-in there.
    func writeEndHeard(for step: LeaverStep) -> SessionEndHeard? {
        guard let kind = step.action, messageKind == kind else { return nil }
        return writeEndHeard
    }

    /// A sign-in step dropped without being sent: on leaving the app, or when another
    /// action started while it waited.
    static let notSentLine = "Not sent. Start the action again when you are ready."

    /// The not-sent line for `kind`. A method wipe that removed some methods before its
    /// sign-in step was dropped names them beside it, since those were sent (Q23b review,
    /// R1-1): the row went back to Run saying only that nothing was sent.
    func notSentLine(for kind: UserActionKind) -> String {
        guard kind == .authenticationWipe, !methodsRemoved.isEmpty else { return Self.notSentLine }
        return Self.notSentLine + " Removed before the sign-in step: " + methodsRemoved.joined(separator: ", ") + "."
    }

    /// A method wipe skipped while its sign-in step waited, or while it was out, after it
    /// removed some methods: the step says which went, as the summary does.
    private func sayWhatWentBeforeTheSkip() {
        guard !methodsRemoved.isEmpty else { return }
        messageKind = .authenticationWipe
        cancelled = "Removed before the step was skipped: " + methodsRemoved.joined(separator: ", ") + "."
    }

    /// The success mark, and the mark of a line that is not a success.
    static let successMark = "checkmark.circle"
    static let notDoneMark = "arrow.uturn.backward.circle"

    /// The lines Actions shows under its list, each with its mark: the success mark only
    /// beside what was done (Q23e review, R1-4).
    var actionsLines: [ActionsLine] {
        var lines: [ActionsLine] = []
        if let note { lines.append(ActionsLine(text: note, mark: Self.successMark)) }
        if let cancelled { lines.append(ActionsLine(text: cancelled, mark: Self.notDoneMark)) }
        return lines
    }

    struct ActionsLine: Hashable {
        let text: String
        let mark: String
    }

    /// The step was refused because a role is not active, and a role can be activated:
    /// the checklist offers the same Activate your role as Actions.
    func offersActivation(for step: LeaverStep) -> Bool {
        guard let kind = step.action, messageKind == kind else { return false }
        return !eligibleForActivation.isEmpty
    }

    /// Skip, from the checklist. A sign-in step waiting on the skipped step is dropped, so
    /// a skipped step is never sent from a Continue sign-in found later.
    /// A skip while that step's write is being sent is remembered, and a sign-in step the
    /// write comes back with is then dropped (`handle`).
    func skip(_ step: LeaverStep) {
        skipped.insert(step)
        guard let kind = step.action else { return }
        if working == kind { skippedWhileWorking = true }
        if pendingChallenge?.kind == kind {
            pendingChallenge = nil
            clearMessages()
            if kind == .authenticationWipe { sayWhatWentBeforeTheSkip() }
        }
        if droppedStep == kind { droppedStep = nil }
    }

    func summary() -> String {
        // Remove all sign-in methods skipped after some were removed says how many went, so
        // the ticket does not read as if nothing was removed (Q9b review, R1-2).
        var skippedDetail: [LeaverStep: String] = [:]
        if !methodsRemoved.isEmpty {
            let count = methodsRemoved.count
            skippedDetail[.removeMethods] = "after " + String(count) + (count == 1 ? " method was" : " methods were")
                + " removed: " + methodsRemoved.joined(separator: ", ")
        }
        return LeaverSummary.text(
            person: target,
            statuses: LeaverStep.allCases.map { ($0, status(of: $0)) },
            devices: deviceOutcomes.sorted { $0.key < $1.key }.map { ($0.key, $0.value.words) },
            at: Date(),
            skippedDetail: skippedDetail)
    }

    /// Try again, after Microsoft refused an action whose activatable roles were not read:
    /// the action starts again exactly as a tap on its row does, through its confirmation,
    /// the role check and every other step (L5). Nothing is sent from here.
    func tryAgain() {
        guard let kind = tryAgainKind else { return }
        tapped(kind)
    }

    func tapped(_ kind: UserActionKind) {
        guard working == nil, undoing == nil else { return }
        let strict = ManagedConfigStore.read().confirmationLevel == .strict
        switch kind.tier.effective(strict: strict) {
        case .none, .confirm:
            confirming = kind
        case .destructive:
            typedUPN = ""
            destructive = kind
        }
        checkRolesAhead(kind)
    }

    /// The role check, started as the confirmation opens (OPTIMIZATION-PLAN.md, step G).
    /// A role that is eligible but not active closes the confirmation and offers activation
    /// before the typed address and Face ID. The checks made when the change is sent stay.
    private func checkRolesAhead(_ kind: UserActionKind) {
        Task { [weak self, provider, target] in
            let outcome = await provider.checkRoles(kind, on: target)
            guard let outcome, case .needsActivation = outcome,
                  let self, self.confirming == kind || self.destructive == kind else { return }
            self.confirming = nil
            self.destructive = nil
            self.clearMessages(startingFor: kind)
            self.handle(outcome, kind: kind)
        }
    }

    func confirmed(_ kind: UserActionKind) {
        // Not guarded on `confirming`: the system dialog may clear it through its binding
        // before this runs, and it calls its button once.
        guard working == nil, undoing == nil else { return }
        confirming = nil
        let confirmedAt = Date()
        Task {
            if kind == .issueTemporaryAccessPass {
                await issuePass()
            } else if kind == .authenticationWipe {
                await wipe(challenge: nil, confirmedAt: confirmedAt)
            } else {
                await run(kind, confirmedAt: confirmedAt)
            }
        }
    }

    var typedUPNMatches: Bool {
        typedUPN.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(target.userPrincipalName) == .orderedSame
    }

    /// Face ID, then ten seconds with Undo, then the sequence, only while this sheet is up.
    func destructiveConfirmed(_ kind: UserActionKind) async {
        // One confirmation, one send. This sheet's button stays on screen while the sheet
        // closes, so a second tap arrives here after the first has cleared `destructive`.
        guard destructive == kind, undoing == nil, working == nil else { return }
        destructive = nil
        guard typedUPNMatches else { return }
        typedUPN = ""
        clearMessages(startingFor: kind)
        messageKind = kind
        guard await faceID(for: .userAction(title: kind.title, person: target.label)) else { return }
        // Confirmed: the address typed back and Face ID passed. The undo window follows.
        let confirmedAt = Date()
        let countdown = UndoCountdown(key: target.userId, seconds: DeviceActionsModel.undoSeconds)
        self.countdown = countdown
        undoing = kind
        let proceed = await countdown.run { @MainActor [weak self] left in self?.undoRemaining = left }
        undoing = nil
        self.countdown = nil
        if proceed {
            // A strict policy moves the pass up to this tier. It still has its own path:
            // the service refuses it through `run`. Face ID was just asked above.
            if kind == .authenticationWipe {
                await wipe(challenge: nil, confirmedAt: confirmedAt)
            } else if kind == .issueTemporaryAccessPass {
                await issuePass(confirmedByFaceID: true)
            } else {
                await run(kind, confirmedAt: confirmedAt)
            }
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

    /// Leaving the app drops a waiting sign-in step. The tap that sends should follow the
    /// confirmation it belongs to, not be found on the screen later with nothing asked.
    /// While a write is being sent, the drop is remembered and applied to a sign-in step
    /// the write comes back with.
    func abandonChallenge() {
        if working != nil { abandonedWhileWorking = true }
        guard let pending = pendingChallenge else { return }
        pendingChallenge = nil
        messageKind = pending.kind
        errorMessage = notSentLine(for: pending.kind)
    }

    /// The person's tap after a challenge, never automatic. Five minutes after the
    /// confirmation it sends nothing and says to start again, from the confirmation.
    /// Nothing is resumed while another action is being sent or counting down, as on the
    /// device screen since Q9b: the wipe would return at its guard with the step dropped.
    func continueSignIn() async {
        guard working == nil, undoing == nil, let pending = pendingChallenge else { return }
        pendingChallenge = nil
        if pending.kind == .authenticationWipe {
            await wipe(challenge: pending.challenge, confirmedAt: pending.confirmedAt)
        } else {
            working = pending.kind
            abandonedWhileWorking = false
            skippedWhileWorking = false
            // The sign-in step's sentence goes, so a resume that is sent shows only its note.
            clearMessages(startingFor: pending.kind)
            defer { working = nil }
            let outcome = await provider.resume(pending.kind, on: target, satisfying: pending.challenge, confirmedAt: pending.confirmedAt)
            lastEntry = await provider.lastLogEntry(userId: target.userId)
            handle(outcome, kind: pending.kind, confirmedAt: pending.confirmedAt)
        }
    }

    /// `confirmedAt` is the moment the person confirmed it, kept with a challenge it meets.
    private func run(_ kind: UserActionKind, confirmedAt: Date) async {
        guard working == nil else { return }
        working = kind
        abandonedWhileWorking = false
        skippedWhileWorking = false
        clearMessages(startingFor: kind)
        defer { working = nil }
        let outcome = await provider.run(kind, on: target)
        lastEntry = await provider.lastLogEntry(userId: target.userId)
        // The outcome last, with no wait after it: a challenge it keeps is offered only once
        // `working` is clear (Q15b). Read after the log, it was offered while the write was
        // still finishing, and Continue sign-in then ran beside it, or for the wipe returned
        // at its guard and dropped the challenge with nothing sent.
        handle(outcome, kind: kind, confirmedAt: confirmedAt)
    }

    private func wipe(challenge: ClaimsChallenge?, confirmedAt: Date) async {
        guard working == nil else { return }
        working = .authenticationWipe
        abandonedWhileWorking = false
        skippedWhileWorking = false
        clearMessages(startingFor: .authenticationWipe)
        defer { working = nil }
        let result = await provider.authenticationWipe(target, satisfying: challenge, confirmedAt: confirmedAt)
        methodsRemoved += result.removed
        lastEntry = await provider.lastLogEntry(userId: target.userId)
        // As in `run`: the outcome last, so a challenge is offered only once the wipe is done.
        wipeResult = result
        if let outcome = result.outcome {
            handle(outcome, kind: .authenticationWipe, confirmedAt: confirmedAt)
        }
    }

    // MARK: - the Temporary Access Pass

    private func issuePass(confirmedByFaceID: Bool = false) async {
        guard working == nil else { return }
        clearMessages(startingFor: .issueTemporaryAccessPass)
        messageKind = .issueTemporaryAccessPass
        if let gate = await provider.checkRoles(.issueTemporaryAccessPass, on: target) {
            handle(gate, kind: .issueTemporaryAccessPass)
            return
        }
        if !confirmedByFaceID {
            guard await faceID(for: .issueTemporaryAccessPass(person: target.label)) else { return }
        }
        guard working == nil else { return }
        working = .issueTemporaryAccessPass
        defer { working = nil }
        do {
            let issued = try await tapIssuer.issue(userId: target.userId, lifetimeMinutes: 60)
            pass = issued.pass
            passVisible = true
            passSecondsLeft = Self.passVisibleSeconds
            note = "Temporary Access Pass issued: one use, valid for \(issued.lifetimeMinutes) minutes."
            await provider.logOffGate(.issueTemporaryAccessPass, on: target, outcome: .requested(requestId: nil))
            startPassTimer()
        } catch let error as CredentialError {
            let outcome = Self.passOutcome(for: error)
            await provider.logOffGate(.issueTemporaryAccessPass, on: target, outcome: outcome)
            switch error {
            case .notAuthorized:   errorMessage = "Your account can't issue a pass. It needs Authentication Administrator or Privileged Authentication Administrator."
            case .consentRequired: errorMessage = "This organization hasn't granted permission to issue a Temporary Access Pass."
            case .throttled:       errorMessage = "Microsoft Graph is rate limiting this tenant. Nothing was issued; try again shortly."
            default:
                if case .failed(let failure) = outcome, failure.mayHaveHappened {
                    errorMessage = Self.passNotKnown
                } else {
                    errorMessage = "Couldn't issue a pass. Nothing was issued."
                }
            }
        } catch let error as AuthError where signInAgain.endHeard(after: error) != nil {
            // The pass's token request met Microsoft's end of the session, so nothing was
            // sent: the read's sentence with this screen's tail, the window's sign-in beside
            // it, and the shift log says not sent. It fell to the line below, which says a
            // pass may exist (loop task 42c). After an end heard elsewhere in the process the
            // request finds nobody signed in (`noAccount`), is read as consent required, or
            // is refused as needing a prompt (`interactionRequired`, L13), and says the same
            // end, not a missing permission (L9b, C6's R1-3).
            let failure = ActionFailure.sessionEnded(signInAgain.endHeard(after: error) ?? .home)
            await provider.logOffGate(.issueTemporaryAccessPass, on: target, outcome: .failed(failure))
            errorMessage = failure.description + " Nothing was issued."
            writeEnd = WriteEnd(failure, line: errorMessage)
        } catch AuthError.differentAccount {
            // The pass's sign-in, which may prompt, answered for another account, so nothing
            // was sent: the line every module says for it, with this screen's tail, and the
            // shift log says not sent. It fell to the line below, which says a pass may exist
            // (loop task 43b). The person is still signed in, so no Sign in beside it.
            let failure = ActionFailure.differentAccount
            await provider.logOffGate(.issueTemporaryAccessPass, on: target, outcome: .failed(failure))
            errorMessage = failure.description + " Nothing was issued."
        } catch let error as AuthError {
            // Every other refusal of the pass's token request: nothing was sent, so nothing
            // was issued. Each fell to the line below, which says a pass may exist and logs
            // no answer (item 18d).
            let (failure, line) = Self.passRefusedAtSignIn(error)
            await provider.logOffGate(.issueTemporaryAccessPass, on: target, outcome: .failed(failure))
            errorMessage = line
        } catch {
            // The connection failed with the request out: a pass may exist. Before the second
            // review (R2-22, 2026-11-24) this left no line in the shift log.
            await provider.logOffGate(.issueTemporaryAccessPass, on: target, outcome: .failed(.transport(status: 0)))
            errorMessage = Self.passNotKnown
        }
        lastEntry = await provider.lastLogEntry(userId: target.userId)
    }

    static let passNotKnown = "Couldn't tell whether a pass was issued: Microsoft did not answer. Check the person's methods in Entra before issuing another."

    /// A pass whose token request the sign-in refused for a reason other than Microsoft's end
    /// or a different account, which have lines of their own: the shift log's outcome and the
    /// screen's line. Read as the Graph client reads the same refusals: a closed prompt is
    /// cancelled; no consent, no account and a silent request that needed a prompt are
    /// consent required; the rest are refused before sending. None of them sent anything.
    /// `noAccount`, `consentRequired` and `interactionRequired` reach this only when no end
    /// has been heard: after one, the catch for the end takes them first (L9b, L13).
    static func passRefusedAtSignIn(_ error: AuthError) -> (failure: ActionFailure, line: String) {
        switch error {
        case .userCancelled:
            return (.cancelled, "Cancelled. Nothing was issued.")
        case .consentRequired, .interactionRequired, .noAccount:
            return (.consentRequired, "This organization hasn't granted permission to issue a Temporary Access Pass. Nothing was issued.")
        // The sign-in manager refused a token through the organization's write app, which
        // the checks did not find set up, or which its app registrations do not name (A5e
        // item 1): nothing was sent. Said in the write switches' words (A5c item 5).
        case .underlying where WriteAppRefusal.line(for: error) != nil:
            let line = WriteAppRefusal.line(for: error) ?? ""
            return (.refused(reason: line), line + " Nothing was issued.")
        case .tenantMismatch, .underlying:
            return (.refused(reason: "The sign-in for the pass failed before anything was sent."),
                    "Couldn't issue a pass: the sign-in failed before anything was sent. Nothing was issued.")
        case .sessionEnded, .differentAccount:
            // Unreachable from `issuePass`: the end and a different account each have their
            // own catch above the one that asks this. Kept so the switch stays exhaustive,
            // with the line that is true if one ever arrived (C6's R1-5).
            return (.refused(reason: "The sign-in for the pass failed before anything was sent."),
                    "Couldn't issue a pass: the sign-in failed before anything was sent. Nothing was issued.")
        }
    }

    /// How a refused or lost pass is logged. A 5xx, no answer, or an answer that could not
    /// be read after Microsoft accepted it may each mean a pass exists.
    static func passOutcome(for error: CredentialError) -> ActionOutcome {
        switch error {
        case .notAuthorized:                return .notAuthorized(eligible: [])
        case .consentRequired:              return .failed(.consentRequired)
        // Issuing a pass is a write: its 401 stays `consentRequired` (`GraphHTTP.validate`)
        // and never arrives as this. Were one to, it is logged as a 401 was, and not resent.
        case .signInRenewal:                return .failed(.consentRequired)
        case .throttled(let retryAfter):    return .failed(.throttled(retryAfter: retryAfter))
        case .serviceUnavailable(let code): return .failed(.serviceUnavailable(status: code))
        case .transport(let status):        return .failed(.transport(status: status))
        case .decodeFailure:                return .failed(.transport(status: -1))
        case .missingIdentifier(let why):   return .failed(.refused(reason: why))
        case .notLapsEnabled, .emptyCredentialSet, .unsupportedOnPlatform:
            return .failed(.refused(reason: "Not a pass this person can be given."))
        }
    }

    private func startPassTimer() {
        Task { @MainActor [weak self] in
            while let self, self.passVisible, self.passSecondsLeft > 0 {
                try? await Task.sleep(for: .seconds(1))
                self.passSecondsLeft -= 1
            }
            self?.hidePass()
        }
    }

    func passText() -> String {
        guard passVisible, let pass else { return "" }
        return pass.withValue { $0 }
    }

    func copyPass() {
        guard passVisible, let pass else { return }
        pass.withValue { value in
            _ = SecureClipboard.copyCredential(value)
            copied = value
        }
    }

    /// Wipes the pass from memory. The clipboard keeps its own expiry; leaving the sheet
    /// clears it too if it still holds the pass. It is not cleared here on purpose: this
    /// runs when the app leaves the foreground, which is the moment an admin who copied
    /// the pass is switching to the app they will paste it into.
    func hidePass() {
        passVisible = false
        pass?.wipe()
        pass = nil
    }

    func closed() {
        hidePass()
        if let copied { SecureClipboard.clearIfHolding(copied) }
        copied = nil
        // The person's countdown and any device countdown started from the checklist.
        Task { await PendingActions.shared.cancelAll() }
    }

    // MARK: - helpers

    private func faceID(for purpose: BiometricPurpose) async -> Bool {
        switch await authenticate(purpose) {
        case .authenticated: return true
        case .unavailable(let reason): errorMessage = reason; return false
        default: errorMessage = "Not confirmed. Nothing was sent."; return false
        }
    }

    /// `kind` is the action starting, when one is: a sign-in step another action was
    /// waiting on is dropped here, and the checklist says so beside that step.
    private func clearMessages(startingFor kind: UserActionKind? = nil) {
        if let waiting = pendingChallenge, waiting.kind != kind { droppedStep = waiting.kind }
        if let kind, droppedStep == kind { droppedStep = nil }
        note = nil
        cancelled = nil
        errorMessage = nil
        eligibleForActivation = []
        pendingChallenge = nil
        messageKind = nil
    }

    /// `confirmedAt` is kept with a challenge. Only a write's outcome carries one; a
    /// challenge handed in without it could never be resumed, so it is kept as long past.
    private func handle(_ outcome: ActionOutcome, kind: UserActionKind, confirmedAt: Date? = nil) {
        messageKind = kind
        switch outcome {
        case .requested:
            results[kind] = .done(kind.successCopy)
            if kind == .authenticationWipe, let result = wipeResult {
                var text = "Removed: " + (result.removed.isEmpty ? "nothing" : result.removed.joined(separator: ", ")) + "."
                if !result.kept.isEmpty { text += " Kept: " + result.kept.joined(separator: ", ") + "." }
                note = text
            } else {
                note = kind.successCopy
            }
        case .needsActivation(let eligible):
            eligibleForActivation = eligible
            errorMessage = "Your role for this isn't active. Activate it, then try again."
            results[kind] = .failed("role not active")
        case .notAuthorized(let eligible, let read):
            eligibleForActivation = eligible
            if eligible.isEmpty, let line = read.refusedLine {
                // The roles that could be activated were not read, so nobody knows yet
                // whether the account can do this: said so, with Try again (L5).
                errorMessage = line
                unreadRoles = (kind, line)
            } else {
                errorMessage = eligible.isEmpty
                    ? "Your account can't do this to this person. Admins can only be changed by a higher role."
                    : "Your account can't do this yet. Activate an eligible role, then try again."
            }
            results[kind] = .failed("not authorized")
        case .challenged(let challenge):
            // Skipped, or the app left, while the write was out: the sign-in step is dropped,
            // as it would have been had it already been waiting (Q15b review, R1-1).
            if skippedWhileWorking, let step = LeaverStep.allCases.first(where: { $0.action == kind }), skipped.contains(step) {
                if kind == .authenticationWipe { sayWhatWentBeforeTheSkip() }
                break
            }
            if abandonedWhileWorking {
                errorMessage = notSentLine(for: kind)
                break
            }
            pendingChallenge = (kind, challenge, confirmedAt ?? .distantPast)
            errorMessage = Self.challengeLine
        case .failed(let failure):
            // Microsoft's end of the session says so, as a read that met it does, with the
            // window's sign-in beside it (loop task 42c). A wipe it stopped after some
            // methods went or failed says which, as an incomplete wipe does. One a sign-in
            // that answered for another account stopped never has: only the resumed first
            // removal can prompt (loop task 43b; MASTER-TODO "After 2.1" 19c).
            var line = failure.description
            if kind == .authenticationWipe, failure.sessionEndHeard != nil, let result = wipeResult,
               !result.removed.isEmpty || !result.failed.isEmpty {
                line += " " + result.incompleteDetail
            }
            errorMessage = line
            writeEnd = WriteEnd(failure, line: errorMessage)
            results[kind] = .failed(line)
        }
    }
}

/// A person's actions and leaver checklist, the detail column of People. Keyed by the
/// person, so switching between the two views keeps one model and its countdown, and
/// choosing another person or a sign-in replaces it, which cancels anything pending.
struct PersonActionsView: View {
    @StateModel private var model: UserActionsModel
    @Environment(\.confirmMethod) private var confirm
    var activate: (() -> Void)?
    /// Device actions for the leaver checklist's devices step; nil when they are off.
    var makeDeviceActions: ((DeviceActionTarget) -> DeviceActionsModel)? = nil
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.awayTenant) private var awayTenant
    @Binding var mode: Mode

    enum Mode: String, CaseIterable, Identifiable {
        case actions, leaver
        var id: String { rawValue }
        var label: String { self == .actions ? "Actions" : "Leaver Checklist" }
    }

    init(make: @escaping () -> UserActionsModel, mode: Binding<Mode>, activate: (() -> Void)? = nil, makeDeviceActions: ((DeviceActionTarget) -> DeviceActionsModel)? = nil) {
        _model = StateModel(wrappedValue: make())
        _mode = mode
        self.activate = activate
        self.makeDeviceActions = makeDeviceActions
    }

    var body: some View {
        List {
            if model.passVisible { passSection }
            if mode == .leaver {
                leaverSections
            } else {
            Section {
                ForEach(model.kinds) { kind in
                    Button {
                        model.tapped(kind)
                    } label: {
                        HStack {
                            Label(kind.title, systemImage: kind.symbol)
                            Spacer()
                            if model.working == kind { ProgressView() }
                        }
                    }
                    .disabled(model.working != nil || model.undoing != nil)
                }
                ForEach(model.actionsLines, id: \.self) { line in
                    Label(line.text, systemImage: line.mark).font(.footnote).foregroundStyle(.secondary)
                }
                if let error = model.errorMessage {
                    Text(error).font(.footnote).foregroundStyle(.red)
                    SignInAfterWriteEndButton(heard: model.writeEndHeard)
                        .font(.footnote.weight(.medium))
                    if let kind = model.tryAgainKind {
                        Button { model.tryAgain() } label: {
                            Label("Try again", systemImage: "arrow.clockwise").font(.footnote.weight(.medium))
                        }
                        .disabled(model.working != nil || model.undoing != nil)
                        .accessibilityLabel("Try again: " + kind.title)
                    }
                }
                if !model.eligibleForActivation.isEmpty, let activate {
                    Button { activate() } label: {
                        Label("Activate your role", systemImage: "person.badge.key").font(.footnote.weight(.medium))
                    }
                }
                if model.pendingChallenge != nil {
                    Button { Task { await model.continueSignIn() } } label: {
                        Label("Continue sign-in and send: " + (model.pendingChallenge?.kind.title ?? "the action"), systemImage: "person.crop.circle.badge.checkmark").font(.footnote.weight(.medium))
                    }
                    // Not while another action is sent or counts down; the model refuses then too.
                    .disabled(model.working != nil || model.undoing != nil)
                }
                if let entry = model.lastEntry {
                    Text("Last from this app: " + entry.actionTitle + ", " + entry.outcome)
                        .font(.caption).foregroundStyle(.secondary)
                }
            } header: {
                Text(model.target.label)
            } footer: {
                Text("Each action is made as you, with your role, and recorded in your tenant's audit log by Microsoft and in the shift log here. A Temporary Access Pass is never written to the shift log or anywhere else.")
            }
            }
        }
        .task(id: mode) { if mode == .leaver { await model.loadDevices() } }
        // The countdown sits above the bottom edge so the list does not jump while it runs.
        .safeAreaInset(edge: .bottom) {
            if let pending = model.undoing {
                UndoBar(title: pending.title, spokenAction: pending.title, remaining: model.undoRemaining, floating: true,
                        sendNow: { model.sendNow() }, undo: { model.undo() })
            }
        }
        .navigationTitle("User Actions")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            // In the title bar, so the checklist starts at the top of the sheet.
            ToolbarItem(placement: .principal) {
                Picker("View", selection: $mode) {
                    ForEach(Mode.allCases) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
            }
            if mode == .leaver {
                // Always reachable, however long the checklist runs.
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        UIPasteboard.general.string = model.summary()
                        summaryCopied = true
                    } label: {
                        Label(summaryCopied ? "Summary copied" : "Copy summary", systemImage: summaryCopied ? "checkmark" : "doc.on.clipboard")
                            .labelStyle(.titleAndIcon)
                    }
                    .accessibilityHint("What was done, skipped and left, with the time, for the ticket. No credentials.")
                }
            }
        }
        .confirmationDialog(model.confirming.map(\.title) ?? "",
                            isPresented: Binding(get: { model.confirming != nil }, set: { if !$0 { model.confirming = nil } }),
                            titleVisibility: .visible) {
            if let kind = model.confirming {
                Button(kind.title) { model.confirmed(kind) }
                Button("Cancel", role: .cancel) { model.confirming = nil }
            }
        } message: {
            if let kind = model.confirming { Text(confirmationMessage(kind.confirmation, awayTenant: awayTenant)) }
        }
        .sheet(item: $model.destructive) { kind in
            typedUPNSheet(kind)
        }
        .privacyCover(isProtected: model.passVisible)
        .task {
            await model.load()
            #if DEBUG
            // `-TenantKeepShot confirm` or `confirm-typed`, in demo data: the confirmation a
            // person would have tapped to, for the guide's pictures. It only asks. Sending
            // still takes the tap, or the typing and Face ID. The pause lets the page
            // finish arriving before anything is presented over it.
            if ScreenshotRoute.requestedInDemo != nil { try? await Task.sleep(for: .seconds(1.5)) }
            switch ScreenshotRoute.requestedInDemo {
            case "confirm": model.tapped(.revokeSessions)
            case "confirm-typed": model.tapped(.authenticationWipe)
            default: break
            }
            #endif
        }
        .onDisappear { model.closed() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { model.hidePass() }
            if phase == .background {
                model.abandonChallenge()
                Task { await PendingActions.shared.cancelAll() }
            }
        }
    }

    // MARK: - leaver checklist

    @ViewBuilder
    private var leaverSections: some View {
        Section {
            ForEach([LeaverStep.blockSignIn, .revokeSessions, .removeMethods]) { step in
                leaverActionRow(step)
            }
        } header: {
            Text("Leaver Checklist for " + model.target.label)
        } footer: {
            Text("In order, each with its usual confirmation. Skip what does not apply; everything you do is in the shift log and the tenant audit log.")
        }
        Section {
            if !model.devicesLoaded && model.devicesError == nil {
                HStack(spacing: 8) { ProgressView(); Text("Finding their devices").font(.footnote).foregroundStyle(.secondary) }
            } else if !model.devices.isEmpty, let makeDeviceActions {
                ForEach(model.devices) { device in
                    LeaverDeviceRow(device: device, make: makeDeviceActions, activate: activate) { outcome in
                        model.deviceOutcomes[device.label] = outcome
                    }
                }
            } else if makeDeviceActions == nil {
                Text("Turn on device actions in Settings, under Actions and Permissions, to retire or wipe from here.")
                    .font(.footnote).foregroundStyle(.secondary)
            } else if let error = model.devicesError {
                Text(error).font(.footnote).foregroundStyle(.secondary)
                SignInAgainButton(signIn: model.signInAgain)
                SignInAfterEndButton(signIn: model.signInAgain)
            } else {
                Text("No devices list this person as their primary user.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            skipToggle(.devices)
        } header: {
            Text("Retire or Wipe Their Devices")
        } footer: {
            Text(LeaverStep.devices.detail)
        }
        Section {
            ForEach([LeaverStep.mailbox, .privilegedAccess]) { step in
                VStack(alignment: .leading, spacing: 4) {
                    if let url = step.portal {
                        Link(destination: url) { Label(step.title, systemImage: "arrow.up.right.square") }
                    }
                    Text(step.detail).font(.caption).foregroundStyle(.secondary)
                }
            }
        } header: {
            Text("In the Admin Centers")
        }
    }

    @State private var summaryCopied = false

    private func leaverActionRow(_ step: LeaverStep) -> some View {
        let status = model.status(of: step)
        let control = model.leaverControl(for: step)
        return HStack(alignment: .top, spacing: 12) {
            statusIcon(status)
            VStack(alignment: .leading, spacing: 2) {
                Text(step.title).font(.body.weight(.medium))
                Text(step.detail).font(.caption).foregroundStyle(.secondary)
                if let note = model.note(for: step) {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
                if let error = model.error(for: step) {
                    Text(error).font(.caption).foregroundStyle(.red)
                    SignInAfterWriteEndButton(heard: model.writeEndHeard(for: step))
                        .font(.caption.weight(.medium))
                        .buttonStyle(.borderless)
                } else if control == .continueSignIn {
                    Text(UserActionsModel.challengeLine).font(.caption).foregroundStyle(.red)
                } else if case .failed(let why) = status {
                    Text(why).font(.caption).foregroundStyle(.red)
                }
                if model.offersActivation(for: step), let activate {
                    Button { activate() } label: {
                        Label("Activate your role", systemImage: "person.badge.key").font(.caption.weight(.medium))
                    }
                    .buttonStyle(.borderless)
                }
            }
            Spacer()
            if let kind = step.action {
                switch control {
                case .run:
                    Menu {
                        Button(kind.title) { model.tapped(kind) }
                        Button("Skip") { model.skip(step) }
                    } label: {
                        Text(model.working == kind ? "Working" : "Run")
                    }
                    .disabled(model.working != nil || model.undoing != nil)
                case .undoSkip:
                    Button("Undo skip") { model.skipped.remove(step) }.buttonStyle(.borderless)
                case .retry:
                    Button("Retry") { model.tapped(kind) }.buttonStyle(.borderless)
                case .continueSignIn:
                    // The person's tap, never automatic, and only within five minutes of the
                    // confirmation; after that it sends nothing and the step asks again.
                    VStack(alignment: .trailing, spacing: 6) {
                        Button("Continue sign-in") { Task { await model.continueSignIn() } }
                            .buttonStyle(.borderless)
                            .disabled(model.working != nil || model.undoing != nil)
                            .accessibilityLabel("Continue sign-in and send: " + kind.title)
                        // Skip stays offered while the sign-in step waits; it drops the wait.
                        Button("Skip") { model.skip(step) }
                            .buttonStyle(.borderless)
                            .disabled(model.working != nil || model.undoing != nil)
                            .accessibilityLabel("Skip: " + step.title)
                    }
                case .none:
                    EmptyView()
                }
            }
        }
        .padding(.vertical, 2)
    }

    private func skipToggle(_ step: LeaverStep) -> some View {
        Toggle("Skip this step", isOn: Binding(
            get: { model.skipped.contains(step) },
            set: { if $0 { model.skipped.insert(step) } else { model.skipped.remove(step) } }))
            .font(.footnote)
    }

    private func statusIcon(_ status: LeaverStepStatus) -> some View {
        let (name, color): (String, Color) = {
            switch status {
            case .pending: return ("circle", .secondary)
            case .done:    return ("checkmark.circle.fill", .green)
            case .skipped: return ("arrow.uturn.forward.circle", .secondary)
            case .failed:  return ("exclamationmark.circle.fill", .red)
            }
        }()
        return Image(systemName: name).foregroundStyle(color).accessibilityLabel(status.word)
    }

    private var passSection: some View {
        Section {
            Text(model.passText())
                .font(.title2.monospaced().weight(.semibold))
                .textSelection(.disabled)
                .accessibilityLabel("Temporary Access Pass")
                // Read out character by character, as a password is, so a VoiceOver user
                // can pass it on exactly.
                .accessibilityValue(Text(model.passText()).speechSpellsOutCharacters())
            HStack {
                Button { model.copyPass() } label: { Label("Copy", systemImage: "doc.on.doc") }
                Spacer()
                Button(role: .destructive) { model.hidePass() } label: { Label("Hide", systemImage: "eye.slash") }
            }
            .buttonStyle(.borderless)
        } header: {
            Text("Temporary Access Pass")
        } footer: {
            Text("Hides in \(model.passSecondsLeft) s. Give it to the person over a channel you trust; it is not shown again. The clipboard clears itself.")
        }
    }

    private func typedUPNSheet(_ kind: UserActionKind) -> some View {
        NavigationStack {
            Form {
                Section {
                    Text(kind.confirmation)
                    AwayTenantNote()
                } header: { Text(kind.title) }
                Section {
                    TextField(model.target.userPrincipalName, text: $model.typedUPN)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        .autocorrectionDisabled()
                        .font(.body.monospaced())
                } header: {
                    Text("Type the Sign-in Address to Continue")
                } footer: {
                    Text("Then \(confirm.name), then ten seconds in which you can undo, or send right away.")
                }
            }
            .navigationTitle(kind.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { model.destructive = nil } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue", role: .destructive) { Task { await model.destructiveConfirmed(kind) } }
                        .disabled(!model.typedUPNMatches)
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}

/// One of the person's devices in the leaver checklist: Retire and Wipe through the device
/// actions' own flow, with their ownership rules, typed name, Face ID and countdown.
struct LeaverDeviceRow: View {
    let device: UserDevice
    @StateModel private var model: DeviceActionsModel
    let report: (LeaverDeviceOutcome) -> Void
    /// Opens the PIM activation sheet, as on the device screen. Nil where it is not offered.
    var activate: (() -> Void)?
    @State private var appeared = Date()
    @Environment(\.awayTenant) private var awayTenant
    @Environment(\.scenePhase) private var scenePhase

    init(device: UserDevice, make: @escaping (DeviceActionTarget) -> DeviceActionsModel, activate: (() -> Void)? = nil,
         report: @escaping (LeaverDeviceOutcome) -> Void) {
        self.device = device
        self.report = report
        self.activate = activate
        let platform: DeviceActionTarget.Platform = {
            let os = (device.operatingSystem ?? "").lowercased()
            if os.contains("windows") { return .windows }
            if os.contains("mac") { return .macOS }
            if os.contains("ios") || os.contains("ipad") { return .iOS }
            if os.contains("android") { return .android }
            return .other
        }()
        let target = DeviceActionTarget(managedDeviceId: device.id, deviceName: device.label, platform: platform,
                                        ownerType: device.managedDeviceOwnerType, hasEntraIdentity: device.hasEntraIdentity)
        _model = StateModel(wrappedValue: make(target))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(device.label).font(.body.monospaced())
                Spacer()
                Text(DeviceRecord.words(device.managedDeviceOwnerType) ?? "").font(.caption).foregroundStyle(.secondary)
            }
            if let pending = model.undoing {
                HStack {
                    Text(pending.title + ", sending in \(model.undoRemaining) s").font(.caption).monospacedDigit()
                    Spacer()
                    Button("Send now") { model.sendNow() }.buttonStyle(.borderless)
                    Button("Undo") { model.undo() }.buttonStyle(.borderedProminent)
                }
                .accessibilityElement(children: .contain)
            } else {
                // `kinds` leaves out retire and wipe when the organization switched them off.
                let offered = model.kinds.filter(\.isDestructive)
                if offered.isEmpty {
                    Text("Your organization has turned off retire and wipe in this app.")
                        .font(.caption2).foregroundStyle(.secondary)
                } else {
                    HStack(spacing: 16) {
                        ForEach(offered) { kind in
                            let reason = model.reason(for: kind)
                            Button(kind.title) { model.tapped(kind) }
                                .buttonStyle(.bordered)
                                .disabled(reason != nil || model.working != nil)
                                .accessibilityLabel(kind.title + " " + device.label)
                                .accessibilityHint(reason ?? kind.confirmation)
                        }
                        if let reason = model.reason(for: .wipe) {
                            Text(reason).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            if let note = model.note { Text(note).font(.caption).foregroundStyle(.secondary) }
            if let cancelled = model.cancelled { Text(cancelled).font(.caption).foregroundStyle(.secondary) }
            if let error = model.errorMessage {
                Text(error).font(.caption).foregroundStyle(.red)
                SignInAfterWriteEndButton(heard: model.writeEndHeard)
                    .font(.caption.weight(.medium))
                    .buttonStyle(.borderless)
                if let kind = model.tryAgainKind {
                    Button("Try again") { model.tryAgain() }
                        .buttonStyle(.borderless)
                        .font(.caption.weight(.medium))
                        .disabled(model.working != nil || model.undoing != nil)
                        .accessibilityLabel("Try again: " + kind.title + " " + device.label)
                }
            }
            if !model.eligibleForActivation.isEmpty, let activate {
                Button { activate() } label: {
                    Label("Activate your role", systemImage: "person.badge.key").font(.caption.weight(.medium))
                }
                .buttonStyle(.borderless)
            }
            // A retire or wipe that met a sign-in step resumes from here, as on the device
            // screen: the person's tap, within five minutes of the confirmation (D3).
            if let pending = model.pendingChallenge {
                Button("Continue sign-in and send: " + pending.kind.title) { Task { await model.continueSignIn() } }
                    .buttonStyle(.borderless)
                    .font(.caption.weight(.medium))
                    // Not while a countdown runs: the other action's confirmation dropped it.
                    .disabled(model.working != nil || model.undoing != nil)
                    .accessibilityLabel("Continue sign-in and send: " + pending.kind.title + " " + device.label)
            }
        }
        .padding(.vertical, 4)
        .task { await model.load() }
        // Leaving the app drops a waiting sign-in step, as the device screen does.
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { model.abandonChallenge() }
        }
        .onChange(of: model.lastEntry) { _, entry in
            // Only a retire or wipe made from this checklist counts, not the device's history.
            guard let entry, entry.at >= appeared,
                  [DeviceActionKind.retire.actionId, DeviceActionKind.wipe.actionId].contains(entry.actionId) else { return }
            report(LeaverDeviceOutcome(words: entry.actionTitle.lowercased() + " " + entry.outcome, sent: entry.wasRequested))
        }
        .confirmationDialog(model.confirming.map(\.title) ?? "",
                            isPresented: Binding(get: { model.confirming != nil }, set: { if !$0 { model.confirming = nil } }),
                            titleVisibility: .visible) {
            if let kind = model.confirming {
                Button(kind.title) { model.confirmed(kind) }
                Button("Cancel", role: .cancel) { model.confirming = nil }
            }
        } message: {
            if let kind = model.confirming { Text(confirmationMessage(kind.confirmation, awayTenant: awayTenant)) }
        }
        .sheet(item: $model.destructive) { kind in
            DestructiveActionSheet(model: model, kind: kind)
        }
    }
}
