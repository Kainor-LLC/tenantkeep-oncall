import SwiftUI
import AuthKit
import InventoryKit
import TenantPulseKit
import SignInTriageKit
import ConditionalAccessKit
import SecurityKit
import ApprovalsKit
import DeviceActionsKit
import ActionGateKit

// Sign in again, for a read Microsoft refused with a claims challenge (fix 2, CAE-PLAN.md,
// section 6). What it means and why it cannot loop is `SignInRenewal` and
// `SignInRenewalOffer` in AuthKit; this is the part a screen holds.
//
// A screen's model keeps one of these for each place an error is shown. Its read hands every
// failure to `readFailed` (or a load's outcomes together to `readsEnded`), which says whether
// to show the sign-in line, and every answer to `readAnswered`. The view shows
// `SignInAgainButton` instead of Try again while the read has met a challenge: Try again
// repeats the silent read, which sends the token Microsoft refused.

@MainActor
@Observable
final class SignInAgain {
    /// Written out here and in every class of this target that does no work of its own when
    /// it goes. The target is isolated to the main actor by default, and to a class with no
    /// deinit written the compiler gives one that runs through `swift_task_deinitOnExecutor`,
    /// the runtime's from iOS 18.4 on. In iOS 18.6's runtime that aborts when the last
    /// reference goes on the main thread, outside a task, while a task-local value is bound,
    /// as it is under XCTest. This one reads nothing, and what the object held is released on
    /// the thread that let go of it. `DeinitPathTests` fails for the next class without one.
    nonisolated deinit {}
    private(set) var offer = SignInRenewalOffer()
    /// Why the last Sign in again did not finish, for the screen to show.
    private(set) var note: String?
    /// Where Microsoft's end of the session was heard, when the last load's read met it, and
    /// nil when no read did. The screen says `SessionStanding.endedSentence(heard:)` and
    /// offers the window's sign-in (`SignInAfterEndButton`) in place of Try again, which
    /// would ask for a token nobody can be given (M4).
    private(set) var endHeard: SessionEndHeard?
    /// The read to make once more after signing in. Captured weakly by every caller: this
    /// object belongs to the model the read belongs to.
    @ObservationIgnored private var readAgain: (@MainActor () async -> Void)?
    /// The end the window has heard, when its own reads heard nothing: Microsoft's end of
    /// the session the window shows, heard by any request in the process, until a new
    /// session begins (`SessionEndRecord.endHeard(since:)`, W1). Asked when a read fails as
    /// one after an end does (`followsAnEnd`), so a screen opened after the end, or a search
    /// beside a read that heard it, says the end with Sign in rather than that a permission
    /// is missing. A test gives its own.
    @ObservationIgnored var windowEnd: @MainActor () -> SessionEndHeard? = SignInAgain.endHeardInProcess

    /// The app's: the process's record and its one ledger, which every window, the
    /// background check and the watch's background launch end their sessions in. Every
    /// window showing a session shows the one going on, or the one Microsoft has just ended
    /// and the window has not yet gone back from, so the process's answer is the window's.
    static let endHeardInProcess: @MainActor () -> SessionEndHeard? = {
        SessionEndRecord.standard.endHeard(since: .process)
    }

    /// The read named `read` failed with `error`. The line to show when it was a claims
    /// challenge, and nil when it was not, when the screen says what it always said.
    /// `readAgain` may be nil when the button passes the read itself (`signIn(then:)`).
    func readFailed(_ error: Error, read: String = "", readAgain: (@MainActor () async -> Void)? = nil) -> String? {
        readsEnded([(read: read, failure: error)], readAgain: readAgain)
    }

    /// One load ended, for a screen that reads several things at once: each read by its
    /// name, with its failure, or nil when it was answered.
    func readsEnded(_ outcomes: [(read: String, failure: Error?)], readAgain: (@MainActor () async -> Void)? = nil) -> String? {
        let heardNow = outcomes.lazy.compactMap { $0.failure.flatMap(SessionEndHeard.carried(by:)) }.first
        // Only the first request Microsoft refuses hears why; the reads after it find nobody
        // signed in, which reaches a module as consent required. Once the end is heard, such
        // a failure keeps saying it until a read is answered, as the device list does
        // (`DeviceListModel.followsAnEnd`; M4's first review, R1-2). One that heard nothing
        // of it here says the end the window has heard, if it has (W1).
        let anAnswer = outcomes.contains { $0.failure == nil }
        let followsAnEnd = !anAnswer && outcomes.contains { $0.failure.map(Self.followsAnEnd) ?? false }
        endHeard = heardNow ?? (followsAnEnd ? (endHeard ?? windowEnd()) : nil)
        let line = offer.readsEnded(outcomes)
        if offer.isOffered {
            self.readAgain = readAgain
        } else if !offer.isSigningIn {
            self.readAgain = nil
        }
        if !offer.isSigningIn { note = nil }
        return line
    }

    /// The read named `read` was answered.
    func readAnswered(read: String = "") {
        _ = readsEnded([(read: read, failure: nil)])
    }

    /// What the screen says while the end is heard: `SessionStanding.endedSentence(heard:)`,
    /// in place of the line a consent-shaped failure after it would give. Nil otherwise.
    var endedLine: String? { endHeard.map { SessionStanding.endedSentence(heard: $0) } }

    /// Where the end was heard, for a failure a screen words without `readsEnded`: the end
    /// `error` carries, or, for a failure that follows an end, the window's (W1). Nil for a
    /// real consent refusal with no end heard, and for every other failure.
    func endHeard(after error: Error) -> SessionEndHeard? {
        SessionEndHeard.carried(by: error) ?? (Self.followsAnEnd(error) ? windowEnd() : nil)
    }

    /// What a read meets once the session has ended: nobody signed in, or a token the
    /// sign-in says needs a permission or a prompt, which `GraphClient` and each module hand
    /// on as consent required. The module's own refusal carries the end itself. A silent
    /// request after the end can be refused as needing a prompt (`interactionRequired`), and
    /// says the end too when the window heard one (L13, L9b's R1-2); with no end heard it is
    /// what it always was.
    static func followsAnEnd(_ error: Error) -> Bool {
        switch error {
        case let e as AuthError:              return e == .noAccount || e == .consentRequired || e == .interactionRequired
        case let e as GraphError:             return e == .consentRequired
        case let e as InventoryError:         return e == .consentRequired
        case let e as TenantPulseError:       return e == .consentRequired
        case let e as SignInTriageError:      return e == .consentRequired
        case let e as ConditionalAccessError: return e == .consentRequired
        case let e as SecurityError:          return e == .consentRequired
        case let e as HuntError:              return e == .consentRequired
        case let e as ApprovalsError:         return e == .consentRequired
        case let e as DeviceActionsError:     return e == .consentRequired
        default:                              return false
        }
    }

    /// The button: one interactive request carrying the claims of the challenge offered,
    /// through the auth that read used, then the read once more: `read` when the button
    /// passes it, otherwise the one `readFailed` was given. Whatever is still refused after
    /// it comes back to `readFailed`: offered again when it has not had its own sign-in,
    /// shown and not offered when it has.
    func signIn(then read: (@MainActor () async -> Void)? = nil) async {
        guard let read = read ?? readAgain, let renewal = offer.beginSigningIn() else { return }
        note = nil
        var failure: Error?
        do {
            try await renewal.signInAgain()
        } catch {
            failure = error
        }
        note = offer.finishedSigningIn(failure: failure)
        guard failure == nil else { return }
        readAgain = nil
        await read()
    }
}

/// What a failed read's line offers beside it, for a list that already shows rows. The
/// choice a first load's error state makes, as a value a test can read.
enum ReadProblemOffer: Equatable {
    /// A claims challenge: Try again would send the token Microsoft refused.
    case signInAgain
    /// A permission not granted, or a sign-in only Microsoft's own screen can give: Try
    /// again repeats the silent read, which fails the same way every time. The permission
    /// request is interactive, and works (fix 3's first review, R1-3).
    case requestPermission
    /// Anything else, which asking again can fix.
    case tryAgain
    /// Microsoft ended the session: the window's sign-in, which says why first. Try again
    /// would ask for a token nobody can be given (M4).
    case signInAfterEnd

    /// The offer after the read `signIn` keeps failed. `consentRequired` is the model's
    /// `lastFailureWasConsent`; `canRequestPermission` is whether the screen was given a
    /// permission request (demo mode has none); `canSignInAfterEnd` is whether it was given
    /// the window's sign-in (`signInAfterSessionEnded` in the environment; demo has none).
    @MainActor
    static func after(_ signIn: SignInAgain, consentRequired: Bool, canRequestPermission: Bool,
                      canSignInAfterEnd: Bool = false) -> ReadProblemOffer {
        if canSignInAfterEnd, signIn.endHeard != nil { return .signInAfterEnd }
        if signIn.offer.metChallenge { return .signInAgain }
        if consentRequired && canRequestPermission { return .requestPermission }
        return .tryAgain
    }
}

/// A read failed while the list already shows rows: the line it failed with and what fits, as
/// a first load's error state offers them (`ReadProblemOffer`), above the rows, which stay
/// (fix 3, CAE-PLAN.md, section 6, finding 5). Before 2026-11-25 these screens drew their
/// error only for an empty list, so a refresh that failed with rows on screen showed nothing
/// at all.
struct RowsProblemRow: View {
    let message: String
    let signIn: SignInAgain
    /// The model's `lastFailureWasConsent`, for a screen whose first load offers the
    /// permission request.
    var consentRequired = false
    /// The screen's permission request. Nil where it has none.
    var requestConsent: (() async -> String?)? = nil
    /// The window's sign-in, for a read that met Microsoft's end of the session: offered in
    /// place of Try again, which would ask for a token nobody can be given. Nil otherwise.
    var signInAfterEnd: (@MainActor () async -> Void)? = nil
    let tryAgain: @MainActor () async -> Void

    /// Why the permission request did not finish.
    @State private var consentRefusal: String?
    /// The window's sign-in, for a screen that does not pass its own `signInAfterEnd`.
    @Environment(\.signInAfterSessionEnded) private var windowSignInAfterEnd

    private var offer: ReadProblemOffer {
        ReadProblemOffer.after(signIn, consentRequired: consentRequired, canRequestPermission: requestConsent != nil)
    }

    /// The sign-in offered in place of Try again: the screen's own after an ended session,
    /// or, for a module whose read met the end through `GraphClient`, the window's (M4).
    private var endControl: (@MainActor () async -> Void)? {
        if let signInAfterEnd { return signInAfterEnd }
        guard signIn.endHeard != nil else { return nil }
        return windowSignInAfterEnd
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label {
                Text(message)
            } icon: {
                Image(systemName: "exclamationmark.triangle")
                    .accessibilityHidden(true)
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            if let endControl {
                Button("Sign in") { Task { await endControl() } }
                    .font(.footnote.weight(.medium))
                    .accessibilityHint("Goes to the sign-in screen, which says why, then opens Microsoft's sign-in.")
            } else {
                offerControl
            }
        }
        .padding(.vertical, 4)
        .listRowSeparator(.hidden)
        .selectionDisabled()
    }

    @ViewBuilder
    private var offerControl: some View {
        switch offer {
        case .signInAgain:
            SignInAgainButton(signIn: signIn)
                .font(.footnote.weight(.medium))
        case .requestPermission:
            if let requestConsent {
                ConsentRequestButton(request: requestConsent) { refusal in
                    consentRefusal = refusal
                    if refusal == nil { await tryAgain() }
                }
                .font(.footnote.weight(.medium))
                .accessibilityHint("Opens Microsoft's sign-in to ask for the permission, then loads this again.")
            }
            if let consentRefusal {
                Text(consentRefusal)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        case .tryAgain, .signInAfterEnd:
            Button("Try again") { Task { await tryAgain() } }
                .font(.footnote.weight(.medium))
                .accessibilityHint("Asks Microsoft again. What is on screen stays until it answers.")
        }
    }
}

extension EnvironmentValues {
    /// The window's sign-in after Microsoft ended the session: `AppRootModel`'s
    /// `signInAfterSessionEnded()`, the control the device list and Privileged Access offer
    /// beside the ended sentence (fix 5b; fix 8). Set on the live module shell; nil in demo
    /// and outside it, where a screen offers what it did before (M4).
    @Entry var signInAfterSessionEnded: (@MainActor () async -> Void)? = nil
}

/// "Sign in", where a module screen whose read met Microsoft's end of the session would
/// otherwise offer Try again or nothing (M4). Nothing while `signIn` has not met the end, and
/// nothing where the window gave no sign-in (demo).
struct SignInAfterEndButton: View {
    let signIn: SignInAgain
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        if signIn.endHeard != nil, let signInAfterEnd {
            Button("Sign in") { Task { await signInAfterEnd() } }
                .accessibilityHint("Goes to the sign-in screen, which says why, then opens Microsoft's sign-in.")
        }
    }
}

/// Microsoft's end of the session met by a write at its token (`ActionFailure.sessionEnded`,
/// loop task 42c), with the line the screen set for it. A write screen keeps one beside its
/// error line, and offers its sign-in only while that line is still the one shown, so any
/// later line (another action, a dropped sign-in step, Not confirmed) takes the control away
/// with it.
struct WriteEnd: Equatable {
    let heard: SessionEndHeard
    let line: String

    /// The end, when `failure` is Microsoft's end of the session and `line` is what the
    /// screen shows for it. Nil for any other failure.
    init?(_ failure: ActionFailure, line: String?) {
        guard let heard = failure.sessionEndHeard, let line else { return nil }
        self.heard = heard
        self.line = line
    }

    /// Where the end was heard, while `shown` is still the line set for it.
    func heard(whileShowing shown: String?) -> SessionEndHeard? {
        shown == line ? heard : nil
    }
}

/// "Sign in", beside a write that met Microsoft's end of the session at its token
/// (`ActionFailure.sessionEnded`, loop task 42c): the same control a read that met it offers
/// (`SignInAfterEndButton`), the window's sign-in, which says why first. Nothing was sent, and
/// nothing here sends it again. Nothing while `heard` is nil, and nothing where the window
/// gave no sign-in (demo).
struct SignInAfterWriteEndButton: View {
    let heard: SessionEndHeard?
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        if heard != nil, let signInAfterEnd {
            Button("Sign in") { Task { await signInAfterEnd() } }
                .accessibilityHint("Goes to the sign-in screen, which says why, then opens Microsoft's sign-in.")
        }
    }
}

/// "Sign in again", where a screen would otherwise offer Try again. Nothing while the read has
/// not met a claims challenge, and nothing once it is still refused after signing in.
struct SignInAgainButton: View {
    let signIn: SignInAgain
    /// The read to make once more, for a screen that does not hand one to `readFailed`.
    var then: (@MainActor () async -> Void)? = nil

    var body: some View {
        if signIn.offer.isOffered || signIn.offer.isSigningIn {
            Button {
                Task { await signIn.signIn(then: then) }
            } label: {
                HStack {
                    if signIn.offer.isSigningIn { ProgressView().padding(.trailing, 6) }
                    Text(signIn.offer.isSigningIn ? "Signing in…" : "Sign in again")
                }
            }
            .disabled(signIn.offer.isSigningIn)
            .accessibilityLabel(signIn.offer.isSigningIn ? "Signing in" : "Sign in again")
            .accessibilityHint(signIn.offer.isSigningIn
                               ? "Microsoft's sign-in is open. This loads again when it finishes."
                               : "Opens Microsoft's sign-in for your account, then loads this again.")
        }
        if let note = signIn.note {
            Text(note)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }
}
