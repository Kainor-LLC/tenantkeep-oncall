import SwiftUI
import AuthKit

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
    private(set) var offer = SignInRenewalOffer()
    /// Why the last Sign in again did not finish, for the screen to show.
    private(set) var note: String?
    /// The read to make once more after signing in. Captured weakly by every caller: this
    /// object belongs to the model the read belongs to.
    @ObservationIgnored private var readAgain: (@MainActor () async -> Void)?

    /// The read named `read` failed with `error`. The line to show when it was a claims
    /// challenge, and nil when it was not, when the screen says what it always said.
    /// `readAgain` may be nil when the button passes the read itself (`signIn(then:)`).
    func readFailed(_ error: Error, read: String = "", readAgain: (@MainActor () async -> Void)? = nil) -> String? {
        readsEnded([(read: read, failure: error)], readAgain: readAgain)
    }

    /// One load ended, for a screen that reads several things at once: each read by its
    /// name, with its failure, or nil when it was answered.
    func readsEnded(_ outcomes: [(read: String, failure: Error?)], readAgain: (@MainActor () async -> Void)? = nil) -> String? {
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

    /// The offer after the read `signIn` keeps failed. `consentRequired` is the model's
    /// `lastFailureWasConsent`; `canRequestPermission` is whether the screen was given a
    /// permission request (demo mode has none).
    @MainActor
    static func after(_ signIn: SignInAgain, consentRequired: Bool, canRequestPermission: Bool) -> ReadProblemOffer {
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

    private var offer: ReadProblemOffer {
        ReadProblemOffer.after(signIn, consentRequired: consentRequired, canRequestPermission: requestConsent != nil)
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
            if let signInAfterEnd {
                Button("Sign in") { Task { await signInAfterEnd() } }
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
        case .tryAgain:
            Button("Try again") { Task { await tryAgain() } }
                .font(.footnote.weight(.medium))
                .accessibilityHint("Asks Microsoft again. What is on screen stays until it answers.")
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
