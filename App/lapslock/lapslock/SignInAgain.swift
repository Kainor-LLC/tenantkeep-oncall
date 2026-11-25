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
