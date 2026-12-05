import Foundation

// "Sign in again" signs in. Fix 2 of the five session-ended fixes Connor decided on
// 2026-11-24 (LAPSlock-internal CAE-PLAN.md, the end of section 6).
//
// What was measured, on step 0's first run: after an administrator revoked the test
// account's sessions, Graph refused the token the phone held, on reads, with 401,
// `error="insufficient_claims"` and a claims challenge. Every read path turned that into
// "consent required", which the device list words as an expired session, and its Try again
// repeated the silent read. That could never work: the cached token is the one Microsoft
// refused, and only a sign-in carrying the claims gets a new one.
//
// So a claims challenge on a read is its own error, carried by each module's error type as
// `signInRenewal`, holding what is needed to answer it: the claims, the read's scopes, and
// the auth the read was made through. The screen says the sign-in needs renewing and offers
// Sign in again: one interactive request carrying the claims, through that same auth. That
// is the same registration (the sign-in manager picks it from the scopes and the
// organization), the same person (the request names them, and a different account coming
// back is refused), and the same organization (`SessionPinnedAuth` refuses the request if
// the app has moved since). Then the read, once more.
//
// It cannot loop. After one interactive request with the claims, a second challenge on the
// same read is shown and not offered again (`SignInRenewalOffer`): signing in did not
// satisfy it, and asking again would loop behind a prompt the person cannot escape, as
// `ActionRunner.resume` already says for a write.
//
// Writes are not changed. A write reads its own 401 (`GraphClient.sendUnvalidated`), hands a
// challenge back as `.challenged`, and is sent again only from the person's tap, once. Where
// nobody is there to sign in (the background check, a search across organizations) the auth
// is silent only and refuses a request with claims, so a challenge there stops quietly.

/// A read Microsoft refused with a claims challenge, and what answering it needs.
public struct SignInRenewal: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The claims Microsoft asked for, checked by `ClaimsChallenge` before they get here.
    public let challenge: ClaimsChallenge
    /// The read's scopes. Asking for these is what sends the request through the registration
    /// the read went through.
    public let scopes: [String]
    /// The HTTP status the challenge came with, 401 or 403.
    public let status: Int
    /// The auth the read was made through: on the phone the session's, pinned to its
    /// organization; on the Mac the sign-in manager itself, which has one organization.
    private let auth: any AuthManaging

    public init(challenge: ClaimsChallenge, scopes: [String], status: Int = 401, auth: any AuthManaging) {
        self.challenge = challenge
        self.scopes = scopes
        self.status = status
        self.auth = auth
    }

    /// The renewal a read's answer asks for: a 401 or 403 whose `WWW-Authenticate` carries a
    /// claims challenge. Nil for every other answer, which goes on being what it was.
    public static func from(_ response: HTTPURLResponse, scopes: [String], auth: any AuthManaging) -> SignInRenewal? {
        guard response.statusCode == 401 || response.statusCode == 403,
              let header = response.value(forHTTPHeaderField: "WWW-Authenticate"),
              let challenge = ClaimsChallenge.parse(wwwAuthenticate: header)
        else { return nil }
        return SignInRenewal(challenge: challenge, scopes: scopes, status: response.statusCode, auth: auth)
    }

    /// Sign in again: one interactive request carrying the claims, for the read's scopes,
    /// through the auth the read used. The token is not used here; the read that follows asks
    /// for one silently and is given the new one. MSAL stores the new token in place of every
    /// token it held for that registration, person and organization whose scopes overlap
    /// (`saveAccessTokenWithConfiguration` in its `MSIDDefaultTokenCacheAccessor.m`), and
    /// Microsoft's token carries every Graph permission granted, so one sign-in should renew
    /// every read made through that registration (verify on a device). Throws `AuthError`
    /// when the sign-in does not finish.
    public func signInAgain() async throws {
        _ = try await auth.token(scopes: scopes, claims: challenge.json, allowInteractive: true)
    }

    /// The renewal an error carries, whichever module's error it is.
    public static func carried(by error: Error) -> SignInRenewal? {
        (error as? SignInRenewalCarrying)?.signInRenewal
    }

    /// Two renewals are the same when they ask for the same claims for the same scopes.
    public static func == (lhs: SignInRenewal, rhs: SignInRenewal) -> Bool {
        lhs.challenge == rhs.challenge && lhs.scopes == rhs.scopes && lhs.status == rhs.status
    }

    /// The scopes only: never the claims, never the auth.
    public var description: String { "SignInRenewal(scopes: " + scopes.joined(separator: " ") + ")" }
    public var debugDescription: String { description }

    // MARK: - the words

    /// What a screen says when a read met a claims challenge, beside Sign in again.
    public static let needsRenewingLine = "Your sign-in needs renewing before Microsoft will answer. Sign in again to carry on."

    /// What a screen says when the read met a challenge again after Sign in again.
    public static let stillRefusedLine = "You signed in again and Microsoft still asked for a new sign-in, so TenantKeep stopped asking. Sign out and sign in again, or ask an administrator."

    /// The app a line is shown in, for the one line that has to say what to do in that app.
    /// Both apps show `describe(signInFailure:)` under their own Sign in again: the iPhone
    /// and iPad app (`SignInAgain`) and the Mac menu bar app (`MacModel.signInAgain`).
    public enum ShownIn: Sendable, Equatable {
        /// TenantKeep On-Call, on the iPhone or iPad.
        case onCall
        /// TenantKeep Menu Bar, on the Mac.
        case menuBar
    }

    /// Why Sign in again did not finish. Nothing was read. `app` is the app the line is shown
    /// in: only the line for a sign-in Microsoft wanted and the request could not show differs,
    /// because it says where to sign in again, and "Open TenantKeep On-Call" is wrong on a Mac.
    public static func describe(signInFailure error: Error, shownIn app: ShownIn = .onCall) -> String {
        switch error as? AuthError {
        case .userCancelled?:
            return "The Microsoft sign-in was closed before it finished, so nothing was loaded."
        case .differentAccount?:
            return "Microsoft signed in a different account, so TenantKeep did not use it and removed it from this device. Sign in again as yourself."
        case .tenantMismatch?:
            return "TenantKeep didn't sign in again here: this screen is for a different organization than the one it is working in now, or Microsoft answered for another one."
        case .noAccount?:
            return "You're signed out. Sign in to carry on."
        case .interactionRequired?:
            switch app {
            case .onCall: return interactionRequiredOnCallLine
            case .menuBar: return interactionRequiredMenuBarLine
            }
        case .consentRequired?:
            return consentRefusedLine
        case .sessionEnded(let heard)?:
            return SessionStanding.endedSentence(heard: heard)
        case .underlying?:
            return stoppedWithAnErrorLine
        case nil:
            return "Microsoft didn't finish the sign-in, so nothing was loaded. Check your connection and try again."
        }
    }

    /// Microsoft wanted a sign-in the request could not show, on the iPhone or iPad. It is
    /// shown inside TenantKeep On-Call, so it does not tell the person to open it (loop 24).
    /// On the phone Sign in again goes through `SessionPinnedAuth` to an interactive request
    /// with the claims, so this comes back only when Microsoft's sign-in library answers that
    /// request with interaction required. Sign out is in the app's Settings, and the sign-in
    /// after it is interactive, so that is what it says to do. It does not name Settings:
    /// no sign-in failure line may (`testNoSignInFailureLinePointsAtSomethingTheMacDoesNotHave`),
    /// and `stillRefusedLine` already says "Sign out" the same way.
    public static let interactionRequiredOnCallLine = "TenantKeep couldn't show Microsoft's sign-in for this. Sign out, then sign in again."

    /// The same, on the Mac. Its menu has Sign out, and signing in from there is a full
    /// interactive sign-in, so that is what it says to do.
    public static let interactionRequiredMenuBarLine = "TenantKeep Menu Bar couldn't show Microsoft's sign-in for this. Choose Sign out in its menu, then sign in again."

    /// Microsoft ended the sign-in saying a permission is missing.
    public static let consentRefusedLine = "Microsoft stopped the sign-in: it said this organization hasn't given TenantKeep a permission it needs, so nothing was loaded. An administrator can approve it."

    /// Microsoft ended the sign-in with an error the sign-in library does not name. A
    /// disabled account most likely ends this way (fix 2's first review), and so can a lost
    /// connection, so the line names both and asserts neither. The Mac menu bar app shows it
    /// too, and has no Settings and no diagnostics report, so it points at neither (fix 3's
    /// first review, R1-4). On the phone the diagnostics report holds what Microsoft said,
    /// allowlisted (`AuthFailureDetail`).
    public static let stoppedWithAnErrorLine = "Microsoft stopped the sign-in with an error, so nothing was loaded. That happens when an account is blocked from signing in, and when the connection drops. Check your connection, or ask an administrator whether your account can sign in."
}

/// An error that can be a read's claims challenge. Each module's error type conforms, so a
/// screen asks one question whichever module its read came from.
public protocol SignInRenewalCarrying: Error {
    /// The renewal, when this error is a claims challenge on a read. Nil otherwise.
    var signInRenewal: SignInRenewal? { get }
}

/// What one screen keeps about the claims challenges its reads meet.
///
/// Sign in again is offered for a challenge, and one tap makes one interactive request with
/// the claims: for the first challenge the load met that has not had its sign-in. Then the
/// screen reads again. One sign-in should renew every read made through the same
/// registration (`SignInRenewal.signInAgain()` says why), so a screen that read several
/// things at once is not asked about each of them: whatever is still refused after the read
/// again is offered on the next tap, if it has not had its sign-in yet.
///
/// It cannot loop. A read is named by the screen (a card, a section) and by its scopes. Once
/// an interactive request with the claims has finished for a read's scopes, a second
/// challenge on that read is shown and not offered again, until that read is answered. Only
/// its own answer forgets it: another read of the screen that keeps failing for its own
/// reason does not keep it remembered, and a read that failed another way in between (no
/// network, throttling) does not make it forgotten.
///
/// A sign-in that did not finish (the prompt closed, no network) is offered again: nothing
/// was asked of Microsoft with those claims, so there is nothing to loop on.
public struct SignInRenewalOffer: Sendable, Equatable {
    public enum State: Sendable, Equatable {
        /// The last read met no claims challenge.
        case none
        /// Sign in again is offered, for this challenge.
        case offered(SignInRenewal)
        /// Sign in again is with Microsoft, for this challenge.
        case signingIn(SignInRenewal)
        /// Signed in again, and the read met a challenge again. Shown, not offered.
        case stillRefused
    }

    /// One read of the screen: the name the screen gives it, and the scopes it asked for.
    private struct Read: Hashable, Sendable {
        let name: String
        let scopes: [String]
    }

    public private(set) var state: State = .none
    /// The reads the last load met a challenge on that have not had their sign-in, in the
    /// order they were met.
    private var waiting: [Read] = []
    /// The reads an interactive request with the claims finished for, each until that read
    /// is answered.
    private var signedIn: Set<Read> = []

    public init() {}

    /// Sign in again is on screen.
    public var isOffered: Bool {
        if case .offered = state { return true }
        return false
    }

    public var isSigningIn: Bool {
        if case .signingIn = state { return true }
        return false
    }

    /// The last read met a claims challenge, offered or still refused. Try again is for real
    /// retries and is not offered then.
    public var metChallenge: Bool { state != .none }

    /// What the screen says while the last read has met a challenge, nil when it has not. A
    /// screen that shows this beside the button, and its other errors apart from it, never
    /// draws the button under a line that is not about signing in.
    public var line: String? {
        switch state {
        case .none: return nil
        case .offered, .signingIn: return SignInRenewal.needsRenewingLine
        case .stillRefused: return SignInRenewal.stillRefusedLine
        }
    }

    /// Sign in again is offered and a tap would also answer `read`'s challenge, so a screen
    /// can read it again after a sign-in made from another of its sections.
    public func isWaiting(on read: String) -> Bool {
        isOffered && waiting.contains { $0.name == read }
    }

    /// The read named `read` failed with `error`. The line for the screen when it was a
    /// claims challenge, and nil when it was not, which withdraws any offer.
    public mutating func readFailed(_ error: Error, read: String = "") -> String? {
        readsEnded([(read: read, failure: error)])
    }

    /// The read named `read` was answered: a challenge on it after this is offered afresh.
    public mutating func readAnswered(read: String = "") {
        _ = readsEnded([(read: read, failure: nil)])
    }

    /// One load of the screen ended: each read by its name, with its failure, or nil when it
    /// was answered. The line for the screen when one was a claims challenge: offered when
    /// any is on a read that has not had its sign-in, still refused when every one has. Nil
    /// when none was, which withdraws any offer. A sign-in already with Microsoft is left to
    /// finish.
    public mutating func readsEnded(_ outcomes: [(read: String, failure: Error?)]) -> String? {
        var met: [(read: Read, renewal: SignInRenewal)] = []
        for outcome in outcomes {
            guard let failure = outcome.failure, let renewal = SignInRenewal.carried(by: failure) else { continue }
            let read = Read(name: outcome.read, scopes: renewal.scopes)
            if !met.contains(where: { $0.read == read }) { met.append((read, renewal)) }
        }
        if isSigningIn { return met.isEmpty ? nil : SignInRenewal.needsRenewingLine }
        let answered = Set(outcomes.filter { $0.failure == nil }.map(\.read))
        signedIn = signedIn.filter { !answered.contains($0.name) }
        let fresh = met.filter { !signedIn.contains($0.read) }
        waiting = fresh.map(\.read)
        if let first = fresh.first {
            state = .offered(first.renewal)
            return SignInRenewal.needsRenewingLine
        }
        guard met.isEmpty else {
            state = .stillRefused
            return SignInRenewal.stillRefusedLine
        }
        state = .none
        return nil
    }

    /// Sign in again was tapped. The one challenge to answer, or nil when none is offered,
    /// which is also what a second tap gets while the first is with Microsoft.
    public mutating func beginSigningIn() -> SignInRenewal? {
        guard case .offered(let renewal) = state else { return nil }
        state = .signingIn(renewal)
        return renewal
    }

    /// How Sign in again ended: `failure` is why it did not finish, nil when it did. Nil when
    /// it finished, and the screen is to read again: every read waiting on those scopes has
    /// had its sign-in. Otherwise the line saying why, with Sign in again offered again,
    /// worded for `app`, the app the screen is in.
    public mutating func finishedSigningIn(failure: Error?, shownIn app: SignInRenewal.ShownIn = .onCall) -> String? {
        guard case .signingIn(let renewal) = state else { return nil }
        if let failure {
            state = .offered(renewal)
            return SignInRenewal.describe(signInFailure: failure, shownIn: app)
        }
        for read in waiting where read.scopes == renewal.scopes { signedIn.insert(read) }
        waiting.removeAll { $0.scopes == renewal.scopes }
        state = .none
        return nil
    }
}
