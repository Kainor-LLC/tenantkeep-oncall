import Foundation

/// The line a sign-in screen shows when the interactive sign-in did not finish, in plain
/// English, for the iPhone and the Mac menu bar app alike, so the two cannot drift apart.
///
/// The iPhone's sign-in decides some failures before it reaches a line: a missing approval
/// or a decline read from the kept failure detail opens its approval banner, and a sign-in
/// overtaken by Microsoft's end of the session says Microsoft's answer
/// (`AppRootModel.signIn`, `signInOvertaken`). It takes its words, and its rule for a
/// decline (`wasDeclined(_:kept:)`), from here. The Mac has no approval banner and no second
/// window, so `mac(for:kept:)` gives it one sentence for every error its sign-in can throw,
/// by the same rules, worded for the Mac where the iPhone's words name the phone. No line
/// ever carries the error's own description.
public enum SignInFailureLine {

    /// Which app shows the line.
    public enum Surface: Sendable, Equatable {
        /// TenantKeep On-Call on the iPhone.
        case phone
        /// TenantKeep Menu Bar on the Mac.
        case mac
    }

    /// Anything the app cannot name better: an MSAL failure, a lost connection, an error
    /// that is not the sign-in manager's own.
    public static let didNotComplete = "Sign-in didn't complete. Check your connection and try again."

    /// The token came back for another organization than the account it was asked for.
    public static let differentOrganization = "The sign-in came back for a different organization than expected. Sign in again."

    /// The sign-in finished after the session it was for had ended, so what it saved was
    /// removed again (`AuthError.noAccount` from the sign-in manager). On the iPhone a
    /// sign-out in another window does that; the Mac has one menu, and there the session
    /// ends under an open sign-in when Microsoft ends it or the organization turns the app off.
    public static func overtaken(on surface: Surface) -> String {
        switch surface {
        case .phone:
            return "TenantKeep was signed out in another window while Microsoft's sign-in was open here, so this sign-in was not kept. Sign in again."
        case .mac:
            return "TenantKeep Menu Bar was signed out while Microsoft's sign-in was open, so this sign-in was not kept. Sign in again."
        }
    }

    /// The approval explanation the iPhone's banner shows for `state`, with the Mac's name
    /// in place of the phone's.
    public static func macConsent(_ state: ConsentState) -> String {
        state.explanation.replacingOccurrences(of: "TenantKeep On-Call", with: "TenantKeep Menu Bar")
    }

    /// Whether a failed sign-in ended on Microsoft's approval page declined, read from the
    /// allowlisted detail the sign-in manager kept for it (`AuthFailureDetail`): `AuthError`
    /// carries only `MSAL error <code>` for an MSAL failure, so the decline is never in the
    /// error itself. Only for a cancel or an MSAL failure, the two shapes a decline can
    /// arrive in: the other errors are the app's own, and the detail kept then can be an
    /// earlier request's. Only a detail from the sign-in step counts, for the same reason.
    ///
    /// A cancel counts only when the detail names AADSTS65004. MSAL turns `access_denied`
    /// with the subcode `cancel` into its user-cancel error, and Entra may send that pair for
    /// Cancel on any of its pages, so a bare `access_denied` on a cancel can be a person
    /// leaving the sign-in or MFA page, not a decline: that stays a silent cancel. An MSAL
    /// failure keeps `ConsentDiagnostics`' rule, bare `access_denied` included, because a page
    /// Cancel never arrives in that shape. The iPhone and the Mac both decide by this.
    public static func wasDeclined(_ error: AuthError, kept detail: AuthFailureDetail?) -> Bool {
        guard let detail, detail.step == .signIn else { return false }
        switch error {
        case .userCancelled:
            return detail.aadErrorCode == "AADSTS65004"
        case .underlying:
            return ConsentDiagnostics.state(from: detail) == .declined
        default:
            return false
        }
    }

    /// The Mac menu bar app's line for a failed interactive sign-in, or nil when nothing is
    /// to be said: a person who cancelled chose not to continue, and the iPhone says nothing
    /// then either. `detail` is what the sign-in manager kept for this sign-in
    /// (`lastAuthFailure`), read for a decline as the iPhone reads it. Each case reads as the
    /// iPhone's line or banner for it, in the iPhone's order: an approval the error names,
    /// then a decline the detail names, then the error.
    public static func mac(for error: Error, kept detail: AuthFailureDetail? = nil) -> String? {
        macFailure(for: error, kept: detail)?.line
    }

    /// `mac(for:kept:)`'s line, with the approval state it is about when it is one: an
    /// approval the error names or a decline the detail names, nil for any other line. The
    /// one place that decides both, so the Mac's approval link (`MenuBarSignInFailure`) is
    /// offered by the rule that chose the line (C12 review, R1-3).
    public static func macFailure(for error: Error, kept detail: AuthFailureDetail? = nil)
        -> (line: String, consent: ConsentState?)? {
        guard let error = error as? AuthError else { return (didNotComplete, nil) }
        if let state = ConsentDiagnostics.state(from: error), state != .granted {
            return (macConsent(state), state)
        }
        if wasDeclined(error, kept: detail) {
            return (macConsent(.declined), .declined)
        }
        switch error {
        case .userCancelled:
            return nil
        case .tenantMismatch:
            return (differentOrganization, nil)
        case .noAccount:
            return (overtaken(on: .mac), nil)
        case .interactionRequired, .consentRequired, .sessionEnded, .differentAccount, .underlying:
            return (didNotComplete, nil)
        }
    }
}
