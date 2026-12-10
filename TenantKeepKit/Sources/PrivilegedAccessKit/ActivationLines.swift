import Foundation

/// What the iPhone's Activate form and the Mac's Roles view both say, written once so the
/// two cannot drift (L1, Connor 2026-12-07: everything matches the iPhone, the main
/// product). The iPhone's `PrivilegedFailure` and `MenuBarActivation` read these.
public enum ActivationLines {
    /// The title when the organization has made nothing eligible: a fact about the tenant,
    /// not an apology. The Mac said "Nothing eligible to activate." until L1.
    public static let nothingToActivateTitle = "Nothing to activate"

    /// Under the title: what it usually means, and who can change it.
    public static let nothingToActivateExplanation = "Your organization has not made any roles or groups eligible for you to activate. If you should be able to read local administrator passwords, ask an Entra administrator to assign the Cloud Device Administrator role, either permanently, or as eligible so you can activate it here."

    /// An activation cut off before Microsoft answered. It may have arrived, so this does
    /// not say nothing was activated, and nothing sends it again (loop task 37). The Mac
    /// worded it differently until L1.
    public static let activationCutOff = "The request was cut off before Microsoft answered, so TenantKeep can't tell whether it was activated. Microsoft may have received it. Check My roles in Privileged Identity Management, in the Microsoft Entra admin center, before you try again."

    /// An activation stopped before it was sent, as when the session ended first (C3).
    public static let activationNotSent = "TenantKeep stopped before sending the activation, so Microsoft did not receive it. Nothing was activated."

    /// The first read of what can be activated cut off before Microsoft answered (C3).
    public static let readInterrupted = "Checking what you can activate was cut off before Microsoft answered, so TenantKeep doesn't know yet. Try again."

    /// An activation Microsoft answered 401 with no claims challenge: the token was not
    /// accepted, which is not a missing permission. The iPhone and the Mac said a permission
    /// was missing, or that a ticket number might be needed, until Q1; the watch says the
    /// same in its own words (L8-c's review, R2-3, R1-4).
    public static let activationSignInNotAccepted = "Microsoft didn't accept the sign-in for this activation, so nothing was activated. Sign out and sign in again, then try again."

    /// The read of what can be activated, answered 401 with no claims challenge.
    public static let readSignInNotAccepted = "Microsoft didn't accept the sign-in to check what you can activate. Sign out and sign in again, then try again."

    /// The iPhone's explanation under the title "Microsoft didn't accept the sign-in" for an
    /// activation answered 401: the same as `activationSignInNotAccepted` without the clause
    /// the title already says (Z1, from Q1's review, R2-3).
    public static let activationSignInNotAcceptedUnderTitle = "Nothing was activated. Sign out and sign in again, then try again."

    /// The same under the title for the read of what can be activated.
    public static let readSignInNotAcceptedUnderTitle = "TenantKeep couldn't check what you can activate. Sign out and sign in again, then try again."

    /// An activation whose connection failed before Microsoft answered. The request may have
    /// left first, so this does not say nothing was activated, and nothing sends it again (Z1;
    /// the iPhone said "Nothing was changed" and the Mac "Nothing was activated" until then).
    public static let activationConnectionFailed = "The connection failed before Microsoft answered, so TenantKeep can't tell whether it was activated. Check the connection, then check My roles in Privileged Identity Management, in the Microsoft Entra admin center, before you try again."

    /// The read of what can be activated, or a request's status, with nobody signed in in this
    /// window: nothing was sent (Z1, from L8-c's review, R1-3; both said Microsoft refused).
    public static let readSignedOut = "You're signed out, so TenantKeep couldn't check what you can activate. Sign in, then try again."

    /// An activation Microsoft answered with a server error. A 502 or 504 can come back after
    /// the request arrived, so this does not say nothing was activated, and nothing sends it
    /// again (L8-c's review, R1-3, R1-4). The watch says the same in its own words.
    public static let activationServerErrorExplanation = "An activation can still go through after an error like this, so check My roles in Privileged Identity Management, in the Microsoft Entra admin center, before you try again."
}
