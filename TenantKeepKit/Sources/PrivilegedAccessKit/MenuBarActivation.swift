import Foundation
import AuthKit

// A role activation from the Mac menu bar app, and what its Roles view says. Here rather
// than in the Mac app, which has no test bundle, so a test runs it (fix 6 of the
// session-ended fixes, CAE-PLAN.md, section 6).
//
// Two things changed. The session check runs immediately before the activation is sent,
// and an end it hears stops it (`MenuBarSession.beforeWrite`). And the activation is sent
// through `PrivilegedAccessService.activate` once: that makes the one interactive request
// with the claims of a challenge and sends the activation at most once more. Until fix 6
// the Mac answered a challenge that survived that retry with another interactive request
// and the whole activation again, with no limit, so a write could be sent over and over
// (CLAUDE.md: never auto-retry a write).

public enum MenuBarActivation {
    /// Activates `access` and says what happened.
    ///
    /// - `signIn`: the activation registration's first use on this Mac is one sign-in; after
    ///   that it is silent. Nothing is sent when it does not finish.
    /// - `check`: the session check, immediately before the activation is sent.
    /// - `organizationApps`: the sign-in goes through the organization's own write app, not
    ///   TenantKeep's. Nothing can be approved for that app at tenantkeep.app/consent, so a
    ///   sign-in that does not finish says where its administrator grants consent instead
    ///   (A7d, A7b R1-3).
    public static func activate(
        _ access: EligibleAccess,
        justification: String,
        duration: String,
        through privileged: any PrivilegedAccessProviding,
        organizationApps: Bool = false,
        signIn: () async throws -> Void,
        check: () async -> MenuBarSession.WriteCheck,
        isolation: isolated (any Actor)? = #isolation
    ) async -> String {
        do {
            try await signIn()
        } catch AuthError.sessionEnded(let heard) {
            return SessionStanding.endedSentence(heard: heard) + " Nothing was activated."
        } catch {
            return organizationApps ? organizationSignInLine : signInLine
        }
        switch await check() {
        case .go:
            break
        case .sessionEnded:
            return "Microsoft ended this sign-in, so nothing was activated."
        case .signInOpen:
            return "Microsoft's sign-in is open. Finish it, then activate again. Nothing was activated."
        }
        do {
            switch try await privileged.activate(access, justification: justification, ticketNumber: nil,
                                                 duration: duration, policy: nil) {
            case .activated:                return (access.displayName ?? "The role") + " is active."
            case .provisioning:             return "Being applied. It becomes active on its own."
            case .pendingApproval:          return "Sent for approval."
            case .requested(_, let status): return "Requested. PIM says " + status + "."
            case .refused(let status):      return "PIM refused: " + status + "."
            }
        } catch let error as PrivilegedAccessError {
            return line(for: error, name: access.displayName ?? "The role")
        } catch {
            return ticketNumberLine
        }
    }

    /// What an activation that was refused says. Each says nothing was activated, or why.
    static func line(for error: PrivilegedAccessError) -> String {
        line(for: error, name: "The role")
    }

    /// The same, with the access's name for one already active (Z1).
    static func line(for error: PrivilegedAccessError, name: String) -> String {
        switch error {
        case .claimsChallenge(let challenge) where challenge.asksForAuthenticationContext:
            // The service signed in again with the claims and sent it once more.
            return "Microsoft requires you to verify your identity in this session before granting privileged access, and the sign-in did not meet your organization's requirement. Nothing was activated."
        case .claimsChallenge:
            return "TenantKeep asked Microsoft for a new sign-in and sent the activation once more, and Microsoft still asked for one, so TenantKeep stopped. Nothing was activated. Sign out and sign in again, or ask an administrator."
        case .signInDidNotFinish(.sessionEnded(let heard)), .sessionEnded(_, let heard):
            return SessionStanding.endedSentence(heard: heard) + " Nothing was activated."
        case .signInDidNotFinish(.userCancelled):
            return "The Microsoft sign-in was closed before it finished, so nothing was activated."
        case .signInDidNotFinish(.noAccount):
            return "You're signed out, so nothing was activated."
        case .signInDidNotFinish:
            return "The sign-in this needed didn't finish, so nothing was activated. Check your connection and try again."
        // The connection failed before Microsoft answered: the activation may have left the
        // Mac first, so not "Nothing was activated", as the iPhone says it (Z1).
        case .transport:
            return ActivationLines.activationConnectionFailed
        case .cancelled:
            return cutOffLine
        case .notSent, .noObjectId:
            return notSentLine
        // Microsoft says it is already active: nothing to do, and not the ticket-number line,
        // as the iPhone and the watch say it (Z1, from Q1's review, R1-6).
        case .alreadyActive:
            return name + " is already active."
        // A 401 with no claims challenge, a server error and a 403 each say what they are,
        // as the iPhone says them, not that a ticket number may be needed (L8-c's review,
        // R1-4). The ticket-number line stays for what is left, a 400 most of all.
        case .serviceError(401, _):
            return ActivationLines.activationSignInNotAccepted
        case .serviceError(let status, _) where status >= 500:
            return "Microsoft couldn't complete the activation just now (HTTP " + String(status) + "). " + ActivationLines.activationServerErrorExplanation
        case .notAuthorized:
            return refusedLine
        default:
            return ticketNumberLine
        }
    }

    /// An activation Microsoft refused with a 403: the iPhone's explanation for the same.
    static let refusedLine = "Microsoft refused the activation, so nothing was activated. The most likely reason is that role activation's permissions have not been approved for your organization. They need an Entra administrator."

    /// An activation cut off before Microsoft answered. It may have arrived, so this does
    /// not say nothing was activated, and nothing sends it again (loop task 37). The
    /// iPhone's words since L1.
    static let cutOffLine = ActivationLines.activationCutOff

    /// An activation stopped before it was sent, as when the session ended first. Nothing
    /// reached Microsoft, so this says so (C3).
    static let notSentLine = ActivationLines.activationNotSent

    /// A first read of the eligible roles cut off before Microsoft answered: not "Nothing
    /// to activate", which would be a guess (C3). The Roles view offers Try again under it.
    /// The iPhone's words for the same state (C3b).
    public static let interruptedReadLine = ActivationLines.readInterrupted

    /// The activation's sign-in did not finish, under TenantKeep's app registrations.
    static let signInLine = "Role activation needs one more sign-in, to the app your organization approved for it, and it didn't complete. An Entra administrator can approve one at tenantkeep.app/consent."

    /// Where an organization's Entra administrator grants consent to its own app
    /// registrations: the iPhone's `SignInView.organizationApprovalLine`, word for word (A5b).
    /// The Mac's sign-in line uses it too (`MacModel.organizationApprovalLine`).
    public static let organizationApprovalLine = "Your organization's Entra administrator grants consent to its own app registrations in the Microsoft Entra admin center, under App registrations, then each app's API permissions and Grant admin consent."

    /// The activation's sign-in did not finish, under the organization's own app
    /// registrations: no tenantkeep.app link, which cannot approve the organization's app.
    static let organizationSignInLine = "Role activation needs one more sign-in, to your organization's write app, and it didn't complete. " + organizationApprovalLine

    static let ticketNumberLine = "Couldn't activate. Your policy may need a ticket number; use the iPhone or iPad app for that."

    /// What the Roles view says when reading what can be activated failed, and nil when
    /// there is nothing to say: nothing eligible is a list with nothing in it. A read's
    /// claims challenge is not here: the view offers Sign in again for it
    /// (`SignInRenewalOffer`). Until fix 6 every failure said to turn on role activation on
    /// the phone, a refused refresh included (fix 3's last review, R2-3). A read cut off
    /// never reaches here: `MenuBarRoles.failed` keeps what was said for it (C3b), so the
    /// `listed` parameter and the cut-off case it served are gone (L1).
    public static func eligibleReadLine(for error: Error) -> String? {
        switch error as? PrivilegedAccessError {
        case .noEligibleAccess?:
            return nil
        case .sessionEnded(_, let heard)?:
            return SessionStanding.endedSentence(heard: heard)
        case .consentRequired?:
            return "Couldn't read eligible roles. Turn on role activation in the iPhone or iPad app once, in this tenant."
        case .notAuthorized?:
            return "Microsoft refused to list your eligible roles. The most likely reason is that role activation's permissions have not been approved for your organization. They need an Entra administrator."
        // A 401 with no claims challenge: the sign-in was not accepted, as the iPhone says it
        // (L8-c's review, R1-4). It was the 403's line until Q1.
        case .serviceError(401, _)?:
            return ActivationLines.readSignInNotAccepted
        case .transport?:
            return "Couldn't reach Microsoft to read eligible roles. Check your connection."
        default:
            return "Couldn't read eligible roles."
        }
    }
}

/// What the Mac's Roles view lists and says about what can be activated, kept as the
/// iPhone's Activate form keeps it (C3b, Connor 2026-12-07: the Mac matches the iPhone).
///
/// A read cut off before Microsoft answered changes nothing that was said: the list, the
/// line and the Sign in again offer stay as an earlier read left them, so after a check
/// that found nothing the view still says nothing is eligible. Only when no read has
/// spoken since sign-in does it say the check was interrupted, with Try again, because an
/// empty view would read as nothing eligible. Until C3b a later cut-off read over an empty
/// list said it was interrupted, and one over an earlier failure took its line away.
public struct MenuBarRoles: Equatable, Sendable {
    public private(set) var eligible: [EligibleAccess] = []
    /// What the view says above the list, nil for nothing.
    public private(set) var line: String?
    /// Whether a read has spoken since sign-in: answered, found nothing, or failed other
    /// than by being cut off.
    public private(set) var hasSpoken = false

    public init() {}

    /// Whether the view says there is nothing to activate, in the iPhone's words
    /// (`ActivationLines.nothingToActivateTitle`): a read found nothing eligible and nothing
    /// else is said. Never before a read has spoken, so a view with nothing read yet does not
    /// claim nothing is eligible (L1).
    public var saysNothingToActivate: Bool { hasSpoken && eligible.isEmpty && line == nil }

    /// The read was not made: the organization turned it off, or there is nothing to read
    /// from. `line` says why, or nil.
    public mutating func notRead(line: String?) {
        eligible = []
        self.line = line
        hasSpoken = false
    }

    public mutating func answered(_ access: [EligibleAccess]) {
        eligible = access
        line = nil
        hasSpoken = true
    }

    /// The read failed with `error`. `signInLine` is the Sign in again offer's line for a
    /// claims challenge (`SignInRenewalOffer.readFailed`), and is asked only when the read
    /// was not cut off: a cut-off read leaves the offer as it was, as the iPhone's form
    /// leaves its own.
    public mutating func failed(_ error: Error, signInLine: () -> String?) {
        if (error as? PrivilegedAccessError) == .cancelled {
            if !hasSpoken { line = MenuBarActivation.interruptedReadLine }
            return
        }
        hasSpoken = true
        // Nothing eligible is an empty list, not a failure.
        if (error as? PrivilegedAccessError) == .noEligibleAccess { eligible = [] }
        line = signInLine() ?? MenuBarActivation.eligibleReadLine(for: error)
    }
}
