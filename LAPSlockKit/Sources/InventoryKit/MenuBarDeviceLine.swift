import Foundation
import AuthKit

/// What the Mac menu bar app's device list says when its read failed. Here rather than in
/// the Mac app, which has no test bundle, so a test runs it (fix 6 of the session-ended
/// fixes, CAE-PLAN.md, section 6). Until fix 6 every failure said "Couldn't read the device
/// list.", a 401 from an account with no Intune role and a refused refresh included (fix 3's
/// last review, R2-3). The phone's list says the same things in its own words
/// (`DeviceListModel.describe`). A read's claims challenge is not here: the view offers
/// Sign in again for it (`SignInRenewalOffer`).
public enum MenuBarDeviceLine {
    public static let needsSignInLine = "Microsoft needs you to sign in again before the device list can load, or this organization hasn't approved TenantKeep reading Intune's managed devices. Sign out and sign in again, or ask an administrator."

    public static func describe(_ error: Error) -> String {
        switch error as? AuthError {
        case .sessionEnded(let heard)?: return SessionStanding.endedSentence(heard: heard)
        case .noAccount?:    return "You're signed out, so the device list can't load."
        // The sign-in could not give the read a token without asking: a new sign-in is due,
        // or the organization has not approved the permission. Asked silently, the two
        // look the same. The phone's words (`DeviceListModel.needsSignInLine`, Q23).
        case .interactionRequired?, .consentRequired?: return needsSignInLine
        default:             break
        }
        switch error as? InventoryError {
        case .notAuthorized?:
            // A 401 or 403 without a claims challenge. The phone's words.
            return "Your account can't read Intune's managed devices. It needs an Intune role that can, such as Read Only Operator or Help Desk Operator, or Intune Administrator or Global Reader in Entra ID, and an Intune licence unless your organization lets unlicensed administrators in."
        case .consentRequired?:
            return "You're signed out, so the device list can't load."
        case .throttled?:
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable?:
            return "Microsoft Intune isn't responding right now. This is on Microsoft's side. Try again shortly."
        default:
            return "Couldn't read the device list."
        }
    }
}
