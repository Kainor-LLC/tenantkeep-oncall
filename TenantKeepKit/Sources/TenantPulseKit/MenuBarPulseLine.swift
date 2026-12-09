import Foundation
import AuthKit

/// What the Mac menu bar app's service health line says when its read failed and was not a
/// claims challenge (the view offers Sign in again for that). Here rather than in the Mac
/// app, which has no test bundle, so a test runs it, as `MenuBarDeviceLine` is.
///
/// Microsoft's end of the session says the ended sentence (M4), and so does a read that
/// finds nobody signed in after another read heard the end (W1): the device list, the roles
/// or the session line hear it first, and the pulse read beside them meets consent required.
/// It said "Open Tenant Pulse ... to grant it" then. A real consent refusal, with no end
/// heard, keeps those words.
public enum MenuBarPulseLine {
    public static let needsPermissionLine = "Couldn't read service health. Open Tenant Pulse in the iPhone or iPad app once to grant it."

    /// `endHeard` is the end the Mac has heard for the session it shows
    /// (`SessionEndRecord.endHeard(since:)`), nil when none.
    public static func describe(_ error: Error, endHeard: SessionEndHeard?) -> String {
        if let heard = SessionEndHeard.carried(by: error) { return SessionStanding.endedSentence(heard: heard) }
        if let endHeard, followsAnEnd(error) { return SessionStanding.endedSentence(heard: endHeard) }
        return needsPermissionLine
    }

    /// What a read meets once the session has ended: nobody signed in, or a token the
    /// sign-in says needs a permission or an interactive sign-in, which `GraphClient` hands
    /// on as consent required. Interaction required counts as the phone's
    /// `SignInAgain.followsAnEnd` counts it (L13), for a refusal that reaches here unmapped.
    static func followsAnEnd(_ error: Error) -> Bool {
        switch error {
        case let e as AuthError:        return e == .noAccount || e == .consentRequired || e == .interactionRequired
        case let e as GraphError:       return e == .consentRequired
        case let e as TenantPulseError: return e == .consentRequired
        default:                        return false
        }
    }
}
