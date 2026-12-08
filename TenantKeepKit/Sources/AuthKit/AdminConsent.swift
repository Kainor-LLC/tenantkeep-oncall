import Foundation

// Build Spec §4, §8, consent onboarding.
//
// THE PROBLEM THIS SOLVES
// Nearly every Graph scope TenantKeep requests is admin-restricted. That produces a
// predictable and nasty onboarding failure:
//
//   An admin signs in, approves the consent prompt, but does NOT tick "Consent on
//   behalf of your organization." Entra records a per-user grant (consentType:
//   Principal) instead of a tenant-wide one (AllPrincipals). The app then works
//   perfectly for that admin and fails for every other person in the tenant, and
//   because the scopes are admin-restricted, a helpdesk tech cannot self-approve.
//
// The person who tested it sees success; the team sees AADSTS65001. Left unhandled,
// that reads as "this app is broken" rather than "one checkbox was missed".
//
// So consent state is treated as a first-class product concern: explained before
// sign-in, and recoverable with a shareable link after failure.

/// Builds the URLs used to grant tenant-wide admin consent.
public enum AdminConsentLink {

    /// Where Microsoft returns an administrator after consent, registered on every
    /// registration. The page says which app was approved, from `state`.
    public static let consentPage = "https://tenantkeep.app/consent/"

    /// The v2 admin consent endpoint. Sending an admin here grants for the whole
    /// organization, there is no per-user option on this flow, which is precisely why
    /// it is the reliable remedy for a missed checkbox.
    ///
    /// The link names its scopes and never uses `.default`. On the read registration,
    /// which TenantKeep Posture shares, `.default` would ask an organization for both
    /// products' permissions when it wanted one.
    ///
    /// - Parameters:
    ///   - registration: the app registration being approved.
    ///   - tenant: a tenant ID (GUID) or verified domain. `nil` uses `organizations`,
    ///     which lets the admin sign in and have their own tenant resolved.
    ///   - scopes: what to approve. `nil` means everything On-Call asks this registration
    ///     for; a module passes its own share of the read registration.
    ///   - source: whose registrations, with no default so that a caller that forgets it
    ///     does not compile (A2). Under an organization's own
    ///     configuration the link names the organization's app and its own tenant, whatever
    ///     `tenant` says, since a single-tenant app is approved nowhere else; nil when the
    ///     configuration has no app for `registration` (a write with no write app).
    public static func url(registration: AppRegistration, tenant: String? = nil, scopes: [String]? = nil,
                           source: RegistrationSource) -> URL? {
        guard let resolved = source.resolve(registration) else { return nil }
        let authority = resolved.tenant ?? (tenant?.isEmpty == false ? tenant! : "organizations")
        var comps = URLComponents(string: "https://login.microsoftonline.com/\(authority)/v2.0/adminconsent")
        let named = scopes.map { $0.map(qualified) } ?? registration.qualifiedScopes
        comps?.queryItems = [
            URLQueryItem(name: "client_id", value: resolved.clientId),
            URLQueryItem(name: "scope", value: named.joined(separator: " ")),
            URLQueryItem(name: "redirect_uri", value: consentPage),
            URLQueryItem(name: "state", value: "oncall." + registration.rawValue)
        ]
        return comps?.url
    }

    /// A Graph permission with its resource in front; anything already qualified is left.
    private static func qualified(_ scope: String) -> String {
        scope.contains("://") ? scope : "https://graph.microsoft.com/" + scope
    }

    /// Message an admin can forward to whoever holds Global Administrator or Privileged
    /// Role Administrator. Written to be pasted into Teams or email as-is.
    ///
    /// - Parameter missing: the read areas the organization has not approved, when the app is
    ///   already in use and only these are missing (the banner's sheet). Empty, the default,
    ///   for the sign-in screen and the tour, where nothing is approved yet.
    public static func requestMessage(appName: String = "TenantKeep On-Call", consentURL: URL?,
                                      missing: [ReadPermissionArea] = []) -> String {
        let opening: [String]
        if missing.isEmpty {
            opening = ["\(appName) needs one-time approval from a Microsoft Entra administrator before our team can use it."]
        } else {
            opening = [
                "\(appName) needs a Microsoft Entra administrator to approve its access to "
                    + ReadPermissionCheck.list(missing.map(\.name)) + " for our organization.",
                "",
                missing.count == 1
                    ? "Our team already uses it, but cannot see this in the app until it is approved."
                    : "Our team already uses it, but cannot see these in the app until they are approved."
            ]
        }
        var lines = opening + [
            "",
            "It only reads, and cannot change anything: devices from Intune and Entra ID, Windows LAPS passwords and BitLocker recovery keys, people and their sign-ins, Conditional Access and other policies, PIM roles, service health and security. It uses delegated access only, acting as the person signed in, so each person still needs their own directory role to see anything, and every password or key someone reveals is recorded in our audit log.",
            ""
        ]
        if let consentURL {
            lines.append("Approval link: \(consentURL.absoluteString)")
            lines.append("")
        }
        lines.append("Approving from that link grants access for the whole organization. Approving from inside the app without selecting \"Consent on behalf of your organization\" only enables it for your own account.")
        return lines.joined(separator: "\n")
    }
}

/// Why the app can't currently reach Graph, expressed in product terms rather than
/// error codes. Drives which recovery UI is shown (§8).
public enum ConsentState: Sendable, Equatable {
    /// Consent is in place; nothing to show.
    case granted
    /// Nobody has consented for this tenant yet, and the signed-in user may not be
    /// able to. Show the "ask an administrator" path with a shareable link.
    case organizationApprovalRequired
    /// An administrator was shown Microsoft's approval page and declined it (AADSTS65004,
    /// OAuth `access_denied`), so nothing was approved. The same remedy as
    /// `organizationApprovalRequired`: the approval link, for when they change their mind.
    case declined
    /// The signed-in user personally consented, but the organization hasn't, so this
    /// account works while others fail. Worth surfacing even though nothing looks
    /// broken for the current user.
    case grantedForThisUserOnly
    /// Consent exists but the user lacks the directory role to read passwords.
    /// A different problem with a different fix (§6: role, not consent).
    case roleMissing

    public var title: String {
        switch self {
        case .granted:
            return "Connected"
        case .organizationApprovalRequired:
            return "Approval needed from an administrator"
        case .declined:
            return "Approval declined"
        case .grantedForThisUserOnly:
            return "Approved for your account only"
        case .roleMissing:
            return "Your account can't read passwords yet"
        }
    }

    public var explanation: String {
        switch self {
        case .granted:
            return "TenantKeep On-Call is connected to your organization."
        case .organizationApprovalRequired:
            return "Your organization hasn't approved TenantKeep On-Call yet. It reads devices, LAPS passwords and BitLocker keys, sign-ins, policies, service health and security, and an Entra administrator approves it once for everyone."
        case .declined:
            return "An administrator declined TenantKeep on Microsoft's page, so nothing was approved."
        case .grantedForThisUserOnly:
            return "TenantKeep On-Call works for you, but nobody else in your organization can sign in yet. A tenant-wide approval fixes that in one step."
        case .roleMissing:
            return "You're signed in, but your account doesn't hold a directory role that can read local administrator passwords. Cloud Device Administrator is the least-privileged role that can, and it can be activated just-in-time through Privileged Identity Management."
        }
    }

    /// The single next action, phrased as a button label.
    ///
    /// **`roleMissing` deliberately offers none.** It used to return "How to fix this", and
    /// the only place that renders it opens the admin-consent sheet, which explains getting
    /// an administrator to approve the app, a different problem with a different fix, as this
    /// enum's own doc comment says two cases above. Sending somebody with a role problem to
    /// a consent explanation is worse than sending them nowhere, and the explanation for this
    /// case is already self-contained: it names the least-privileged role that works and says
    /// it can be activated just-in-time.
    ///
    /// The place a missing role is actually actionable is the failed reveal, where the app
    /// knows for certain that Graph refused for want of a role and can offer PIM activation
    /// directly.
    public var actionLabel: String? {
        switch self {
        case .granted, .roleMissing: return nil
        case .organizationApprovalRequired, .declined, .grantedForThisUserOnly: return "Get the approval link"
        }
    }
}

/// Classifies Entra error payloads into a `ConsentState`.
/// Kept pure so the mapping is unit-tested rather than discovered in production.
public enum ConsentDiagnostics {

    /// Entra error codes that mean "consent is missing for this caller".
    /// AADSTS65001, user or admin has not consented.
    /// AADSTS900971 / AADSTS90094, admin consent required for the requested scopes.
    static let consentCodes = ["AADSTS65001", "AADSTS90094", "AADSTS900971"]

    /// AADSTS65004, the user declined to consent. Matched as a whole code, so a longer code
    /// that starts with these digits is not read as a decline.
    static let declinedCode = "AADSTS65004"

    /// The OAuth error Microsoft returns with a decline. Matched as a whole word, so Graph's
    /// `accessDenied` or `Authorization_RequestDenied` never reads as one.
    static let declinedOAuthError = "access_denied"

    private static func containsWhole(_ word: String, in text: String) -> Bool {
        text.range(of: "(?<![A-Za-z0-9_])" + word + "(?![A-Za-z0-9_])",
                   options: [.regularExpression, .caseInsensitive]) != nil
    }

    /// Inspects an error message for a consent-related Entra code.
    public static func state(fromErrorDescription description: String?) -> ConsentState? {
        guard let description, !description.isEmpty else { return nil }
        let upper = description.uppercased()
        if consentCodes.contains(where: { upper.contains($0) }) {
            return .organizationApprovalRequired
        }
        // Checked after the codes above, so a description that also carries one of them is
        // classified as it was before `declined` existed.
        // `access_denied` is a general OAuth error: it counts as a decline only when no other
        // AADSTS code says what happened (AADSTS50105, not assigned to the app, for one).
        if containsWhole(declinedCode, in: description) {
            return .declined
        }
        if containsWhole(declinedOAuthError, in: description),
           description.range(of: "AADSTS[0-9]+", options: [.regularExpression, .caseInsensitive]) == nil {
            return .declined
        }
        // Graph returns 403 with this shape when consent exists but the role does not.
        if upper.contains("AUTHORIZATION_REQUESTDENIED") || upper.contains("INSUFFICIENT PRIVILEGES") {
            return .roleMissing
        }
        return nil
    }

    /// Maps an `AuthError` onto a consent state where one applies.
    public static func state(from error: AuthError) -> ConsentState? {
        switch error {
        case .consentRequired:
            return .organizationApprovalRequired
        case .underlying(let message):
            return state(fromErrorDescription: message)
        default:
            return nil
        }
    }

    /// Reads the allowlisted detail of a failed sign-in, which is where a decline shows: the
    /// error description the code came from is never kept (`AuthFailureDetail`), and
    /// `AuthError` carries only `MSAL error <code>` for an MSAL failure.
    public static func state(from detail: AuthFailureDetail) -> ConsentState? {
        if let code = detail.aadErrorCode {
            if consentCodes.contains(code) { return .organizationApprovalRequired }
            if code == declinedCode { return .declined }
            // Any other code says what happened, so `access_denied` beside it is not a decline.
            return nil
        }
        if detail.oauthError == declinedOAuthError { return .declined }
        return nil
    }
}
