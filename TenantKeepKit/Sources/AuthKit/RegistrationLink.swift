import Foundation

// The link an organization's configuration arrives as (CUSTOM-APP-PLAN.md, A4, decided by
// Connor 2026-12-08): one URL, shown by the setup script and the tenantkeep.app generator
// as text and as a QR code of the same text, scanned with the iPhone's Camera app or tapped
// in an email or message.
//
//     tenantkeep-oncall://registration?tenant=<GUID or domain>&read=<client ID>&write=<client ID>&protection=<client ID>
//
// `write` and `protection` (the app protection app, A6b) may be left out. These four are the
// parts this reads (`knownParameters`). A part it does not know is ignored only when the known
// ones are complete and valid on their own (A6 R1-4): Microsoft's Intune App SDK can add query
// parameters of its own to a link a managed app opens under a policy, and that link must still
// be read. When the known ones are not complete and valid, a part it does not know is refused,
// not ignored, so a link made for a later version, or altered, is never half applied.
//
// Parsing is all this does. A parsed link is never saved here: the app shows it on the
// confirmation screen, and saves it only when the person confirms (the plan's section 3).
// The scheme is not MSAL's `msauth.<bundle ID>` redirect scheme, so a sign-in redirect is
// never taken for a link, and a link never reaches MSAL.

public enum RegistrationLink {

    /// The URL scheme, registered in the app's Info.plist beside MSAL's redirect scheme.
    public static let scheme = "tenantkeep-oncall"
    /// The same scheme as Microsoft's Intune App SDK names it (A6): under an app protection
    /// policy that keeps an organization's data among managed apps, a managed app opens
    /// another app's link with `-intunemam` after its scheme, and Microsoft asks every app
    /// that integrates the SDK to register that twin of each scheme it declares. A link that
    /// arrives that way is the same link.
    public static let intuneScheme = scheme + "-intunemam"
    /// The one kind of link the scheme carries today.
    public static let host = "registration"

    /// The query parameters a link is read for. Any other is ignored when these are complete
    /// and valid, and refused otherwise.
    public static let tenantParameter = "tenant"
    public static let readParameter = "read"
    public static let writeParameter = "write"
    /// The organization's app protection app (A6b), optional.
    public static let protectionParameter = "protection"
    /// Every parameter a link may carry.
    public static let knownParameters = [tenantParameter, readParameter, writeParameter, protectionParameter]

    /// Why a link was not used.
    public enum Problem: Error, Sendable, Equatable {
        /// Not a link this app's scheme carries for app registrations: another host, a path,
        /// a fragment, a port or credentials, or a parameter given twice.
        case malformed
        /// A parameter other than `tenant`, `read`, `write` and `protection`, in a link whose
        /// known parameters are not complete and valid on their own.
        case unknownParameter
        /// The values are there but do not pass the rules a configuration typed in the app
        /// passes (`OrganizationRegistration.Problem`), by the first field that fails.
        case invalid(OrganizationRegistration.Problem)
    }

    /// True when `url` uses this app's link scheme, whatever else it holds. Every such URL is
    /// the app's own to answer, malformed or not, and none is handed to the sign-in library.
    public static func isRegistrationScheme(_ url: URL) -> Bool {
        guard let given = url.scheme?.lowercased() else { return false }
        return given == scheme || given == intuneScheme
    }

    /// The configuration a link carries, entered in the app, or why it cannot be used.
    ///
    /// `refusingUnknownParameters` refuses a part this does not know whatever the known ones
    /// hold. The Mac menu bar app passes it: it runs no Intune App SDK, so nothing adds parts
    /// to a link pasted there, and it keeps the reading it had before A6b until A7.
    public static func parse(_ url: URL,
                             refusingUnknownParameters: Bool = false) -> Result<OrganizationRegistration, Problem> {
        guard isRegistrationScheme(url),
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.host?.lowercased() == host,
              components.path.isEmpty || components.path == "/",
              components.fragment == nil, components.port == nil,
              components.user == nil, components.password == nil
        else { return .failure(.malformed) }

        var values: [String: String] = [:]
        var hasUnknown = false
        for item in components.queryItems ?? [] {
            let name = item.name.lowercased()
            guard knownParameters.contains(name) else {
                if refusingUnknownParameters { return .failure(.unknownParameter) }
                hasUnknown = true
                continue
            }
            guard values[name] == nil else { return .failure(.malformed) }
            values[name] = item.value ?? ""
        }

        do {
            return .success(try OrganizationRegistration(tenant: values[tenantParameter] ?? "",
                                                         readClientId: values[readParameter] ?? "",
                                                         writeClientId: values[writeParameter],
                                                         appProtectionClientId: values[protectionParameter],
                                                         origin: .enteredInApp))
        } catch let problem as OrganizationRegistration.Problem {
            // A part this does not know, beside known ones that cannot be used on their own,
            // may be what the link needed: a link from a later version is refused as one.
            return .failure(hasUnknown ? .unknownParameter : .invalid(problem))
        } catch {
            return .failure(.malformed)
        }
    }
}
