import Foundation

// The link an organization's configuration arrives as (CUSTOM-APP-PLAN.md, A4, decided by
// Connor 2026-12-08): one URL, shown by the setup script and the tenantkeep.app generator
// as text and as a QR code of the same text, scanned with the iPhone's Camera app or tapped
// in an email or message.
//
//     tenantkeep-oncall://registration?tenant=<GUID or domain>&read=<client ID>&write=<client ID>
//
// `write` may be left out. Nothing else may be in it: a part this does not know is refused,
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

    /// The query parameters a link may carry, and nothing else.
    public static let tenantParameter = "tenant"
    public static let readParameter = "read"
    public static let writeParameter = "write"

    /// Why a link was not used.
    public enum Problem: Error, Sendable, Equatable {
        /// Not a link this app's scheme carries for app registrations: another host, a path,
        /// a fragment, a port or credentials, or a parameter given twice.
        case malformed
        /// A parameter other than `tenant`, `read` and `write`.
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
    public static func parse(_ url: URL) -> Result<OrganizationRegistration, Problem> {
        guard isRegistrationScheme(url),
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.host?.lowercased() == host,
              components.path.isEmpty || components.path == "/",
              components.fragment == nil, components.port == nil,
              components.user == nil, components.password == nil
        else { return .failure(.malformed) }

        var values: [String: String] = [:]
        for item in components.queryItems ?? [] {
            let name = item.name.lowercased()
            guard [tenantParameter, readParameter, writeParameter].contains(name) else {
                return .failure(.unknownParameter)
            }
            guard values[name] == nil else { return .failure(.malformed) }
            values[name] = item.value ?? ""
        }

        do {
            return .success(try OrganizationRegistration(tenant: values[tenantParameter] ?? "",
                                                         readClientId: values[readParameter] ?? "",
                                                         writeClientId: values[writeParameter],
                                                         origin: .enteredInApp))
        } catch let problem as OrganizationRegistration.Problem {
            return .failure(.invalid(problem))
        } catch {
            return .failure(.malformed)
        }
    }
}
