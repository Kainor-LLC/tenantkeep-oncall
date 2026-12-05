import Foundation

/// Who a sign-in by someone new asks one last token for, before their sign-in removes
/// everyone else's from the phone: the one earlier person `earlier` names, never the
/// person signing in. For Instant alerts, which the person who turned them on registered in
/// their own organization, and which only their token can remove from Kainor's alert
/// service: the service deletes by the caller's organization (third review, W3; Q12).
///
/// The person signing in is never chosen, even when `earlier` names them: Instant alerts
/// are never turned off for the person who turned them on (R2-9), so nothing is asked for.
public enum SessionHandOver {
    /// The person to ask for, by the sign-in library's account identifier, among `cached`,
    /// the people a registration's cache holds. Nil when `earlier` names nobody there but
    /// `incoming`, or when it is nil.
    public static func earlier(among cached: [String], incoming: String,
                               named earlier: ((String) -> Bool)?) -> String? {
        guard let earlier else { return nil }
        return cached.first { !$0.isEmpty && $0 != incoming && earlier($0) }
    }
}
