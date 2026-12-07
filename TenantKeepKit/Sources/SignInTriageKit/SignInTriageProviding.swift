import Foundation
import AuthKit

public protocol SignInTriageProviding: Sendable {
    /// People whose name or sign-in address starts with the text, at most ten.
    func searchUsers(prefix: String) async throws -> [DirectoryUser]
    /// Recent sign-ins for one person, newest first.
    func signIns(_ query: SignInQuery) async throws -> [SignInEvent]
    /// The directory a page at a time: nil for the first page, then each page's `next`.
    func directoryPage(after next: URL?) async throws -> DirectoryPage
    /// People with a second mail address that starts with the text, at most 25, for People's
    /// lookup while the directory is not all loaded (V2.1-PLAN.md, item 2). Best effort:
    /// nobody when it is refused or fails, because the name and address lookup beside it
    /// says what went wrong. Not approved is said apart, for the screen's quiet offer, and so
    /// is Microsoft's end of the session, which the screen says whichever lookup heard it.
    func searchUsers(bySecondAddress prefix: String) async -> SecondAddressLookup
}

extension SignInTriageProviding {
    public func searchUsers(bySecondAddress prefix: String) async -> SecondAddressLookup { .found([]) }
}

/// What the lookup by a second mail address came back with.
public enum SecondAddressLookup: Sendable, Equatable {
    /// Whoever it found: nobody too when Graph refused or did not answer.
    case found([DirectoryUser])
    /// No token for `User.Read.All`: the organization has not approved it. Decided by Connor
    /// on 2026-11-28 ("Quiet offer"): the screen says so quietly, with a button that asks
    /// for it with a prompt.
    case notApproved
    /// Microsoft ended the session, heard by this lookup's own token request, with where it
    /// was heard: the screen says the sign-in ended, not that a permission is missing (M4's
    /// third review, R3-1).
    case sessionEnded(SessionEndHeard)
}

/// What the screen asks for. Built once, so the filter string is testable on its own.
public struct SignInQuery: Sendable, Equatable {
    public var userPrincipalName: String
    public var failuresOnly: Bool
    public var last24Hours: Bool
    /// How many rows the screen shows.
    public var limit: Int

    public init(userPrincipalName: String, failuresOnly: Bool = false, last24Hours: Bool = false, limit: Int = 20) {
        self.userPrincipalName = userPrincipalName
        self.failuresOnly = failuresOnly
        self.last24Hours = last24Hours
        self.limit = limit
    }

    /// The OData filter. The sign-in address goes in with its quotes doubled, which is the
    /// only escaping OData string literals have, so an address containing a quote cannot
    /// change the shape of the query. "Failures only" is applied after the fetch here; see
    /// `serverFilter` for the form that asks Graph.
    public func filter(now: Date = Date()) -> String {
        var clauses = ["userPrincipalName eq '" + Self.escape(userPrincipalName) + "'"]
        if last24Hours {
            clauses.append("createdDateTime ge " + Self.stamp.string(from: now.addingTimeInterval(-86_400)))
        }
        return clauses.joined(separator: " and ")
    }

    /// "Failures only" as a clause Graph applies. The reference lists only `eq` for
    /// `errorCode`, though `ne` is widely used, so the service tries this form first and
    /// goes back to `filter` for the session when Graph refuses it.
    public static let failureClause = "status/errorCode ne 0"

    /// `filter`, with "failures only" sent to Graph as well, so the fetch is the rows the
    /// screen shows rather than five times as many.
    public func serverFilter(now: Date = Date()) -> String {
        let base = filter(now: now)
        return failuresOnly ? base + " and " + Self.failureClause : base
    }

    /// How many to fetch when the phone filters: more than the screen shows when failures
    /// are being filtered out afterwards, so a person with one failure among fifty
    /// successes still sees it.
    public var fetchCount: Int { failuresOnly ? max(limit * 5, 100) : limit }

    private static let stamp: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter
    }()

    public func apply(_ events: [SignInEvent]) -> [SignInEvent] {
        let kept = failuresOnly ? events.filter(\.isFailure) : events
        return Array(kept.prefix(limit))
    }

    static func escape(_ value: String) -> String {
        value.replacingOccurrences(of: "'", with: "''")
    }
}

public enum SignInTriageError: Error, Sendable, Equatable, SignInRenewalCarrying, SessionEndCarrying {
    case consentRequired
    /// Microsoft ended the session (`GraphError.sessionEnded`): the screen says so, with
    /// where it was heard, and offers the sign-in (M4). Not a permission.
    case sessionEnded(SessionEndHeard)
    /// A read refused with a claims challenge: the screen offers Sign in again.
    case signInRenewal(SignInRenewal)
    case notAuthorized
    /// The tenant has no Entra ID P1, which the sign-in log needs. Graph answers 403 for
    /// that too; the screen says both.
    case throttled(retryAfter: TimeInterval?)
    case serviceUnavailable(status: Int)
    case transport(status: Int)
    case decodeFailure
    case cancelled
    /// The sign-in answered for another account and was refused (`GraphError.differentAccount`).
    /// Nothing was read. Recorded as a tenant mismatch; until loop task 43 it was `cancelled`.
    case differentAccount

    public init(_ error: GraphError) {
        switch error {
        case .consentRequired:                self = .consentRequired
        case .sessionEnded(let heard):        self = .sessionEnded(heard)
        case .signInRenewal(let renewal):     self = .signInRenewal(renewal)
        case .notAuthorized:                  self = .notAuthorized
        // A read's 401 without a claims challenge: the account cannot read this.
        case .unauthorized:                   self = .notAuthorized
        case .notFound:                       self = .transport(status: 404)
        case .badRequest:                     self = .transport(status: 400)
        case .throttled(let retryAfter):      self = .throttled(retryAfter: retryAfter)
        case .serviceUnavailable(let status): self = .serviceUnavailable(status: status)
        case .transport(let status):          self = .transport(status: status)
        case .decodeFailure:                  self = .decodeFailure
        case .cancelled:                      self = .cancelled
        case .differentAccount:                self = .differentAccount
        }
    }

    public var signInRenewal: SignInRenewal? {
        if case .signInRenewal(let renewal) = self { return renewal }
        return nil
    }

    public var sessionEndHeard: SessionEndHeard? {
        if case .sessionEnded(let heard) = self { return heard }
        return nil
    }
}

/// Scopes, verified against the Graph reference on 2026-10-25. Spec section 5 named
/// `AuditLog.Read.All` and `Directory.Read.All`; the reference lists only the first for
/// the sign-in log, user search takes the narrower `User.ReadBasic.All`, and the applied
/// Conditional Access policies are omitted unless the app may read policy, so that scope
/// joins. Risk columns need no scope of their own: they are on the sign-in record and come
/// back as `hidden` without P2.
///
/// `secondAddresses` is for one request only: the lookup by a second mail address while
/// the directory is not all loaded, since `proxyAddresses` is not in the basic profile.
/// Decided by Connor on 2026-11-28. It is not in `module`, which is asked for when People
/// opens: the read registration holds it, and it is asked for silently, when that lookup
/// runs and not before. Where it is not approved, the screen offers to ask for it with a
/// prompt (`secondAddressApproval`), the one place it is asked for interactively.
public enum SignInTriageScopes {
    public static let signIns = "AuditLog.Read.All"
    public static let policies = "Policy.Read.All"
    public static let users = "User.ReadBasic.All"
    public static let secondAddresses = "User.Read.All"

    /// What opening People asks for.
    public static let module = [signIns, policies, users]
    /// Everything People may ask for: `module`, then the one lookup's scope.
    public static let all = module + [secondAddresses]
    /// What the quiet offer beside the search results asks for, with a prompt, when the
    /// lookup by a second address could not get its token: that scope alone.
    public static let secondAddressApproval = [secondAddresses]
}
