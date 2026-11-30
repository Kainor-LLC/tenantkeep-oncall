import Foundation
import AuthKit

// Sign-in triage over Microsoft Graph, through the shared GraphClient. Read-only.
//
//   GET /auditLogs/signIns?$filter=...&$top=N   AuditLog.Read.All (+ Policy.Read.All for the
//                                               applied policies to be present)
//   GET /users?$filter=startswith(...)          User.ReadBasic.All
//   GET /users?$filter=proxyAddresses/any(...)  User.Read.All, a second mail address, while
//                                               People is still loading (V2.1-PLAN.md, item 2)
//   GET /users?$select=...&$top=999             User.ReadBasic.All, the whole directory
//
// The log is returned newest first by default and $orderby is not supported on it, so the
// order is taken as delivered. Report-only policy results need the unknown-enum header or
// Graph hides them, and a report-only block is exactly what a triage wants to see.
//
// "Failures only" is asked of Graph first (OPTIMIZATION-PLAN.md, step G): each sign-in
// carries every Conditional Access result, so five times the rows filtered on the phone
// is megabytes. A tenant where Graph refuses the clause is filtered here for the session.

public actor SignInTriageService: SignInTriageProviding {

    private let graph: GraphClient
    /// Set when Graph refused "failures only" once; the session then filters on the phone.
    private var failureFilterRefused = false

    public init(graph: GraphClient) {
        self.graph = graph
    }

    public static let signInsPath = "/auditLogs/signIns"
    public static let usersPath = "/users"

    public func searchUsers(prefix: String) async throws -> [DirectoryUser] {
        let trimmed = prefix.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2 else { return [] }
        let escaped = SignInQuery.escape(trimmed)
        do {
            return try await search(escaped, in: Self.searchFields)
        } catch SignInTriageError.transport(status: 400) {
            // (verify) on a live tenant. If Graph refuses the wider filter, ask with the two
            // fields it has always accepted rather than find nobody.
            return try await search(escaped, in: Self.narrowSearchFields)
        }
    }

    /// Where a typed name or address may begin. A first name and a surname as well as the
    /// whole display name: Graph's `startswith` on displayName matches only its beginning,
    /// so "smith" alone never found John Smith. All five are in the basic profile.
    static let searchFields = ["displayName", "givenName", "surname", "userPrincipalName", "mail"]
    static let narrowSearchFields = ["displayName", "userPrincipalName"]

    private func search(_ escaped: String, in fields: [String]) async throws -> [DirectoryUser] {
        let filter = fields.map { "startswith(" + $0 + ",'" + escaped + "')" }.joined(separator: " or ")
        let request = GraphRequest(
            path: Self.usersPath,
            template: Self.usersPath + "?search",
            query: [
                URLQueryItem(name: "$filter", value: filter),
                URLQueryItem(name: "$select", value: "id,displayName,userPrincipalName,mail"),
                URLQueryItem(name: "$top", value: "25")
            ],
            scopes: [SignInTriageScopes.users])
        do {
            let page = try await graph.collection(DirectoryUser.self, from: request, maxPages: 1)
            return page.items.sorted { ($0.displayName ?? "") .localizedCaseInsensitiveCompare($1.displayName ?? "") == .orderedAscending }
        } catch let error as GraphError {
            throw SignInTriageError(error)
        }
    }

    /// People whose second mail address starts with the text. `proxyAddresses` is not in
    /// the basic profile, so this one request asks for `User.Read.All`, silently. Where it is
    /// not granted it says so (`notApproved`), for the screen's quiet offer; where it hears
    /// Microsoft's end of the session it hands that on (`sessionEnded`); where Graph
    /// refuses the filter or does not answer it finds nobody and says nothing, and the name
    /// and address lookup beside it stands. Graph takes a `startswith` inside `any`
    /// only as an advanced query, with `ConsistencyLevel: eventual` and `$count`, checked
    /// against Kainor on 2026-11-24. An address has no spaces, so text with one asks nothing.
    public func searchUsers(bySecondAddress prefix: String) async -> SecondAddressLookup {
        let trimmed = prefix.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2, !trimmed.contains(where: \.isWhitespace) else { return .found([]) }
        let filter = "proxyAddresses/any(p:startswith(p,'smtp:" + SignInQuery.escape(trimmed) + "'))"
        let request = GraphRequest(
            path: Self.usersPath,
            template: Self.usersPath + "?secondAddress",
            query: [
                URLQueryItem(name: "$filter", value: filter),
                URLQueryItem(name: "$count", value: "true"),
                URLQueryItem(name: "$select", value: "id,displayName,userPrincipalName,mail,proxyAddresses"),
                URLQueryItem(name: "$top", value: "25")
            ],
            headers: ["ConsistencyLevel": "eventual"],
            scopes: [SignInTriageScopes.secondAddresses])
        do {
            return .found(try await graph.collection(DirectoryUser.self, from: request, maxPages: 1).items)
        } catch GraphError.sessionEnded(let heard) {
            // Microsoft's end of the session, heard by this request: handed on, so the People
            // model says the sign-in ended whichever of its two lookups heard it. The name
            // lookup beside this finds nobody signed in after it, which reads as consent
            // required (M4's third review, R3-1).
            return .sessionEnded(heard)
        } catch GraphError.consentRequired {
            // No token for the scope. GraphClient says `consentRequired` for a silent request
            // MSAL refused for consent, but also for one that needs a prompt for any other
            // reason (MFA due again, a sign-in frequency policy, no account), and for a 401 on
            // the request itself. This cannot tell those apart, so "not approved" here is a
            // guess the People model checks: it is not trusted while the name lookup beside
            // it fails too, and is asked again once that lookup's recovery succeeds (the
            // second review's round 2, R2-1).
            return .notApproved
        } catch {
            return .found([])
        }
    }

    /// Graph's largest page for users, so a 5,000-person directory is six requests.
    public static let directoryPageSize = 999

    public func directoryPage(after next: URL?) async throws -> DirectoryPage {
        let request = GraphRequest(
            path: Self.usersPath,
            template: Self.usersPath + "?directory",
            query: [
                URLQueryItem(name: "$select", value: "id,displayName,userPrincipalName,mail"),
                URLQueryItem(name: "$top", value: String(Self.directoryPageSize))
            ],
            scopes: [SignInTriageScopes.users])
        do {
            let page: GraphCollection<DirectoryUser>
            if let next {
                page = try await graph.collection(DirectoryUser.self, at: next, like: request, maxPages: 1)
            } else {
                page = try await graph.collection(DirectoryUser.self, from: request, maxPages: 1)
            }
            return DirectoryPage(users: page.items, next: page.nextLink)
        } catch let error as GraphError {
            throw SignInTriageError(error)
        }
    }

    public func signIns(_ query: SignInQuery) async throws -> [SignInEvent] {
        do {
            if query.failuresOnly && !failureFilterRefused {
                do {
                    let page = try await graph.collection(
                        SignInEvent.self,
                        from: request(filter: query.serverFilter(), top: query.limit, template: "?user&failures"),
                        maxPages: 1)
                    return query.apply(page.items)
                } catch GraphError.badRequest {
                    failureFilterRefused = true
                }
            }
            let page = try await graph.collection(
                SignInEvent.self, from: request(filter: query.filter(), top: query.fetchCount, template: "?user"), maxPages: 1)
            return query.apply(page.items)
        } catch let error as GraphError {
            throw SignInTriageError(error)
        }
    }

    private func request(filter: String, top: Int, template: String) -> GraphRequest {
        GraphRequest(
            path: Self.signInsPath,
            template: Self.signInsPath + template,
            query: [
                URLQueryItem(name: "$filter", value: filter),
                URLQueryItem(name: "$top", value: String(top))
            ],
            headers: ["Prefer": "include-unknown-enum-members"],
            scopes: [SignInTriageScopes.signIns, SignInTriageScopes.policies])
    }
}
