import Foundation

// Which registration an organization's writes go through.
//
// An organization approves writes one of two ways: the separate registration for a kind
// of action, or the one registration that holds them all (`AppRegistration.actions`). The
// app has to know which before it asks Microsoft for anything, because finding out by
// asking goes wrong both ways. A technician asked to sign into a registration their
// organization never approved lands on Microsoft's "need admin approval" page with nowhere
// to go, and an administrator on that page can approve it there and then, which is how an
// organization that chose one app ends up with two.
//
// So the app reads the answer: the organization's own record of what it has approved for
// everyone. That takes `Directory.Read.All` through the read registration, which an
// organization grants with Conditional Access or group reads. When it cannot be read the
// answer is "cannot tell", never a guess, and the caller falls back to the separate
// registration, which is the narrower of the two.

public struct ApprovalProbe: Sendable {

    public static let scope = "Directory.Read.All"

    private let graph: GraphClient
    private let source: RegistrationSource

    /// - Parameter source: whose registrations to look up, with no default so that a
    ///   caller that forgets it does not compile (A2).
    public init(graph: GraphClient, source: RegistrationSource) {
        self.graph = graph
        self.source = source
    }

    /// The permissions this organization has approved for everyone on each of
    /// `registrations`, lowercased. A registration absent from the organization has an
    /// empty set, and so has one the source has no app for. Nil when the organization's
    /// approvals cannot be read at all.
    ///
    /// Under an organization's own configuration every write registration is the one write
    /// app, so each of them is given that app's approvals.
    public func approvedScopes(for registrations: [AppRegistration]) async -> [AppRegistration: Set<String>]? {
        guard !registrations.isEmpty else { return [:] }
        var unique: [String] = []
        for id in registrations.compactMap(source.clientId(for:)) where !unique.contains(id) { unique.append(id) }
        guard !unique.isEmpty else { return Dictionary(uniqueKeysWithValues: registrations.map { ($0, []) }) }
        let ids = unique.map { "'" + $0 + "'" }.joined(separator: ",")
        let principals = GraphRequest(
            path: "/servicePrincipals",
            query: [URLQueryItem(name: "$filter", value: "appId in (" + ids + ")"),
                    URLQueryItem(name: "$select", value: "id,appId")],
            scopes: [Self.scope])
        guard let found = try? await graph.collection(Principal.self, from: principals, maxPages: 1).items else { return nil }

        var approved: [AppRegistration: Set<String>] = Dictionary(uniqueKeysWithValues: registrations.map { ($0, []) })
        for principal in found {
            let matching = source.registrations(withClientId: principal.appId ?? "", among: registrations)
            guard !matching.isEmpty else { continue }
            let grants = GraphRequest(
                path: "/servicePrincipals/" + principal.id + "/oauth2PermissionGrants",
                template: "/servicePrincipals/{id}/oauth2PermissionGrants",
                query: [URLQueryItem(name: "$select", value: "consentType,scope")],
                scopes: [Self.scope])
            guard let items = try? await graph.collection(Grant.self, from: grants, maxPages: 2).items else { return nil }
            let scopes = Self.organizationWide(items)
            for registration in matching { approved[registration] = scopes }
        }
        return approved
    }

    /// Only grants made for the whole organization count. A grant one person made for
    /// themselves says nothing about what a colleague's sign-in will be allowed.
    static func organizationWide(_ grants: [Grant]) -> Set<String> {
        var scopes: Set<String> = []
        for grant in grants where (grant.consentType ?? "").caseInsensitiveCompare("AllPrincipals") == .orderedSame {
            for scope in (grant.scope ?? "").split(separator: " ") { scopes.insert(scope.lowercased()) }
        }
        return scopes
    }

    /// The registration to use for one kind of write, from what was approved.
    ///
    /// The separate registration when the organization approved it, because its token is
    /// the narrower. The combined one only when it was approved and the separate one was
    /// not. Nil when neither was, or nothing could be read: the caller cannot tell.
    public static func choose(
        for home: AppRegistration,
        approved: [AppRegistration: Set<String>]?
    ) -> AppRegistration? {
        guard AppRegistration.separateWrites.contains(home), let approved else { return nil }
        let needed = approvalNeeds(home)
        if let own = approved[home], needed.isSubset(of: own) { return home }
        if let all = approved[.actions], needed.isSubset(of: all) { return .actions }
        return nil
    }

    /// What an approval must hold for a kind of write to count as approved, lowercased:
    /// every permission its registration holds, except TenantKeep Group Membership's
    /// Device.Read.All. That one is needed only to add a device to a group and was added
    /// on 2026-11-29 (G3), so an approval from before then still covers changes to people
    /// (S3, Connor, "People work without it"). A device add without it says the
    /// organization must approve it.
    static func approvalNeeds(_ home: AppRegistration) -> Set<String> {
        let all = Set(home.scopes.map { $0.lowercased() })
        guard home == .groupMembership else { return all }
        return all.subtracting([onlyToAddDevices.lowercased()])
    }

    /// Group Membership's permission that only adding a device needs.
    public static let onlyToAddDevices = "Device.Read.All"

    /// The built-in roles that can approve a permission for everyone in an organization,
    /// by role template id, the same in every tenant: Global Administrator, Cloud
    /// Application Administrator, Application Administrator and Privileged Role
    /// Administrator.
    public static let rolesThatCanApprove: Set<String> = [
        "62e90394-69f5-4237-9190-012177145e10",  // Global Administrator
        "158c047a-c907-4556-b7ef-446551a6b5f7",  // Cloud Application Administrator
        "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",  // Application Administrator
        "e8611ab8-c189-46e8-94e1-60213ab1f814"   // Privileged Role Administrator
    ]

    /// Whether to ask Microsoft for `scope` through `client`, when the switch can turn on
    /// without it (Group Membership's Device.Read.All, R1b).
    ///
    /// False only when the answer can only be a refusal: the organization's approvals were
    /// read and `client`'s does not hold `scope`, and the person's active roles were read,
    /// hold at least one role, and none of them can approve it. A person who cannot approve
    /// it would otherwise meet Microsoft's "need admin approval" page every time they turn
    /// the switch on. True when either cannot be read, and for an administrator, who can
    /// approve it in one tap.
    ///
    /// A reading with no active role at all counts as unknown, so it asks: Microsoft's
    /// documentation does not show that a role carried by a role-assignable group is listed
    /// for its member, and an administrator must never go unasked (R1b, R1-1).
    public static func worthAsking(
        for scope: String,
        through client: AppRegistration,
        approved: [AppRegistration: Set<String>]?,
        activeRoles: Set<String>?
    ) -> Bool {
        guard let approved, let activeRoles, !activeRoles.isEmpty else { return true }
        if approved[client]?.contains(scope.lowercased()) == true { return true }
        return activeRoles.contains { rolesThatCanApprove.contains($0.lowercased()) }
    }

    /// Whether the organization approved, for everyone, every permission `registration`
    /// holds, on Microsoft Graph or on another Microsoft service. False when it holds
    /// none, when it was not approved, and when the approvals could not be read.
    public static func approvedInFull(
        _ registration: AppRegistration,
        approved: [AppRegistration: Set<String>]?
    ) -> Bool {
        guard let own = approved?[registration] else { return false }
        // A grant records a permission by its name alone, without the service in front.
        let needed = Set((registration.scopes + registration.serviceScopes.map(Self.name)).map { $0.lowercased() })
        return !needed.isEmpty && needed.isSubset(of: own)
    }

    static func name(_ qualified: String) -> String {
        qualified.split(separator: "/").last.map(String.init) ?? qualified
    }

    struct Principal: Decodable, Sendable {
        let id: String
        let appId: String?
    }

    struct Grant: Decodable, Sendable, Equatable {
        let consentType: String?
        let scope: String?
    }
}
