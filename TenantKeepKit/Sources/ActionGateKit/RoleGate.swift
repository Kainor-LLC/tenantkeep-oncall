import Foundation
import AuthKit
import PrivilegedAccessKit

// The role gate. Spec section 4: before any write, check the active role assignments, and
// if the required role is eligible but not active, offer activation inline instead of
// letting Graph return 403.
//
// The gate is a courtesy, not the authority. Microsoft decides whether the write is
// allowed; the gate exists so the person hears "activate Intune Administrator" before the
// call rather than "forbidden" after it. When the gate cannot read (no opt-in to the PIM
// scopes, no network), the runner proceeds and the 403 path offers activation instead.

public protocol RoleGateChecking: Sendable {
    /// Role template ids the signed-in person holds right now, assigned or activated.
    /// Throws when it cannot tell.
    func activeRoleTemplateIds() async throws -> Set<String>
    /// What the person could activate. Empty when nothing, or when PIM is not opted in.
    func eligibleAccess() async -> [EligibleAccess]
    /// The same read, saying whether it was answered (L5). A read cut off or failed is
    /// not "nothing eligible", which `eligibleAccess()` cannot tell apart.
    func readEligibleAccess() async -> EligibleAccessRead
}

extension RoleGateChecking {
    /// A gate that cannot fail its read answers with what `eligibleAccess()` returns.
    public func readEligibleAccess() async -> EligibleAccessRead {
        .answered(await eligibleAccess())
    }
}

/// Whether the read of what the person could activate was answered (L5).
public enum EligibleRead: Sendable, Equatable {
    /// Microsoft answered, with the list or with nothing eligible. Also a tenant that has
    /// not opted in to PIM: the app offers no activation there, as before.
    case answered
    /// Cut off before Microsoft answered: what is eligible is not known.
    case cutOff
    /// Failed for another reason (the network, a server error, a refusal): not known either.
    case failed

    /// What the device and person action screens say when Microsoft refused a write and
    /// this read was not answered, beside Try again: not that the account cannot do this,
    /// which nobody knows yet. Nil when answered, where each screen keeps its own line.
    public var refusedLine: String? {
        switch self {
        case .answered: return nil
        case .cutOff:   return "Microsoft refused this request. Checking which roles you could activate was cut off before Microsoft answered, so TenantKeep doesn't know yet whether one would allow it. Try again."
        case .failed:   return "Microsoft refused this request. TenantKeep couldn't check which roles you could activate, so it doesn't know whether one would allow it. Try again."
        }
    }
}

/// The eligible access a read found, and whether the read was answered at all.
public struct EligibleAccessRead: Sendable, Equatable {
    public let eligible: [EligibleAccess]
    public let read: EligibleRead

    public init(eligible: [EligibleAccess], read: EligibleRead) {
        self.eligible = eligible
        self.read = read
    }

    public static func answered(_ eligible: [EligibleAccess]) -> EligibleAccessRead {
        EligibleAccessRead(eligible: eligible, read: .answered)
    }
    public static let cutOff = EligibleAccessRead(eligible: [], read: .cutOff)
    public static let failed = EligibleAccessRead(eligible: [], read: .failed)
}

/// Live: the current person's role assignment schedule instances, which is exactly their
/// own active roles and needs no directory-wide read.
public struct GraphRoleGate: RoleGateChecking {

    public static let instancesPath = "/roleManagement/directory/roleAssignmentScheduleInstances/filterByCurrentUser(on='principal')"
    /// The read-only scope, so the check goes through the read registration and never
    /// through one that can activate a role. Requested silently: when the organization has
    /// not approved it the gate cannot tell, the runner proceeds, and Microsoft's 403 is
    /// the answer.
    public static let scope = PrivilegedAccessGraph.roleActiveReadScope

    private let graph: GraphClient
    private let privileged: any PrivilegedAccessProviding

    public init(graph: GraphClient, privileged: any PrivilegedAccessProviding) {
        self.graph = graph
        self.privileged = privileged
    }

    /// The scope tried when the organization has not approved the read one: the activation
    /// permission, which reads the same list. An install from before the split has only
    /// this, and so does an organization that approved role activation and not role
    /// status. It is asked for silently, so it is used only where the person already
    /// signed into it, and what it reads is their own roles.
    public static let fallbackScope = PrivilegedAccessGraph.roleActivateScope

    /// Runs `read` with the read-only scope, then once more with the fallback when the
    /// organization has not approved the first.
    ///
    /// A claims challenge is read here as it was before it had an error of its own
    /// (2026-11-25), as consent required: the gate in front of every write does exactly
    /// what it did. `GraphError.isConsentAsBefore` says which.
    private func withEitherScope<T>(_ read: (String) async throws -> T) async throws -> T {
        do {
            return try await read(Self.scope)
        } catch let error as GraphError where error.isConsentAsBefore {
            return try await read(Self.fallbackScope)
        }
    }

    public func activeRoleTemplateIds() async throws -> Set<String> {
        let page = try await withEitherScope { scope in
            try await graph.collection(Instance.self, from: GraphRequest(
                path: Self.instancesPath,
                query: [URLQueryItem(name: "$select", value: "roleDefinitionId,assignmentType,endDateTime")],
                scopes: [scope]), maxPages: 2)
        }
        let now = Date()
        // Built-in role definition ids are the role template ids, the same GUIDs in every
        // tenant, which is what makes a table of required roles possible at all.
        return Set(page.items.compactMap { instance in
            if let end = instance.endDateTime, end < now { return nil }
            return instance.roleDefinitionId?.lowercased()
        })
    }

    public func eligibleAccess() async -> [EligibleAccess] {
        await readEligibleAccess().eligible
    }

    /// `PrivilegedAccessService` throws `noEligibleAccess` for an answered empty list, and
    /// `consentRequired` where PIM is not opted in: both are answers, nothing eligible. A
    /// read cut off, or one that failed for any other reason, is not, and the screen says so
    /// instead of saying the account cannot do this (L5). Until L5 every failure read as
    /// nothing eligible.
    public func readEligibleAccess() async -> EligibleAccessRead {
        do {
            return .answered(try await privileged.eligibleAccess())
        } catch let error as PrivilegedAccessError {
            switch error {
            case .noEligibleAccess, .consentRequired: return .answered([])
            case .cancelled:                          return .cutOff
            default:                                  return .failed
            }
        } catch is CancellationError {
            return .cutOff
        } catch let error as GraphError where error == .cancelled {
            return .cutOff
        } catch let error as URLError where error.code == .cancelled {
            return .cutOff
        } catch {
            return .failed
        }
    }

    /// The person's roles active right now, by name, with when each ends (nil for a
    /// permanent assignment), soonest ending first. For the Apple Watch glance.
    public func activeRoles() async throws -> [ActiveRole] {
        let now = Date()
        let items = try await withEitherScope { scope in
            try await graph.collection(NamedInstance.self, from: GraphRequest(
                path: Self.instancesPath,
                template: "/roleManagement/directory/roleAssignmentScheduleInstances/filterByCurrentUser(principal)?names",
                query: [URLQueryItem(name: "$select", value: "roleDefinitionId,assignmentType,endDateTime"),
                        URLQueryItem(name: "$expand", value: "roleDefinition($select=displayName)")],
                scopes: [scope]), maxPages: 2).items
        }
        return items.compactMap { item in
            if let end = item.endDateTime, end < now { return nil }
            return ActiveRole(name: item.roleDefinition?.displayName ?? "A directory role", endsAt: item.endDateTime,
                              activated: (item.assignmentType ?? "").caseInsensitiveCompare("Activated") == .orderedSame)
        }
        .sorted { ($0.endsAt ?? .distantFuture) < ($1.endsAt ?? .distantFuture) }
    }

    struct Instance: Decodable, Sendable {
        let roleDefinitionId: String?
        let assignmentType: String?
        let endDateTime: Date?
    }

    struct NamedInstance: Decodable, Sendable {
        struct Definition: Decodable, Sendable { let displayName: String? }
        let assignmentType: String?
        let endDateTime: Date?
        let roleDefinition: Definition?
    }
}

/// A role the person holds now. `activated` is true for a PIM activation, false for a
/// standing assignment.
public struct ActiveRole: Sendable, Equatable {
    public let name: String
    public let endsAt: Date?
    public let activated: Bool
    public init(name: String, endsAt: Date?, activated: Bool) {
        self.name = name
        self.endsAt = endsAt
        self.activated = activated
    }
}

/// Decides nothing and offers nothing: for demo mode and for tenants without the PIM opt-in.
public struct NoRoleGate: RoleGateChecking {
    public init() {}
    public func activeRoleTemplateIds() async throws -> Set<String> {
        throw ActionGateError.gateUnavailable
    }
    public func eligibleAccess() async -> [EligibleAccess] { [] }
}

public enum ActionGateError: Error, Sendable, Equatable {
    case gateUnavailable
}
