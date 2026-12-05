import Foundation

// What the read registration holds, against what On-Call asks it for (V2.1-ITEM9-PLANS.md,
// part 9b, Kainor-LLC/LAPSlock issue 2).
//
// Entra puts every delegated permission an organization granted a registration into its
// tokens, whatever the request named (`AppRegistration`'s header), so the permissions a
// sign-in comes back with say what the organization approved. An organization that left
// out BitLocker today learns it only when a Windows device's screen opens. This turns the
// granted list into the areas a person would recognize, for a banner after sign-in.
//
// Pure, and nothing calls it yet. It stores nothing and sends nothing.

/// A part of the product that one or more read permissions serve, named as a person on call
/// would recognize it. Every permission in `AppRegistration.read.scopes` belongs to exactly
/// one area, and a test fails when the list grows a permission with no area.
public enum ReadPermissionArea: String, CaseIterable, Sendable {
    case devices
    case lapsPasswords
    case bitLockerKeys
    case people
    case signInLogs
    case policies
    case tenantPulse
    case security
    case pimRoles

    /// The short name, for a banner's sentence.
    public var name: String {
        switch self {
        case .devices:       return "devices"
        case .lapsPasswords: return "LAPS passwords"
        case .bitLockerKeys: return "BitLocker recovery keys"
        case .people:        return "user accounts"
        case .signInLogs:    return "sign-in logs"
        case .policies:      return "Conditional Access policies"
        case .tenantPulse:   return "Tenant Pulse"
        case .security:      return "security incidents"
        case .pimRoles:      return "PIM roles"
        }
    }

    /// The read permissions this area needs, spelled as `AppRegistration.read.scopes` spells
    /// them. The grouping follows the comments in that list.
    public var permissions: [String] {
        switch self {
        case .devices:
            return ["DeviceManagementManagedDevices.Read.All", "Device.Read.All"]
        case .lapsPasswords:
            return ["DeviceLocalCredential.ReadBasic.All", "DeviceLocalCredential.Read.All"]
        case .bitLockerKeys:
            return ["BitLockerKey.ReadBasic.All", "BitLockerKey.Read.All"]
        case .people:
            return ["User.ReadBasic.All", "User.Read.All", "IdentityRiskyUser.Read.All"]
        case .signInLogs:
            return ["AuditLog.Read.All"]
        case .policies:
            // Conditional Access and the other policies, and the directory names they refer to.
            return ["Policy.Read.All", "Directory.Read.All"]
        case .tenantPulse:
            return ["ServiceHealth.Read.All", "ServiceMessage.Read.All", "Application.Read.All",
                    "DeviceManagementServiceConfig.Read.All", "SecurityEvents.Read.All"]
        case .security:
            return ["SecurityIncident.Read.All", "ThreatHunting.Read.All"]
        case .pimRoles:
            return ["RoleAssignmentSchedule.Read.Directory", "RoleEligibilitySchedule.Read.Directory",
                    "RoleManagementPolicy.Read.Directory", "PrivilegedAssignmentSchedule.Read.AzureADGroup",
                    "PrivilegedEligibilitySchedule.Read.AzureADGroup", "RoleManagementPolicy.Read.AzureADGroup"]
        }
    }

    /// The area a permission belongs to, in any casing, with or without Graph's address.
    public static func area(of permission: String) -> ReadPermissionArea? {
        let wanted = ReadPermissionCheck.normalize(permission)
        return allCases.first { area in area.permissions.contains { ReadPermissionCheck.normalize($0) == wanted } }
    }
}

/// What the read registration's granted permissions say about On-Call's share of it.
public enum ReadPermissionCheck: Sendable, Equatable {
    /// Every permission On-Call asks the read registration for was granted.
    case allGranted
    /// Some were not, grouped into areas, in `ReadPermissionArea`'s order, each once.
    case missing([ReadPermissionArea])
    /// The list cannot be trusted: it was empty, or it lacked a permission the sign-in itself
    /// asks for, which a sign-in that succeeded must hold. Never read as missing.
    case unknown

    /// Compares what Microsoft says was granted with `AppRegistration.read.scopes`.
    ///
    /// - Parameter granted: the permissions as Entra returns them, in any casing, with or
    ///   without `https://graph.microsoft.com/` in front. An element may hold several,
    ///   separated by spaces, as a token's `scp` claim does. Permissions On-Call does not ask
    ///   the read registration for, TenantKeep Posture's among them, are ignored.
    public static func check(granted: [String]) -> ReadPermissionCheck {
        let held = Set(granted.flatMap { $0.split(whereSeparator: \.isWhitespace) }.map { normalize(String($0)) })
        guard !held.isEmpty,
              SignInScopes.all.allSatisfy({ held.contains(normalize($0)) })
        else { return .unknown }
        let absent = AppRegistration.read.scopes.filter { !held.contains(normalize($0)) }
        if absent.isEmpty { return .allGranted }
        let areas = Set(absent.compactMap(ReadPermissionArea.area(of:)))
        return .missing(ReadPermissionArea.allCases.filter(areas.contains))
    }

    /// The banner's sentence, or nil when nothing is known to be missing.
    public var sentence: String? {
        guard case .missing(let areas) = self else { return nil }
        return Self.sentence(for: areas)
    }

    /// "Your organization hasn't approved BitLocker recovery keys and sign-in logs for
    /// TenantKeep." One area, two joined by "and", three or more as "a, b and c". Nil for
    /// no areas, which has no sentence.
    public static func sentence(for areas: [ReadPermissionArea]) -> String? {
        guard !areas.isEmpty else { return nil }
        return "Your organization hasn't approved " + list(areas.map(\.name)) + " for TenantKeep."
    }

    static func list(_ names: [String]) -> String {
        switch names.count {
        case 0: return ""
        case 1: return names[0]
        default: return names.dropLast().joined(separator: ", ") + " and " + names[names.count - 1]
        }
    }

    /// Lowercased, because Microsoft writes `BitlockerKey.Read.All` for what its reference
    /// calls `BitLockerKey.Read.All`, and without Graph's address in front.
    static func normalize(_ permission: String) -> String {
        let prefix = "https://graph.microsoft.com/"
        let lowered = permission.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lowered.hasPrefix(prefix) ? String(lowered.dropFirst(prefix.count)) : lowered
    }
}
