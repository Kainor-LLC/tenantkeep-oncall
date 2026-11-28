import Foundation

// Managed app configuration. Spec section 8a, decision D9.
//
// An organization pushes settings through an Intune app configuration policy, and iOS
// hands them to the app as a dictionary under `com.apple.configuration.managed`. Every key
// is optional and every default is the safe one, so an app with no policy behaves exactly
// as it did before this existed. The configuration can only take things away or require
// more care: turn a module off, ask for more confirmation, pin the tenant, require the app
// lock. Nothing here can turn on a write the admin did not turn on themselves.
//
// A key with the wrong type or an unknown value is ignored and reported, never guessed at,
// so a typo in a policy shows up in Settings instead of silently doing something else.
//
// Foundation only.

public struct ManagedConfiguration: Sendable, Equatable {

    public static let userDefaultsKey = "com.apple.configuration.managed"

    public enum ConfirmationLevel: String, Sendable, Equatable {
        /// The tiers as designed: sync on a tap, the rest confirmed, destructive actions typed.
        case standard
        /// Every write asks at least once more than standard.
        case strict
    }

    public enum GroupWriteScope: String, Sendable, Equatable {
        case tagged, all, none
    }

    /// Module and feature ids an organization may switch off.
    public static let switchableIds: [String] = [
        "credentials", "privilegedAccess", "people", "tenantPulse", "conditionalAccess",
        "security", "deviceActions", "destructiveActions", "userActions", "groupWrites", "notifications"
    ]

    /// Earlier ids still accepted, mapped to today's. People was Sign-in Triage until 2026-10-26.
    public static let renamedIds: [String: String] = ["signInTriage": "people"]

    public var disabledIds: Set<String> = []
    public var confirmationLevel: ConfirmationLevel = .standard
    public var groupWriteScope: GroupWriteScope = .tagged
    public var groupWriteAdministrativeUnit: String = "Helpdesk Managed Groups"
    public var groupWritePrefix: String?
    /// Lowercase canonical tenant GUID.
    public var tenantPin: String?
    public var appLockRequired = false
    public var breakGlassUPNs: [String] = []
    /// While an Intune app protection policy is in force the phone keeps tenant data off
    /// the Apple Watch, which that policy cannot reach. True lets it through again.
    public var watchAllowed = false

    /// Keys that were present, in the order the Settings summary lists them.
    public private(set) var appliedKeys: [String] = []
    /// Keys present with a type or value the app could not use, with why.
    public private(set) var problems: [String] = []

    public init() {}

    /// True when the organization set anything at all.
    public var isManaged: Bool { !appliedKeys.isEmpty || !problems.isEmpty }

    public func isDisabled(_ id: String) -> Bool { disabledIds.contains(id) }

    // MARK: - parsing

    /// Where the app keeps the settings that arrived through Intune's app channel, beside
    /// the ones iOS delivers for an enrolled device under `userDefaultsKey`.
    public static let appChannelDefaultsKey = "appProtection.managedConfiguration"

    /// The settings from both channels. An enrolled device gets them from iOS; a phone that
    /// is not enrolled gets them through Microsoft's Intune App SDK once an app protection
    /// policy applies. Both belong to the organization, and the configuration can only take
    /// things away or require more care, so each channel is read on its own and, where both
    /// set a key, the stricter of the two is used: modules either turns off stay off, strict
    /// over standard, the app lock required over not, the watch kept empty over allowed,
    /// the narrower group-change scope, and every break-glass account either lists. Where
    /// the two name different tenants the device channel's pin is used, and where they name
    /// a different administrative unit or prefix group changes are off; each clash is
    /// reported. A bad value in one channel is reported and leaves the other's good one.
    public static func parse(device: [String: Any]?, appChannel: [String: Any]?) -> ManagedConfiguration {
        combine(device: parse(device, from: .device), app: parse(appChannel, from: .app))
    }

    /// Where a setting came from, as an administrator names it in Intune.
    public enum Channel: Sendable {
        /// iOS's managed configuration, for an enrolled device.
        case device
        /// Intune's app channel, for a phone with an app protection policy.
        case app

        public var label: String {
            switch self {
            case .device: return "managed devices policy"
            case .app:    return "managed apps policy"
            }
        }
    }

    /// Keys both channels set to values that cannot both hold, in the order they are listed.
    public private(set) var clashes: [String] = []

    /// The keys in the order they are parsed and listed.
    static let keyOrder = ["modules.disabled", "confirmation.level", "groupWrite.scope", "groupWrite.administrativeUnit",
                           "groupWrite.prefix", "tenant.pin", "appLock.required", "breakGlass.upns", "watch.allowed"]

    static func parse(_ dictionary: [String: Any]?, from channel: Channel) -> ManagedConfiguration {
        var config = parse(dictionary)
        config.problems = config.problems.map { $0 + " (" + channel.label + ")" }
        return config
    }

    /// Why a clash matters, in one line. Fixed words and a key name from `keyOrder` only,
    /// so it can go in the support report: neither tenant ID is in it.
    static func clashLine(_ key: String) -> String {
        let both = key + ": the " + Channel.device.label + " and the " + Channel.app.label + " set different values"
        return key == "tenant.pin" ? both + ", so the " + Channel.device.label + "'s is used" : both + ", so group changes are off"
    }

    static func combine(device: ManagedConfiguration, app: ManagedConfiguration) -> ManagedConfiguration {
        var config = ManagedConfiguration()
        var applied = Set(device.appliedKeys).union(app.appliedKeys)
        // The channels that set a key, device first.
        func setting(_ key: String) -> [ManagedConfiguration] {
            [device, app].filter { $0.appliedKeys.contains(key) }
        }

        // A channel that leaves a key out has its default, which is never the stricter.
        config.disabledIds = device.disabledIds.union(app.disabledIds)
        config.confirmationLevel = device.confirmationLevel == .strict || app.confirmationLevel == .strict ? .strict : .standard
        config.appLockRequired = device.appLockRequired || app.appLockRequired

        let watch = setting("watch.allowed").map(\.watchAllowed)
        config.watchAllowed = !watch.isEmpty && watch.allSatisfy { $0 }

        let narrowestFirst: [GroupWriteScope] = [.none, .tagged, .all]
        let scopes = setting("groupWrite.scope").map(\.groupWriteScope)
        if let narrowest = narrowestFirst.first(where: scopes.contains) { config.groupWriteScope = narrowest }

        var upns: [String] = []
        for upn in device.breakGlassUPNs + app.breakGlassUPNs where !upns.contains(upn) { upns.append(upn) }
        config.breakGlassUPNs = upns

        config.tenantPin = device.tenantPin ?? app.tenantPin
        if let one = device.tenantPin, let other = app.tenantPin, one != other { config.clashes.append("tenant.pin") }

        let units = setting("groupWrite.administrativeUnit").map(\.groupWriteAdministrativeUnit)
        if let first = units.first { config.groupWriteAdministrativeUnit = first }
        if Set(units).count > 1 { config.clashes.append("groupWrite.administrativeUnit") }

        config.groupWritePrefix = device.groupWritePrefix ?? app.groupWritePrefix
        if let one = device.groupWritePrefix, let other = app.groupWritePrefix, one != other { config.clashes.append("groupWrite.prefix") }

        if config.clashes.contains(where: { $0.hasPrefix("groupWrite.") }) {
            config.groupWriteScope = .none
            applied.insert("groupWrite.scope")
        }
        config.clashes = keyOrder.filter(config.clashes.contains)

        config.appliedKeys = keyOrder.filter(applied.contains)
        config.problems = device.problems + app.problems + config.clashes.map(clashLine)
        return config
    }

    /// Lines for the support report: the clashes, in fixed words. Empty when there are none.
    public var reportLines: [String] {
        clashes.isEmpty ? [] : ["Managed configuration"] + clashes.map { "  " + Self.clashLine($0) }
    }

    /// The families TenantKeep's keys belong to. A key from Intune's app channel counts as
    /// TenantKeep's only when it begins with one of these.
    public static let keyFamilies = ["modules.", "confirmation.", "groupWrite.", "tenant.", "appLock.", "breakGlass.", "watch."]

    /// One dictionary from what Intune's app channel hands over: a list of dictionaries, one
    /// for each configuration policy that reaches the person, the organization-wide default
    /// marked `__IsDefault`. The default goes in first and the targeted policies over it, in
    /// the order given.
    ///
    /// Only TenantKeep's keys are kept. Intune uses the same channel to configure its own
    /// SDK, with keys no administrator typed (seen on a phone, 2026-11-24, listed in
    /// Settings as "not a TenantKeep setting"), and those are not ours to report. A
    /// mistyped key inside one of TenantKeep's families is still kept, so it is still
    /// reported. Any value that is not a string, a number, a boolean or a list of strings
    /// is left out.
    public static func flatten(_ policies: [[String: Any]]?) -> [String: Any] {
        guard let policies else { return [:] }
        func isDefault(_ policy: [String: Any]) -> Bool { policy["__IsDefault"].flatMap(bool) ?? false }
        var flat: [String: Any] = [:]
        for policy in policies.filter(isDefault) + policies.filter({ !isDefault($0) }) {
            for (key, value) in policy where keyFamilies.contains(where: { key.hasPrefix($0) }) {
                if value is String || value is NSNumber || value is [String] { flat[key] = value }
            }
        }
        return flat
    }

    public static func parse(_ dictionary: [String: Any]?) -> ManagedConfiguration {
        var config = ManagedConfiguration()
        guard let dictionary, !dictionary.isEmpty else { return config }

        if let raw = dictionary["modules.disabled"] {
            if let listed = strings(raw) {
                let ids = listed.map { renamedIds[$0] ?? $0 }
                let known = ids.filter { switchableIds.contains($0) }
                let unknown = ids.filter { !switchableIds.contains($0) }
                config.disabledIds = Set(known)
                config.appliedKeys.append("modules.disabled")
                if !unknown.isEmpty {
                    config.problems.append("modules.disabled: unknown id " + unknown.sorted().joined(separator: ", "))
                }
            } else {
                config.problems.append("modules.disabled: expected a list of module ids")
            }
        }

        if let raw = dictionary["confirmation.level"] {
            if let value = (raw as? String).flatMap({ ConfirmationLevel(rawValue: $0.lowercased()) }) {
                config.confirmationLevel = value
                config.appliedKeys.append("confirmation.level")
            } else {
                config.problems.append("confirmation.level: expected standard or strict")
            }
        }

        if let raw = dictionary["groupWrite.scope"] {
            if let value = (raw as? String).flatMap({ GroupWriteScope(rawValue: $0.lowercased()) }) {
                config.groupWriteScope = value
                config.appliedKeys.append("groupWrite.scope")
            } else {
                config.problems.append("groupWrite.scope: expected tagged, all or none")
            }
        }

        if let raw = dictionary["groupWrite.administrativeUnit"] {
            if let value = (raw as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty, value.count <= 256 {
                config.groupWriteAdministrativeUnit = value
                config.appliedKeys.append("groupWrite.administrativeUnit")
            } else {
                config.problems.append("groupWrite.administrativeUnit: expected a name")
            }
        }

        if let raw = dictionary["groupWrite.prefix"] {
            if let value = (raw as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty, value.count <= 64 {
                config.groupWritePrefix = value
                config.appliedKeys.append("groupWrite.prefix")
            } else {
                config.problems.append("groupWrite.prefix: expected a short prefix")
            }
        }

        if let raw = dictionary["tenant.pin"] {
            if let value = (raw as? String).flatMap(canonicalTenantId) {
                config.tenantPin = value
                config.appliedKeys.append("tenant.pin")
            } else {
                config.problems.append("tenant.pin: expected a tenant ID (a GUID)")
            }
        }

        if let raw = dictionary["appLock.required"] {
            if let value = bool(raw) {
                config.appLockRequired = value
                config.appliedKeys.append("appLock.required")
            } else {
                config.problems.append("appLock.required: expected true or false")
            }
        }

        if let raw = dictionary["breakGlass.upns"] {
            if let values = strings(raw) {
                config.breakGlassUPNs = values.map { $0.lowercased() }
                config.appliedKeys.append("breakGlass.upns")
            } else {
                config.problems.append("breakGlass.upns: expected a list of sign-in addresses")
            }
        }

        if let raw = dictionary["watch.allowed"] {
            if let value = bool(raw) {
                config.watchAllowed = value
                config.appliedKeys.append("watch.allowed")
            } else {
                config.problems.append("watch.allowed: expected true or false")
            }
        }

        let known = Set(keyOrder)
        // Intune adds its own tokens ({{userprincipalname}} and the like) under keys the
        // admin names; anything else unknown is listed so a typo is visible.
        for key in dictionary.keys.sorted() where !known.contains(key) && !key.hasPrefix("IntuneMAM") {
            config.problems.append(key + ": not a TenantKeep setting")
        }
        return config
    }

    // MARK: - presentation

    /// One line per applied setting, for the Settings section, in plain words.
    public var summaryLines: [String] {
        var lines: [String] = []
        for key in appliedKeys {
            switch key {
            case "modules.disabled":
                lines.append(disabledIds.isEmpty ? "No modules turned off" : "Turned off: " + disabledIds.sorted().map(Self.label).joined(separator: ", "))
            case "confirmation.level":
                lines.append(confirmationLevel == .strict ? "Every action asks for extra confirmation" : "Standard confirmation")
            case "groupWrite.scope":
                lines.append("Group changes: " + groupWriteScope.rawValue)
            case "groupWrite.administrativeUnit":
                lines.append("Helpdesk administrative unit: " + groupWriteAdministrativeUnit)
            case "groupWrite.prefix":
                lines.append("Helpdesk group prefix: " + (groupWritePrefix ?? ""))
            case "tenant.pin":
                lines.append("Limited to one organization")
            case "appLock.required":
                lines.append(appLockRequired ? "App lock required" : "App lock up to you")
            case "breakGlass.upns":
                lines.append(breakGlassUPNs.count == 1 ? "1 break-glass account watched" : "\(breakGlassUPNs.count) break-glass accounts watched")
            case "watch.allowed":
                lines.append(watchAllowed ? "Apple Watch allowed under app protection" : "Apple Watch kept empty under app protection")
            default:
                break
            }
        }
        return lines
    }

    public static func label(_ id: String) -> String {
        switch id {
        case "credentials":       return "LAPSlock"
        case "privilegedAccess":  return "Privileged Access"
        case "people":            return "People"
        case "tenantPulse":       return "Tenant Pulse"
        case "conditionalAccess": return "Conditional Access"
        case "security":          return "Security"
        case "deviceActions":     return "Device actions"
        case "destructiveActions": return "Retire and wipe"
        case "userActions":       return "User actions"
        case "groupWrites":       return "Group changes"
        case "notifications":     return "Notifications"
        default:                  return id
        }
    }

    // MARK: - helpers

    /// A list arrives as an array from a plist-style policy and as a comma-separated string
    /// from the key-value designer; both are accepted.
    static func strings(_ raw: Any) -> [String]? {
        let values: [String]
        if let array = raw as? [String] {
            values = array
        } else if let array = raw as? [Any], array.allSatisfy({ $0 is String }) {
            values = array.compactMap { $0 as? String }
        } else if let string = raw as? String {
            values = string.split(separator: ",").map(String.init)
        } else {
            return nil
        }
        return values.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    /// A boolean arrives as a Bool, a number, or the strings true and false.
    static func bool(_ raw: Any) -> Bool? {
        if let value = raw as? Bool { return value }
        if let value = raw as? NSNumber { return value.boolValue }
        if let value = raw as? String {
            switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            case "true", "yes", "1": return true
            case "false", "no", "0": return false
            default: return nil
            }
        }
        return nil
    }

    /// Exact D-format GUID, lowercased; the same rule the auth layer's tenant pin uses.
    static func canonicalTenantId(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard value.count == 36 else { return nil }
        for (index, ch) in value.enumerated() {
            if [8, 13, 18, 23].contains(index) {
                guard ch == "-" else { return nil }
            } else {
                guard ch.isHexDigit else { return nil }
            }
        }
        return value
    }
}
