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
        "credentials", "privilegedAccess", "people", "groups", "tenantPulse", "conditionalAccess",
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
    /// True turns off Send Feedback's sending from the app: the screen offers email only.
    public var feedbackDisabled = false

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

    /// The same, with the app channel as the several policies Intune hands over, as
    /// `appChannelPolicies` keeps them. The policies are combined with each other by the
    /// same rules first, so one policy cannot loosen what another set: where two name
    /// different tenants the default policy's pin is used (or the first listed, when the
    /// default sets none), and where two name a different administrative unit or prefix
    /// group changes are off. Then that is combined with the device channel.
    public static func parse(device: [String: Any]?, appPolicies: [[String: Any]]) -> ManagedConfiguration {
        combine(device: parse(device, from: .device), app: parseAppPolicies(appPolicies))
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

    /// Two settings for one key that cannot both hold.
    struct Clash: Sendable, Equatable {
        enum Between: Sendable, Equatable {
            /// The managed devices policy and the managed apps policies.
            case channels
            /// Two of the managed apps policies. True when the pin kept is the default policy's.
            case appPolicies(defaultKept: Bool)
        }
        let key: String
        let between: Between
    }

    var clashEntries: [Clash] = []

    /// Keys set to values that cannot both hold, each once, in the order they are listed.
    public var clashes: [String] {
        Self.keyOrder.filter { key in clashEntries.contains { $0.key == key } }
    }

    /// The keys in the order they are parsed and listed.
    static let keyOrder = ["modules.disabled", "confirmation.level", "groupWrite.scope", "groupWrite.administrativeUnit",
                           "groupWrite.prefix", "tenant.pin", "appLock.required", "breakGlass.upns", "watch.allowed",
                           "feedback.disabled"]

    static func parse(_ dictionary: [String: Any]?, from channel: Channel) -> ManagedConfiguration {
        var config = parse(dictionary)
        config.problems = config.problems.map { $0 + " (" + channel.label + ")" }
        return config
    }

    /// The marker `appChannelPolicies` leaves on the organization-wide default policy.
    static let defaultMarker = "__IsDefault"

    static func parseAppPolicies(_ policies: [[String: Any]]) -> ManagedConfiguration {
        let parsed = policies.map { policy in
            parse(policy.filter { $0.key != defaultMarker }, from: .app)
        }
        let isDefault = policies.map { $0[defaultMarker].flatMap(bool) ?? false }
        var config = combine(parsed) { key, firstSetter in
            Clash(key: key, between: .appPolicies(defaultKept: isDefault[firstSetter]))
        }
        // Two policies with the same mistake give the same line; Settings lists each once.
        var seen = Set<String>()
        config.problems = config.problems.filter { seen.insert($0).inserted }
        return config
    }

    /// Why a clash matters, in one line. Fixed words and a key name from `keyOrder` only,
    /// so it can go in the support report: neither tenant ID is in it.
    static func clashLine(_ clash: Clash) -> String {
        let key = clash.key
        let pinOutcome: String
        let both: String
        switch clash.between {
        case .channels:
            both = key + ": the " + Channel.device.label + " and the " + Channel.app.label + " set different values"
            pinOutcome = ", so the " + Channel.device.label + "'s is used"
        case .appPolicies(let defaultKept):
            both = key + ": two " + Channel.app.label.replacingOccurrences(of: "policy", with: "policies") + " set different values"
            pinOutcome = defaultKept ? ", so the default policy's is used" : ", so the first one listed is used"
        }
        return key == "tenant.pin" ? both + pinOutcome : both + ", so group changes are off"
    }

    static func combine(device: ManagedConfiguration, app: ManagedConfiguration) -> ManagedConfiguration {
        combine([device, app]) { key, _ in Clash(key: key, between: .channels) }
    }

    /// Combines settings key by key to the stricter value. For the keys that cannot be
    /// combined, the first source that sets one is kept: the device channel before the app
    /// channel, the default app policy before the targeted ones. `clash` names a clash on a
    /// key, given the index of the source whose value was kept.
    static func combine(_ sources: [ManagedConfiguration], clash: (String, Int) -> Clash) -> ManagedConfiguration {
        var config = ManagedConfiguration()
        var applied = Set(sources.flatMap(\.appliedKeys))
        var found: [Clash] = []
        // The sources that set a key, in order.
        func setting(_ key: String) -> [ManagedConfiguration] {
            sources.filter { $0.appliedKeys.contains(key) }
        }
        func firstSetting(_ key: String) -> Int {
            sources.firstIndex { $0.appliedKeys.contains(key) } ?? 0
        }

        // A source that leaves a key out has its default, which is never the stricter.
        config.disabledIds = sources.reduce(into: Set<String>()) { $0.formUnion($1.disabledIds) }
        config.confirmationLevel = sources.contains { $0.confirmationLevel == .strict } ? .strict : .standard
        config.appLockRequired = sources.contains { $0.appLockRequired }
        config.feedbackDisabled = sources.contains { $0.feedbackDisabled }

        let watch = setting("watch.allowed").map(\.watchAllowed)
        config.watchAllowed = !watch.isEmpty && watch.allSatisfy { $0 }

        let narrowestFirst: [GroupWriteScope] = [.none, .tagged, .all]
        let scopes = setting("groupWrite.scope").map(\.groupWriteScope)
        if let narrowest = narrowestFirst.first(where: scopes.contains) { config.groupWriteScope = narrowest }

        var upns: [String] = []
        for upn in sources.flatMap(\.breakGlassUPNs) where !upns.contains(upn) { upns.append(upn) }
        config.breakGlassUPNs = upns

        let pins = setting("tenant.pin").compactMap(\.tenantPin)
        config.tenantPin = pins.first
        if Set(pins).count > 1 { found.append(clash("tenant.pin", firstSetting("tenant.pin"))) }

        let units = setting("groupWrite.administrativeUnit").map(\.groupWriteAdministrativeUnit)
        if let first = units.first { config.groupWriteAdministrativeUnit = first }
        if Set(units).count > 1 { found.append(clash("groupWrite.administrativeUnit", firstSetting("groupWrite.administrativeUnit"))) }

        let prefixes = setting("groupWrite.prefix").compactMap(\.groupWritePrefix)
        config.groupWritePrefix = prefixes.first
        if Set(prefixes).count > 1 { found.append(clash("groupWrite.prefix", firstSetting("groupWrite.prefix"))) }

        if found.contains(where: { $0.key.hasPrefix("groupWrite.") }) {
            config.groupWriteScope = .none
            applied.insert("groupWrite.scope")
        }
        found = keyOrder.flatMap { key in found.filter { $0.key == key } }

        config.appliedKeys = keyOrder.filter(applied.contains)
        config.clashEntries = sources.flatMap(\.clashEntries) + found
        config.problems = sources.flatMap(\.problems) + found.map(clashLine)
        return config
    }

    /// Lines for the support report: the clashes, in fixed words. Empty when there are none.
    public var reportLines: [String] {
        clashEntries.isEmpty ? [] : ["Managed configuration"] + clashEntries.map { "  " + Self.clashLine($0) }
    }

    /// The families TenantKeep's keys belong to. A key from Intune's app channel counts as
    /// TenantKeep's only when it begins with one of these.
    public static let keyFamilies = ["modules.", "confirmation.", "groupWrite.", "tenant.", "appLock.", "breakGlass.", "watch.", "feedback."]

    /// What to keep from what Intune's app channel hands over: a list of dictionaries, one
    /// for each configuration policy that reaches the person, the organization-wide default
    /// marked `__IsDefault`. Each policy is kept on its own, so `parse(device:appPolicies:)`
    /// can combine them to the stricter value; the default goes first, still marked, and the
    /// targeted policies after it in the order given. A policy with none of TenantKeep's keys
    /// is left out.
    ///
    /// Only TenantKeep's keys are kept. Intune uses the same channel to configure its own
    /// SDK, with keys no administrator typed (seen on a phone, 2026-11-24, listed in
    /// Settings as "not a TenantKeep setting"), and those are not ours to report. A
    /// mistyped key inside one of TenantKeep's families is still kept, so it is still
    /// reported. Any value that is not a string, a number, a boolean or a list of strings
    /// is left out.
    public static func appChannelPolicies(_ policies: [[String: Any]]?) -> [[String: Any]] {
        guard let policies else { return [] }
        func isDefault(_ policy: [String: Any]) -> Bool { policy[defaultMarker].flatMap(bool) ?? false }
        var kept: [[String: Any]] = []
        for policy in policies.filter(isDefault) + policies.filter({ !isDefault($0) }) {
            var ours: [String: Any] = [:]
            for (key, value) in policy where keyFamilies.contains(where: { key.hasPrefix($0) }) {
                if value is String || value is NSNumber || value is [String] { ours[key] = value }
            }
            guard !ours.isEmpty else { continue }
            if isDefault(policy) { ours[defaultMarker] = true }
            kept.append(ours)
        }
        return kept
    }

    /// The configuration keys `appChannelPolicies` kept, sorted, as the app's trace lists them:
    /// TenantKeep's keys only, without the `__IsDefault` marker it adds, which no
    /// administrator set.
    public static func keptKeyNames(_ kept: [[String: Any]]) -> [String] {
        Set(kept.flatMap(\.keys)).subtracting([defaultMarker]).sorted()
    }

    /// The app channel's policies as the app keeps them in its defaults. An earlier build
    /// kept one dictionary, already flattened; that still reads, as one policy, until the
    /// app channel is next read.
    public static func storedAppPolicies(_ stored: Any?) -> [[String: Any]] {
        if let list = stored as? [[String: Any]] { return list }
        if let list = stored as? [Any] { return list.compactMap { $0 as? [String: Any] } }
        if let one = stored as? [String: Any], !one.isEmpty { return [one] }
        return []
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

        if let raw = dictionary["feedback.disabled"] {
            if let value = bool(raw) {
                config.feedbackDisabled = value
                config.appliedKeys.append("feedback.disabled")
            } else {
                config.problems.append("feedback.disabled: expected true or false")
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
            case "feedback.disabled":
                lines.append(feedbackDisabled ? "Feedback by email only" : "Feedback from the app allowed")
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
        case "groups":            return "Groups"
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
