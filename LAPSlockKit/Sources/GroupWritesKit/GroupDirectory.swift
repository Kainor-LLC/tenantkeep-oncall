import Foundation
import AuthKit

// The Groups module's package half (GROUPS-MODULE-PLAN.md, loop G1): every group in the
// tenant as a directory, the way People loads every person (SignInTriageKit's
// PeopleDirectory.swift and DirectoryFill are the model).
//
//   GET /groups?$select=...&$top=999                         Directory.Read.All
//   GET /groups?$search="displayName:..." OR "description:..."  Directory.Read.All, advanced
//   GET /groups/{id}/members, /groups/{id}/owners            Directory.Read.All
//   GET /groups/{id}/members?$search=...                     Directory.Read.All, advanced
//
// All through the read-only registration, which already holds Directory.Read.All. Only the
// member changes go through TenantKeep Group Membership (GroupMember.ReadWrite.All). No
// read here can change a group, and nothing asks for Group.ReadWrite.All.
//
// The first page shows at once and the rest pages in behind it. Search filters what is
// loaded on every keystroke and, while the list is still arriving or stopped at its cap,
// asks Graph for what is not loaded yet, so "no group matches" is never said about a group
// that exists. Kept in memory only, by the screen's model.

// MARK: - what kind of group

/// The four kinds Entra lists, for the row and the filter.
public enum GroupKind: String, Sendable, Equatable, CaseIterable, Identifiable {
    case security, microsoft365, distribution, mailEnabledSecurity

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .security:            return "Security"
        case .microsoft365:        return "Microsoft 365"
        case .distribution:        return "Distribution"
        case .mailEnabledSecurity: return "Mail-enabled security"
        }
    }
}

extension DirectoryGroup {

    /// What a row in the list needs. `assignedLicenses` is left to the group's own read
    /// (`pageFields`), which the decision on its page is made from.
    public static let listFields = [
        "id", "displayName", "description", "groupTypes", "securityEnabled", "mailEnabled",
        "membershipRule", "membershipRuleProcessingState", "onPremisesSyncEnabled", "isAssignableToRole",
        "resourceProvisioningOptions", "mail", "createdDateTime"
    ]

    /// The group's page: the list's fields and the licences it assigns.
    public static let pageFields = listFields + ["assignedLicenses"]

    /// Unified is Microsoft 365, whatever else is set. Otherwise mail and security decide:
    /// mail without security is a distribution list, both is a mail-enabled security group.
    public var kind: GroupKind {
        if isMicrosoft365 { return .microsoft365 }
        let mail = mailEnabled ?? false
        let security = securityEnabled ?? false
        if mail { return security ? .mailEnabledSecurity : .distribution }
        return .security
    }

    /// The badges a row shows from the group's own properties: dynamic, synced,
    /// role-assignable and Teams. The ones that need a read of their own (Conditional
    /// Access, PIM, app access) are on the group's page.
    public var listBadges: [GroupBadge] {
        var out: [GroupBadge] = []
        if isDynamic { out.append(.dynamic) }
        if isSynced { out.append(.synced) }
        if isRoleAssignable { out.append(.roleAssignable) }
        if isTeam { out.append(.teams) }
        return out
    }

    /// A dynamic group whose rule Entra has stopped applying.
    public var ruleIsPaused: Bool { membershipRuleProcessingState?.caseInsensitiveCompare("Paused") == .orderedSame }

    public var created: Date? { createdDateTime.flatMap(GraphDates.parse) }
}

// MARK: - a member or an owner

/// Someone or something in a group: members can be people, groups, devices and service
/// principals; owners are people or service principals.
public struct DirectoryMember: Sendable, Equatable, Identifiable, Decodable {
    public enum Kind: String, Sendable, Equatable {
        case person, group, device, servicePrincipal, other
    }

    public let id: String
    /// Graph's `@odata.type`, such as `#microsoft.graph.user`.
    public let odataType: String?
    public let displayName: String?
    public let userPrincipalName: String?
    public let mail: String?

    enum CodingKeys: String, CodingKey {
        case id, displayName, userPrincipalName, mail
        case odataType = "@odata.type"
    }

    public static let selectFields = ["id", "displayName", "userPrincipalName", "mail"]

    public init(id: String, odataType: String? = "#microsoft.graph.user", displayName: String?,
                userPrincipalName: String? = nil, mail: String? = nil) {
        self.id = id
        self.odataType = odataType
        self.displayName = displayName
        self.userPrincipalName = userPrincipalName
        self.mail = mail
    }

    public var kind: Kind {
        switch odataType?.lowercased() {
        case "#microsoft.graph.user":             return .person
        case "#microsoft.graph.group":            return .group
        case "#microsoft.graph.device":           return .device
        case "#microsoft.graph.serviceprincipal": return .servicePrincipal
        default:                                  return .other
        }
    }

    public var isPerson: Bool { kind == .person }

    /// What the row shows as the name.
    public var title: String { displayName ?? userPrincipalName ?? id }

    /// The person, for a change to the group, labelled as a person's page labels them.
    /// Nil for anything that is not a person.
    public var asGroupMember: GroupMember? {
        isPerson ? GroupMember(userId: id, label: displayName ?? userPrincipalName ?? id) : nil
    }

    /// The person or the device, for a change from the group's page (G3). Nil for a nested
    /// group, an app or a contact, which are changed in Entra.
    public var asChangeableMember: GroupMember? {
        switch kind {
        case .person: return asGroupMember
        case .device: return GroupMember(userId: id, label: title, kind: .device)
        case .group, .servicePrincipal, .other: return nil
        }
    }

    /// What the member is, for its row, when it is not a person.
    public var kindLabel: String {
        switch kind {
        case .person:           return "Person"
        case .group:            return "Group"
        case .device:           return "Device"
        case .servicePrincipal: return "App"
        case .other:            return "Other"
        }
    }
}

// MARK: - a device to add

/// One of the organization's Entra devices, as a search to add devices to a group finds it:
/// GET /devices through the read-only registration's Directory.Read.All (G3). `id` is the
/// device's directory object id, which is what a group's members name, never the Intune
/// managed device id or the device's own `deviceId`.
public struct DirectoryDevice: Sendable, Equatable, Identifiable, Decodable {
    public let id: String
    public let displayName: String?
    public let operatingSystem: String?
    public let operatingSystemVersion: String?
    /// `AzureAd`, `ServerAd` or `Workplace`, as Graph has it.
    public let trustType: String?
    public let accountEnabled: Bool?

    public static let selectFields = ["id", "displayName", "operatingSystem", "operatingSystemVersion", "trustType", "accountEnabled"]

    public init(id: String, displayName: String?, operatingSystem: String? = nil, operatingSystemVersion: String? = nil,
                trustType: String? = nil, accountEnabled: Bool? = true) {
        self.id = id
        self.displayName = displayName
        self.operatingSystem = operatingSystem
        self.operatingSystemVersion = operatingSystemVersion
        self.trustType = trustType
        self.accountEnabled = accountEnabled
    }

    public var name: String { displayName ?? id }

    /// How the device is joined, in Entra's words. Nil when Graph did not say.
    public var trustLabel: String? {
        switch trustType?.lowercased() {
        case "azuread":   return "Microsoft Entra joined"
        case "serverad":  return "Microsoft Entra hybrid joined"
        case "workplace": return "Microsoft Entra registered"
        case nil, "":     return nil
        default:          return trustType
        }
    }

    /// False only when Graph says the device is disabled.
    public var isEnabled: Bool { accountEnabled ?? true }

    /// The device's line under its name: operating system, how it is joined, and whether it
    /// is disabled.
    public var detail: String {
        let system = [operatingSystem, operatingSystemVersion].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " ")
        return ([system.isEmpty ? nil : system, trustLabel, isEnabled ? "Enabled" : "Disabled"].compactMap { $0 }).joined(separator: ", ")
    }

    /// The device, for a change to the group.
    public var asGroupMember: GroupMember { GroupMember(userId: id, label: name, kind: .device) }

    /// The device as a group's member list has it, for the page to show once it is added.
    public var asDirectoryMember: DirectoryMember { DirectoryMember(id: id, odataType: "#microsoft.graph.device", displayName: name) }
}

// MARK: - pages

/// One page of a list, and where the next one is. Nil at the end.
public struct GroupListPage<Item: Sendable>: Sendable {
    public let items: [Item]
    public let next: URL?

    public init(items: [Item], next: URL?) {
        self.items = items
        self.next = next
    }
}

public typealias GroupDirectoryPage = GroupListPage<DirectoryGroup>
public typealias GroupMemberPage = GroupListPage<DirectoryMember>

// MARK: - search

/// Something in one of the Groups module's lists, with what search and the order need
/// folded once, when the page arrives, rather than on every keystroke.
public protocol GroupListEntry: Sendable, Identifiable where ID == String {
    /// The folded name: the list's order.
    var sortKey: String { get }
    /// Every folded field a search matches.
    var fields: [String] { get }
}

/// A group in the list.
public struct GroupEntry: GroupListEntry, Equatable {
    public let group: DirectoryGroup
    public var id: String { group.id }
    public let kind: GroupKind
    public let sortKey: String
    public let fields: [String]

    public init(_ group: DirectoryGroup) {
        self.group = group
        kind = group.kind
        let name = GroupListSearch.fold(group.displayName ?? "")
        sortKey = name.isEmpty ? GroupListSearch.fold(group.id) : name
        fields = [name, GroupListSearch.fold(group.mail ?? ""), GroupListSearch.fold(group.description ?? "")]
            .filter { !$0.isEmpty }
    }
}

/// A member or owner in a group's list.
public struct MemberEntry: GroupListEntry, Equatable {
    public let member: DirectoryMember
    public var id: String { member.id }
    public let sortKey: String
    public let fields: [String]

    public init(_ member: DirectoryMember) {
        self.member = member
        let name = GroupListSearch.fold(member.displayName ?? "")
        let upn = GroupListSearch.fold(member.userPrincipalName ?? "")
        sortKey = name.isEmpty ? (upn.isEmpty ? GroupListSearch.fold(member.id) : upn) : name
        fields = [name, upn, GroupListSearch.fold(member.mail ?? "")].filter { !$0.isEmpty }
    }
}

/// The same search People has, over groups and over a group's members: every word typed
/// must match a field; those starting with the first word come first, each in name order.
public enum GroupListSearch {

    public static func fold(_ s: String) -> String {
        s.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
    }

    public static func groups(_ groups: [DirectoryGroup]) -> [GroupEntry] {
        groups.map(GroupEntry.init).sorted(by: inNameOrder)
    }

    public static func members(_ members: [DirectoryMember]) -> [MemberEntry] {
        members.map(MemberEntry.init).sorted(by: inNameOrder)
    }

    /// Name order: the folded name, then the id, so equal names keep one order everywhere.
    public static func inNameOrder<E: GroupListEntry>(_ a: E, _ b: E) -> Bool {
        if a.sortKey != b.sortKey { return a.sortKey < b.sortKey }
        return a.id < b.id
    }

    /// Adds entries to a list already in name order, leaving out any already in it (a
    /// search answer can name a group the fill brings in later, and the other way round).
    public static func merged<E: GroupListEntry>(_ sorted: [E], adding newcomers: [E]) -> [E] {
        let have = Set(sorted.map(\.id))
        var seen = Set<String>()
        let fresh = newcomers.filter { !have.contains($0.id) && seen.insert($0.id).inserted }
        return merge(sorted, fresh.sorted(by: inNameOrder), by: inNameOrder)
    }

    /// Everything matching every word typed. An empty query is everything.
    public static func filter<E: GroupListEntry>(_ entries: [E], query: String) -> [E] {
        let words = fold(query).split(whereSeparator: \.isWhitespace).map(String.init)
        guard !words.isEmpty else { return entries }
        var first: [E] = []
        var rest: [E] = []
        for entry in entries {
            guard words.allSatisfy({ word in entry.fields.contains { $0.contains(word) } }) else { continue }
            if startsWith(entry, words[0]) { first.append(entry) } else { rest.append(entry) }
        }
        return first + rest
    }

    /// Groups of one kind matching the query. Nil is every kind.
    public static func filter(_ entries: [GroupEntry], query: String, kind: GroupKind?) -> [GroupEntry] {
        let ofKind = kind.map { k in entries.filter { $0.kind == k } } ?? entries
        return filter(ofKind, query: query)
    }

    private static func startsWith<E: GroupListEntry>(_ entry: E, _ word: String) -> Bool {
        entry.fields.contains { field in
            field.hasPrefix(word) || field.split(separator: " ").contains { $0.hasPrefix(word) }
        }
    }

    private static func merge<T>(_ a: [T], _ b: [T], by before: (T, T) -> Bool) -> [T] {
        guard !b.isEmpty else { return a }
        guard !a.isEmpty else { return b }
        var out: [T] = []
        out.reserveCapacity(a.count + b.count)
        var i = 0
        var j = 0
        while i < a.count, j < b.count {
            if before(b[j], a[i]) {
                out.append(b[j])
                j += 1
            } else {
                out.append(a[i])
                i += 1
            }
        }
        out.append(contentsOf: a[i...])
        out.append(contentsOf: b[j...])
        return out
    }
}

// MARK: - the fill

/// Pages a list to the end, or to the cap, calling back after every page: the group
/// directory, a group's members, a group's owners. DirectoryFill's rules, on `GraphError`.
///
/// A page that fails for a passing reason (a dropped connection, a 5xx, a 429) is asked for
/// again as `FillRetry` says. A page that fails four times, or for a lasting reason, stops
/// the fill with what is loaded, and says where it stopped so it can carry on from there.
/// Microsoft's end of the session is a lasting reason, carried in `failed` as Graph said it
/// (`GraphError.sessionEnded`), so the screen says the sign-in ended (M4).
public enum GroupListFill {

    /// Before stopping. Beyond this the list says it is not everything, and search asks
    /// Graph for what is not loaded.
    public static let defaultMaxItems = 50_000

    public enum Outcome: Sendable, Equatable {
        case complete
        /// Stopped at the cap with pages remaining, the next of them at `next`.
        case capped(next: URL)
        case cancelled
        /// A page failed after its retries. What loaded is kept, and `next` is the page that
        /// failed, to carry on from. Nil when there is nothing to carry on from: the first
        /// page failed, or Graph refused the next-page link itself (a 4xx about the request).
        case failed(GraphError, next: URL?)
    }

    /// - from: where to carry on, a stopped fill's `next`. Nil reads from the first page.
    /// - loaded: how many are already on screen. A fill that carries on counts them against
    ///   the cap, and one that stopped at the cap is given another cap's worth.
    /// - page: one page, after the link given (nil for the first).
    public static func run<Item: Sendable>(
        from start: URL? = nil,
        loaded: Int = 0,
        maxItems: Int = defaultMaxItems,
        sleep: @Sendable (TimeInterval) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
        page: @Sendable (URL?) async throws -> GroupListPage<Item>,
        onPage: @Sendable (_ added: [Item], _ total: Int) async -> Void
    ) async -> Outcome {
        var next = start
        var total = max(0, loaded)
        let cap = total >= maxItems ? total + maxItems : maxItems
        var failures = 0
        var started = false
        while total < cap {
            if Task.isCancelled { return .cancelled }
            if started && next == nil { return .complete }
            do {
                let answer = try await page(next)
                started = true
                failures = 0
                next = answer.next
                total += answer.items.count
                await onPage(answer.items, total)
            } catch is CancellationError {
                return .cancelled
            } catch let error as GraphError {
                if error == .cancelled { return .cancelled }
                failures += 1
                guard let problem = error.fillRetryProblem,
                      let wait = FillRetry.wait(after: problem, failures: failures) else {
                    return .failed(error, next: error.refusesTheLink ? nil : next)
                }
                do {
                    try await sleep(wait)
                } catch {
                    return .cancelled
                }
            } catch {
                return .failed(.transport(status: -1), next: next)
            }
        }
        if let next { return .capped(next: next) }
        return .complete
    }

    /// The group directory, from `provider`.
    public static func directory(
        _ provider: any GroupDirectoryProviding,
        from start: URL? = nil,
        loaded: Int = 0,
        maxItems: Int = defaultMaxItems,
        sleep: @Sendable (TimeInterval) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
        onPage: @Sendable (_ added: [DirectoryGroup], _ total: Int) async -> Void
    ) async -> Outcome {
        await run(from: start, loaded: loaded, maxItems: maxItems, sleep: sleep,
                  page: { try await provider.directoryPage(after: $0) }, onPage: onPage)
    }

    /// A group's members, from `provider`.
    public static func members(
        of groupId: String,
        _ provider: any GroupDirectoryProviding,
        from start: URL? = nil,
        loaded: Int = 0,
        maxItems: Int = defaultMaxItems,
        sleep: @Sendable (TimeInterval) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
        onPage: @Sendable (_ added: [DirectoryMember], _ total: Int) async -> Void
    ) async -> Outcome {
        await run(from: start, loaded: loaded, maxItems: maxItems, sleep: sleep,
                  page: { try await provider.membersPage(of: groupId, after: $0) }, onPage: onPage)
    }

    /// A group's owners, from `provider`. Entra allows a group at most a hundred owners, so
    /// this is one page in practice; it pages anyway, as Graph might.
    public static func owners(
        of groupId: String,
        _ provider: any GroupDirectoryProviding,
        from start: URL? = nil,
        loaded: Int = 0,
        maxItems: Int = defaultMaxItems,
        sleep: @Sendable (TimeInterval) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
        onPage: @Sendable (_ added: [DirectoryMember], _ total: Int) async -> Void
    ) async -> Outcome {
        await run(from: start, loaded: loaded, maxItems: maxItems, sleep: sleep,
                  page: { try await provider.ownersPage(of: groupId, after: $0) }, onPage: onPage)
    }
}

extension GraphError {
    /// A refusal of the request rather than of the person: a 400, 404 or other 4xx, as for
    /// a next-page link Graph no longer takes. A 408 is a timeout, which passes.
    var refusesTheLink: Bool {
        switch self {
        case .badRequest, .notFound:   return true
        case .transport(let status):   return (400..<500).contains(status) && status != 408
        default:                       return false
        }
    }

    /// Whether a fill should ask for the page again: throttling, a dropped connection or a
    /// 5xx. A refusal, a sign-in that needs renewing and the end of the session will not
    /// change by asking again.
    var fillRetryProblem: FillRetry.Problem? {
        switch self {
        case .throttled(let retryAfter):                                return .throttled(retryAfter: retryAfter)
        case .serviceUnavailable:                                       return .transient
        case .transport(let status) where status < 0 || status >= 500: return .transient
        default:                                                        return nil
        }
    }
}

// MARK: - hearing the end of the session across reads run together

/// Where a set of reads run together first heard Microsoft's end of the session. The reads
/// run at once, and only the first token request refused hears the end; the others find
/// nobody signed in, which reads as consent required. So each read that swallows its own
/// failure (a fact that can be unknown) notes it here, and the caller says the end
/// whichever read heard it (M4: reads run together hand it on).
final class SessionEndRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var first: SessionEndHeard?

    private var consent = false
    private var failed = false

    var heard: SessionEndHeard? { lock.withLock { first } }

    /// True when any read noted here failed, for whatever reason: the group context is
    /// kept only when every one of its reads answered (G2 R3-1).
    var anyFailed: Bool { lock.withLock { failed } }

    /// True when a read found its permission not granted (consent required), so the page
    /// can offer the module's permission request rather than "couldn't check" for good
    /// (G2 R1-1).
    var consentMissing: Bool { lock.withLock { consent } }

    /// Notes that a read failed, and `error` when it is the end of the session or a
    /// permission not granted.
    func note(_ error: Error) {
        lock.withLock { failed = true }
        if (error as? GraphError) == .consentRequired { noteConsentMissing() }
        guard let end = SessionEndHeard.carried(by: error) else { return }
        note(end)
    }

    func noteConsentMissing() {
        lock.withLock { consent = true }
    }

    func note(_ end: SessionEndHeard) {
        lock.withLock { if first == nil { first = end } }
    }
}

extension Optional where Wrapped == SessionEndRecorder {
    /// `try?` that tells the recorder, if there is one, when the failure was the end.
    func reading<T: Sendable>(_ read: @Sendable () async throws -> T) async -> T? {
        do {
            return try await read()
        } catch {
            self?.note(error)
            return nil
        }
    }
}
