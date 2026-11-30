import Foundation
import AuthKit
import ActionGateKit

// The Groups module's demo (GROUPS-MODULE-PLAN.md, part 4): the badge groups the person's
// side already shows, one of each kind (Security, Microsoft 365, Distribution, Mail-enabled
// security), with members of every sort and owners; and, in the large demo, two thousand
// more groups of every kind and badge, some with 5,000 members, so the fills and the cap
// show at the size a large tenant reaches. Changes land in memory, on both sides. Devices
// (G3): two in the Floor 3 printers group, and a few more of every join type to search and
// add, one of them disabled.
//
// In the large demo the two sides are separate sets. The person's side puts everyone in
// the 300 `large-g-N` groups (DemoGroupWritesLarge.swift), which are not in this directory
// and have no page here; this directory's `lg-N` groups name generated members who share
// the large People demo's ids and addresses but not its names.

extension DemoGroupWritesProvider: GroupDirectoryProviding {

    /// The four demo people with sign-ins, by the ids the demo People directory gives them.
    static let people: [DirectoryMember] = [
        DirectoryMember(id: "u-jane", displayName: "Jane Okafor", userPrincipalName: "jane.okafor@demo.example", mail: "jane.okafor@demo.example"),
        DirectoryMember(id: "u-raj", displayName: "Raj Patel", userPrincipalName: "raj.patel@demo.example", mail: "raj.patel@demo.example"),
        DirectoryMember(id: "u-svc", displayName: "svc-scanner", userPrincipalName: "svc-scanner@demo.example"),
        DirectoryMember(id: "u-mei", displayName: "Mei Tanaka", userPrincipalName: "mei.tanaka@demo.example", mail: "mei.tanaka@demo.example")
    ]

    /// The organization's Entra devices, for Add devices to search (G3). Names as the demo
    /// inventory has them; ids are directory object ids of the demo's own making.
    public static let devices: [DirectoryDevice] = [
        DirectoryDevice(id: "d-prn-301", displayName: "PRN-FLOOR3-01", operatingSystem: "Windows", operatingSystemVersion: "10.0.19045.5011", trustType: "ServerAd"),
        DirectoryDevice(id: "d-ws-lab-009", displayName: "WS-LAB-009", operatingSystem: "Windows", operatingSystemVersion: "10.0.19045.5011", trustType: "ServerAd"),
        DirectoryDevice(id: "d-desktop-front01", displayName: "DESKTOP-FRONT01", operatingSystem: "Windows", operatingSystemVersion: "10.0.26100.2314", trustType: "AzureAd"),
        DirectoryDevice(id: "d-desktop-front02", displayName: "DESKTOP-FRONT02", operatingSystem: "Windows", operatingSystemVersion: "10.0.26100.2314", trustType: "AzureAd"),
        DirectoryDevice(id: "d-lt-sales-114", displayName: "LT-SALES-114", operatingSystem: "Windows", operatingSystemVersion: "10.0.26100.2314", trustType: "AzureAd"),
        DirectoryDevice(id: "d-kiosk-lobby-2", displayName: "KIOSK-LOBBY-2", operatingSystem: "Windows", operatingSystemVersion: "10.0.22631.4317", trustType: "AzureAd", accountEnabled: false),
        DirectoryDevice(id: "d-mbp-design-03", displayName: "MBP-DESIGN-03", operatingSystem: "macOS", operatingSystemVersion: "15.1.1", trustType: "AzureAd"),
        DirectoryDevice(id: "d-iphone-field-12", displayName: "iPhone (Field 12)", operatingSystem: "iOS", operatingSystemVersion: "18.1", trustType: "Workplace")
    ]

    /// Members that are not people, so the list shows each sort.
    static let otherMembers: [String: [DirectoryMember]] = [
        "g-hd-vpn": [DirectoryMember(id: "g-hd-printers", odataType: "#microsoft.graph.group", displayName: "HD-Floor 3 Printers")],
        "g-hd-printers": [devices[0].asDirectoryMember, devices[1].asDirectoryMember],
        "g-salesforce": [DirectoryMember(id: "sp-sfdc", odataType: "#microsoft.graph.servicePrincipal", displayName: "Salesforce Provisioning")]
    ]

    static let owners: [String: [DirectoryMember]] = [
        "g-sales": [people[3]],
        "g-salesforce": [people[1], DirectoryMember(id: "sp-sfdc", odataType: "#microsoft.graph.servicePrincipal", displayName: "Salesforce Provisioning")],
        "g-all-staff": []
    ]

    /// Two thousand groups for the large demo, every kind and every list badge among them.
    public static func largeDirectory(count: Int = 2_000) -> [DirectoryGroup] {
        (0..<max(0, count)).map { i in
            let number = String(format: "%04d", i)
            switch i % 8 {
            case 0: return DirectoryGroup(id: "lg-" + String(i), displayName: "SEC-" + number + " Access", description: "Generated for measuring",
                                          createdDateTime: "2024-01-01T00:00:00Z")
            case 1: return DirectoryGroup(id: "lg-" + String(i), displayName: "M365-" + number + " Project", groupTypes: ["Unified"], mailEnabled: true,
                                          resourceProvisioningOptions: i % 16 == 1 ? ["Team"] : [], mail: "m365-" + number + "@demo.example")
            case 2: return DirectoryGroup(id: "lg-" + String(i), displayName: "DL-" + number + " News", securityEnabled: false, mailEnabled: true,
                                          mail: "dl-" + number + "@demo.example")
            case 3: return DirectoryGroup(id: "lg-" + String(i), displayName: "MSEC-" + number + " Approvers", securityEnabled: true, mailEnabled: true,
                                          mail: "msec-" + number + "@demo.example")
            case 4: return DirectoryGroup(id: "lg-" + String(i), displayName: "DYN-" + number + " Department", groupTypes: ["DynamicMembership"],
                                          membershipRule: "(user.department -eq \"Dept " + number + "\")",
                                          membershipRuleProcessingState: i % 24 == 4 ? "Paused" : "On")
            case 5: return DirectoryGroup(id: "lg-" + String(i), displayName: "AD-" + number + " Share", onPremisesSyncEnabled: true)
            case 6: return DirectoryGroup(id: "lg-" + String(i), displayName: "ROLE-" + number + " Admins", isAssignableToRole: true)
            default: return DirectoryGroup(id: "lg-" + String(i), displayName: "HD-" + number + " Helpdesk")
            }
        }
    }

    /// How many generated members a large group has: 5,000 for one in a hundred, more than
    /// a page of 999, so the member fill shows; 30 for the rest.
    static func largeMemberCount(_ groupId: String) -> Int {
        guard let index = Int(groupId.dropFirst(3)) else { return 0 }
        return index % 100 == 7 ? 5_000 : 30
    }

    /// A generated member with the large People demo's id and address for `index`
    /// (`lu-N`, `user0000` onward). The name is "Demo User NNNN", not the People demo's
    /// name for that id: this kit cannot read SignInTriageKit's name list.
    static func largeMember(_ index: Int) -> DirectoryMember {
        let address = "user" + String(format: "%04d", index) + "@demo.example"
        return DirectoryMember(id: "lu-" + String(index), displayName: "Demo User " + String(format: "%04d", index),
                               userPrincipalName: address, mail: address)
    }

    /// Everyone in a group now: its demo members, the people whose groups include it, those
    /// added from either side, less those taken out.
    func members(of groupId: String) -> [DirectoryMember] {
        let base: [DirectoryMember]
        if groupId.hasPrefix("lg-") {
            base = (0..<Self.largeMemberCount(groupId)).map(Self.largeMember)
        } else {
            base = Self.people.filter { (memberships[$0.id] ?? Self.defaultGroupIds).contains(groupId) }
                + (Self.otherMembers[groupId] ?? [])
        }
        let removed = groupRemoved[groupId] ?? []
        let have = Set(base.map(\.id))
        let added = (groupAdded[groupId] ?? [:]).values.filter { !have.contains($0.id) }.sorted { $0.id < $1.id }
        return (base + added).filter { !removed.contains($0.id) }
    }

    func owners(of groupId: String) -> [DirectoryMember] {
        if groupId.hasPrefix("lg-") { return [Self.people[1]] }
        return Self.owners[groupId] ?? [Self.people[1]]
    }

    /// Whether an id is one of the demo's devices, which have no groups of their own on the
    /// person's side.
    static func isDevice(_ id: String) -> Bool { devices.contains { $0.id == id } }

    /// Called by `run` for every change, from either side, so both sides agree. A device
    /// added shows as a device.
    func noteFromTheGroupsSide(_ action: WriteAction, groupId: String, userId: String) {
        if action.id.hasSuffix("addMember") {
            groupRemoved[groupId]?.remove(userId)
            if let device = Self.devices.first(where: { $0.id == userId }) {
                groupAdded[groupId, default: [:]][userId] = device.asDirectoryMember
                return
            }
            let groupName = directory.first { $0.id == groupId }?.name ?? ""
            let suffix = " in " + groupName
            let label = action.target.label.hasSuffix(suffix) ? String(action.target.label.dropLast(suffix.count)) : action.target.label
            groupAdded[groupId, default: [:]][userId] = DirectoryMember(id: userId, displayName: label)
        } else {
            groupAdded[groupId]?[userId] = nil
            groupRemoved[groupId, default: []].insert(userId)
        }
    }

    private var pause: Duration { latency / 3 }

    /// A small page in the small demo, so the fill shows; Graph's own in the large one.
    private var directoryPageSize: Int { directory.count > 100 ? 999 : 5 }

    private func slice<T>(_ items: [T], after next: URL?, size: Int, path: String) -> GroupListPage<T> {
        let start = next.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "$skiptoken" }?.value }
            .flatMap(Int.init) ?? 0
        let end = min(start + size, items.count)
        let page = start < end ? Array(items[start..<end]) : []
        let more = end < items.count ? URL(string: "https://graph.microsoft.com/v1.0" + path + "?$skiptoken=" + String(end)) : nil
        return GroupListPage(items: page, next: more)
    }

    public func directoryPage(after next: URL?) async throws -> GroupDirectoryPage {
        try? await Task.sleep(for: pause)
        return slice(directory, after: next, size: directoryPageSize, path: "/groups")
    }

    public func searchDirectory(_ text: String) async throws -> [DirectoryGroup] {
        try? await Task.sleep(for: pause)
        guard let needle = GroupWritesService.searchable(text).map(GroupListSearch.fold) else { return [] }
        return Array(directory.filter { group in
            GroupListSearch.fold(group.name).contains(needle) || GroupListSearch.fold(group.description ?? "").contains(needle)
        }.prefix(25))
    }

    public func page(for groupId: String, administrativeUnit: String) async throws -> GroupPage {
        guard let group = directory.first(where: { $0.id == groupId }) else { throw GraphError.notFound }
        let context = await context(administrativeUnit: administrativeUnit)
        var facts = await facts(for: group, in: context)
        facts.memberCount = members(of: groupId).count
        return GroupPage(group: group, facts: facts, ownerCount: owners(of: groupId).count)
    }

    public func membersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        try? await Task.sleep(for: pause)
        return slice(members(of: groupId), after: next, size: 999, path: "/groups/" + groupId + "/members")
    }

    public func ownersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        try? await Task.sleep(for: pause)
        return GroupMemberPage(items: owners(of: groupId), next: nil)
    }

    public func searchMembers(of groupId: String, _ text: String) async throws -> [DirectoryMember] {
        try? await Task.sleep(for: pause)
        guard let needle = GroupWritesService.searchable(text).map(GroupListSearch.fold) else { return [] }
        return Array(members(of: groupId).filter { GroupListSearch.fold($0.title).contains(needle) }.prefix(25))
    }

    public func searchDevices(_ text: String) async throws -> [DirectoryDevice] {
        try? await Task.sleep(for: pause)
        guard let needle = GroupWritesService.searchable(text).map(GroupListSearch.fold) else { return [] }
        return Array(Self.devices.filter { GroupListSearch.fold($0.name).contains(needle) }.prefix(25))
    }

    public func runEach(_ actions: [WriteAction], while allowed: @escaping @concurrent @Sendable () async -> Bool) async -> GroupChangeRun {
        await GroupChangeRun.sending(actions, while: allowed) { action, _ in await run(action) }
    }
}
