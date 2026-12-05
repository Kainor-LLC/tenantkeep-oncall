import Foundation
import AuthKit
import ActionGateKit

// A group's page and the member changes made from it (GROUPS-MODULE-PLAN.md, parts 2 and 3).
//
//   GET /groups/{id}?$select=...                 Directory.Read.All
//   GET /groups/{id}/members/$count               Directory.Read.All, ConsistencyLevel eventual, Accept text/plain
//   GET /groups/{id}/owners/$count                Directory.Read.All, ConsistencyLevel eventual, Accept text/plain
//   and the facts the person's side already reads: Conditional Access, app access, PIM.
//   GET /devices?$search=...                      Directory.Read.All, ConsistencyLevel eventual
//
// Every read goes through the read-only registration. Member changes go through the same
// GroupWritePolicy, GroupMember.ReadWrite.All on TenantKeep Group Membership, and
// ActionRunner, as from a person's page. Decided by Connor on 2026-11-29: members only, never
// the group itself; several people at once when adding, one review naming each, each sent
// and logged on its own; one at a time when removing. Devices the same way, from G3 (Connor,
// 2026-11-29, "Add and remove"): a device is added with Device.Read.All on the same token as
// the write, and removed with the write alone.

/// The Groups module's reads and writes. A separate protocol from `GroupWritesProviding`, so
/// what conforms to that one for a person's page does not have to grow these.
public protocol GroupDirectoryProviding: GroupWritesProviding {
    /// Every group, a page at a time: nil for the first page, then each page's `next`.
    func directoryPage(after next: URL?) async throws -> GroupDirectoryPage
    /// Groups whose name or description holds the text, at most 25, for the list's search
    /// while the directory is not all loaded.
    func searchDirectory(_ text: String) async throws -> [DirectoryGroup]
    /// The group as Graph has it now, with its facts and counts. The reads run together, and
    /// when any of them heard Microsoft's end of the session this throws that end.
    func page(for groupId: String, administrativeUnit: String) async throws -> GroupPage
    func membersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage
    func ownersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage
    /// Members whose name holds the text, at most 25, while the members are not all loaded.
    func searchMembers(of groupId: String, _ text: String) async throws -> [DirectoryMember]
    /// The organization's Entra devices whose name holds the text, at most 25, to add to a
    /// group (G3).
    func searchDevices(_ text: String) async throws -> [DirectoryDevice]
    /// Several member changes to one group, after one review: each sent and logged on its
    /// own, in order, stopping where what went wrong would go wrong for the rest too.
    /// `allowed` is asked before each change, and the run stops before the first it says no
    /// to: group changes turned off part way through a run send no more (S2).
    func runEach(_ actions: [WriteAction], while allowed: @escaping @concurrent @Sendable () async -> Bool) async -> GroupChangeRun
}

extension GroupDirectoryProviding {
    /// A run that nothing turns off part way through.
    public func runEach(_ actions: [WriteAction]) async -> GroupChangeRun {
        await runEach(actions, while: { true })
    }
}

// MARK: - the page

public struct GroupPage: Sendable, Equatable {
    /// Read fresh for the page, with its licences, so the decision is made from the group as
    /// it is, not as the list row had it.
    public let group: DirectoryGroup
    public let facts: GroupFacts
    public let ownerCount: Int?
    /// True when one of the page's reads found its permission not granted: the
    /// Conditional Access policies or PIM for groups, which the group list does not need.
    /// What it could not read shows as "couldn't check", and the page offers the module's
    /// permission request (G2 R1-1).
    public let readsNeedingConsent: Bool

    public init(group: DirectoryGroup, facts: GroupFacts, ownerCount: Int?, readsNeedingConsent: Bool = false) {
        self.group = group
        self.facts = facts
        self.ownerCount = ownerCount
        self.readsNeedingConsent = readsNeedingConsent
    }

    public var memberCount: Int? { facts.memberCount }

    /// Every badge the group earns, with the facts that need reads of their own.
    public func badges(_ policy: GroupWritePolicy) -> [GroupBadge] { policy.badges(group, facts) }
}

// MARK: - the review

/// One person or device in a review, and what will happen to them.
public struct GroupMemberChange: Sendable, Equatable, Identifiable {
    public let member: GroupMember
    public let kind: GroupWriteKind
    /// The policy's decision for this member. The policy decides on the group and the kind
    /// of member, so everyone of one kind in a review has the same one; it is kept with
    /// each so a change carries it.
    public let decision: GroupWriteDecision
    /// Why this person will not be changed. Nil when they will be.
    public let refusal: String?
    /// The write, when it will be sent.
    public let action: WriteAction?

    public var id: String { member.userId }
    public var willSend: Bool { action != nil }

    /// The review's line for this person.
    public var reviewLine: String {
        let verb = kind == .add ? "added" : "removed"
        if let refusal { return member.label + " will not be " + verb + ". " + refusal }
        return member.label + " will be " + verb + "."
    }
}

/// What one review of member changes to one group says and sends.
public struct GroupChangeReview: Sendable, Equatable {
    public let group: DirectoryGroup
    public let kind: GroupWriteKind
    /// Everyone named, in the order chosen, each once.
    public let changes: [GroupMemberChange]

    public var toSend: [GroupMemberChange] { changes.filter(\.willSend) }
    public var refused: [GroupMemberChange] { changes.filter { !$0.willSend } }
    /// What goes to `runEach`, in order.
    public var actions: [WriteAction] { changes.compactMap(\.action) }
    /// The warnings the confirmation says once for everyone sent.
    public var warnings: [String] { toSend.first?.decision.warnings ?? [] }
    /// The confirmation the review asks for, the organization's strict setting applied. Nil
    /// when nothing will be sent.
    public var tier: ActionTier? { toSend.first?.action?.tier }

    /// Already a member, for a person the loaded members name.
    public static func alreadyMember(_ group: DirectoryGroup) -> String { "Already a member of " + group.name + "." }
    /// Not a member, for a removal of someone the loaded members do not name.
    public static func notAMember(_ group: DirectoryGroup) -> String { "Not a member of " + group.name + "." }
    /// People and devices are changed from here (G3); a nested group, an app or a contact is
    /// not.
    public static let onlyPeopleAndDevices = "Only people and devices are changed here. Change other members in Entra."

    /// Everyone in the review is a device.
    public var isDevicesOnly: Bool { !changes.isEmpty && changes.allSatisfy { $0.member.kind == .device } }

    /// "1 person", "3 devices", or "2 members" for a mix, for the confirmation's words.
    public static func count(_ members: [GroupMember]) -> String {
        let n = members.count
        if !members.isEmpty, members.allSatisfy({ $0.kind == .device }) { return n == 1 ? "1 device" : String(n) + " devices" }
        if members.allSatisfy({ $0.kind == .person }) { return n == 1 ? "1 person" : String(n) + " people" }
        return n == 1 ? "1 member" : String(n) + " members"
    }

    /// Adding several people, or several devices, from the group's page. Each is decided on
    /// their own by the policy, for their kind, and is named in the review: the policy's
    /// refusal (a device in a Microsoft 365 group among them), or "already a member" for
    /// one the loaded members name. One chosen twice is named once.
    ///
    /// - knownMembers: the ids of the members loaded so far. A list still filling may not
    ///   hold someone who is a member; Graph then refuses that one add on its own. A list
    ///   loaded before a change elsewhere can name someone since removed, who is then
    ///   refused as already a member: read the list again after a change.
    public static func adding(_ people: [GroupMember], to page: GroupPage, policy: GroupWritePolicy, strict: Bool,
                              knownMembers: Set<String>) -> GroupChangeReview {
        var seen = Set<String>()
        let chosen = people.filter { seen.insert($0.userId).inserted }
        let newcomers = chosen.filter { !knownMembers.contains($0.userId) }.count
        let changes = chosen.map { person -> GroupMemberChange in
            let decision = policy.decide(page.group, page.facts, adding: true, people: max(1, newcomers), member: person.kind)
            if let reason = decision.blockedReason {
                return GroupMemberChange(member: person, kind: .add, decision: decision, refusal: reason, action: nil)
            }
            if knownMembers.contains(person.userId) {
                return GroupMemberChange(member: person, kind: .add, decision: decision, refusal: alreadyMember(page.group), action: nil)
            }
            let action = GroupWriteKind.add.action(group: page.group, member: person, decision: decision, strict: strict, side: .group)
            return GroupMemberChange(member: person, kind: .add, decision: decision, refusal: nil, action: action)
        }
        return GroupChangeReview(group: page.group, kind: .add, changes: changes)
    }

    /// Removing one member, a person or a device, from the group's page. A nested group, an
    /// app or a contact is refused (`onlyPeopleAndDevices`).
    ///
    /// - knownMembers: the ids of every member, or nil. A person not among a given set is
    ///   refused as not a member, so pass a set only when the member list loaded to the end
    ///   (not still filling, not capped, not stopped); otherwise pass nil, as for a member
    ///   found through `searchMembers`.
    public static func removing(_ member: DirectoryMember, from page: GroupPage, policy: GroupWritePolicy, strict: Bool,
                                knownMembers: Set<String>? = nil) -> GroupChangeReview {
        let changeable = member.asChangeableMember
        let person = changeable ?? GroupMember(userId: member.id, label: member.title)
        let decision = policy.decide(page.group, page.facts, adding: false, member: person.kind)
        let refusal: String?
        if let reason = decision.blockedReason {
            refusal = reason
        } else if changeable == nil {
            refusal = onlyPeopleAndDevices
        } else if let knownMembers, !knownMembers.contains(member.id) {
            refusal = notAMember(page.group)
        } else {
            refusal = nil
        }
        let action = refusal == nil
            ? GroupWriteKind.remove.action(group: page.group, member: person, decision: decision, strict: strict, side: .group)
            : nil
        return GroupChangeReview(group: page.group, kind: .remove,
                                 changes: [GroupMemberChange(member: person, kind: .remove, decision: decision, refusal: refusal, action: action)])
    }
}

// MARK: - sending several

/// What became of a review's changes once sent.
public struct GroupChangeRun: Sendable, Equatable {
    public struct Sent: Sendable, Equatable {
        public let action: WriteAction
        public let outcome: ActionOutcome

        public init(action: WriteAction, outcome: ActionOutcome) {
            self.action = action
            self.outcome = outcome
        }
    }

    /// Each change sent, in order, with how it ended. Every one has its own shift log line.
    public let sent: [Sent]
    /// The changes not sent, because what stopped the run would have stopped them too, or
    /// the run was cancelled. They can be sent again once that is dealt with.
    public let notSent: [WriteAction]

    /// A run put together by the screen: a change resumed after a sign-in step, and the run
    /// of the rest after it (G2).
    public init(sent: [Sent], notSent: [WriteAction]) {
        self.sent = sent
        self.notSent = notSent
    }

    /// The outcome that stopped the run, when one did: the last one sent, when it `stops`.
    public var stoppedBy: ActionOutcome? {
        guard let last = sent.last, Self.stops(last.outcome) else { return nil }
        return last.outcome
    }

    public var requested: [WriteAction] { sent.filter { $0.outcome.isRequested }.map(\.action) }

    /// Whether an outcome means the changes after it would not go through either. A refusal
    /// about one person (Graph has no such person, or will not take this one reference, as
    /// for someone already in the group) does not; a role, a sign-in step, a missing
    /// permission, throttling, an answer that leaves it unclear whether Microsoft acted, and
    /// a refusal before sending all do.
    ///
    /// A 404 or 400 about one person cannot be told apart from one about the group, so a group deleted
    /// since the page loaded, or a 400 for every add, sends every change and logs each
    /// failure. The caller should read the page again when every change failed.
    public static func stops(_ outcome: ActionOutcome) -> Bool {
        switch outcome {
        case .requested:                         return false
        case .failed(.badRequest), .failed(.notFound): return false
        default:                                 return true
        }
    }

    /// Sends `actions` one at a time through `send`, which is told whether to run the role
    /// check: for the first only, as for the sign-in method wipe, since every change in one
    /// review is to one group and needs the same roles. Stops at the first outcome that
    /// `stops`, and before the next change once the task is cancelled or `allowed` says no.
    /// Cancellation is checked on both sides of `allowed`.
    public static func sending(_ actions: [WriteAction],
                               while allowed: () async -> Bool = { true },
                               through send: (WriteAction, _ checkingRoles: Bool) async -> ActionOutcome) async -> GroupChangeRun {
        var sent: [Sent] = []
        for (index, action) in actions.enumerated() {
            if Task.isCancelled { return GroupChangeRun(sent: sent, notSent: Array(actions[index...])) }
            guard await allowed() else { return GroupChangeRun(sent: sent, notSent: Array(actions[index...])) }
            // Again after the check, which can wait its turn on the main actor: leaving the
            // app while it waits sends nothing more (R1 review R3-1).
            if Task.isCancelled { return GroupChangeRun(sent: sent, notSent: Array(actions[index...])) }
            let outcome = await send(action, index == 0)
            sent.append(Sent(action: action, outcome: outcome))
            if stops(outcome) { return GroupChangeRun(sent: sent, notSent: Array(actions[(index + 1)...])) }
        }
        return GroupChangeRun(sent: sent, notSent: [])
    }
}

// MARK: - over Graph

extension GroupWritesService: GroupDirectoryProviding {

    /// Graph's largest page for groups and for members.
    public static let pageSize = 999

    private var listSelect: URLQueryItem { URLQueryItem(name: "$select", value: DirectoryGroup.listFields.joined(separator: ",")) }
    private var memberSelect: URLQueryItem { URLQueryItem(name: "$select", value: DirectoryMember.selectFields.joined(separator: ",")) }

    public func directoryPage(after next: URL?) async throws -> GroupDirectoryPage {
        let request = GraphRequest(path: "/groups", template: "/groups?directory",
                                   query: [listSelect, URLQueryItem(name: "$top", value: String(Self.pageSize))],
                                   scopes: GroupWriteScopes.reads)
        let page = try await onePage(DirectoryGroup.self, request, after: next)
        return GroupDirectoryPage(items: page.items, next: page.nextLink)
    }

    /// GET /groups?$search, the advanced query, so a word inside the name or the description
    /// matches. (verify) that Graph searches description on groups as it does displayName.
    public func searchDirectory(_ text: String) async throws -> [DirectoryGroup] {
        guard let cleaned = Self.searchable(text) else { return [] }
        let request = GraphRequest(path: "/groups", template: "/groups?directorySearch",
                                   query: [URLQueryItem(name: "$search", value: "\"displayName:" + cleaned + "\" OR \"description:" + cleaned + "\""),
                                           listSelect, URLQueryItem(name: "$top", value: "25"),
                                           URLQueryItem(name: "$count", value: "true")],
                                   headers: ["ConsistencyLevel": "eventual"],
                                   scopes: GroupWriteScopes.reads)
        return try await graph.collection(DirectoryGroup.self, from: request, maxPages: 1).items
    }

    public func membersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        try await memberPage("/groups/" + groupId + "/members", template: "/groups/{id}/members", after: next)
    }

    public func ownersPage(of groupId: String, after next: URL?) async throws -> GroupMemberPage {
        try await memberPage("/groups/" + groupId + "/owners", template: "/groups/{id}/owners", after: next)
    }

    /// GET /devices?$search on the name, the advanced query, through the read-only
    /// registration's Directory.Read.All. The ids it returns are the devices' directory
    /// object ids, which is what a group's members name. (verify) on a live tenant that
    /// Graph answers $search on devices' displayName as its reference says.
    public func searchDevices(_ text: String) async throws -> [DirectoryDevice] {
        guard let cleaned = Self.searchable(text) else { return [] }
        let request = GraphRequest(path: "/devices", template: "/devices?search",
                                   query: [URLQueryItem(name: "$search", value: "\"displayName:" + cleaned + "\""),
                                           URLQueryItem(name: "$select", value: DirectoryDevice.selectFields.joined(separator: ",")),
                                           URLQueryItem(name: "$top", value: "25"),
                                           URLQueryItem(name: "$count", value: "true")],
                                   headers: ["ConsistencyLevel": "eventual"],
                                   scopes: GroupWriteScopes.reads)
        return try await graph.collection(DirectoryDevice.self, from: request, maxPages: 1).items
    }

    /// GET /groups/{id}/members?$search on the name, the advanced query. (verify) on a live
    /// tenant: Graph documents $search on a group's members for displayName.
    public func searchMembers(of groupId: String, _ text: String) async throws -> [DirectoryMember] {
        guard let cleaned = Self.searchable(text) else { return [] }
        let request = GraphRequest(path: "/groups/" + groupId + "/members", template: "/groups/{id}/members?search",
                                   query: [URLQueryItem(name: "$search", value: "\"displayName:" + cleaned + "\""),
                                           memberSelect, URLQueryItem(name: "$top", value: "25"),
                                           URLQueryItem(name: "$count", value: "true")],
                                   headers: ["ConsistencyLevel": "eventual"],
                                   scopes: GroupWriteScopes.reads)
        return try await graph.collection(DirectoryMember.self, from: request, maxPages: 1).items
    }

    /// The group, the context, PIM, app access and both counts, all at once. The group's own
    /// read failing fails the page. Any of them hearing Microsoft's end of the session ends
    /// the page with that end, whichever it was: the others then find nobody signed in, and
    /// a page of "couldn't check" would say nothing of why.
    public func page(for groupId: String, administrativeUnit: String) async throws -> GroupPage {
        let heard = SessionEndRecorder()
        let probe = DirectoryGroup(id: groupId, displayName: nil)
        let groupRequest = GraphRequest(path: "/groups/" + groupId, template: "/groups/{id}",
                                        query: [URLQueryItem(name: "$select", value: DirectoryGroup.pageFields.joined(separator: ","))],
                                        scopes: GroupWriteScopes.reads)
        let ownersRequest = GraphRequest(path: "/groups/" + groupId + "/owners/$count", template: "/groups/{id}/owners/$count",
                                         headers: GroupWritesService.countHeaders, scopes: GroupWriteScopes.reads)
        async let group = readGroup(groupRequest)
        async let context = context(administrativeUnit: administrativeUnit, hearing: heard)
        async let pim = pimState(probe, hearing: heard)
        async let apps = appAccess(probe, hearing: heard)
        async let members = memberCount(probe, hearing: heard)
        async let owners = count(ownersRequest, hearing: heard)
        let read = await group
        let (ctx, p, a, m, o) = await (context, pim, apps, members, owners)
        if case .failure(let error) = read { heard.note(error) }
        if let end = heard.heard { throw GraphError.sessionEnded(end) }
        let found = try read.get()
        return GroupPage(group: found, facts: ctx.facts(for: found, pim: p, grantsAppAccess: a, memberCount: m), ownerCount: o,
                         readsNeedingConsent: heard.consentMissing)
    }

    /// Cancelling the task this runs in stops the run before its next change, and never
    /// cuts off the change in flight: that one runs in a task of its own, which the
    /// cancellation does not reach, so Microsoft's answer to it is what is shown and logged
    /// (G2 R1-4). Cut off, it would read as "the request may still have arrived" when the
    /// app itself stopped it.
    public func runEach(_ actions: [WriteAction], while allowed: @escaping @concurrent @Sendable () async -> Bool) async -> GroupChangeRun {
        let runner = runner
        let run = await GroupChangeRun.sending(actions, while: allowed) { action, checkingRoles in
            await Task { await runner.run(action, checkingRoles: checkingRoles) }.value
        }
        if !run.requested.isEmpty { cachedContext = nil }
        return run
    }

    // MARK: helpers

    private func readGroup(_ request: GraphRequest) async -> Result<DirectoryGroup, GraphError> {
        do {
            return .success(try await graph.decode(DirectoryGroup.self, from: request))
        } catch let error as GraphError {
            return .failure(error)
        } catch {
            return .failure(.transport(status: -1))
        }
    }

    private func memberPage(_ path: String, template: String, after next: URL?) async throws -> GroupMemberPage {
        let request = GraphRequest(path: path, template: template,
                                   query: [memberSelect, URLQueryItem(name: "$top", value: String(Self.pageSize))],
                                   scopes: GroupWriteScopes.reads)
        let page = try await onePage(DirectoryMember.self, request, after: next)
        return GroupMemberPage(items: page.items, next: page.nextLink)
    }

    private func onePage<T: Decodable & Sendable>(_ type: T.Type, _ request: GraphRequest, after next: URL?) async throws -> GraphCollection<T> {
        if let next { return try await graph.collection(type, at: next, like: request, maxPages: 1) }
        return try await graph.collection(type, from: request, maxPages: 1)
    }

    /// The text for a `$search` term: quotes and backslashes taken out, since a quote would
    /// end the term and a backslash escape the next character (G1 R3-2), and nil for fewer
    /// than two characters. The person's side searches with it too.
    static func searchable(_ text: String) -> String? {
        let cleaned = text.replacingOccurrences(of: "\"", with: "").replacingOccurrences(of: "\\", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.count >= 2 ? cleaned : nil
    }
}
