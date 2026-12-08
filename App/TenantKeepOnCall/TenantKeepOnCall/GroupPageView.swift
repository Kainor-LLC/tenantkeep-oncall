import SwiftUI
import AuthKit
import ActionGateKit
import GroupWritesKit
import PlatformSecurity
import PrivilegedAccessKit
import SignInTriageKit
import ManagedConfigKit

// A group's page in the Groups module (GROUPS-MODULE-PLAN.md, parts 2 and 3; loop G2).
//
// What the group is (type, mail, assigned or dynamic with its rule, cloud or on-premises,
// created, counts), what it grants (Conditional Access, licenses, apps, PIM), its owners
// and its members, paged and searchable, each person opening their own page. Open in the
// Entra admin center, copy the group ID.
//
// Member changes from the group's side, decided by Connor on 2026-11-29: members only, never
// the group itself. Add several people after one review that names each and says which the
// policy refuses and why; then the typed name where the tier asks for it, one Face ID and
// one undo covering all of them; each is sent and logged on its own. Remove one member, by
// swipe or from their row, with the confirmation, undo, Continue sign-in and "This runs in"
// a change from a person's page has. The rules are GroupWritePolicy and GroupChangeReview in
// the kit, and every write goes through ActionRunner.
//
// Devices the same way, from G3 (Connor, 2026-11-29, "Add and remove"): Add devices searches
// the organization's Entra devices, and a device member is removed as a person is. Adding a
// device asks Microsoft for Device.Read.All beside the membership write; removing one never
// does. A nested group, an app or a contact is still changed in Entra.

/// A review on screen: the kit's review, with an id for the sheet.
struct GroupReviewItem: Identifiable {
    let id = UUID().uuidString
    let review: GroupChangeReview
}

@MainActor
@Observable
final class GroupPageModel {

    // MARK: the page

    let groupId: String
    /// The group as the list had it, until its own read lands, then as Graph has it now.
    private(set) var group: DirectoryGroup?
    private(set) var page: GroupPage?
    private(set) var loadingPage = false
    private(set) var pageError: String?
    private(set) var pageFailureWasConsent = false
    let signInAgain = SignInAgain()

    // MARK: members and owners

    enum ListFill: Equatable {
        case idle
        case loading(loaded: Int)
        /// Read again after a change: the list on screen stays until the new one is read.
        case rereading
        case complete
        case incomplete(loaded: Int)
    }

    private(set) var members: [MemberEntry] = []
    private(set) var visibleMembers: [MemberEntry] = []
    var memberQuery = "" {
        didSet { if memberQuery != oldValue { scheduleMemberFilter() } }
    }
    private(set) var memberFill: ListFill = .idle
    private(set) var memberError: String?
    let membersSignIn = SignInAgain()
    private(set) var memberResumeFrom: URL?
    private(set) var lastMemberOutcome: GroupListFill.Outcome?
    private(set) var isLookingUpMembers = false
    private(set) var memberLookupProblem: String?

    private(set) var owners: [MemberEntry] = []
    private(set) var ownerFill: ListFill = .idle
    private(set) var ownerError: String?
    private(set) var lastOwnerOutcome: GroupListFill.Outcome?

    // MARK: changes

    enum Sheet: Identifiable {
        case add(AddMembersModel)
        case addDevices(AddDevicesModel)
        case review(GroupReviewItem)
        case typed(GroupReviewItem)

        var id: String {
            switch self {
            case .add(let model):   return "add:" + model.id
            case .addDevices(let model): return "addDevices:" + model.id
            case .review(let item): return "review:" + item.id
            case .typed(let item):  return "typed:" + item.id
            }
        }
    }

    /// One sheet at a time: moving from one to the next replaces it.
    var sheet: Sheet?
    var reviewing: GroupReviewItem? { if case .review(let item) = sheet { return item }; return nil }
    var typing: GroupReviewItem? { if case .typed(let item) = sheet { return item }; return nil }
    var addingModel: AddMembersModel? { if case .add(let model) = sheet { return model }; return nil }
    var addingDevicesModel: AddDevicesModel? { if case .addDevices(let model) = sheet { return model }; return nil }
    var typedName = ""
    private(set) var undoing: GroupReviewItem?
    private(set) var undoRemaining = 0
    private(set) var working = false
    private(set) var note: String?
    private(set) var errorMessage: String?
    /// A change that met Microsoft's end of the session at its token, with the message set
    /// for the run it stopped (loop task 42c).
    private var writeEnd: WriteEnd?
    /// Where that end was heard, while its message is the one shown: the page offers the
    /// window's sign-in beside it, as a read that met the end does. Nil otherwise.
    var writeEndHeard: SessionEndHeard? { writeEnd?.heard(whileShowing: errorMessage) }
    /// Who was not sent when a run stopped: cancelled, a sign-in step, a role to activate,
    /// or what stopped the rest (G1 R2, G2 b). Named under the message.
    private(set) var notSentNames: [String] = []
    struct PendingChallenge {
        let action: WriteAction
        /// The changes after it, sent once it is, while `ResumeWindow` is open.
        let rest: [WriteAction]
        let review: GroupChangeReview
        let challenge: ClaimsChallenge
        let confirmedAt: Date
    }
    /// A change that stopped for a sign-in step, with the moment the person confirmed it.
    private(set) var pendingChallenge: PendingChallenge?
    /// People whose confirmation ran out while a sign-in step was dealt with: offered for
    /// review again, never sent without one (G2 c).
    private(set) var toConfirmAgain: [GroupMember] = []
    private(set) var reviewRoleCheck: (id: String, outcome: ActionOutcome)?
    /// The last run, for a test.
    private(set) var lastRun: GroupChangeRun?

    /// Group changes are on in Settings and allowed by the organization. Off, the page is
    /// read-only: no write is offered, and none is sent. Read each time it is asked, not
    /// once when the page opens, so Settings or the organization turning group changes on
    /// or off while the page is open reaches it at once, and a change confirmed before
    /// they were turned off is not sent (G2 R1-3).
    var writesAllowed: Bool { readWritesAllowed() && policy.mode != .none }
    /// The organization's or Settings' rules for which groups may change, read as
    /// `writesAllowed` is.
    var policy: GroupWritePolicy { readPolicy() }
    private let readWritesAllowed: @MainActor () -> Bool
    private let readPolicy: @MainActor () -> GroupWritePolicy
    /// The module's interactive permission request (its reads, never the write). Nil in
    /// demo. Offered when the page's own read, or its Conditional Access or PIM read, found
    /// a permission not granted (G2 R1-1).
    private let requestConsent: (() async -> String?)?
    /// Why the last permission request did not finish.
    private(set) var permissionRefusal: String?
    private let provider: any GroupDirectoryProviding
    private let searchPeople: (@Sendable (String) async throws -> [DirectoryUser])?
    private let strict: @MainActor () -> Bool
    private let authenticate: @Sendable (BiometricPurpose) async -> BiometricGateOutcome
    private let countdownSleep: @Sendable (TimeInterval) async throws -> Void
    private let now: @Sendable () -> Date
    private let maxMembers: Int

    @ObservationIgnored private var pageTask: Task<Void, Never>?
    @ObservationIgnored private var memberTask: Task<Void, Never>?
    @ObservationIgnored private var ownerTask: Task<Void, Never>?
    @ObservationIgnored private var memberDebounce: Task<Void, Never>?
    @ObservationIgnored private var memberLookupTask: Task<Void, Never>?
    @ObservationIgnored private var runTask: Task<GroupChangeRun, Never>?
    @ObservationIgnored private var memberBuffer: [MemberEntry] = []
    @ObservationIgnored private var appliedMemberQuery = ""
    @ObservationIgnored private var lookedUpMemberQuery: String?
    @ObservationIgnored private var countdown: UndoCountdown?
    @ObservationIgnored private var abandonedWhileWorking = false
    /// What this page changed, applied over every read of the members: Graph's lists catch
    /// up a few seconds after a change, and the page shows it now.
    @ObservationIgnored private var addedHere: [String: DirectoryMember] = [:]
    @ObservationIgnored private var removedHere: Set<String> = []
    /// The people chosen to add, by id, with their sign-in address, for their rows.
    @ObservationIgnored private var chosenDetails: [String: DirectoryMember] = [:]

    init(groupId: String, listed: DirectoryGroup? = nil, provider: any GroupDirectoryProviding,
         policy: @autoclosure @escaping @MainActor () -> GroupWritePolicy,
         writesAllowed: @autoclosure @escaping @MainActor () -> Bool,
         searchPeople: (@Sendable (String) async throws -> [DirectoryUser])? = nil,
         requestConsent: (() async -> String?)? = nil,
         strict: (@MainActor () -> Bool)? = nil,
         authenticate: (@Sendable (BiometricPurpose) async -> BiometricGateOutcome)? = nil,
         countdownSleep: (@Sendable (TimeInterval) async throws -> Void)? = nil,
         now: @escaping @Sendable () -> Date = { Date() },
         maxMembers: Int = GroupListFill.defaultMaxItems) {
        self.groupId = groupId
        self.group = listed
        self.provider = provider
        self.readPolicy = policy
        self.readWritesAllowed = writesAllowed
        self.searchPeople = searchPeople
        self.requestConsent = requestConsent
        self.strict = strict ?? { ManagedConfigStore.shared.config.confirmationLevel == .strict }
        self.authenticate = authenticate ?? { await BiometricGate().authenticate(for: $0) }
        self.countdownSleep = countdownSleep ?? { try await Task.sleep(for: .seconds($0)) }
        self.now = now
        self.maxMembers = maxMembers
    }

    deinit {
        pageTask?.cancel()
        memberTask?.cancel()
        ownerTask?.cancel()
        memberDebounce?.cancel()
        memberLookupTask?.cancel()
    }

    var name: String { group?.name ?? "Group" }

    /// The page's reads, as it opens.
    func start() {
        guard pageTask == nil, memberFill == .idle else { return }
        readPage()
        readMembers(rereading: false)
        readOwners()
    }

    /// Pull to refresh: the page and both lists again.
    func refresh() async {
        readPage()
        readMembers(rereading: !members.isEmpty)
        readOwners()
        await pageTask?.value
        await memberTask?.value
    }

    /// Stops every read in flight: the shell goes on sign-out and on a change of
    /// organization, and this page with it (G1 R3-1).
    func cancelReads() {
        pageTask?.cancel()
        memberTask?.cancel()
        ownerTask?.cancel()
        memberDebounce?.cancel()
        memberLookupTask?.cancel()
    }

    /// Waits for the reads in flight, for a test.
    func settle() async {
        await pageTask?.value
        await memberTask?.value
        await ownerTask?.value
        await memberLookupTask?.value
    }

    private func readPage() {
        pageTask?.cancel()
        loadingPage = true
        let provider = provider
        let unit = policy.administrativeUnit
        let id = groupId
        pageTask = Task { [weak self] in
            let result: Result<GroupPage, Error>
            do { result = .success(try await provider.page(for: id, administrativeUnit: unit)) } catch { result = .failure(error) }
            guard !Task.isCancelled, let self else { return }
            self.loadingPage = false
            switch result {
            case .success(let found):
                self.page = found
                self.group = found.group
                self.pageError = nil
                self.pageFailureWasConsent = false
                self.signInAgain.readAnswered()
            case .failure(let error):
                let graph = error as? GraphError ?? .transport(status: -1)
                if graph == .cancelled { return }
                let line = self.signInAgain.readFailed(error) { [weak self] in self?.readPage() }
                self.pageError = self.signInAgain.endedLine ?? line ?? GroupDirectoryModel.describe(graph)
                self.pageFailureWasConsent = graph == .consentRequired && self.signInAgain.endHeard == nil
            }
        }
    }

    /// True when a permission the page needs is not granted and the module can ask for it:
    /// the page's own read, or its Conditional Access or PIM read, which the group list does
    /// not make (G2 R1-1). Reached from the Groups list and from a person's groups alike.
    var offersPermissionRequest: Bool {
        guard requestConsent != nil, signInAgain.endHeard == nil else { return false }
        return pageFailureWasConsent || (pageError == nil && page?.readsNeedingConsent == true)
    }

    /// The permission request, with Microsoft's prompt, then the page read again. Returns
    /// why it did not finish, nil when it did.
    @discardableResult
    func requestPermission() async -> String? {
        guard let requestConsent else { return nil }
        let refusal = await requestConsent()
        permissionRefusal = refusal
        guard refusal == nil else { return refusal }
        await refresh()
        return nil
    }

    // MARK: members

    var membersArePartial: Bool {
        switch memberFill {
        case .loading, .rereading, .incomplete: return true
        case .idle, .complete: return false
        }
    }

    var canLoadTheRestOfTheMembers: Bool {
        guard case .incomplete = memberFill else { return false }
        return memberResumeFrom != nil
    }

    private var isFillingMembers: Bool {
        switch memberFill {
        case .loading, .rereading: return true
        case .idle, .complete, .incomplete: return false
        }
    }

    func loadTheRestOfTheMembers() async {
        guard let link = memberResumeFrom, !isFillingMembers else { return }
        readMembers(rereading: false, from: link)
        await memberTask?.value
    }

    func tryMembersAgain() async {
        if memberResumeFrom != nil { await loadTheRestOfTheMembers() } else {
            readMembers(rereading: !members.isEmpty)
            await memberTask?.value
        }
    }

    /// - rereading: the list on screen stays until the new read is in, as after a change.
    private func readMembers(rereading: Bool, from link: URL? = nil) {
        memberTask?.cancel()
        memberError = nil
        memberBuffer = []
        memberFill = rereading ? .rereading : .loading(loaded: link == nil ? 0 : members.count)
        if !rereading, link == nil { setMembers([]) }
        let provider = provider
        let id = groupId
        let loaded = link == nil ? 0 : members.count
        let maxMembers = maxMembers
        memberTask = Task { [weak self] in
            let outcome = await GroupListFill.members(of: id, provider, from: link, loaded: loaded, maxItems: maxMembers) { added, _ in
                let fresh = GroupListSearch.members(added)
                await self?.receiveMembers(fresh, rereading: rereading)
            }
            guard let self else { return }
            self.lastMemberOutcome = outcome
            guard !Task.isCancelled, outcome != .cancelled else { return }
            self.finishMembers(outcome, rereading: rereading)
        }
    }

    private func receiveMembers(_ fresh: [MemberEntry], rereading: Bool) {
        guard !Task.isCancelled else { return }
        if rereading {
            memberBuffer = GroupListSearch.merged(memberBuffer, adding: fresh)
        } else {
            setMembers(GroupListSearch.merged(members, adding: fresh))
            memberFill = .loading(loaded: members.count)
        }
    }

    private func finishMembers(_ outcome: GroupListFill.Outcome, rereading: Bool) {
        defer { memberBuffer = [] }
        switch outcome {
        case .complete, .capped:
            if rereading { setMembers(memberBuffer) }
            if case .capped(let next) = outcome {
                memberResumeFrom = next
                memberFill = .incomplete(loaded: members.count)
            } else {
                memberResumeFrom = nil
                memberFill = .complete
            }
            membersSignIn.readAnswered()
        case .cancelled:
            return
        case .failed(let error, let next):
            memberResumeFrom = rereading || members.isEmpty ? nil : next
            memberFill = .incomplete(loaded: members.count)
            let line = membersSignIn.readFailed(error) { [weak self] in await self?.tryMembersAgain() }
            memberError = membersSignIn.endedLine ?? line ?? GroupDirectoryModel.describe(error)
        }
    }

    /// The members, with what this page changed applied over them.
    private func setMembers(_ entries: [MemberEntry]) {
        var list = entries.filter { !removedHere.contains($0.id) }
        let have = Set(list.map(\.id))
        let added = addedHere.values.filter { !have.contains($0.id) && !removedHere.contains($0.id) }
        if !added.isEmpty { list = GroupListSearch.merged(list, adding: GroupListSearch.members(Array(added))) }
        members = list
        refilterMembersNow()
    }

    private func readOwners() {
        ownerTask?.cancel()
        ownerError = nil
        ownerFill = .loading(loaded: 0)
        let provider = provider
        let id = groupId
        ownerTask = Task { [weak self] in
            let box = OwnersBox()
            let outcome = await GroupListFill.owners(of: id, provider) { added, _ in box.add(added) }
            let found = box.items
            guard let self else { return }
            self.lastOwnerOutcome = outcome
            guard !Task.isCancelled, outcome != .cancelled else { return }
            self.owners = GroupListSearch.members(found)
            switch outcome {
            case .failed(let error, _):
                self.ownerFill = .incomplete(loaded: found.count)
                self.ownerError = self.signInAgain.endHeard(after: error).map(SessionStanding.endedSentence(heard:))
                    ?? GroupDirectoryModel.describe(error)
            case .capped:
                self.ownerFill = .incomplete(loaded: found.count)
            default:
                self.ownerFill = .complete
            }
        }
    }

    private func scheduleMemberFilter() {
        memberDebounce?.cancel()
        memberDebounce = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled, let self else { return }
            self.applyMemberQueryNow()
        }
    }

    /// Filters at once with what is typed now, for a test and after a pause in typing.
    func applyMemberQueryNow() {
        memberDebounce?.cancel()
        appliedMemberQuery = memberQuery
        if isLookingUpMembers { lookedUpMemberQuery = nil }
        memberLookupTask?.cancel()
        isLookingUpMembers = false
        memberLookupProblem = nil
        refilterMembersNow()
        lookUpMembers(appliedMemberQuery)
    }

    private func refilterMembersNow() {
        visibleMembers = GroupListSearch.filter(members, query: appliedMemberQuery)
    }

    /// While the members are not all here, Graph is asked too, once for each search.
    private func lookUpMembers(_ query: String) {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard membersArePartial, trimmed.count >= 2, lookedUpMemberQuery != query else { return }
        lookedUpMemberQuery = query
        isLookingUpMembers = true
        let provider = provider
        let id = groupId
        memberLookupTask = Task { [weak self] in
            let found: [DirectoryMember]?
            var failure: Error?
            do { found = try await provider.searchMembers(of: id, trimmed) } catch { found = nil; failure = error }
            guard !Task.isCancelled, let self, self.appliedMemberQuery == query else { return }
            self.isLookingUpMembers = false
            guard let found else {
                self.lookedUpMemberQuery = nil
                let graph = failure as? GraphError ?? .transport(status: -1)
                self.memberLookupProblem = (self.membersSignIn.endHeard(after: graph).map(SessionStanding.endedSentence(heard:))
                    ?? GroupDirectoryModel.describe(graph)) + " Members not loaded yet may be missing from these results."
                return
            }
            self.setMembers(GroupListSearch.merged(self.members, adding: GroupListSearch.members(found)))
        }
    }

    /// The members' note, above them.
    var membersNote: String? {
        switch memberFill {
        case .loading(let loaded): return "Reading the members, \(loaded) so far."
        case .rereading: return "Reading the members again."
        case .incomplete(let loaded):
            return "Not every member is loaded (\(loaded) so far). Search also asks Microsoft for names that hold what you type."
        case .complete:
            if !appliedMemberQuery.trimmingCharacters(in: .whitespaces).isEmpty { return nil }
            return members.count == 1 ? "1 member" : "\(members.count) members"
        case .idle: return nil
        }
    }

    // MARK: changes

    var busy: Bool { working || undoing != nil }

    /// The policy's decision for adding to this group, once its page is read.
    var addDecision: GroupWriteDecision? { page.map { policy.decide($0.group, $0.facts, adding: true) } }
    /// The same for a device, which a Microsoft 365 group refuses (G3).
    var addDeviceDecision: GroupWriteDecision? { page.map { policy.decide($0.group, $0.facts, adding: true, member: .device) } }
    var removeDecision: GroupWriteDecision? { page.map { policy.decide($0.group, $0.facts, adding: false) } }
    var canAdd: Bool { writesAllowed && addDecision?.isAllowed == true && searchPeople != nil }
    var canAddDevices: Bool { writesAllowed && addDeviceDecision?.isAllowed == true }
    var canRemove: Bool { writesAllowed && removeDecision?.isAllowed == true }

    /// The members a removal may be judged against: every member, only when the list was
    /// read to the end; otherwise nil, and Graph decides (G1 R2-2, G2 e).
    var knownMembersForRemoval: Set<String>? {
        memberFill == .complete ? Set(members.map(\.id)) : nil
    }

    private var pendingKey: String { "group:" + groupId }

    func beginAdding() {
        guard canAdd, !busy, let searchPeople else { return }
        clearMessages()
        sheet = .add(AddMembersModel(search: searchPeople, members: Set(members.map(\.id)), requestConsent: requestConsent))
    }

    func beginAddingDevices() {
        guard canAddDevices, !busy else { return }
        clearMessages()
        let provider = provider
        sheet = .addDevices(AddDevicesModel(search: { try await provider.searchDevices($0) }, members: Set(members.map(\.id)),
                                            requestConsent: requestConsent))
    }

    /// The device sheet's Review: one review naming every device chosen, each decided by the
    /// policy for a device. The ids are the devices' directory object ids.
    func review(addingDevices devices: [DirectoryDevice]) {
        guard let page, canAddDevices, !busy else { return }
        for device in devices { chosenDetails[device.id] = device.asDirectoryMember }
        open(GroupChangeReview.adding(devices.map(\.asGroupMember), to: page, policy: policy, strict: strict(), knownMembers: Set(members.map(\.id))))
    }

    /// The add sheet's Review: one review naming everyone chosen.
    func review(adding people: [DirectoryUser]) {
        guard let page, canAdd, !busy else { return }
        for user in people {
            chosenDetails[user.id] = DirectoryMember(id: user.id, displayName: user.displayName,
                                                     userPrincipalName: user.userPrincipalName, mail: user.mail)
        }
        let chosen = people.map { GroupMember(userId: $0.id, label: $0.displayName ?? $0.userPrincipalName ?? $0.id) }
        open(GroupChangeReview.adding(chosen, to: page, policy: policy, strict: strict(), knownMembers: Set(members.map(\.id))))
    }

    /// Swipe, or the row's menu.
    func tappedRemove(_ member: DirectoryMember) {
        guard let page, canRemove, !busy else { return }
        open(GroupChangeReview.removing(member, from: page, policy: policy, strict: strict(), knownMembers: knownMembersForRemoval))
    }

    /// People or devices whose confirmation ran out, for review again.
    func reviewTheRestAgain() {
        let devices = toConfirmAgain.allSatisfy { $0.kind == .device }
        guard let page, devices ? canAddDevices : canAdd, !busy, !toConfirmAgain.isEmpty else { return }
        let people = toConfirmAgain
        toConfirmAgain = []
        open(GroupChangeReview.adding(people, to: page, policy: policy, strict: strict(), knownMembers: Set(members.map(\.id))))
    }

    private func open(_ review: GroupChangeReview) {
        clearMessages()
        let item = GroupReviewItem(review: review)
        sheet = .review(item)
        // The role check runs as the sheet opens, so "activate first" comes before the
        // typed name and Face ID. The check just before sending stays.
        reviewRoleCheck = nil
        guard let first = review.actions.first else { return }
        Task { [weak self, provider] in
            guard let outcome = await provider.checkRoles(first) else { return }
            guard let self, self.reviewing?.id == item.id else { return }
            self.reviewRoleCheck = (item.id, outcome)
        }
    }

    func roleNote(_ item: GroupReviewItem) -> String? {
        guard let check = reviewRoleCheck, check.id == item.id, case .needsActivation = check.outcome else { return nil }
        return "Your groups role isn't active. Activate it in Privileged Access first, then come back to this change."
    }

    /// The review's confirm. Adding always goes on to Face ID and the undo; the destructive
    /// tier, and a removal in it, goes to the typed name first.
    func reviewed(_ item: GroupReviewItem) {
        // One confirmation, one send, as on a person's page.
        guard reviewing?.id == item.id, !busy, let tier = item.review.tier else { return }
        guard allows(item.review) else { refuseTurnedOff(item.review); return }
        if tier == .destructive {
            typedName = ""
            sheet = .typed(item)
        } else if item.review.kind == .add {
            sheet = nil
            Task { await confirmAndCount(item) }
        } else {
            sheet = nil
            let confirmedAt = now()
            Task { await send(item, confirmedAt: confirmedAt) }
        }
    }

    func typedNameMatches(_ item: GroupReviewItem) -> Bool {
        typedName.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(item.review.group.name) == .orderedSame
    }

    func typedConfirmed(_ item: GroupReviewItem) async {
        guard typing?.id == item.id, !busy else { return }
        sheet = nil
        guard typedNameMatches(item) else { return }
        typedName = ""
        await confirmAndCount(item)
    }

    /// Face ID once for everyone, then one countdown with Undo and Send now, then the changes.
    func confirmAndCount(_ item: GroupReviewItem) async {
        guard !busy else { return }
        guard allows(item.review) else { refuseTurnedOff(item.review); return }
        let sending = item.review.toSend.map(\.member)
        let who = sending.count == 1 ? sending[0].label : GroupChangeReview.count(sending)
        switch await authenticate(.groupChange(adding: item.review.kind == .add, member: who, group: item.review.group.name)) {
        case .authenticated: break
        case .unavailable(let reason): errorMessage = reason; return
        default: errorMessage = "Not confirmed. Nothing was sent."; return
        }
        let confirmedAt = now()
        let countdown = UndoCountdown(key: pendingKey, seconds: DeviceActionsModel.undoSeconds)
        self.countdown = countdown
        undoing = item
        let proceed = await countdown.run(sleep: countdownSleep) { @MainActor [weak self] left in self?.undoRemaining = left }
        undoing = nil
        self.countdown = nil
        if proceed {
            await send(item, confirmedAt: confirmedAt)
        } else {
            note = Self.title(item.review) + " cancelled. Nothing was sent."
        }
    }

    func undo() {
        guard let countdown else { return }
        Task { await countdown.undo() }
    }

    func sendNow() {
        guard let countdown else { return }
        Task { await countdown.sendNow() }
    }

    static func title(_ review: GroupChangeReview) -> String {
        guard review.kind == .add else { return "Remove member" }
        if review.isDevicesOnly { return review.toSend.count == 1 ? "Add device" : "Add devices" }
        return review.toSend.count == 1 ? "Add member" : "Add members"
    }

    /// A device add met without Device.Read.All granted on the app this organization's group
    /// changes go through (G3): the organization approves the new permission, not "this
    /// action" in general. It names only the remedy that works as written, whichever app
    /// that is (R2-1): an administrator approving the permission again at the consent page.
    static let deviceConsentLine = "Your organization hasn't approved Device.Read.All, the permission TenantKeep needs to add devices to a group. An Entra administrator can approve it at tenantkeep.app/consent."

    /// Whether this change may still be sent: group changes on, and the policy still allowing
    /// it, as they are now rather than when the review opened (G2 R1-3).
    private func allows(_ review: GroupChangeReview) -> Bool {
        guard writesAllowed else { return false }
        if review.kind == .remove { return removeDecision?.isAllowed == true }
        return (review.isDevicesOnly ? addDeviceDecision : addDecision)?.isAllowed == true
    }

    static let turnedOffLine = "Group changes are off now, so nothing was sent."
    /// Turned off after some of a run were sent: those are said in the note (S2).
    static let turnedOffPartWayLine = "Group changes are off now, so the rest were not sent."

    private func refuseTurnedOff(_ review: GroupChangeReview) {
        sheet = nil
        errorMessage = Self.turnedOffLine
        notSentNames = review.toSend.map(\.member.label)
    }

    private func send(_ item: GroupReviewItem, confirmedAt: Date) async {
        guard !working else { return }
        guard allows(item.review) else { refuseTurnedOff(item.review); return }
        working = true
        abandonedWhileWorking = false
        defer { working = false }
        let run = await runCancellably(item.review.actions, of: item.review)
        handle(run, item.review, confirmedAt: confirmedAt)
    }

    /// Group changes are asked about again before each member is sent, so turning them off
    /// in Settings or by the organization part way through a run sends no more (S2).
    private func runCancellably(_ actions: [WriteAction], of review: GroupChangeReview) async -> GroupChangeRun {
        let provider = provider
        let allowed: @concurrent @Sendable () async -> Bool = { @MainActor [weak self] in self?.allows(review) == true }
        let task = Task { await provider.runEach(actions, while: allowed) }
        runTask = task
        let run = await task.value
        runTask = nil
        return run
    }

    /// The person's tap after a sign-in step, never automatic. The change that met it is
    /// sent once more; the rest only while `ResumeWindow` is open from the confirmation and
    /// group changes are still on, and otherwise they are offered for review again (G2 c).
    ///
    /// The sign-in step itself can send the app to the background (the Authenticator
    /// broker does), so going there while the resume is out is not leaving the app: the
    /// rest are still sent when it answers (S1, Connor, "Send the rest"). Leaving once the
    /// rest are being sent stops the run before its next change, as for any run.
    func continueSignIn() async {
        guard !working, undoing == nil, let waiting = pendingChallenge else { return }
        pendingChallenge = nil
        guard allows(waiting.review) else {
            errorMessage = Self.turnedOffLine
            notSentNames = ([waiting.action] + waiting.rest).map { label(for: $0, in: waiting.review) }
            return
        }
        working = true
        abandonedWhileWorking = false
        note = nil
        errorMessage = nil
        notSentNames = []
        defer { working = false }
        let outcome = await provider.resume(waiting.action, satisfying: waiting.challenge, confirmedAt: waiting.confirmedAt)
        // A trip to the background during the sign-in step is not leaving the app, so a
        // challenge met by the resume or by the rest still offers Continue sign-in (S1).
        abandonedWhileWorking = false
        let first = GroupChangeRun.Sent(action: waiting.action, outcome: outcome)
        var expired = false
        let run: GroupChangeRun
        if case .failed(.confirmationExpired) = outcome {
            run = GroupChangeRun(sent: [first], notSent: waiting.rest)
            expired = true
        } else if GroupChangeRun.stops(outcome) || waiting.rest.isEmpty {
            run = GroupChangeRun(sent: [first], notSent: waiting.rest)
        } else if !allows(waiting.review) {
            // Turned off while the sign-in step was out: `handle` says so (S2).
            run = GroupChangeRun(sent: [first], notSent: waiting.rest)
        } else if ResumeWindow.isOpen(confirmedAt: waiting.confirmedAt, now: now()) {
            let rest = await runCancellably(waiting.rest, of: waiting.review)
            run = GroupChangeRun(sent: [first] + rest.sent, notSent: rest.notSent)
        } else {
            run = GroupChangeRun(sent: [first], notSent: waiting.rest)
            expired = true
        }
        handle(run, waiting.review, confirmedAt: waiting.confirmedAt)
        if expired, waiting.review.kind == .add {
            let unsent = Set(run.notSent.map(\.target.id) + (outcome.isRequested ? [] : [waiting.action.target.id]))
            toConfirmAgain = waiting.review.changes.compactMap { change in
                guard let action = change.action, unsent.contains(action.target.id) else { return nil }
                return change.member
            }
            if !toConfirmAgain.isEmpty {
                let devices = toConfirmAgain.allSatisfy { $0.kind == .device }
                let who = devices ? (toConfirmAgain.count == 1 ? "this device was" : "these devices were")
                    : (toConfirmAgain.count == 1 ? "this person was" : "these people were")
                errorMessage = "More than five minutes passed since you confirmed, so " + who
                    + " not sent. Review them again to send them."
                // Everyone waiting for a review again, the one whose change met the sign-in
                // step among them (G2 R1-5).
                notSentNames = toConfirmAgain.map(\.label)
            }
        }
    }

    /// Leaving the app drops a waiting sign-in step, cancels a countdown (the view does that
    /// through PendingActions) and stops a run before its next change: what was not sent is
    /// said when the run comes back. The change in flight is not cut off: the service sends
    /// each change in a task the cancellation does not reach (`GroupWritesService.runEach`),
    /// so Microsoft's answer to it is what is shown and logged (G2 R1-4). While Continue
    /// sign-in's own step is out, there is no run yet to stop (`continueSignIn`, S1), so a
    /// challenge met after that, by the resume or by the rest, still waits on return (R1-6).
    func abandonChallenge() {
        if working {
            abandonedWhileWorking = true
            runTask?.cancel()
        }
        guard pendingChallenge != nil else { return }
        let waiting = pendingChallenge
        pendingChallenge = nil
        errorMessage = PersonGroupsModel.notSentLine
        if let waiting { notSentNames = ([waiting.action] + waiting.rest).map { label(for: $0, in: waiting.review) } }
    }

    private func label(for action: WriteAction, in review: GroupChangeReview) -> String {
        review.changes.first { $0.action?.target.id == action.target.id }?.member.label ?? action.target.label
    }

    private func memberId(_ action: WriteAction) -> String {
        String(action.target.id.split(separator: "/").last ?? "")
    }

    private func handle(_ run: GroupChangeRun, _ review: GroupChangeReview, confirmedAt: Date) {
        lastRun = run
        let requested = run.sent.filter { $0.outcome.isRequested }
        for sent in requested {
            let id = memberId(sent.action)
            if review.kind == .add {
                removedHere.remove(id)
                let label = label(for: sent.action, in: review)
                addedHere[id] = chosenDetails[id] ?? DirectoryMember(id: id, displayName: label)
            } else {
                addedHere[id] = nil
                removedHere.insert(id)
            }
        }
        if !requested.isEmpty {
            note = requested.map(\.action.successCopy).joined(separator: " ")
                + (review.kind == .add ? " Access can take a few minutes to follow." : "")
        }

        // A person Graph refused on their own: the rest went on.
        let ownRefusals = run.sent.compactMap { sent -> String? in
            guard case .failed(let failure) = sent.outcome, !GroupChangeRun.stops(sent.outcome) else { return nil }
            return label(for: sent.action, in: review) + ": " + failure.description
        }
        var lines: [String] = []
        if !ownRefusals.isEmpty { lines.append((review.kind == .add ? "Not added. " : "Not removed. ") + ownRefusals.joined(separator: " ")) }

        // Consent required after the window heard Microsoft's end elsewhere: once the sign-in
        // has dropped the person, a change's token finds nobody signed in, which reaches the
        // run as consent required. The page says the end with Sign in, as a read would, and
        // not that a permission is missing (C6 review R1-4, L9 R1-1). That change is not
        // named as not sent: a 401 Microsoft answered is consent required too.
        let endHeardElsewhere: SessionEndHeard? = {
            if case .failed(.consentRequired)? = run.stoppedBy { return signInAgain.windowEnd() }
            return nil
        }()
        var unsent = run.notSent
        if let stop = run.stoppedBy, let last = run.sent.last {
            switch stop {
            case .needsActivation:
                lines.append("Your groups role isn't active. Activate it in Privileged Access, then try again.")
                unsent.insert(last.action, at: 0)
            case .notAuthorized:
                lines.append("Your account can't change this group. Groups Administrator, scoped to the group's administrative unit, or ownership of the group, is needed.")
                unsent.insert(last.action, at: 0)
            case .challenged(let challenge):
                if abandonedWhileWorking {
                    lines.append(PersonGroupsModel.notSentLine)
                } else {
                    pendingChallenge = PendingChallenge(action: last.action, rest: run.notSent, review: review,
                                                        challenge: challenge, confirmedAt: confirmedAt)
                    lines.append("Microsoft wants a fresh sign-in step before changing this group.")
                }
                unsent.insert(last.action, at: 0)
            case .failed(.consentRequired) where endHeardElsewhere != nil:
                if let heard = endHeardElsewhere { lines.append(SessionStanding.endedSentence(heard: heard)) }
            case .failed(.consentRequired) where last.action.request.scopes.contains(GroupWriteScopes.device):
                lines.append(label(for: last.action, in: review) + ": " + Self.deviceConsentLine)
            // Microsoft ended the session at that change's token: the read's sentence, and it
            // is named with the rest as not sent, since nothing of it was (loop task 42c).
            case .failed(.sessionEnded(let heard)):
                lines.append(SessionStanding.endedSentence(heard: heard))
                unsent.insert(last.action, at: 0)
            // That change's sign-in answered for another account, so nothing of it was sent:
            // the line every module says for it, and it is named with the rest as not sent
            // (loop task 43b). The person is still signed in, so no Sign in beside it.
            case .failed(.differentAccount):
                lines.append(GraphError.differentAccountLine)
                unsent.insert(last.action, at: 0)
            case .failed(let failure):
                lines.append(label(for: last.action, in: review) + ": " + failure.description)
            case .requested:
                break
            }
        } else if !run.notSent.isEmpty {
            lines.append(allows(review) ? "Stopped when TenantKeep left the screen."
                         : (run.sent.isEmpty ? Self.turnedOffLine : Self.turnedOffPartWayLine))
        }
        errorMessage = lines.isEmpty ? nil : lines.joined(separator: " ")
        if case .failed(let failure)? = run.stoppedBy {
            writeEnd = WriteEnd(endHeardElsewhere.map(ActionFailure.sessionEnded) ?? failure, line: errorMessage)
        }
        notSentNames = unsent.map { label(for: $0, in: review) }

        // Read again after a change, and when every change failed: a group deleted or
        // changed since the page loaded refuses each one alike (G2 e).
        let everyOneFailed = !run.sent.isEmpty && run.sent.allSatisfy { if case .failed = $0.outcome { return true }; return false }
        // Not when the run stopped at Microsoft's end of the session: a read now would meet
        // the end too, and the page's line already says it (item 18g). Nor when it stopped at
        // consent required after the window heard the end elsewhere, which the line says as
        // well: a read now would find nobody signed in too (C6 review R1-4). Nor when an
        // earlier change was requested and a later one stopped at the end: the requested
        // change is shown from here, and the read would only add the ended sentence to the
        // About section and the members list beside the run's own (L9 review R2-1).
        let endedTheRun = endHeardElsewhere != nil
            || run.stoppedBy.map { if case .failed(let failure) = $0 { return failure.sessionEndHeard != nil }; return false } ?? false
        // The change shows at once; the read again replaces the list once it is in.
        if !requested.isEmpty { setMembers(members) }
        if (!requested.isEmpty || everyOneFailed) && !endedTheRun {
            readPage()
            readMembers(rereading: !members.isEmpty)
        }
    }

    private func clearMessages() {
        note = nil
        errorMessage = nil
        notSentNames = []
        pendingChallenge = nil
        toConfirmAgain = []
    }

    func closed() {
        let key = pendingKey
        Task { _ = await PendingActions.shared.cancel(key) }
    }

    // MARK: words

    /// Under the changes: the rules in words, or why the page is read-only.
    var changesFooter: String {
        guard writesAllowed else {
            let config = ManagedConfigStore.shared.config
            if config.isDisabled("groupWrites") || policy.mode == .none || (config.appliedKeys.contains("groupWrite.scope") && config.groupWriteScope == .none) {
                return "Your organization has turned off group changes in this app. This page is read-only."
            }
            return "Read-only. Turn on group changes in Settings, under Actions and Permissions, to add and remove members here."
        }
        return "Members only: TenantKeep never changes the group itself. " + Self.policySummary(policy)
    }

    static func policySummary(_ policy: GroupWritePolicy) -> String {
        switch policy.mode {
        case .none:
            return "Your organization has turned off group changes in this app."
        case .tagged:
            return "Changes allowed to groups in " + policy.administrativeUnit
                + (policy.prefix.map { ", groups whose names start " + $0 } ?? "")
                + ", and groups you own. Role-assignable, dynamic, PIM, synced and mail groups are never changed here, and a group a Conditional Access policy names is left alone."
        case .all:
            return "Changes allowed to any group your role covers. Role-assignable, dynamic, PIM, synced and mail groups are never changed here; a group a Conditional Access policy names needs its name typed back."
        }
    }

    /// The group in the Entra admin center. (verify) the blade path on a live tenant.
    var adminCenterURL: URL? {
        URL(string: "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/" + groupId)
    }
}

/// The owners' pages as they arrive, off the main actor.
nonisolated private final class OwnersBox: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [DirectoryMember] = []
    func add(_ more: [DirectoryMember]) { lock.withLock { list += more } }
    var items: [DirectoryMember] { lock.withLock { list } }
}

// MARK: - choosing people to add

@MainActor
@Observable
final class AddMembersModel: Identifiable {
    let id = UUID().uuidString
    var query = "" {
        didSet { if query != oldValue { schedule() } }
    }
    private(set) var results: [DirectoryUser] = []
    private(set) var searching = false
    private(set) var searchedText = ""
    private(set) var problem: String?
    /// The search found its permission not granted (`User.ReadBasic.All`), which the
    /// module's permission request holds (G2 R1-2).
    private(set) var problemWasConsent = false
    /// Why the last permission request did not finish.
    private(set) var permissionRefusal: String?
    /// Whether the search's failure follows Microsoft's end of the session, heard by the
    /// search itself or by the window (W1): the sheet then says the end with Sign in, not
    /// that a permission is missing. Only its end is used: the sheet offers no Sign in again.
    let signInAgain = SignInAgain()
    /// In the order chosen.
    private(set) var chosen: [DirectoryUser] = []
    /// The group's members loaded so far, said beside a result.
    let members: Set<String>
    private let search: @Sendable (String) async throws -> [DirectoryUser]
    private let requestConsent: (() async -> String?)?
    @ObservationIgnored private var debounce: Task<Void, Never>?
    @ObservationIgnored private var task: Task<Void, Never>?

    init(search: @escaping @Sendable (String) async throws -> [DirectoryUser], members: Set<String>,
         requestConsent: (() async -> String?)? = nil) {
        self.search = search
        self.members = members
        self.requestConsent = requestConsent
    }

    static let consentLine = "TenantKeep hasn't been given permission to search people in this organization yet."

    /// The permission request is offered when the search found its permission not granted,
    /// and the module has one to make (not in demo).
    var offersPermissionRequest: Bool { problemWasConsent && requestConsent != nil }

    /// True only when the search for the text on screen answered with nobody: not while it
    /// is out, not when it failed, not for text it has not searched yet (G2 R2-1).
    var foundNobody: Bool {
        !searching && trimmed.count >= 2 && searchedText == trimmed && problem == nil && results.isEmpty
    }

    /// The module's permission request, with Microsoft's prompt, then the search again.
    /// Returns why it did not finish, nil when it did.
    @discardableResult
    func requestPermission() async -> String? {
        guard let requestConsent else { return nil }
        let refusal = await requestConsent()
        permissionRefusal = refusal
        guard refusal == nil else { return refusal }
        await searchNow()
        return nil
    }

    deinit {
        debounce?.cancel()
        task?.cancel()
    }

    var trimmed: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    func isChosen(_ user: DirectoryUser) -> Bool { chosen.contains { $0.id == user.id } }

    func toggle(_ user: DirectoryUser) {
        if let index = chosen.firstIndex(where: { $0.id == user.id }) { chosen.remove(at: index) } else { chosen.append(user) }
    }

    private func schedule() {
        debounce?.cancel()
        debounce = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(300))
            guard !Task.isCancelled, let self else { return }
            await self.searchNow()
        }
    }

    /// Searches at once with what is typed, for a test and after a pause in typing.
    func searchNow() async {
        task?.cancel()
        let text = trimmed
        guard text.count >= 2 else {
            results = []
            searching = false
            searchedText = ""
            problem = nil
            problemWasConsent = false
            return
        }
        searching = true
        let search = search
        let running = Task { [weak self] in
            let found: [DirectoryUser]?
            var failure: Error?
            do { found = try await search(text) } catch { found = nil; failure = error }
            guard !Task.isCancelled, let self else { return }
            self.searching = false
            self.searchedText = text
            if let found {
                self.results = found
                self.problem = nil
                self.problemWasConsent = false
                self.permissionRefusal = nil
                self.signInAgain.readAnswered()
            } else {
                self.results = []
                let triage = failure as? SignInTriageError
                _ = self.signInAgain.readFailed(failure ?? SignInTriageError.cancelled)
                if let ended = self.signInAgain.endedLine {
                    self.problemWasConsent = false
                    self.problem = ended
                    return
                }
                self.problemWasConsent = triage == .consentRequired
                self.problem = self.problemWasConsent ? Self.consentLine
                    : triage.map(PeopleDirectoryModel.describe) ?? "Couldn't search the directory. Try again."
            }
        }
        task = running
        await running.value
    }
}

// MARK: - choosing devices to add (G3)

/// The organization's Entra devices, searched by name, to add several to a group after one
/// review. The search is GET /devices through the read-only registration
/// (`GroupDirectoryProviding.searchDevices`); what is added is each device's directory object
/// id, never an Intune managed device id.
@MainActor
@Observable
final class AddDevicesModel: Identifiable {
    let id = UUID().uuidString
    var query = "" {
        didSet { if query != oldValue { schedule() } }
    }
    private(set) var results: [DirectoryDevice] = []
    private(set) var searching = false
    private(set) var searchedText = ""
    private(set) var problem: String?
    /// The search found its permission not granted (Directory.Read.All), which the module's
    /// permission request holds.
    private(set) var problemWasConsent = false
    /// Why the last permission request did not finish.
    private(set) var permissionRefusal: String?
    /// Whether the search's failure follows Microsoft's end of the session, as the people
    /// search's does (W1).
    let signInAgain = SignInAgain()
    /// In the order chosen.
    private(set) var chosen: [DirectoryDevice] = []
    /// The group's members loaded so far, said beside a result.
    let members: Set<String>
    private let search: @Sendable (String) async throws -> [DirectoryDevice]
    private let requestConsent: (() async -> String?)?
    @ObservationIgnored private var debounce: Task<Void, Never>?
    @ObservationIgnored private var task: Task<Void, Never>?

    init(search: @escaping @Sendable (String) async throws -> [DirectoryDevice], members: Set<String>,
         requestConsent: (() async -> String?)? = nil) {
        self.search = search
        self.members = members
        self.requestConsent = requestConsent
    }

    deinit {
        debounce?.cancel()
        task?.cancel()
    }

    static let consentLine = "TenantKeep hasn't been given permission to read this organization's devices yet."

    var offersPermissionRequest: Bool { problemWasConsent && requestConsent != nil }

    /// True only when the search for the text on screen answered with no device.
    var foundNobody: Bool {
        !searching && trimmed.count >= 2 && searchedText == trimmed && problem == nil && results.isEmpty
    }

    var trimmed: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    func isChosen(_ device: DirectoryDevice) -> Bool { chosen.contains { $0.id == device.id } }

    func toggle(_ device: DirectoryDevice) {
        if let index = chosen.firstIndex(where: { $0.id == device.id }) { chosen.remove(at: index) } else { chosen.append(device) }
    }

    /// The module's permission request, then the search again. Returns why it did not
    /// finish, nil when it did.
    @discardableResult
    func requestPermission() async -> String? {
        guard let requestConsent else { return nil }
        let refusal = await requestConsent()
        permissionRefusal = refusal
        guard refusal == nil else { return refusal }
        await searchNow()
        return nil
    }

    private func schedule() {
        debounce?.cancel()
        debounce = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(300))
            guard !Task.isCancelled, let self else { return }
            await self.searchNow()
        }
    }

    /// Searches at once with what is typed, for a test and after a pause in typing.
    func searchNow() async {
        task?.cancel()
        let text = trimmed
        guard text.count >= 2 else {
            results = []
            searching = false
            searchedText = ""
            problem = nil
            problemWasConsent = false
            return
        }
        searching = true
        let search = search
        let running = Task { [weak self] in
            let found: [DirectoryDevice]?
            var failure: Error?
            do { found = try await search(text) } catch { found = nil; failure = error }
            guard !Task.isCancelled, let self else { return }
            self.searching = false
            self.searchedText = text
            if let found {
                self.results = found
                self.problem = nil
                self.problemWasConsent = false
                self.permissionRefusal = nil
                self.signInAgain.readAnswered()
            } else {
                self.results = []
                let graph = failure as? GraphError ?? .transport(status: -1)
                _ = self.signInAgain.readFailed(graph)
                if let ended = self.signInAgain.endedLine {
                    self.problemWasConsent = false
                    self.problem = ended
                    return
                }
                self.problemWasConsent = graph == .consentRequired
                self.problem = self.problemWasConsent ? Self.consentLine : GroupDirectoryModel.describe(graph)
            }
        }
        task = running
        await running.value
    }
}

// MARK: - the page

/// The Groups module's detail column: the group's page, built again for each group.
struct GroupColumn: View {
    let groupId: String
    let make: (String) -> GroupPageModel
    let isDemo: Bool
    let openPerson: ((DirectoryMember) -> Void)?

    var body: some View {
        // Here rather than on the page: a person's groups open the same page under the
        // banner the person's own stack carries.
        GroupPageView(make: { make(groupId) }, openPerson: openPerson)
            .demoBanner(isDemo)
    }
}

struct GroupPageView: View {
    @StateModel private var model: GroupPageModel
    /// Opens a member's person page. Nil where People is off.
    let openPerson: ((DirectoryMember) -> Void)?
    @Environment(\.scenePhase) private var scenePhase
    @State private var copied = false

    init(make: @escaping () -> GroupPageModel, openPerson: ((DirectoryMember) -> Void)? = nil) {
        _model = StateModel(wrappedValue: make())
        self.openPerson = openPerson
    }

    var body: some View {
        List {
            messages
            aboutSection
            accessSection
            changesSection
            ownersSection
            membersSection
            linksSection
        }
        .navigationTitle(model.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .refreshable { await model.refresh() }
        .safeAreaInset(edge: .bottom) {
            if let item = model.undoing {
                UndoBar(title: GroupPageModel.title(item.review), detail: model.name, spokenAction: GroupPageModel.title(item.review),
                        remaining: model.undoRemaining, floating: true, sendNow: { model.sendNow() }, undo: { model.undo() })
            }
        }
        .sheet(item: $model.sheet) { sheet in
            switch sheet {
            case .add(let adding): AddMembersSheet(page: model, adding: adding)
            case .addDevices(let adding): AddDevicesSheet(page: model, adding: adding)
            case .review(let item): GroupChangeReviewSheet(model: model, item: item)
            case .typed(let item): GroupChangeTypedNameSheet(model: model, item: item)
            }
        }
        .task {
            model.start()
            #if DEBUG
            // `-TenantKeepShot group-add`, in demo data: the add review with two colleagues
            // and one person already a member, once the page and its members are read.
            guard ScreenshotRoute.requestedInDemo == "group-add" else { return }
            _ = await ScreenshotRoute.first { model.page != nil && model.memberFill == .complete ? true : nil }
            model.review(adding: [DemoSignInTriageProvider.directory[4], DemoSignInTriageProvider.directory[5],
                                  DemoSignInTriageProvider.users[0]])
            #endif
        }
        .onDisappear { model.closed() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                model.abandonChallenge()
                Task { await PendingActions.shared.cancelAll() }
            }
        }
    }

    @ViewBuilder
    private var messages: some View {
        if model.note != nil || model.errorMessage != nil || model.pendingChallenge != nil || !model.notSentNames.isEmpty || !model.toConfirmAgain.isEmpty {
            Section {
                if let note = model.note { Text(note).font(.footnote) }
                if let error = model.errorMessage { Text(error).font(.footnote).foregroundStyle(.red) }
                SignInAfterWriteEndButton(heard: model.writeEndHeard)
                    .font(.footnote.weight(.medium))
                if !model.notSentNames.isEmpty {
                    Text((model.pendingChallenge != nil ? "Not sent yet: " : "Not sent: ") + model.notSentNames.joined(separator: ", ") + ".")
                        .font(.footnote)
                }
                if let waiting = model.pendingChallenge {
                    Button("Continue sign-in and send: " + GroupPageModel.title(waiting.review)) { Task { await model.continueSignIn() } }
                        .disabled(model.busy)
                }
                if !model.toConfirmAgain.isEmpty {
                    Button("Review them again") { model.reviewTheRestAgain() }
                        .disabled(model.busy)
                }
            }
        }
    }

    @ViewBuilder
    private var aboutSection: some View {
        Section {
            if let error = model.pageError {
                Label { Text(error).font(.footnote) } icon: { Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange) }
                SignInAfterEndButton(signIn: model.signInAgain)
                SignInAgainButton(signIn: model.signInAgain)
            } else if model.offersPermissionRequest {
                Text("Some of what this group grants couldn't be checked: TenantKeep hasn't been given permission to read Conditional Access policies or PIM for groups.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if model.offersPermissionRequest {
                ConsentRequestButton(request: { await model.requestPermission() }) { _ in }
                    .font(.footnote.weight(.medium))
                    .accessibilityHint("Opens Microsoft's sign-in to ask for the permissions Groups reads with, then reads this group again.")
            }
            if let refusal = model.permissionRefusal {
                Text(refusal).font(.footnote).foregroundStyle(.secondary)
            }
            if let group = model.group {
                if let description = group.description, !description.isEmpty {
                    Text(description)
                }
                DataRow(label: "Type", value: group.kind.label, monospaced: false)
                DataRow(label: "Mail", value: group.mail)
                DataRow(label: "Membership", value: group.isDynamic ? (group.ruleIsPaused ? "Dynamic, rule paused" : "Dynamic") : "Assigned", monospaced: false)
                if group.isDynamic { DataRow(label: "Rule", value: group.membershipRule) }
                DataRow(label: "Source", value: group.isSynced ? "Synced from on-premises" : "Cloud", monospaced: false)
                DataRow(label: "Created", value: group.created?.formatted(date: .abbreviated, time: .omitted), monospaced: false)
            }
            if let page = model.page {
                DataRow(label: "Members", value: page.memberCount.map(String.init) ?? "Couldn't count", monospaced: false)
                DataRow(label: "Owners", value: page.ownerCount.map(String.init) ?? "Couldn't count", monospaced: false)
                let badges = page.badges(model.policy)
                if !badges.isEmpty {
                    DataRow(label: "Badges", value: badges.map(\.label).joined(separator: ", "), monospaced: false)
                }
            } else if model.loadingPage {
                HStack(spacing: 8) { ProgressView(); Text("Reading the group").font(.footnote).foregroundStyle(.secondary) }
            }
        } header: {
            Text("About")
        }
    }

    @ViewBuilder
    private var accessSection: some View {
        if let page = model.page {
            Section {
                let facts = page.facts
                if facts.conditionalAccessPolicies.isEmpty {
                    DataRow(label: "Conditional Access", value: "No policy names it", monospaced: false)
                } else {
                    if !facts.conditionalAccessIncludes.isEmpty {
                        DataRow(label: "Included by", value: facts.conditionalAccessIncludes.joined(separator: ", "), monospaced: false)
                    }
                    if !facts.conditionalAccessExcludes.isEmpty {
                        DataRow(label: "Excluded from", value: facts.conditionalAccessExcludes.joined(separator: ", "), monospaced: false)
                    }
                }
                let licenses = page.group.assignedLicenses?.count ?? 0
                DataRow(label: "Licenses", value: licenses == 0 ? "None assigned" : (licenses == 1 ? "Assigns 1 license" : "Assigns \(licenses) licenses"), monospaced: false)
                DataRow(label: "Apps", value: facts.grantsAppAccess.map { $0 ? "Grants access to an application" : "None" } ?? "Couldn't check", monospaced: false)
                DataRow(label: "PIM", value: facts.pim == .eligible ? "Managed with PIM" : facts.pim == .none ? "Not managed with PIM" : "Couldn't check", monospaced: false)
            } header: {
                Text("What It Grants")
            }
        }
    }

    @ViewBuilder
    private var changesSection: some View {
        Section {
            if model.writesAllowed, model.page != nil {
                if let reason = model.addDecision?.blockedReason {
                    Text(reason).font(.footnote).foregroundStyle(.secondary)
                } else if model.canAdd {
                    Button {
                        model.beginAdding()
                    } label: {
                        Label("Add members", systemImage: "person.badge.plus")
                    }
                    .disabled(model.busy)
                    .accessibilityHint("Search people, choose one or several, and review before anything is sent.")
                }
                // Devices: only where people may be added, so a group the policy refuses says
                // its reason once.
                if model.addDecision?.isAllowed == true {
                    if model.canAddDevices {
                        Button {
                            model.beginAddingDevices()
                        } label: {
                            Label("Add devices", systemImage: "laptopcomputer")
                        }
                        .disabled(model.busy)
                        .accessibilityHint("Search your organization's devices, choose one or several, and review before anything is sent.")
                    } else if let reason = model.addDeviceDecision?.blockedReason {
                        Text(reason).font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
            AwayTenantNote()
        } header: {
            Text("Member Changes")
        } footer: {
            Text(model.changesFooter)
        }
    }

    @ViewBuilder
    private var ownersSection: some View {
        Section {
            if model.ownerFill == .loading(loaded: 0), model.owners.isEmpty {
                HStack(spacing: 8) { ProgressView(); Text("Reading the owners").font(.footnote).foregroundStyle(.secondary) }
            } else if model.owners.isEmpty, model.ownerError == nil {
                Text("No owners.").font(.footnote).foregroundStyle(.secondary)
            }
            if let error = model.ownerError {
                Text(error).font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(model.owners) { entry in
                MemberRow(member: entry.member, open: opener(entry.member))
            }
        } header: {
            Text("Owners")
        }
    }

    @ViewBuilder
    private var membersSection: some View {
        Section {
            TextField("Search members", text: $model.memberQuery)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            if let note = model.membersNote {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        if model.memberFill == .rereading || model.memberFill == .loading(loaded: model.members.count) { ProgressView().controlSize(.small) }
                        Text(note).font(.footnote).foregroundStyle(.secondary)
                    }
                    if model.canLoadTheRestOfTheMembers, model.memberError == nil {
                        Button("Load the rest") { Task { await model.loadTheRestOfTheMembers() } }
                            .font(.footnote.weight(.medium))
                            .accessibilityHint("Reads the members not loaded yet, from where the list stopped.")
                    }
                }
            }
            if let error = model.memberError {
                RowsProblemRow(message: error, signIn: model.membersSignIn) { await model.tryMembersAgain() }
            }
            if model.isLookingUpMembers {
                HStack(spacing: 8) { ProgressView(); Text("Asking Microsoft Graph").font(.footnote).foregroundStyle(.secondary) }
            }
            if let problem = model.memberLookupProblem {
                Text(problem).font(.footnote).foregroundStyle(.secondary)
            }
            if model.memberFill == .complete, model.members.isEmpty {
                Text("No members.").font(.footnote).foregroundStyle(.secondary)
            } else if !model.memberQuery.trimmingCharacters(in: .whitespaces).isEmpty, model.visibleMembers.isEmpty, !model.isLookingUpMembers {
                Text("No member matches.").font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(model.visibleMembers) { entry in
                MemberRow(member: entry.member, open: opener(entry.member))
                    .swipeActions(edge: .trailing) {
                        if model.canRemove {
                            Button("Remove", role: .destructive) { model.tappedRemove(entry.member) }
                                .disabled(model.busy)
                        }
                    }
                    .contextMenu {
                        if let open = opener(entry.member) {
                            Button("Open their page", systemImage: "person.crop.circle") { open() }
                        }
                        if model.canRemove {
                            Button("Remove from group", systemImage: "person.badge.minus", role: .destructive) { model.tappedRemove(entry.member) }
                                .disabled(model.busy)
                        }
                    }
                    .accessibilityActions {
                        if model.canRemove, !model.busy {
                            Button("Remove from group") { model.tappedRemove(entry.member) }
                        }
                    }
            }
        } header: {
            Text("Members")
        }
    }

    private var linksSection: some View {
        Section {
            if let url = model.adminCenterURL {
                Link(destination: url) {
                    Label("Open in the Entra admin center", systemImage: "arrow.up.forward.app")
                }
            }
            Button {
                UIPasteboard.general.string = model.groupId
                copied = true
                AccessibilityNotification.Announcement("Group ID copied").post()
            } label: {
                Label(copied ? "Group ID copied" : "Copy group ID", systemImage: copied ? "checkmark" : "doc.on.doc")
            }
            DataRow(label: "Group ID", value: model.groupId)
        } header: {
            Text("In Entra")
        }
    }

    private func opener(_ member: DirectoryMember) -> (() -> Void)? {
        guard member.isPerson, let openPerson, member.userPrincipalName ?? member.mail != nil else { return nil }
        return { openPerson(member) }
    }
}

/// A member or an owner: their name and address, or what they are when not a person. A
/// person opens their page.
private struct MemberRow: View {
    let member: DirectoryMember
    let open: (() -> Void)?

    var body: some View {
        if let open {
            Button(action: open) {
                HStack {
                    content
                    Spacer(minLength: 8)
                    Image(systemName: "chevron.right").font(.footnote).foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("Opens their page in People.")
        } else {
            content
        }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(member.title)
            if let detail {
                Text(detail)
                    .font(member.isPerson ? Brand.data(12) : .caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var detail: String? {
        switch member.kind {
        case .person:
            let address = member.userPrincipalName ?? member.mail
            return address == member.title ? nil : address
        case .group: return "Group"
        case .device: return "Device"
        case .servicePrincipal: return "App"
        case .other: return "Other"
        }
    }
}

// MARK: - sheets

private struct AddMembersSheet: View {
    let page: GroupPageModel
    @Bindable var adding: AddMembersModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    TextField("Search people by name or sign-in address", text: $adding.query)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } footer: {
                    Text(adding.chosen.isEmpty ? "Choose one person or several. Nothing is sent until you review them."
                         : (adding.chosen.count == 1 ? "1 person chosen." : "\(adding.chosen.count) people chosen."))
                }
                if !adding.chosen.isEmpty {
                    Section("Chosen") {
                        ForEach(adding.chosen) { user in
                            personRow(user)
                        }
                    }
                }
                Section {
                    if adding.searching || (adding.trimmed.count >= 2 && adding.searchedText != adding.trimmed && adding.problem == nil) {
                        HStack(spacing: 8) { ProgressView(); Text("Searching").font(.footnote).foregroundStyle(.secondary) }
                    } else if let problem = adding.problem {
                        Text(problem).font(.footnote).foregroundStyle(.secondary)
                        SignInAfterEndButton(signIn: adding.signInAgain)
                            .font(.footnote.weight(.medium))
                    }
                    if adding.offersPermissionRequest, !adding.searching {
                        ConsentRequestButton(request: { await adding.requestPermission() }) { _ in }
                            .font(.footnote.weight(.medium))
                            .accessibilityHint("Opens Microsoft's sign-in to ask for the permissions Groups reads with, then searches again.")
                    }
                    if let refusal = adding.permissionRefusal {
                        Text(refusal).font(.footnote).foregroundStyle(.secondary)
                    } else if adding.foundNobody {
                        Text("Nobody's name or sign-in address starts with that.").font(.footnote).foregroundStyle(.secondary)
                    }
                    ForEach(adding.results) { user in
                        personRow(user)
                    }
                } header: {
                    Text("People")
                }
            }
            .navigationTitle("Add Members")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Review") { page.review(adding: adding.chosen) }
                        .disabled(adding.chosen.isEmpty)
                }
            }
        }
        .presentationDetents([.large])
    }

    private func personRow(_ user: DirectoryUser) -> some View {
        Button {
            adding.toggle(user)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: adding.isChosen(user) ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(adding.isChosen(user) ? Brand.accent : Color.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(user.displayName ?? user.userPrincipalName ?? user.id)
                    if let upn = user.userPrincipalName {
                        Text(upn).font(Brand.data(12)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                    if adding.members.contains(user.id) {
                        Text("Already a member").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(adding.isChosen(user) ? .isSelected : [])
        .accessibilityHint(adding.isChosen(user) ? "Chosen. Tap to leave them out." : "Tap to choose them.")
    }
}

private struct AddDevicesSheet: View {
    let page: GroupPageModel
    @Bindable var adding: AddDevicesModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    TextField("Search devices by name", text: $adding.query)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } footer: {
                    Text(adding.chosen.isEmpty ? "Choose one device or several. Nothing is sent until you review them."
                         : (adding.chosen.count == 1 ? "1 device chosen." : String(adding.chosen.count) + " devices chosen."))
                }
                if !adding.chosen.isEmpty {
                    Section("Chosen") {
                        ForEach(adding.chosen) { device in
                            deviceRow(device)
                        }
                    }
                }
                Section {
                    if adding.searching || (adding.trimmed.count >= 2 && adding.searchedText != adding.trimmed && adding.problem == nil) {
                        HStack(spacing: 8) { ProgressView(); Text("Searching").font(.footnote).foregroundStyle(.secondary) }
                    } else if let problem = adding.problem {
                        Text(problem).font(.footnote).foregroundStyle(.secondary)
                        SignInAfterEndButton(signIn: adding.signInAgain)
                            .font(.footnote.weight(.medium))
                    }
                    if adding.offersPermissionRequest, !adding.searching {
                        ConsentRequestButton(request: { await adding.requestPermission() }) { _ in }
                            .font(.footnote.weight(.medium))
                            .accessibilityHint("Opens Microsoft's sign-in to ask for the permissions Groups reads with, then searches again.")
                    }
                    if let refusal = adding.permissionRefusal {
                        Text(refusal).font(.footnote).foregroundStyle(.secondary)
                    } else if adding.foundNobody {
                        Text("No device's name holds that.").font(.footnote).foregroundStyle(.secondary)
                    }
                    ForEach(adding.results) { device in
                        deviceRow(device)
                    }
                } header: {
                    Text("Devices")
                }
            }
            .navigationTitle("Add Devices")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Review") { page.review(addingDevices: adding.chosen) }
                        .disabled(adding.chosen.isEmpty)
                }
            }
        }
        .presentationDetents([.large])
    }

    private func deviceRow(_ device: DirectoryDevice) -> some View {
        Button {
            adding.toggle(device)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: adding.isChosen(device) ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(adding.isChosen(device) ? Brand.accent : Color.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(device.name)
                    Text(device.detail).font(.caption).foregroundStyle(.secondary)
                    if adding.members.contains(device.id) {
                        Text("Already a member").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(adding.isChosen(device) ? .isSelected : [])
        .accessibilityHint(adding.isChosen(device) ? "Chosen. Tap to leave it out." : "Tap to choose it.")
    }
}

/// Before any change: the group, everyone named with what will happen to them, the warnings
/// once, and the confirmation the tier asks for.
private struct GroupChangeReviewSheet: View {
    let model: GroupPageModel
    let item: GroupReviewItem
    @Environment(\.dismiss) private var dismiss
    @Environment(\.confirmMethod) private var confirm

    private var review: GroupChangeReview { item.review }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Group", value: review.group.name)
                    if let count = model.page?.memberCount {
                        LabeledContent("Members now", value: String(count))
                    }
                    if let badges = model.page?.badges(model.policy), !badges.isEmpty {
                        LabeledContent("Badges", value: badges.map(\.label).joined(separator: ", "))
                    }
                    AwayTenantNote()
                }
                Section(review.kind == .remove ? "Member" : (review.isDevicesOnly ? "Devices" : "People")) {
                    ForEach(review.changes) { change in
                        Label(change.reviewLine, systemImage: change.willSend ? "checkmark.circle" : "xmark.circle")
                            .foregroundStyle(change.willSend ? Color.primary : Color.secondary)
                            .font(.callout)
                    }
                }
                if !review.warnings.isEmpty {
                    Section("Before You Confirm") {
                        ForEach(review.warnings, id: \.self) { warning in
                            Label(warning, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).font(.callout)
                        }
                    }
                }
                if let note = model.roleNote(item) {
                    Section {
                        Label(note, systemImage: "person.badge.key").font(.callout)
                    }
                }
                Section {
                    Button(confirmTitle, role: review.kind == .remove ? .destructive : nil) {
                        model.reviewed(item)
                    }
                    .disabled(review.toSend.isEmpty || model.roleNote(item) != nil)
                } footer: {
                    Text(footer)
                }
            }
            .navigationTitle(review.kind == .remove ? "Remove Member" : (review.isDevicesOnly ? "Add Devices" : "Add Members"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
        .presentationDetents([.large])
    }

    private var confirmTitle: String {
        guard review.kind == .add else { return "Remove from group" }
        if review.toSend.isEmpty { return review.isDevicesOnly ? "No device to add" : "Nobody to add" }
        return "Add " + GroupChangeReview.count(review.toSend.map(\.member))
    }

    private var footer: String {
        if review.toSend.isEmpty { return "Nothing will be sent." }
        let typed = review.tier == .destructive
        if review.kind == .add {
            return (typed ? "Next: the group's name typed back, \(confirm.name), and a moment to undo. " : "Next: \(confirm.name), and a moment to undo. ")
                + (review.isDevicesOnly ? "Each device is sent on its own" : "Each person is sent on their own")
                + ", as you, and recorded in your tenant's audit log and the shift log."
        }
        return typed ? "Next: the group's name typed back, \(confirm.name), and a moment to undo."
            : "Made as you, with your role, and recorded in your tenant's audit log and the shift log."
    }
}

private struct GroupChangeTypedNameSheet: View {
    @Bindable var model: GroupPageModel
    let item: GroupReviewItem
    @Environment(\.dismiss) private var dismiss
    @Environment(\.confirmMethod) private var confirm

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("Type the group's name to confirm. " + item.review.warnings.joined(separator: " "))
                    AwayTenantNote()
                } header: {
                    Text(GroupPageModel.title(item.review))
                }
                Section {
                    TextField(item.review.group.name, text: $model.typedName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } footer: {
                    Text("Then \(confirm.name), and a few seconds to undo.")
                }
            }
            .navigationTitle(item.review.group.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue") { Task { await model.typedConfirmed(item) } }
                        .disabled(!model.typedNameMatches(item))
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
