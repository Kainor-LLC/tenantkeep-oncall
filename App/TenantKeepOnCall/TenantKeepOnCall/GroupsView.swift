import SwiftUI
import AuthKit
import GroupWritesKit

// Groups, the seventh module (GROUPS-MODULE-PLAN.md, loop G2). Decided by Connor on
// 2026-11-29: members only, Pro, several people at once when adding.
//
// Content column: every group in the tenant, loaded the way People loads the directory
// (PeopleView.swift): the first page at once and the rest behind it, a cap with Load the
// rest, pull to refresh, a search that also asks Graph while the list is not all here, and
// a filter by type. Detail column: the group's page (GroupPageView.swift), with its members
// and owners, and member changes from the group's side.
//
// Every read is through the read-only registration (`GroupWriteScopes.reads`, Conditional
// Access and PIM reads beside it). Only a member change uses TenantKeep Group Membership,
// and only when group changes are on in Settings and allowed by the organization.

// MARK: - the list

@MainActor
@Observable
final class GroupDirectoryModel {
    /// Every group loaded, in name order.
    private(set) var entries: [GroupEntry] = []
    /// What the list shows: the type chosen, and what was typed.
    private(set) var visible: [GroupEntry] = []
    /// What is typed. The list filters once typing pauses.
    var query = "" {
        didSet { if query != oldValue { scheduleFilter() } }
    }
    /// One type, or every type.
    var kind: GroupKind? {
        didSet { if kind != oldValue { refilter() } }
    }

    enum FillState: Equatable {
        case idle
        case loading(loaded: Int)
        /// A pull to refresh. The list on screen stays until the new one is read.
        case refreshing(loaded: Int)
        case complete
        /// Stopped at the cap, or on an error with groups not loaded. Search also asks Graph.
        case incomplete(loaded: Int)
    }
    private(set) var fill: FillState = .idle
    private(set) var errorMessage: String?
    private(set) var lastFailureWasConsent = false
    let signInAgain = SignInAgain()
    /// How the last fill ended, the list's own or a refresh. Nil before one has.
    private(set) var lastOutcome: GroupListFill.Outcome?
    /// Where the list's own fill stopped, to carry on from. Nil when there is nothing to.
    private(set) var resumeFrom: URL?

    /// Graph is being asked for what was typed.
    private(set) var isLookingUp = false
    /// Why the last Graph search did not answer.
    private(set) var lookupProblem: String?
    let lookupSignIn = SignInAgain()

    /// The group whose page is open, which the shell sets. A refresh stopped at the cap
    /// keeps it in the list while its page is open, as People keeps the open person.
    @ObservationIgnored var openGroupId: String?

    private let provider: any GroupDirectoryProviding
    private let maxGroups: Int
    @ObservationIgnored private var byId: [String: GroupEntry] = [:]
    @ObservationIgnored private var refreshBuffer: [GroupEntry] = []
    @ObservationIgnored private var appliedQuery = ""
    @ObservationIgnored private var fillTask: Task<Void, Never>?
    @ObservationIgnored private var debounceTask: Task<Void, Never>?
    @ObservationIgnored private var lookupTask: Task<Void, Never>?
    @ObservationIgnored private var lookedUpQuery: String?
    /// Groups a Graph search found, kept through a refresh stopped at the cap while the
    /// search that found them stands.
    @ObservationIgnored private var foundByLookup: Set<String> = []

    init(provider: any GroupDirectoryProviding, maxGroups: Int = GroupListFill.defaultMaxItems) {
        self.provider = provider
        self.maxGroups = maxGroups
    }

    deinit {
        fillTask?.cancel()
        debounceTask?.cancel()
        lookupTask?.cancel()
    }

    var isPartial: Bool {
        switch fill {
        case .loading, .refreshing, .incomplete: return true
        case .idle, .complete: return false
        }
    }

    private var isFilling: Bool {
        switch fill {
        case .loading, .refreshing: return true
        case .idle, .complete, .incomplete: return false
        }
    }

    func entry(_ id: String) -> GroupEntry? { byId[id] }

    /// The first read. Once per shell, which is built again on sign-out and on a change of
    /// organization, so one tenant's groups never show in another.
    func loadIfNeeded() {
        guard fill == .idle, entries.isEmpty, errorMessage == nil else { return }
        start(refreshing: false)
    }

    func retry() { start(refreshing: false) }

    var canLoadTheRest: Bool {
        guard case .incomplete = fill else { return false }
        return resumeFrom != nil
    }

    func loadTheRest() async {
        guard let link = resumeFrom, !isFilling else { return }
        start(refreshing: false, from: link)
        await fillTask?.value
    }

    func tryAgain() async {
        if resumeFrom != nil { await loadTheRest() } else { await refresh() }
    }

    func refresh() async {
        start(refreshing: !entries.isEmpty)
        await fillTask?.value
    }

    /// Stops the fill and the search in flight: on sign-out and on a change of organization
    /// the shell goes, and this with it (G1 R3-1). A fill stopped here reports cancelled.
    func cancelReads() {
        fillTask?.cancel()
        debounceTask?.cancel()
        lookupTask?.cancel()
    }

    /// Waits for the fill in flight, for a test.
    func settle() async { await fillTask?.value }

    // MARK: loading

    private func start(refreshing: Bool, from link: URL? = nil) {
        fillTask?.cancel()
        errorMessage = nil
        lastFailureWasConsent = false
        refreshBuffer = []
        fill = refreshing ? .refreshing(loaded: 0) : .loading(loaded: entries.count)
        let provider = provider
        let loaded = link == nil ? 0 : entries.count
        let maxGroups = maxGroups
        fillTask = Task { [weak self] in
            let outcome = await GroupListFill.directory(provider, from: link, loaded: loaded, maxItems: maxGroups) { groups, _ in
                // Folded here, before the page reaches the main actor.
                let fresh = GroupListSearch.groups(groups)
                await self?.receive(fresh, refreshing: refreshing)
            }
            guard let self else { return }
            self.lastOutcome = outcome
            guard !Task.isCancelled, outcome != .cancelled else { return }
            self.finish(outcome, refreshing: refreshing)
        }
    }

    private func receive(_ fresh: [GroupEntry], refreshing: Bool) {
        guard !Task.isCancelled else { return }
        if refreshing {
            refreshBuffer = GroupListSearch.merged(refreshBuffer, adding: fresh)
            fill = .refreshing(loaded: refreshBuffer.count)
        } else {
            add(fresh)
            fill = .loading(loaded: entries.count)
        }
    }

    private func finish(_ outcome: GroupListFill.Outcome, refreshing: Bool) {
        defer { refreshBuffer = [] }
        switch outcome {
        case .complete, .capped:
            if refreshing { replace(with: refreshBuffer, everyGroup: outcome == .complete) }
            if case .capped(let next) = outcome {
                resumeFrom = next
                fill = .incomplete(loaded: entries.count)
            } else {
                resumeFrom = nil
                fill = .complete
            }
            signInAgain.readAnswered()
        case .cancelled:
            return
        case .failed(let error, let next):
            resumeFrom = refreshing || entries.isEmpty ? nil : next
            fill = entries.isEmpty ? .idle : .incomplete(loaded: entries.count)
            let line = signInAgain.readFailed(error) { [weak self] in
                guard let self else { return }
                if self.entries.isEmpty { self.retry() } else { await self.tryAgain() }
            }
            // After Microsoft's end, a read that finds nobody signed in says the end.
            errorMessage = signInAgain.endedLine ?? line ?? Self.describe(error)
            lastFailureWasConsent = error == .consentRequired && signInAgain.endHeard == nil
        }
    }

    private func add(_ fresh: [GroupEntry]) {
        let new = fresh.filter { byId[$0.id] == nil }
        guard !new.isEmpty else { return }
        for entry in new { byId[entry.id] = entry }
        entries = GroupListSearch.merged(entries, adding: new)
        refilterNow()
    }

    /// A refreshed list. One stopped at the cap keeps what the standing search found and
    /// the open group: absent from a capped walk is not gone.
    private func replace(with fresh: [GroupEntry], everyGroup: Bool) {
        var kept = fresh
        if everyGroup {
            foundByLookup = []
        } else {
            let walked = Set(kept.map(\.id))
            var beyond = appliedQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? []
                : GroupListSearch.filter(entries.filter { foundByLookup.contains($0.id) && !walked.contains($0.id) }, query: appliedQuery)
            if let open = openGroupId, !walked.contains(open), !beyond.contains(where: { $0.id == open }), let entry = byId[open] {
                beyond.append(entry)
            }
            if !beyond.isEmpty { kept = GroupListSearch.merged(kept, adding: beyond) }
        }
        entries = kept
        byId = Dictionary(kept.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        refilterNow()
    }

    // MARK: search

    private func scheduleFilter() {
        debounceTask?.cancel()
        debounceTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled, let self, self.query != self.appliedQuery else { return }
            self.appliedQuery = self.query
            self.refilter()
        }
    }

    /// Filters at once with what is typed now, for a test.
    func applyQueryNow() {
        debounceTask?.cancel()
        appliedQuery = query
        refilter()
    }

    private func refilter() {
        if isLookingUp { lookedUpQuery = nil }
        lookupTask?.cancel()
        isLookingUp = false
        lookupProblem = nil
        if appliedQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            foundByLookup = []
            lookedUpQuery = nil
        }
        refilterNow()
        lookUp(appliedQuery)
    }

    private func refilterNow() {
        visible = GroupListSearch.filter(entries, query: appliedQuery, kind: kind)
    }

    /// Asks Graph too while the list is not all here, once for each search: names and
    /// descriptions that hold what was typed. Whatever it finds joins the list.
    private func lookUp(_ query: String) {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isPartial, trimmed.count >= 2, lookedUpQuery != query else { return }
        lookedUpQuery = query
        isLookingUp = true
        let provider = provider
        lookupTask = Task { [weak self] in
            let found: [DirectoryGroup]?
            var failure: Error?
            do { found = try await provider.searchDirectory(trimmed) } catch { found = nil; failure = error }
            guard !Task.isCancelled, let self, self.appliedQuery == query else { return }
            self.isLookingUp = false
            guard let found else {
                self.lookedUpQuery = nil
                let line = self.lookupSignIn.readFailed(failure ?? GraphError.cancelled) { [weak self] in self?.searchAgain() }
                self.lookupProblem = (self.lookupSignIn.endedLine ?? line ?? Self.describe(failure as? GraphError ?? .transport(status: -1)))
                    + Self.lookupMayMissGroups
                return
            }
            self.lookupSignIn.readAnswered()
            self.foundByLookup.formUnion(found.map(\.id))
            self.add(GroupListSearch.groups(found))
        }
    }

    func searchAgain() {
        lookedUpQuery = nil
        lookupProblem = nil
        lookUp(appliedQuery)
    }

    static let lookupMayMissGroups = " Groups not loaded yet may be missing from these results."

    /// What the list says about the search, beside whatever matches.
    enum SearchNote: Equatable {
        case asking
        case lookupFailed(String)
        case noneLoadedOrInGraph
        case noMatch
    }

    var searchNote: SearchNote? {
        guard !query.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        if let lookupProblem { return .lookupFailed(lookupProblem) }
        guard visible.isEmpty else { return nil }
        if isLookingUp { return .asking }
        return isPartial ? .noneLoadedOrInGraph : .noMatch
    }

    var problemOverRows: String? { entries.isEmpty ? nil : errorMessage }

    /// The line above the list.
    var note: String? {
        let searching = !query.trimmingCharacters(in: .whitespaces).isEmpty
        switch fill {
        case .loading(let loaded):
            return searching
                ? "Still reading the groups, \(loaded) so far. Results update as they arrive."
                : "Reading the groups, \(loaded) so far."
        case .refreshing(let loaded):
            return "Refreshing the groups, \(loaded) read so far."
        case .incomplete(let loaded):
            // Graph's search reads names and descriptions; a mail address finds only what
            // is loaded (G1 R3-3: "mail:" is not checked against a live tenant).
            return "Not every group is loaded (\(loaded) so far). Search also asks Microsoft for group names and descriptions that hold what you type. A mail address finds only the groups already loaded."
        case .complete:
            if searching || kind != nil { return visible.count == 1 ? "1 group" : "\(visible.count) groups" }
            return entries.count == 1 ? "1 group" : "\(entries.count) groups"
        case .idle:
            return nil
        }
    }

    static func describe(_ error: GraphError) -> String {
        switch error {
        case .consentRequired:
            return "This organization hasn't granted TenantKeep permission to read its groups yet."
        case .sessionEnded(let heard):
            return SessionStanding.endedSentence(heard: heard)
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .notAuthorized, .unauthorized:
            return "Your account can't list the groups in this organization. A guest account, or an organization that limits reading the directory, needs a directory reader role."
        case .notFound:
            return "Microsoft Graph couldn't find this group. It may have been deleted."
        case .throttled(let retryAfter):
            if let retryAfter { return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds." }
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft Entra isn't responding right now. Try again shortly."
        case .badRequest, .decodeFailure:
            return "Microsoft Graph returned something unexpected. Try again, and let us know if it keeps happening."
        case .transport(let status):
            return status < 0 ? "Couldn't reach Microsoft Graph. Check your connection and try again."
                : "The request failed (HTTP \(status)). Check your connection and try again."
        case .cancelled:
            return "Cancelled."
        case .differentAccount:
            return GraphError.differentAccountLine
        }
    }
}

// MARK: - content column

struct GroupsView: View {
    @Bindable var directory: GroupDirectoryModel
    let isDemo: Bool
    @Binding var selection: String?
    var requestConsent: (() async -> String?)? = nil

    @State private var consentMessage: String?
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        Group {
            if let error = directory.errorMessage, directory.entries.isEmpty {
                errorState(error)
            } else if directory.entries.isEmpty, directory.fill != .complete {
                HStack(spacing: 8) { ProgressView(); Text("Reading the groups").font(.footnote).foregroundStyle(.secondary) }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                list
            }
        }
        .navigationTitle("Groups")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .listSearch(text: $directory.query, prompt: "Group name, mail or description")
        .refreshable { await directory.refresh() }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { typeFilter }
        }
        .task { directory.loadIfNeeded() }
        .safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }

    private var typeFilter: some View {
        Menu {
            Picker("Type", selection: $directory.kind) {
                Text("Every type").tag(GroupKind?.none)
                ForEach(GroupKind.allCases) { kind in
                    Text(kind.label).tag(GroupKind?.some(kind))
                }
            }
        } label: {
            Image(systemName: directory.kind == nil ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
        }
        .accessibilityLabel("Filter by type")
        .accessibilityValue(directory.kind?.label ?? "Every type")
    }

    private var list: some View {
        ScrollViewReader { proxy in
            SelectionList(selection: $selection) {
                if let problem = directory.problemOverRows {
                    RowsProblemRow(message: problem, signIn: directory.signInAgain,
                                   consentRequired: directory.lastFailureWasConsent, requestConsent: requestConsent) { await directory.tryAgain() }
                }
                GroupsNote(directory: directory)
                if let note = directory.searchNote {
                    GroupsSearchNote(directory: directory, note: note)
                }
                ForEach(directory.visible) { entry in
                    NavigationLink(value: entry.id) {
                        GroupListRow(group: entry.group)
                            .legibleWhenSelected(entry.id == selection)
                    }
                }
            }
            .listStyle(.plain)
            .onChange(of: selection) { _, id in
                if let id { withAnimation { proxy.scrollTo(id) } }
            }
        }
    }

    @ViewBuilder
    private func errorState(_ error: String) -> some View {
        ContentUnavailableView {
            Label("Can't Read the Groups", systemImage: "person.3.sequence")
        } description: {
            Text(error)
        } actions: {
            if directory.signInAgain.endHeard != nil, signInAfterEnd != nil {
                SignInAfterEndButton(signIn: directory.signInAgain)
            } else if directory.lastFailureWasConsent, let requestConsent {
                ConsentRequestButton(request: requestConsent) { refusal in
                    consentMessage = refusal
                    if refusal == nil { directory.retry() }
                }
                if let consentMessage {
                    Text(consentMessage).font(.footnote).foregroundStyle(.secondary)
                }
            } else if directory.signInAgain.offer.metChallenge {
                SignInAgainButton(signIn: directory.signInAgain)
            } else {
                Button("Try again") { directory.retry() }
            }
        }
    }
}

/// The line above the list: how many groups, or how far the read has got.
private struct GroupsNote: View {
    let directory: GroupDirectoryModel

    var body: some View {
        if let note = directory.note {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    if isReading { ProgressView().controlSize(.small) }
                    Text(note).font(.footnote).foregroundStyle(.secondary)
                }
                if directory.canLoadTheRest, directory.problemOverRows == nil {
                    Button("Load the rest") { Task { await directory.loadTheRest() } }
                        .font(.footnote.weight(.medium))
                        .accessibilityHint("Reads the groups not loaded yet, from where the list stopped.")
                }
            }
            .listRowSeparator(.hidden)
            .listRowBackground(Color.clear)
            .selectionDisabled()
        }
    }

    private var isReading: Bool {
        switch directory.fill {
        case .loading, .refreshing: return true
        case .idle, .complete, .incomplete: return false
        }
    }
}

private struct GroupsSearchNote: View {
    let directory: GroupDirectoryModel
    let note: GroupDirectoryModel.SearchNote

    var body: some View {
        Group {
            switch note {
            case .asking:
                HStack(spacing: 8) { ProgressView(); Text("Asking Microsoft Graph").font(.footnote).foregroundStyle(.secondary) }
            case .lookupFailed(let problem):
                VStack(alignment: .leading, spacing: 6) {
                    Text(problem).font(.footnote).foregroundStyle(.secondary)
                    if directory.lookupSignIn.offer.metChallenge {
                        SignInAgainButton(signIn: directory.lookupSignIn).font(.footnote.weight(.medium))
                    } else if directory.lookupSignIn.endHeard != nil {
                        SignInAfterEndButton(signIn: directory.lookupSignIn).font(.footnote.weight(.medium))
                    } else {
                        Button("Search again") { directory.searchAgain() }
                            .font(.footnote.weight(.medium))
                            .accessibilityHint("Asks Microsoft Graph again for groups whose name or description holds what you typed.")
                    }
                }
            case .noneLoadedOrInGraph:
                Text("No group loaded matches \"\(typed)\", and Microsoft Graph has no group whose name or description holds it.")
                    .font(.footnote).foregroundStyle(.secondary)
            case .noMatch:
                Text("No group matches \"\(typed)\".").foregroundStyle(.secondary)
            }
        }
        .listRowSeparator(.hidden)
        .selectionDisabled()
    }

    private var typed: String { directory.query.trimmingCharacters(in: .whitespaces) }
}

/// A group in the list: its name, its type, its mail, and the badges its own properties
/// earn. Each badge is a word, never a colour alone.
struct GroupListRow: View {
    let group: DirectoryGroup

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(group.name)
            // One line of words that wraps at any text size, as a person's groups show theirs.
            Text(([group.kind.label] + group.listBadges.map(\.label)).joined(separator: " · "))
                .font(.caption)
                .rowTextColor(group.listBadges.contains(where: \.isBlocking) ? Color.orange : Color.secondary)
            if let mail = group.mail, !mail.isEmpty {
                Text(mail)
                    .font(Brand.data(12))
                    .rowSecondary()
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
