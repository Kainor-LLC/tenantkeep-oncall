import SwiftUI
import AuthKit
import SignInTriageKit
import DiagnosticsKit
import UserActionsKit

// People. Sign-in triage (spec 3.4) and user actions (3.5) in one place, merged
// 2026-10-26; a directory since 2026-10-29 (DIGEST-AND-PEOPLE-PLAN.md, step L).
//
// Content column: the whole directory, loaded the way the device list loads the fleet, to
// scroll through or search. Detail column: the person's page (PersonView.swift), pushed on
// iPhone: their account at a glance, their actions, leaver checklist and groups, and their
// recent sign-ins with two filters, each sign-in opening with the error explained in plain
// English, the policy that blocked it named, the device, the location and the client, and
// risk when the tenant has P2.
//
// Pro, by decision D2: the module people open every morning is the one that converts.
// Demo mode shows it in full so App Review can evaluate it.

// MARK: - the directory

@MainActor
@Observable
final class PeopleDirectoryModel {
    /// Everyone loaded, in name order. Pages are merged in as they arrive.
    private(set) var entries: [DirectoryEntry] = []
    /// What the list shows: everyone, or who matches what was typed.
    private(set) var visible: [DirectoryEntry] = []
    /// What is typed. The list filters once typing pauses.
    var query = "" {
        didSet { if query != oldValue { scheduleFilter() } }
    }

    enum FillState: Equatable {
        case idle
        /// The first read, with the list growing as each page lands.
        case loading(loaded: Int)
        /// A pull to refresh reading everyone again. The list on screen stays until the new
        /// one is complete, then replaces it.
        case refreshing(loaded: Int)
        /// Everyone is here. Search results are the whole directory.
        case complete
        /// Stopped at the cap or on an error with people not loaded. Search asks Graph for
        /// anyone it does not find here.
        case incomplete(loaded: Int)
    }
    private(set) var fill: FillState = .idle
    /// Why the last read of the directory failed: the first page, with nothing to show but
    /// this, or a later page or a refresh, said above the people already on screen.
    private(set) var errorMessage: String?
    private(set) var lastFailureWasConsent = false
    /// Sign in again, for a directory Microsoft refused with a claims challenge.
    let signInAgain = SignInAgain()
    /// True while Graph is being asked for what was typed.
    private(set) var isLookingUp = false
    /// Why the last lookup in Graph did not answer, for the screen. Nil when it answered.
    private(set) var lookupProblem: String?
    /// The last lookup failed for a permission not granted, so the note offers the
    /// permission request, as the rows do, not Search again (`ReadProblemOffer`).
    private(set) var lookupFailureWasConsent = false
    /// Sign in again, for a lookup Microsoft refused with a claims challenge.
    let lookupSignIn = SignInAgain()
    /// The lookup by a second mail address could not get its token while the name lookup
    /// beside it could: taken to mean this organization has not approved `User.Read.All`
    /// (R2-1: never concluded from a search whose name lookup failed too). Decided by Connor on 2026-11-28 ("Quiet offer"): a line
    /// under the results says so, with a button that asks for it with a prompt. Kept for the
    /// session, so the refused silent request is not sent again on every search.
    private(set) var secondAddressesNotApproved = false

    /// Whether the quiet offer shows under the results: a search, on a list not all loaded,
    /// whose second-address lookup was not approved. Not beside a lookup that failed, whose
    /// own line says what to do.
    var offersSecondAddressApproval: Bool {
        secondAddressesNotApproved && isPartial && lookupProblem == nil
            && appliedQuery.trimmingCharacters(in: .whitespacesAndNewlines).count >= 2
    }

    /// A read failed while people are on screen: what the list says above them, with Try
    /// again or Sign in again. Nil when nothing failed, and while the list is empty, where
    /// the error state says it instead (fix 3, CAE-PLAN.md, section 6, finding 5).
    var problemOverRows: String? { entries.isEmpty ? nil : errorMessage }

    /// What the list says about what was typed, beside whoever matches.
    enum SearchNote: Equatable {
        /// Graph is being asked, and nobody loaded matches.
        case asking
        /// Graph was asked and did not answer: the line, with Sign in again or Search again.
        case lookupFailed(String)
        /// Nobody loaded matches, and Graph has nobody either.
        case nobodyLoadedOrInGraph
        /// Everyone is loaded, and nobody matches.
        case nobody
    }

    /// The note for the search, or nil when there is none. A lookup that failed is said
    /// whether or not anyone loaded matches: the lookup runs either way, and before fix 3's
    /// first review (R1-1) its line and its button were drawn only when nobody matched, so a
    /// refused lookup with matching people on screen said nothing.
    var searchNote: SearchNote? {
        guard !query.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        if let lookupProblem { return .lookupFailed(lookupProblem) }
        guard visible.isEmpty else { return nil }
        if isLookingUp { return .asking }
        return isPartial ? .nobodyLoadedOrInGraph : .nobody
    }

    /// True over the demo directory, so every fill it records says demo (C10c item 3, W2 R1-1).
    /// From the provider itself, so no screen that builds the model can leave it out.
    let isDemo: Bool
    private let provider: any SignInTriageProviding
    @ObservationIgnored private var byId: [String: DirectoryEntry] = [:]
    /// The directory read again by a pull to refresh, until it replaces `entries`.
    @ObservationIgnored private var refreshBuffer: [DirectoryEntry] = []
    /// The query `visible` was filtered with: `query` once typing pauses.
    @ObservationIgnored private var appliedQuery = ""
    @ObservationIgnored private var fillTask: Task<Void, Never>?
    @ObservationIgnored private var debounceTask: Task<Void, Never>?
    /// A search running off the main thread. A page that lands meanwhile starts it again
    /// over everyone, rather than being merged into a result about to be replaced.
    @ObservationIgnored private var searchTask: Task<Void, Never>?
    @ObservationIgnored private var lookupTask: Task<Void, Never>?
    /// The lookup by a second mail address, apart from `lookupTask` so the name lookup's
    /// answer lands when it comes and does not wait for this one.
    @ObservationIgnored private var secondAddressTask: Task<Void, Never>?
    /// The search the second-address lookup last answered, so it is asked once for each,
    /// as `lookedUpQuery` is for the name lookup, and asked again when it was cut off.
    @ObservationIgnored private var secondAddressQuery: String?
    /// Where Microsoft's end of the session was heard, when the second-address lookup for
    /// the search that stands heard it. Said by the lookup's note whichever lookup lands
    /// last, since the name lookup beside it finds nobody signed in, or answers from a token
    /// still held (M4's third review, R3-1). Nil once the search changes or is asked again.
    @ObservationIgnored private var secondAddressEnd: SessionEndHeard?
    /// The search Graph was last asked about, so a page arriving does not ask it again.
    @ObservationIgnored private var lookedUpQuery: String?
    /// Everyone a lookup in Graph found, by id: a search, either of its two lookups, or a
    /// person asked for by address. A refresh stopped at the cap keeps those the search that
    /// stands matches, since its walk is not everyone; it dropped them while the search that
    /// found them stood, and that search is not asked again (`lookedUpQuery`). Cleared by a
    /// refresh that read everyone, and when the search is cleared.
    @ObservationIgnored private var foundByLookup: Set<String> = []
    /// The person whose page is open, by id, which the shell sets as their page opens and
    /// closes. A refresh stopped at the cap keeps them while it is open, as it keeps those
    /// the standing search found: someone opened by address (an alert, an incident, a saved
    /// search) has no search standing, so the capped walk dropped them from the list while
    /// their page stayed open (Q23e review, R1-1). Forgotten once the page closes.
    @ObservationIgnored var openPersonId: String?
    /// Where the list's own fill stopped, at the cap or on a failure, to carry on from
    /// (V2.1-PLAN.md, item 2). Nil when it is complete, never got a page, or the read that
    /// stopped was a refresh, whose walk is not the list on screen.
    private(set) var resumeFrom: URL?
    /// People before the fill stops at the cap. The app's is `DirectoryFill`'s; tests set a
    /// small one.
    private let maxPeople: Int

    init(provider: any SignInTriageProviding, maxPeople: Int = DirectoryFill.defaultMaxPeople) {
        self.provider = provider
        self.isDemo = provider is DemoSignInTriageProvider
        self.maxPeople = maxPeople
    }

    deinit {
        fillTask?.cancel()
        debounceTask?.cancel()
        searchTask?.cancel()
        lookupTask?.cancel()
        secondAddressTask?.cancel()
    }

    /// Whether the list may be missing people.
    var isPartial: Bool {
        switch fill {
        case .loading, .refreshing, .incomplete: return true
        case .idle, .complete: return false
        }
    }

    func entry(_ id: String) -> DirectoryEntry? { byId[id] }

    /// The first read. Once per shell: the shell is built again on sign-out and on a switch
    /// of organization, so one tenant's directory never shows in another.
    func loadIfNeeded() {
        guard fill == .idle, entries.isEmpty, errorMessage == nil else { return }
        start(refreshing: false)
    }

    /// After the first read failed: consent granted, or the network back.
    func retry() {
        start(refreshing: false)
    }

    /// Try again, with people on screen. The list's own fill that stopped carries on from
    /// where it stopped: it used to read the directory again from the first page, so a
    /// large directory that kept stopping never got further. A refresh that failed is read
    /// again, as a pull to refresh reads it, with the list kept until the new one is complete.
    func tryAgain() async {
        if resumeFrom != nil { await loadTheRest() } else { await refresh() }
    }

    /// Whether the list stopped short with more to read: the button that loads the rest.
    var canLoadTheRest: Bool {
        guard case .incomplete = fill else { return false }
        return resumeFrom != nil
    }

    /// The rest of the directory, from where the fill stopped, added to the people already
    /// here. Returns when the fill stops again.
    func loadTheRest() async {
        guard let link = resumeFrom, !isFilling else { return }
        start(refreshing: false, from: link)
        await fillTask?.value
    }

    private var isFilling: Bool {
        switch fill {
        case .loading, .refreshing: return true
        case .idle, .complete, .incomplete: return false
        }
    }

    /// Pull to refresh. Returns when the new list has replaced the old one, so the spinner
    /// stays up until then.
    func refresh() async {
        start(refreshing: !entries.isEmpty)
        await fillTask?.value
    }

    /// The person with this sign-in address or mail: from the list, or from Graph when they
    /// are not loaded yet. Nil when Graph has nobody by that address either.
    func person(withAddress address: String) async -> DirectoryUser? {
        if let entry = DirectorySearch.person(withAddress: address, in: entries) { return entry.user }
        guard let found = try? await provider.searchUsers(prefix: address) else { return nil }
        let fresh = found.map(DirectoryEntry.init)
        foundByLookup.formUnion(fresh.map(\.id))
        add(fresh)
        return DirectorySearch.person(withAddress: address, in: fresh)?.user
    }

    // MARK: - loading

    /// - from: where a stopped fill carries on. Nil reads from the first page.
    private func start(refreshing: Bool, from link: URL? = nil) {
        fillTask?.cancel()
        errorMessage = nil
        lastFailureWasConsent = false
        refreshBuffer = []
        fill = refreshing ? .refreshing(loaded: 0) : .loading(loaded: entries.count)
        let provider = provider
        let started = ContinuousClock.now
        let startedAt = Date()
        let loaded = link == nil ? 0 : entries.count
        let maxPeople = maxPeople
        fillTask = Task { [weak self] in
            // The calls the fill makes, so a failure's line carries what the client saw.
            let watch = GraphCallWatch()
            let outcome = await watch.watching {
                await DirectoryFill.run(provider, from: link, loaded: loaded, maxPeople: maxPeople) { users, _ in
                    // Folded here, before the page reaches the main actor.
                    let fresh = users.map(DirectoryEntry.init)
                    await self?.receive(fresh, refreshing: refreshing)
                }
            }
            guard !Task.isCancelled, let self else { return }
            PerfProbe.mark("peopleFill", since: started, "people=" + String(refreshing ? refreshBuffer.count : entries.count) + " outcome=" + String(describing: outcome))
            await finish(outcome, refreshing: refreshing, since: startedAt, watch: watch)
        }
    }

    private func receive(_ fresh: [DirectoryEntry], refreshing: Bool) {
        // A page that landed after its fill was stopped, by a refresh or by leaving, joins
        // nothing, as in Groups (fourth review, N7).
        guard !Task.isCancelled else { return }
        if refreshing {
            refreshBuffer = DirectorySearch.merged(refreshBuffer, adding: fresh)
            fill = .refreshing(loaded: refreshBuffer.count)
        } else {
            add(fresh)
            fill = .loading(loaded: entries.count)
        }
    }

    private func finish(_ outcome: DirectoryFill.Outcome, refreshing: Bool, since started: Date,
                        watch: GraphCallWatch) async {
        defer { refreshBuffer = [] }
        switch outcome {
        case .complete, .capped:
            if refreshing { replace(with: refreshBuffer, everyone: outcome == .complete) }
            if case .capped(let next) = outcome {
                resumeFrom = next
                fill = .incomplete(loaded: entries.count)
            } else {
                resumeFrom = nil
                fill = .complete
            }
            signInAgain.readAnswered()
            await Self.record(.success, since: started, demo: isDemo)
        case .cancelled:
            return
        case .failed(let error, let next):
            // The list's own fill carries on from the page that failed. A refresh that failed
            // leaves the list from before it, which a pull to refresh or Try again reads again.
            resumeFrom = refreshing || entries.isEmpty ? nil : next
            // After Sign in again here, the lookup waiting on a sign-in is searched again
            // too: one sign-in renews both reads, so its own button would only send
            // Microsoft's prompt a second time (fix 3's last review), as the device screen
            // reads its other sections again.
            if entries.isEmpty {
                fill = .idle
                let line = signInAgain.readFailed(error) { [weak self] in
                    self?.retry()
                    self?.searchAgainIfWaitingOnASignIn()
                }
                // After Microsoft's end, a read that finds nobody signed in says the end, not
                // a permission (M4's first review, R1-2).
                errorMessage = signInAgain.endedLine ?? line ?? Self.describe(error)
                lastFailureWasConsent = error == .consentRequired && signInAgain.endHeard == nil
            } else {
                // What loaded stays, a refresh keeps the list it had, and search asks Graph.
                // Said above the list, with Try again or Sign in again (fix 3, CAE-PLAN.md,
                // section 6, finding 5): it was not said at all, so after a revoke with the
                // directory open nobody met Sign in again.
                fill = .incomplete(loaded: entries.count)
                let line = signInAgain.readFailed(error) { [weak self] in
                    self?.searchAgainIfWaitingOnASignIn()
                    await self?.tryAgain()
                }
                errorMessage = signInAgain.endedLine ?? line ?? Self.describe(error)
                lastFailureWasConsent = error == .consentRequired && signInAgain.endHeard == nil
            }
            let recorded = SignInTriageModel.outcome(for: error)
            await Self.record(recorded, since: started, call: GraphDiagnostics.call(behind: recorded, in: watch), demo: isDemo)
        }
    }

    /// People joining the list: a page, or whoever Graph found for a search.
    ///
    /// Someone already here whom the lookup by a second address found comes with those
    /// addresses, and takes the place of the entry without them, so that search finds
    /// them: a page's entry has only the name, sign-in address and mail (the second
    /// review's round 1, R1-2). A page landing later does not take them away again.
    private func add(_ fresh: [DirectoryEntry]) {
        var new: [DirectoryEntry] = []
        var richer: [DirectoryEntry] = []
        for entry in fresh {
            if let held = byId[entry.id] {
                if entry.user.proxyAddresses != nil, entry != held { richer.append(entry) }
            } else if !new.contains(where: { $0.id == entry.id }) {
                new.append(entry)
            }
        }
        guard !new.isEmpty || !richer.isEmpty else { return }
        for entry in new + richer { byId[entry.id] = entry }
        let changed = Set(richer.map(\.id))
        entries = DirectorySearch.merged(changed.isEmpty ? entries : entries.filter { !changed.contains($0.id) },
                                         adding: new + richer)
        if appliedQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            visible = entries
        } else if searchTask != nil {
            refilter()
        } else {
            visible = DirectorySearch.merged(results: changed.isEmpty ? visible : visible.filter { !changed.contains($0.id) },
                                             query: appliedQuery, adding: new + richer)
        }
    }

    /// A refreshed directory: changed people updated, new ones added, anyone gone dropped.
    /// The second addresses a lookup found for someone are kept with them, as a page
    /// landing keeps them, since the directory's own read does not carry them.
    /// - everyone: the refresh read the whole directory. One stopped at the cap did not, so
    ///   someone a lookup found and the walk did not reach stays: absent from a capped walk
    ///   is not gone.
    private func replace(with fresh: [DirectoryEntry], everyone: Bool) {
        var kept = fresh.map { entry -> DirectoryEntry in
            guard entry.user.proxyAddresses == nil, let addresses = byId[entry.id]?.user.proxyAddresses else { return entry }
            let user = entry.user
            return DirectoryEntry(DirectoryUser(id: user.id, displayName: user.displayName, userPrincipalName: user.userPrincipalName,
                                                mail: user.mail, proxyAddresses: addresses))
        }
        if everyone {
            foundByLookup = []
        } else {
            // Only those the search that stands still matches (Q23c review, R1-1): someone
            // found by an earlier search, or deleted or renamed since, is not kept for good.
            let walked = Set(kept.map(\.id))
            let found = entries.filter { foundByLookup.contains($0.id) && !walked.contains($0.id) }
            var beyond = appliedQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ? [] : DirectorySearch.filter(found, query: appliedQuery)
            // And the person whose page is open, while it is open.
            if let open = openPersonId, !walked.contains(open), !beyond.contains(where: { $0.id == open }),
               let entry = byId[open] {
                beyond.append(entry)
            }
            if !beyond.isEmpty { kept = DirectorySearch.merged(kept, adding: beyond) }
        }
        entries = kept
        byId = Dictionary(kept.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        refilter()
    }

    // MARK: - search

    private func scheduleFilter() {
        debounceTask?.cancel()
        debounceTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled, let self, self.query != self.appliedQuery else { return }
            self.appliedQuery = self.query
            self.refilter()
        }
    }

    private func refilter() {
        searchTask?.cancel()
        searchTask = nil
        // A lookup cut off before it answered is asked again, not taken as asked.
        if isLookingUp { lookedUpQuery = nil }
        lookupTask?.cancel()
        secondAddressTask?.cancel()
        isLookingUp = false
        lookupProblem = nil
        lookupFailureWasConsent = false
        secondAddressEnd = nil
        let query = appliedQuery
        guard !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            // The search is cleared: who its lookups found is forgotten, and a search typed
            // later asks Graph again, so a capped refresh keeps what that search finds.
            foundByLookup = []
            lookedUpQuery = nil
            secondAddressQuery = nil
            visible = entries
            return
        }
        let snapshot = entries
        searchTask = Task { [weak self] in
            let started = ContinuousClock.now
            let result = await Task.detached(priority: .userInitiated) {
                DirectorySearch.filter(snapshot, query: query)
            }.value
            guard !Task.isCancelled, let self, self.appliedQuery == query else { return }
            PerfProbe.mark("peopleFilter", since: started, "people=" + String(snapshot.count) + " queryLength=" + String(query.count))
            self.searchTask = nil
            self.visible = result
            self.lookUp(query)
        }
    }

    /// Asks Graph as well while the directory is not all here, once for each search, and
    /// whoever it finds joins the list like anyone else. Not only when nobody loaded
    /// matches: with 300 Smiths and 255 of them loaded, the 255 are not the answer.
    ///
    /// Two requests at once, each landing when it answers: the five-field name and address
    /// filter, which finds a surname, and the start of a second mail address (V2.1-PLAN.md,
    /// item 2), under `User.Read.All`. The second is best effort: refused, it finds nobody
    /// and the note says only what the first says; not approved, the quiet offer shows and
    /// the second is not asked again until the offer is taken; Microsoft's end of the
    /// session, heard by either, is what the note says.
    private func lookUp(_ query: String) {
        guard isPartial, query.trimmingCharacters(in: .whitespacesAndNewlines).count >= 2 else { return }
        if secondAddressQuery != query { lookUpBySecondAddress(query) }
        guard lookedUpQuery != query else { return }
        lookedUpQuery = query
        isLookingUp = true
        let provider = provider
        lookupTask = Task { [weak self] in
            let found: [DirectoryUser]?
            var failure: Error?
            do { found = try await provider.searchUsers(prefix: query) } catch { found = nil; failure = error }
            guard !Task.isCancelled, let self, self.appliedQuery == query else { return }
            self.isLookingUp = false
            guard let found else {
                // Not "nobody": Graph did not answer. Before the second review (R2-28,
                // 2026-11-24) the screen said Microsoft Graph had no one. Since fix 3 it says
                // why, and a claims challenge offers Sign in again; it said only that Graph
                // did not answer. The same search may ask again. After Sign in again here,
                // the directory waiting on a sign-in is read again too: one sign-in renews
                // both (fix 3's last review).
                self.lookedUpQuery = nil
                self.forgetSecondAddressVerdict()
                let line = self.lookupSignIn.readFailed(failure ?? SignInTriageError.cancelled) { [weak self] in
                    self?.searchAgain()
                    await self?.readDirectoryAgainIfWaitingOnASignIn()
                }
                // After Microsoft's end, a search that finds nobody signed in says the end,
                // not a permission (M4's first review, R1-2).
                self.lookupFailureWasConsent = (failure as? SignInTriageError) == .consentRequired
                    && self.lookupSignIn.endHeard == nil
                self.lookupProblem = self.lookupSignIn.endedLine.map { $0 + Self.lookupMayMissPeople }
                    ?? line ?? Self.describeLookup(failure)
                self.sayTheEndTheSecondLookupHeard()
                return
            }
            self.lookupFailureWasConsent = false
            self.lookupSignIn.readAnswered()
            self.foundByLookup.formUnion(found.map(\.id))
            self.add(found.map(DirectoryEntry.init))
            self.sayTheEndTheSecondLookupHeard()
        }
    }

    /// The lookup by a second mail address, on its own, so a slow or throttled answer never
    /// holds up the name lookup's. Skipped while it is known not to be approved.
    private func lookUpBySecondAddress(_ query: String) {
        secondAddressTask?.cancel()
        secondAddressEnd = nil
        guard !secondAddressesNotApproved else { return }
        let provider = provider
        secondAddressTask = Task { [weak self] in
            let answer = await provider.searchUsers(bySecondAddress: query)
            guard !Task.isCancelled, let self, self.appliedQuery == query else { return }
            self.secondAddressQuery = query
            switch answer {
            case .found(let users):
                self.foundByLookup.formUnion(users.map(\.id))
                self.add(users.map(DirectoryEntry.init))
            case .notApproved:
                // The name lookup for the same search failed: the session could not get a
                // token at all, so the refusal says nothing about `User.Read.All`. Asked
                // again with the search (the second review's round 2, R2-1).
                if self.lookupProblem != nil {
                    self.secondAddressQuery = nil
                } else {
                    self.secondAddressesNotApproved = true
                }
            case .sessionEnded(let heard):
                // Not "not approved": Microsoft ended the session. The note says so with
                // Sign in, now and when the name lookup lands, whatever it meets. Asked
                // again with the search.
                self.secondAddressQuery = nil
                self.secondAddressEnd = heard
                self.sayTheEndTheSecondLookupHeard()
            }
        }
    }

    /// The second-address lookup heard Microsoft's end for the search that stands: the
    /// lookup's note says `SessionStanding.endedSentence(heard:)`, with Sign in, as when the
    /// name lookup hears it. Nothing while it has not, and nothing when the lookup's sign-in
    /// already holds an end the name lookup heard itself.
    private func sayTheEndTheSecondLookupHeard() {
        guard let heard = secondAddressEnd else { return }
        if lookupSignIn.endHeard == nil {
            _ = lookupSignIn.readFailed(SignInTriageError.sessionEnded(heard))
        }
        lookupFailureWasConsent = false
        lookupProblem = lookupSignIn.endedLine.map { $0 + Self.lookupMayMissPeople }
    }

    /// The name lookup failed, so a refused second-address token in the same session proves
    /// nothing: `GraphClient` reports a sign-in that needs a prompt (MFA due again, a sign-in
    /// frequency policy) as `consentRequired`, as it reports a permission not approved. Once
    /// the name lookup's own recovery succeeds, `searchAgain` asks the second lookup again,
    /// and a permission that really is not approved shows the offer then. Before this, the
    /// offer said an administrator had not approved what the organization had.
    private func forgetSecondAddressVerdict() {
        secondAddressesNotApproved = false
        secondAddressQuery = nil
    }

    /// The quiet offer, taken: `request` asks for `User.Read.All` with a prompt (the app's
    /// is the read registration's consent for `SignInTriageScopes.secondAddressApproval`).
    /// Once it is given, what is typed is looked up by its second address again. Returns
    /// why it was not given, for the line under the button.
    func approveSecondAddresses(using request: () async -> String?) async -> String? {
        let refusal = await request()
        guard refusal == nil else { return refusal }
        secondAddressesNotApproved = false
        if isPartial, appliedQuery.trimmingCharacters(in: .whitespacesAndNewlines).count >= 2 {
            lookUpBySecondAddress(appliedQuery)
        }
        return nil
    }

    /// Search again, for a lookup that did not answer: Graph is asked once more for what is
    /// typed now.
    func searchAgain() {
        lookedUpQuery = nil
        lookupProblem = nil
        lookupFailureWasConsent = false
        lookUp(appliedQuery)
    }

    /// After Sign in again for the directory: the lookup, when it is waiting on a sign-in
    /// too, is searched again rather than offering its own.
    private func searchAgainIfWaitingOnASignIn() {
        guard lookupProblem != nil, lookupSignIn.offer.isOffered else { return }
        searchAgain()
    }

    /// After Sign in again for the lookup: the directory, when it is waiting on a sign-in
    /// too, is read again rather than offering its own.
    private func readDirectoryAgainIfWaitingOnASignIn() async {
        guard errorMessage != nil, signInAgain.offer.isOffered else { return }
        if entries.isEmpty { retry() } else { await tryAgain() }
    }

    /// What the lookup's note offers beside its line: chosen as the rows choose theirs.
    func lookupOffer(canRequestPermission: Bool, canSignInAfterEnd: Bool = false) -> ReadProblemOffer {
        ReadProblemOffer.after(lookupSignIn, consentRequired: lookupFailureWasConsent,
                               canRequestPermission: canRequestPermission, canSignInAfterEnd: canSignInAfterEnd)
    }

    /// Why a lookup did not answer, and what that means for the results on screen.
    static func describeLookup(_ error: Error?) -> String {
        let why = (error as? SignInTriageError).map(describe) ?? "Microsoft Graph didn't answer the search."
        return why + lookupMayMissPeople
    }

    /// What a lookup that did not answer means for the results on screen.
    static let lookupMayMissPeople = " People not loaded yet may be missing from these results."

    // MARK: - diagnostics and copy

    /// The screen's line for a fill, the outcome of `call` when one failed (C2, item 18f).
    static func record(_ outcome: DiagnosticOutcome, since started: Date, call: GraphCallRecord? = nil, demo: Bool) async {
        await DiagnosticsRecorder.shared.record(GraphDiagnostics.screenEvent(
            outcome,
            endpointTemplate: "/v1.0" + SignInTriageService.usersPath + "?directory",
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            call: call).markedDemo(demo))
    }

    static func describe(_ error: SignInTriageError) -> String {
        switch error {
        case .consentRequired:
            return "This organization hasn't granted TenantKeep permission to read its directory yet."
        case .notAuthorized:
            return "Your account can't list the people in this organization. A guest account, or an organization that limits reading the directory, needs a directory reader role."
        default:
            return SignInTriageModel.describe(error)
        }
    }
}

// MARK: - the person's sign-ins

/// The person whose page is open, and their recent sign-ins with the two filters.
@MainActor
@Observable
final class SignInTriageModel {
    private(set) var selectedUser: DirectoryUser?
    private(set) var signIns: [SignInEvent] = []
    private(set) var isLoadingSignIns = false
    private(set) var signInsError: String?
    private(set) var lastFailureWasConsent = false
    /// Sign in again, for a sign-in log Microsoft refused with a claims challenge.
    let signInAgain = SignInAgain()

    var failuresOnly = false {
        didSet { if selectedUser != nil { reloadSignIns() } }
    }
    var last24Hours = false {
        didSet { if selectedUser != nil { reloadSignIns() } }
    }

    let glossary = ErrorGlossary.bundled
    /// True over the demo sign-ins, so every read it records says demo (C10c item 3, W2 R1-1).
    /// From the provider itself, so no screen that builds the model can leave it out.
    let isDemo: Bool
    private let provider: any SignInTriageProviding
    @ObservationIgnored private var signInsTask: Task<Void, Never>?

    init(provider: any SignInTriageProviding) {
        self.provider = provider
        self.isDemo = provider is DemoSignInTriageProvider
    }

    deinit { signInsTask?.cancel() }

    func signIn(_ id: String) -> SignInEvent? {
        signIns.first { $0.id == id }
    }

    /// Another person, or none. The read for the person before is stopped, and nothing of
    /// theirs is kept.
    func select(_ user: DirectoryUser?) {
        selectedUser = user
        signIns = []
        reloadSignIns()
    }

    /// The selected person has no sign-in address, so there is nothing to ask the sign-in log.
    var hasNoSignInAddress: Bool { selectedUser != nil && signInAddress == nil }

    private var signInAddress: String? { selectedUser?.signInAddress }

    /// Pull to refresh: the same reload, waited for, so the indicator stays until the rows
    /// have changed rather than snapping back at once.
    func refreshSignIns() async {
        reloadSignIns()
        await signInsTask?.value
    }

    func reloadSignIns() {
        // Before anything else, and here rather than in the task: a read that is stopped, even
        // one that had not begun, changes nothing after this.
        signInsTask?.cancel()
        signInsTask = nil
        signInsError = nil
        lastFailureWasConsent = false
        isLoadingSignIns = signInAddress != nil
        guard let upn = signInAddress else { return }
        let query = SignInQuery(userPrincipalName: upn, failuresOnly: failuresOnly, last24Hours: last24Hours)
        signInsTask = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            let started = Date()
            // A reload that came since has stopped this one, and the indicator is its own.
            defer { if !Task.isCancelled { isLoadingSignIns = false } }
            // The calls the read makes, so a failure's line carries what the client saw.
            let watch = GraphCallWatch()
            do {
                let events = try await watch.watching { try await provider.signIns(query) }
                guard !Task.isCancelled else { return }
                signIns = events
                signInAgain.readAnswered()
                await Self.record(.success, since: started, demo: isDemo)
            } catch {
                guard !Task.isCancelled else { return }
                let line = signInAgain.readFailed(error) { [weak self] in self?.reloadSignIns() }
                // After Microsoft's end, a read that finds nobody signed in says the end, not
                // a permission (M4's first review, R1-2).
                signInsError = signInAgain.endedLine ?? line ?? Self.describe(error)
                lastFailureWasConsent = (error as? SignInTriageError) == .consentRequired && signInAgain.endHeard == nil
                let outcome = Self.outcome(for: error)
                await Self.record(outcome, urlErrorCode: DiagnosticEvent.urlErrorCode(of: error), since: started,
                                  call: GraphDiagnostics.call(behind: outcome, in: watch), demo: isDemo)
            }
        }
    }

    /// The screen's line for a read, the outcome of `call` when one failed (C2, item 18f).
    static func record(_ outcome: DiagnosticOutcome, urlErrorCode: Int? = nil, since started: Date,
                       call: GraphCallRecord? = nil, demo: Bool) async {
        await DiagnosticsRecorder.shared.record(GraphDiagnostics.screenEvent(
            outcome,
            endpointTemplate: "/v1.0" + SignInTriageService.signInsPath,
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            urlErrorCode: urlErrorCode, call: call).markedDemo(demo))
    }

    /// The sign-in's refusals, the URL system's errors and a cancelled task by what the app
    /// records them as everywhere (`AppRootModel.outcome(ofSignInOrConnection:)`): they were
    /// recorded as unknown (loop task 39).
    static func outcome(for error: Error) -> DiagnosticOutcome {
        if let shared = AppRootModel.outcome(ofSignInOrConnection: error) { return shared }
        guard let e = error as? SignInTriageError else { return .unknown }
        switch e {
        case .consentRequired:    return .consentRequired
        // As the app records a refused refresh (`AppRootModel.outcome(for:)`).
        case .sessionEnded:       return .notAuthorized
        case .signInRenewal:      return .claimsChallenge
        case .notAuthorized:      return .notAuthorized
        case .throttled:          return .throttled
        case .serviceUnavailable: return .serviceUnavailable
        case .transport(let status): return GraphDiagnostics.outcome(forTransportStatus: status)
        case .decodeFailure:      return .decodeFailure
        case .cancelled:          return .userCancelled
        // As the sign-in records it (`AppRootModel.outcome(for:)`), loop task 43.
        case .differentAccount:   return .tenantMismatch
        }
    }

    static func describe(_ error: Error) -> String {
        guard let e = error as? SignInTriageError else {
            return "Couldn't load sign-ins. Check your connection and try again."
        }
        switch e {
        case .consentRequired:
            return "This organization hasn't granted TenantKeep permission to read the sign-in log yet."
        case .sessionEnded(let heard):
            return SessionStanding.endedSentence(heard: heard)
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .notAuthorized:
            return "Your account can't read the sign-in log, or this tenant has no Entra ID P1. Reports Reader, Security Reader or Global Reader can read it."
        case .throttled(let retryAfter):
            if let retryAfter { return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds." }
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft Entra isn't responding right now. Try again shortly."
        case .transport(let status):
            return "The request failed (HTTP \(status)). Check your connection and try again."
        case .decodeFailure:
            return "Microsoft Graph returned something unexpected. Try again, and let us know if it keeps happening."
        case .cancelled:
            return "Cancelled."
        case .differentAccount:
            return GraphError.differentAccountLine
        }
    }
}

// MARK: - content column

struct PeopleView: View {
    @Bindable var directory: PeopleDirectoryModel
    let isDemo: Bool
    /// The open person, by id. The shell owns it and builds the detail column from it.
    @Binding var selection: String?
    var requestConsent: (() async -> String?)? = nil
    /// The quiet offer's request for `User.Read.All`, with a prompt, through the read
    /// registration. Nil where it has none (demo).
    var requestSecondAddressConsent: (() async -> String?)? = nil

    @State private var consentMessage: String?
    /// The window's sign-in after a read met Microsoft's end of the session (M4). Nil in demo.
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        let _ = PerfProbe.body("PeopleView")
        Group {
            if let error = directory.errorMessage, directory.entries.isEmpty {
                errorState(error)
            } else if directory.entries.isEmpty, directory.fill != .complete {
                HStack(spacing: 8) { ProgressView(); Text("Reading the directory").font(.footnote).foregroundStyle(.secondary) }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                list
            }
        }
        .navigationTitle("People")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .listSearch(text: $directory.query, prompt: "Name or sign-in address")
        .refreshable { await directory.refresh() }
        .task { directory.loadIfNeeded() }
        .safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }

    private var list: some View {
        ScrollViewReader { proxy in
            SelectionList(selection: $selection) {
                // A refresh or a later page failed with people on screen: said here, above
                // them, with what fits. It used to show nothing at all.
                if let problem = directory.problemOverRows {
                    RowsProblemRow(message: problem, signIn: directory.signInAgain,
                                   consentRequired: directory.lastFailureWasConsent, requestConsent: requestConsent) { await directory.tryAgain() }
                }
                PeopleNote(directory: directory)
                // Above the people who match, so a lookup that failed is seen beside them.
                if let note = directory.searchNote {
                    PeopleSearchNote(directory: directory, note: note, requestConsent: requestConsent)
                }
                ForEach(directory.visible) { entry in
                    // A value link: the shell owns the selection and builds the person's page
                    // from it, beside the list on iPad and pushed over it on iPhone.
                    NavigationLink(value: entry.id) {
                        PersonRow(entry: entry)
                            .legibleWhenSelected(entry.id == selection)
                    }
                }
                // Under the results, quietly: second addresses are not searched here yet.
                if directory.offersSecondAddressApproval, let requestSecondAddressConsent {
                    SecondAddressOffer(directory: directory, request: requestSecondAddressConsent)
                }
            }
            .listStyle(.plain)
            // A person opened from an incident, an alert or a saved search comes into view.
            // No anchor scrolls the least it can, so a tapped row, already in view, stays put.
            .onChange(of: selection) { _, id in
                if let id { withAnimation { proxy.scrollTo(id) } }
            }
        }
    }

    @ViewBuilder
    private func errorState(_ error: String) -> some View {
        ContentUnavailableView {
            Label("Can't Read the Directory", systemImage: "person.2.slash")
        } description: {
            Text(error)
        } actions: {
            if directory.signInAgain.endHeard != nil, signInAfterEnd != nil {
                // Microsoft ended the session: Try again would ask for a token nobody can
                // be given (M4).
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
                // Try again would send the token Microsoft refused.
                SignInAgainButton(signIn: directory.signInAgain)
            } else {
                Button("Try again") { directory.retry() }
            }
        }
    }
}

/// The line above the list: how many people, or how far the read has got. Its own view, so
/// a page landing redraws this line and the rows, not the search field and toolbar.
private struct PeopleNote: View {
    let directory: PeopleDirectoryModel

    var body: some View {
        if let note {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    if isReading { ProgressView().controlSize(.small) }
                    Text(note).font(.footnote).foregroundStyle(.secondary)
                }
                // Stopped at the cap: the rest from where it stopped. A failure is said above
                // the list, whose Try again carries on the same way.
                if directory.canLoadTheRest, directory.problemOverRows == nil {
                    Button("Load the rest") { Task { await directory.loadTheRest() } }
                        .font(.footnote.weight(.medium))
                        .accessibilityHint("Reads the people not loaded yet, from where the list stopped.")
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

    private var note: String? {
        let searching = !directory.query.trimmingCharacters(in: .whitespaces).isEmpty
        switch directory.fill {
        case .loading(let loaded):
            return searching
                ? "Still reading the directory, \(loaded) so far. Results update as they arrive."
                : "Reading the directory, \(loaded) so far."
        case .refreshing(let loaded):
            return "Refreshing the directory, \(loaded) read so far."
        case .incomplete(let loaded):
            return "Not everyone is loaded (\(loaded) so far). Search also asks Microsoft for names and addresses that start with what you type."
        case .complete:
            if searching { return nil }
            return directory.entries.count == 1 ? "1 person" : "\(directory.entries.count) people"
        case .idle:
            return nil
        }
    }
}

/// The quiet offer under the search results, decided by Connor on 2026-11-28: the lookup by
/// a second mail address could not get `User.Read.All`, which only an administrator can
/// approve. Not an error, so it reads as a note, and searching by name and sign-in address
/// goes on as before.
private struct SecondAddressOffer: View {
    let directory: PeopleDirectoryModel
    let request: () async -> String?

    /// Why the request did not finish.
    @State private var refusal: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Second email addresses aren't searched until an administrator approves TenantKeep reading them.")
                .font(.footnote).foregroundStyle(.secondary)
            ConsentRequestButton(title: "Ask for approval",
                                 request: { await directory.approveSecondAddresses(using: request) }) { refusal = $0 }
                .font(.footnote.weight(.medium))
                .accessibilityHint("Opens Microsoft's sign-in to ask for permission to read people's full profiles, which includes their other email addresses. Only an administrator can approve it.")
            if let refusal {
                Text(refusal).font(.footnote).foregroundStyle(.secondary)
            }
        }
        .listRowSeparator(.hidden)
        .listRowBackground(Color.clear)
        .selectionDisabled()
    }
}

/// What the list says about the search: Graph being asked, a lookup that failed, or nobody
/// matching. Which one is the model's `searchNote`.
private struct PeopleSearchNote: View {
    let directory: PeopleDirectoryModel
    let note: PeopleDirectoryModel.SearchNote
    /// The screen's permission request. Nil where it has none (demo).
    var requestConsent: (() async -> String?)? = nil

    /// Why the permission request did not finish.
    @State private var consentRefusal: String?
    /// The window's sign-in after a read met Microsoft's end of the session (M4). Nil in demo.
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        Group {
            switch note {
            case .asking:
                HStack(spacing: 8) { ProgressView(); Text("Asking Microsoft Graph").font(.footnote).foregroundStyle(.secondary) }
            case .lookupFailed(let problem):
                VStack(alignment: .leading, spacing: 6) {
                    Text(problem).font(.footnote).foregroundStyle(.secondary)
                    // What fits, chosen as the rows choose it (`ReadProblemOffer`): Sign in
                    // again for a claims challenge, which searching again would only send to
                    // be refused again; the permission request for a permission not
                    // granted, which Search again repeats and fails the same way (fix 3's
                    // last review); Search again for the rest.
                    switch directory.lookupOffer(canRequestPermission: requestConsent != nil,
                                                 canSignInAfterEnd: signInAfterEnd != nil) {
                    case .signInAfterEnd:
                        SignInAfterEndButton(signIn: directory.lookupSignIn)
                            .font(.footnote.weight(.medium))
                    case .signInAgain:
                        SignInAgainButton(signIn: directory.lookupSignIn)
                            .font(.footnote.weight(.medium))
                    case .requestPermission:
                        if let requestConsent {
                            ConsentRequestButton(request: requestConsent) { refusal in
                                consentRefusal = refusal
                                if refusal == nil { directory.searchAgain() }
                            }
                            .font(.footnote.weight(.medium))
                            .accessibilityHint("Opens Microsoft's sign-in to ask for the permission, then searches again.")
                        }
                        if let consentRefusal {
                            Text(consentRefusal).font(.footnote).foregroundStyle(.secondary)
                        }
                    case .tryAgain:
                        Button("Search again") { directory.searchAgain() }
                            .font(.footnote.weight(.medium))
                            .accessibilityHint("Asks Microsoft Graph again for people whose name or sign-in address starts with what you typed.")
                    }
                }
            case .nobodyLoadedOrInGraph:
                Text("Nobody loaded matches \"\(typed)\", and Microsoft Graph has no one whose name or sign-in address starts with it.")
                    .font(.footnote).foregroundStyle(.secondary)
            case .nobody:
                Text("Nobody matches \"\(typed)\".").foregroundStyle(.secondary)
            }
        }
        .listRowSeparator(.hidden)
        .selectionDisabled()
    }

    private var typed: String { directory.query.trimmingCharacters(in: .whitespaces) }
}

struct PersonRow: View {
    let entry: DirectoryEntry

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.title)
                if let address = entry.address, address != entry.title {
                    Text(address)
                        .font(Brand.data(12))
                        .rowSecondary()
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            if entry.isGuest {
                Spacer(minLength: 8)
                Text("Guest")
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(Color.secondary.opacity(0.16), in: Capsule())
            }
        }
        .accessibilityElement(children: .combine)
    }
}

struct SignInRow: View {
    let event: SignInEvent
    let glossary: ErrorGlossary

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(event.isFailure ? "Failed" : "Success")
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background((event.isFailure ? Color.orange : Color.green).opacity(0.16), in: Capsule())
                if event.isFailure {
                    Text(String(event.errorCode)).font(Brand.data(12)).foregroundStyle(.secondary)
                }
                if event.isLegacyClient {
                    Text("Legacy auth")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Color.red.opacity(0.14), in: Capsule())
                }
                if event.hasRisk {
                    Text("Risk").font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Color.red.opacity(0.14), in: Capsule())
                }
                Spacer(minLength: 8)
                if let date = event.createdDateTime {
                    Text(Self.relative(date))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize()
                }
            }
            Text(event.isFailure
                 ? (glossary.entry(for: event.errorCode)?.title ?? event.status?.failureReason ?? "Failed")
                 : (event.appDisplayName ?? "Signed in"))
                .font(.subheadline.weight(.medium))
            // One string, so it wraps as a sentence rather than as two columns.
            if let caption {
                Text(caption)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
        }
        .padding(.vertical, 3)
    }

    private var caption: String? {
        var parts: [String] = []
        if event.isFailure, let app = event.appDisplayName { parts.append(app) }
        if let blocked = event.blockingPolicies.first?.displayName { parts.append("Blocked by " + blocked) }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// Minutes and hours, never seconds: a value that ticks on every refresh is noise.
    static func relative(_ date: Date) -> String {
        RelativeDates.short(date)
    }
}

// MARK: - detail column

struct SignInDetailView: View {
    let event: SignInEvent
    let glossary: ErrorGlossary

    var body: some View {
        List {
            outcomeSection
            policySection
            deviceSection
            whereSection
            riskSection
            identitySection
        }
        .navigationTitle(event.appDisplayName ?? "Sign-in")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
    }

    private var outcomeSection: some View {
        Section {
            if event.isFailure {
                let entry = glossary.entry(for: event.errorCode)
                Text(entry?.title ?? "Failed with code \(event.errorCode)").font(.headline)
                if let entry {
                    Text(entry.meaning)
                    Text(entry.action).foregroundStyle(.secondary)
                } else if let reason = event.status?.failureReason {
                    Text(reason)
                }
                if let details = event.status?.additionalDetails, !details.isEmpty {
                    DataRow(label: "Detail", value: details, monospaced: false)
                }
                DataRow(label: "Code", value: String(event.errorCode))
            } else {
                Label("Signed in", systemImage: "checkmark.circle").foregroundStyle(.green)
            }
            DataRow(label: "When", value: event.createdDateTime?.formatted(date: .abbreviated, time: .shortened), monospaced: false)
            DataRow(label: "App", value: event.appDisplayName, monospaced: false)
            DataRow(label: "Resource", value: event.resourceDisplayName, monospaced: false)
            DataRow(label: "Client", value: event.clientAppUsed.map { event.isLegacyClient ? $0 + " (legacy authentication)" : $0 }, monospaced: false)
        } header: {
            Text("Outcome")
        } footer: {
            if event.isFailure, glossary.entry(for: event.errorCode) == nil {
                Text("This code is not in the glossary yet. Microsoft's own text is shown.")
            }
        }
    }

    @ViewBuilder
    private var policySection: some View {
        Section {
            DataRow(label: "Result", value: SignInVocabulary.conditionalAccessLabel(event.conditionalAccessStatus), monospaced: false)
            let policies = event.appliedConditionalAccessPolicies ?? []
            if policies.isEmpty {
                Text(event.conditionalAccessStatus?.lowercased() == "notapplied"
                     ? "No Conditional Access policy applied to this sign-in."
                     : "Applied policies are not shown. Reading them needs a Conditional Access reader role.")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(event.decisivePolicies + policies.filter { !$0.applied }) { policy in
                    HStack(alignment: .firstTextBaseline) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(policy.displayName ?? policy.id)
                                .font(policy.failed ? .subheadline.weight(.semibold) : .subheadline)
                            if let controls = policy.enforcedGrantControls, !controls.isEmpty, policy.applied {
                                Text(controls.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        Text(SignInVocabulary.policyResultLabel(policy.result))
                            .font(.caption.weight(.medium))
                            .foregroundStyle(policy.failed ? .orange : .secondary)
                    }
                }
            }
        } header: {
            Text("Conditional Access")
        }
    }

    @ViewBuilder
    private var deviceSection: some View {
        if let device = event.deviceDetail {
            Section("Device") {
                DataRow(label: "Name", value: device.displayName)
                DataRow(label: "OS", value: device.operatingSystem, monospaced: false)
                DataRow(label: "Browser", value: device.browser, monospaced: false)
                DataRow(label: "Join type", value: device.trustType, monospaced: false)
                if let compliant = device.isCompliant {
                    DataRow(label: "Compliant", value: compliant ? "Yes" : "No", monospaced: false)
                }
                if let managed = device.isManaged {
                    DataRow(label: "Managed", value: managed ? "Yes" : "No", monospaced: false)
                }
                DataRow(label: "Device ID", value: device.deviceId)
            }
        }
    }

    private var whereSection: some View {
        Section("Where") {
            DataRow(label: "Location", value: event.location?.label, monospaced: false)
            DataRow(label: "IP address", value: event.ipAddress)
        }
    }

    private var riskSection: some View {
        Section {
            if event.riskIsHidden {
                Text("Risk details need Microsoft Entra ID P2. This tenant's sign-in reports them as hidden.")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                DataRow(label: "Sign-in risk", value: SignInVocabulary.riskLabel(event.riskLevelDuringSignIn), monospaced: false)
                DataRow(label: "User risk", value: SignInVocabulary.riskLabel(event.riskLevelAggregated), monospaced: false)
                DataRow(label: "State", value: SignInVocabulary.riskStateLabel(event.riskState), monospaced: false)
            }
        } header: {
            Text("Risk")
        }
    }

    private var identitySection: some View {
        Section("Sign-in") {
            DataRow(label: "User", value: event.userPrincipalName)
            DataRow(label: "Request ID", value: event.id)
            DataRow(label: "Correlation ID", value: event.correlationId)
        }
    }
}

// MARK: - Pro gate

/// What a free install sees in place of the module. Says what it is and where to get it,
/// and nothing else: no countdown, no nag.
struct ProGateView: View {
    let title: String
    let detail: String
    let openSettings: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: "star.circle")
        } description: {
            Text(detail)
        } actions: {
            Button("See plans in Settings") { openSettings() }
        }
    }
}

#Preview("People (demo)") {
    NavigationStack {
        PeopleView(
            directory: PeopleDirectoryModel(provider: DemoSignInTriageProvider(latency: .milliseconds(1))),
            isDemo: true,
            selection: .constant(nil))
    }
}

extension UserActionTarget: Identifiable {
    public var id: String { userId }
}
