import SwiftUI
import AuthKit
import CredentialKit
import InventoryKit
import DiagnosticsKit
import LicensingKit

// Build Spec §5, the device list. First screen after sign-in.
//
// The job is narrow: find one device fast. So search is prominent, rows carry only
// what's needed to identify and triage (name, who has it, platform, anything wrong),
// and everything else waits for the detail screen.
//
// Rows do NOT show credential state. Whether a password exists is a privileged
// question, and answering it in a scrollable list would leak inventory-wide LAPS
// coverage to anyone holding the phone.

@MainActor
@Observable
final class DeviceListModel {
    /// Every device loaded, in name order. Pages are merged in as they arrive rather than
    /// re-sorted with everything else, and each device's search fields were folded when it
    /// was built, off the main thread (OPTIMIZATION-PLAN.md, step E).
    private(set) var devices: [ManagedDeviceSummary] = []
    /// The same devices by id, for the detail column and the favourites.
    private(set) var devicesById: [String: ManagedDeviceSummary] = [:]
    /// What is typed. The list filters on `appliedQuery`, which follows this after a pause.
    var query: String = "" {
        didSet { if query != oldValue { scheduleFilter() } }
    }
    var isLoading = false
    /// The last load was cancelled, its own task, before it had any answer to show: nothing
    /// on screen, nothing failed. The screen stays loading, as it was, for the next load,
    /// as when the view appears again (loop task 32's first review, R1-1). A first page cut
    /// off under a load still running is asked again instead (loop task 33).
    private(set) var cancelledBeforeAnAnswer = false
    var isLoadingMore = false
    var hasMore = false
    var errorMessage: String? {
        didSet { if errorMessage == nil { sessionEnded = false } }
    }
    /// Sign in again, for a list Microsoft refused with a claims challenge.
    let signInAgain = SignInAgain()
    /// True when `errorMessage` is Microsoft's end of the session (`AuthError.sessionEnded`),
    /// met by the first page, a refresh, a page by hand or the background fill alike. The list
    /// then offers the window's sign-in (`signInAfterSessionEnded()`) in place of Try again,
    /// as the BitLocker list does (fix 5b). Before Q17b the fill's was asked again three
    /// times and said as a failed connection.
    private(set) var sessionEnded = false
    /// Microsoft ended the session at the last read that failed, and no read has answered
    /// since. A read straight after the end that finds nobody signed in, or a permission
    /// asked for (`consentRequired`, `noAccount`), is the end seen again: the list keeps the
    /// ended sentence and Sign in rather than "You're signed out" with Try again (Q23). Where
    /// the end was heard, so the sentence seen again is the same one (L5); nil otherwise.
    @ObservationIgnored private var endedWithNoAnswerSince: SessionEndHeard?
    /// Moves on every `load()`, so a load a later one overtook leaves the list to the later
    /// one: its failure, arriving last, set the fill and the error over the later answer (Q23).
    @ObservationIgnored private var loadGeneration = 0
    /// The window's sign-in, as its sign-in screen offers it: says why first when nothing has
    /// yet, then signs in, asking for credentials after an ended session. Nil in demo.
    @ObservationIgnored private let signInAfterEnd: (@MainActor () async -> Void)?

    /// What the screen shows: the list, or in its place while there are no devices, loading,
    /// a failure, or the tenant's answer that it has none.
    enum Screen: Equatable {
        case loading
        case failed(String)
        /// The tenant answered with no devices.
        case empty
        case list
    }

    var screen: Screen {
        guard devices.isEmpty else { return .list }
        if isLoading { return .loading }
        if let errorMessage { return .failed(errorMessage) }
        // A cancelled first read is not an answer, so the tenant is not said to be empty.
        if cancelledBeforeAnAnswer { return .loading }
        return .empty
    }

    /// Which read `errorMessage` is about, so Try again repeats that one: the first page or
    /// a refresh, a page loaded by hand, or the background fill.
    enum FailedRead: Equatable { case firstPage, nextPage, fill }
    private(set) var failedRead: FailedRead = .firstPage

    /// A read failed while devices are on screen: what the list says above them, with Try
    /// again or Sign in again. Nil when nothing failed, and while the list is empty, where
    /// the error state says it instead (fix 3, CAE-PLAN.md, section 6, finding 5).
    var problemOverRows: String? { devices.isEmpty ? nil : errorMessage }

    /// Where the list says `problemOverRows`: above the devices, or at the end of the list
    /// in place of Load more.
    enum ProblemPlace: Equatable { case aboveRows, atTheEnd }

    /// Only a page asked for by hand at the end of the list is answered there, where it was
    /// asked. A refresh and the background fill are said above the devices, where the person
    /// is: before fix 3's first review (R1-2) a failed fill or a refresh's failed later page
    /// was said under every device, where nobody would see it.
    var problemPlace: ProblemPlace? {
        guard problemOverRows != nil else { return nil }
        let endRowShown = hasMore && query.isEmpty && !isFilling
        return failedRead == .nextPage && endRowShown ? .atTheEnd : .aboveRows
    }

    /// What the end of the list says while a failure is said above the devices, in place of
    /// Load more: that row asks for a page by itself as it comes on screen, and nothing is
    /// asked again by itself after a failure. Nil when the end of the list is not shown, or
    /// says something else.
    var endOfListNote: String? {
        guard problemPlace == .aboveRows, hasMore, query.isEmpty, !isFilling else { return nil }
        if failedRead == .fill {
            let loaded = devices.count == 1 ? "1 device" : String(devices.count) + " devices"
            return "Loading stopped at " + loaded + ". The top of the list says why."
        }
        return "The refresh didn't finish, so this is the list from before it. The top of the list says why."
    }

    /// What the end of the list says, with nothing typed, when the list stopped short and
    /// there is no Load more: after a refresh over a partly loaded list was cut off, there
    /// are no more pages to load and only a pull to refresh reads the rest (loop 38's review,
    /// C4). Without it the list looked whole. Nil for a whole list, while loading, and where
    /// the end of the list offers Load more or says something else.
    var partialListEndNote: String? {
        guard case .incomplete = fill, !hasMore, query.isEmpty, !isFilling else { return nil }
        return Self.pullToRefreshNote
    }

    /// How the rest of a list that stopped short with no more pages is read: the end of the
    /// list and the no-match line say the same.
    static let pullToRefreshNote = "Not every device is loaded. Pull down on the list to refresh it and load every device."

    /// Where the background fill has got to. Drives every "still loading" indicator, and
    /// the search empty state reads it to avoid the lie this exists to fix, "no devices
    /// match" while half the tenant has not arrived yet.
    enum FillState: Equatable {
        case idle
        case filling(loaded: Int)
        /// A pull to refresh reading the tenant again. The list on screen stays until the
        /// new one is complete, then replaces it.
        case refreshing(loaded: Int)
        /// Every page loaded. Search results are the whole tenant.
        case complete
        /// Stopped at the cap or on an error, with pages remaining. Manual load-more
        /// still works, and search must say it is incomplete.
        case incomplete(loaded: Int)
        /// A refresh of a list that was the whole tenant failed. The list on screen is still
        /// the whole tenant as it was before the refresh, so search says that rather than
        /// that devices are missing (Q16). Try again reads the tenant again.
        case refreshFailed
    }
    private(set) var fill: FillState = .idle
    /// Whether the list a refresh started over was the whole tenant, so a refresh that fails
    /// leaves `refreshFailed` rather than `incomplete`. Kept across a refresh started while
    /// another was still reading.
    @ObservationIgnored private var refreshingWholeList = false
    /// Graph refused the inventory's next-page link for itself, with a lasting 4xx, so asking
    /// for it again would fail the same way: carrying on reads the tenant again from the
    /// first page, with the list on screen kept until the new one is complete, as People
    /// does (Q16).
    private(set) var nextLinkRefused = false
    @ObservationIgnored private var fillTask: Task<Void, Never>?

    /// True while the background fill is paging. Manual paging is a no-op meanwhile: two
    /// concurrent pagers read the same next link across the fetch suspension and append the
    /// same page twice.
    var isFilling: Bool {
        switch fill {
        case .filling, .refreshing: return true
        case .idle, .complete, .incomplete, .refreshFailed: return false
        }
    }

    /// The refreshed tenant as it arrives, in name order, until it replaces `devices`.
    @ObservationIgnored private var refreshBuffer: [ManagedDeviceSummary] = []

    /// Filtered view of what's loaded. Search is client-side because Graph's
    /// managedDevices has no dependable server-side name search (§5).
    ///
    /// STORED, not computed: recomputed only when the inputs change, with the query side
    /// debounced and filtered off the main thread, and each arriving page merged into it.
    private(set) var visibleDevices: [ManagedDeviceSummary] = []

    /// The query `visibleDevices` was filtered with: `query` once typing pauses.
    @ObservationIgnored private var appliedQuery = ""
    @ObservationIgnored private var debounceTask: Task<Void, Never>?
    /// A full search running off the main thread. A page that lands meanwhile starts it
    /// again over everything, rather than being merged into a result about to be replaced.
    @ObservationIgnored private var searchTask: Task<Void, Never>?

    /// True while Graph is being asked directly for what was typed.
    private(set) var isLookingUp = false
    @ObservationIgnored private var lookupTask: Task<Void, Never>?
    /// The search Graph was last asked about, so a page arriving does not ask it again.
    @ObservationIgnored private var lookedUpQuery: String?

    /// How long to wait after the last keystroke before filtering. Short enough to feel
    /// immediate, long enough that a burst of typing collapses into one pass.
    private static let searchDebounce = 180

    private let inventory: any DeviceInventoryProviding
    /// The wait before a read cut off under the list, or a fill page that failed for a
    /// passing reason, is asked again (`FillRetry`). Tests pass one that returns at once.
    @ObservationIgnored private let retryWait: @Sendable (TimeInterval) async throws -> Void

    /// Looks up primary users' display names when Intune left them empty. Nil in demo, and
    /// consulted only while the Settings toggle is on, it is the only thing in this model
    /// that can touch the user directory, and the toggle is the customer's consent to that.
    private let nameResolver: (any UserNameResolving)?
    private let settings: AppSettings?
    /// Names found so far, by lowercased sign-in address, applied to every page as it lands
    /// so a row never goes back from a name to an address.
    @ObservationIgnored private var resolvedNames: [String: String] = [:]
    /// Addresses already asked about, found or not.
    @ObservationIgnored private var askedNames: Set<String> = []

    /// Favourites and recents, keyed by the tenant being operated in. Nil in demo, where
    /// there is no tenant to key by and nothing worth remembering between launches.
    private let shortcutStore: (any DeviceShortcutStoring)?
    private let tenantId: String?

    /// The stored IDs. A favourite pointing at a machine that has left the tenant simply
    /// stops appearing.
    private(set) var shortcuts: DeviceShortcuts = .empty {
        didSet { resolveShortcuts() }
    }
    /// Pinned devices, in pin order, among those loaded.
    private(set) var favouriteDevices: [ManagedDeviceSummary] = []
    /// Recently opened devices, excluding anything already pinned, a device in both lists
    /// twice is noise, and the favourite is the more deliberate of the two.
    private(set) var recentDevices: [ManagedDeviceSummary] = []

    /// Free-tier meter, shared with the detail screen so both read one ledger.
    private let meter: RevealMeter
    private let isPro: Bool

    /// Reveals left in the current window. Shown on the LIST, not just on the detail
    /// screen, because an admin scrolling twenty machines should already know they are
    /// on their last one. Finding out only after opening a device is half a warning.
    private(set) var remainingReveals: Int = 0

    init(
        inventory: any DeviceInventoryProviding,
        // Nil rather than a constructed default: a default argument expression is
        // evaluated in a nonisolated context and RevealMeter.init is @MainActor.
        meter: RevealMeter? = nil,
        isPro: Bool = false,
        nameResolver: (any UserNameResolving)? = nil,
        settings: AppSettings? = nil,
        shortcutStore: (any DeviceShortcutStoring)? = nil,
        tenantId: String? = nil,
        signInAfterEnd: (@MainActor () async -> Void)? = nil,
        retryWait: (@Sendable (TimeInterval) async throws -> Void)? = nil
    ) {
        self.inventory = inventory
        self.retryWait = retryWait ?? { try await Task.sleep(for: .seconds($0)) }
        self.signInAfterEnd = signInAfterEnd
        self.nameResolver = nameResolver
        self.settings = settings
        self.shortcutStore = shortcutStore
        self.tenantId = tenantId
        if let shortcutStore, let tenantId {
            self.shortcuts = shortcutStore.shortcuts(tenantId: tenantId)
        }
        let resolvedMeter = meter ?? RevealMeter(store: InMemoryRevealLedgerStore())
        self.meter = resolvedMeter
        self.isPro = isPro
        self.remainingReveals = resolvedMeter.remaining(isPro: isPro)
    }

    // MARK: - the device set

    /// Replaces everything: the first page, or a refreshed tenant once it is complete.
    private func replaceDevices(_ fresh: [ManagedDeviceSummary], sorted: Bool = false) {
        let named = applyNames(fresh)
        devices = sorted ? named : named.sorted(by: DeviceSearch.inNameOrder)
        devicesById = Dictionary(devices.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        resolveShortcuts()
        refilter()
        enrichNames(for: devices)
    }

    /// Merges a page into the devices on screen. Only its new devices are sorted, matched
    /// and merged; nothing already here is sorted or searched again.
    private func receive(_ page: [ManagedDeviceSummary]) {
        let fresh = applyNames(page).filter { devicesById[$0.id] == nil }
        guard !fresh.isEmpty else { return }
        devices = DeviceSearch.merged(devices, adding: fresh)
        var index = devicesById
        for device in fresh { index[device.id] = device }
        devicesById = index
        resolveShortcuts()
        if appliedQuery.isEmpty {
            visibleDevices = devices
        } else if searchTask != nil {
            refilter()
        } else {
            let query = appliedQuery
            visibleDevices = PerfProbe.measure("deviceFilter", "kind=merge devices=" + String(devices.count) + " queryLength=" + String(query.count)) {
                DeviceSearch.merged(results: visibleDevices, query: query, adding: fresh)
            }
        }
        enrichNames(for: fresh)
    }

    // MARK: - search

    /// Filters once typing pauses. Each keystroke cancels the wait before it, so a burst
    /// of typing costs one pass.
    private func scheduleFilter() {
        debounceTask?.cancel()
        debounceTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(Self.searchDebounce))
            guard !Task.isCancelled, let self, self.query != self.appliedQuery else { return }
            self.appliedQuery = self.query
            self.refilter()
        }
    }

    /// Searches everything loaded off the main thread, and shows the result only if the
    /// search is still the one typed.
    private func refilter() {
        searchTask?.cancel()
        searchTask = nil
        // A lookup cut off by an arriving page before it answered is asked again, not
        // taken as asked (second review, R2-28).
        if isLookingUp { lookedUpQuery = nil }
        lookupTask?.cancel()
        isLookingUp = false
        let query = appliedQuery
        guard !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            visibleDevices = devices
            return
        }
        let snapshot = devices
        searchTask = Task { [weak self] in
            let started = ContinuousClock.now
            let result = await Task.detached(priority: .userInitiated) {
                DeviceSearch.filter(snapshot, query: query)
            }.value
            guard !Task.isCancelled, let self, self.appliedQuery == query else { return }
            PerfProbe.mark("deviceFilter", since: started, "kind=full devices=" + String(snapshot.count) + " queryLength=" + String(query.count))
            self.searchTask = nil
            self.visibleDevices = result
            self.lookUp(query)
        }
    }

    /// Asks Graph directly as well while the tenant is not all here, once for each search
    /// of three characters or more, and what it finds joins the list like any other
    /// device. Not only when nothing loaded matches: part of the answer is not the answer.
    private func lookUp(_ query: String) {
        switch fill {
        case .filling, .refreshing, .incomplete: break
        // A failed refresh of the whole tenant leaves the whole tenant on screen.
        case .idle, .complete, .refreshFailed: return
        }
        guard query.trimmingCharacters(in: .whitespacesAndNewlines).count >= 3, lookedUpQuery != query else { return }
        lookedUpQuery = query
        isLookingUp = true
        lookupTask = Task { [weak self] in
            guard let inventory = self?.inventory else { return }
            let found = await inventory.lookup(query)
            guard !Task.isCancelled, let self, self.appliedQuery == query else { return }
            self.isLookingUp = false
            self.receive(found)
        }
    }

    // MARK: - names

    /// Names already found, applied to devices that arrive without one.
    private func applyNames(_ page: [ManagedDeviceSummary]) -> [ManagedDeviceSummary] {
        guard !resolvedNames.isEmpty else { return page }
        return UserNameResolver.enrich(page, names: resolvedNames)
    }

    /// Whether the Settings toggle is on. The list view watches it, and calls
    /// `userNamesTurnedOn()` when it flips on mid-session.
    var userNamesEnabled: Bool { settings?.userNamesEnabled ?? false }

    func userNamesTurnedOn() { enrichNames(for: devices) }

    /// Fills in display names Intune left empty, if the customer has opted in, for the
    /// devices given: each page as it lands, and everything when the toggle turns on.
    /// Each address is asked about once; the resolver shares a lookup already running, so
    /// nothing here cancels one.
    ///
    /// Silent on failure. Names are a nicety; a row falling back to the UPN is the
    /// default experience, not an error, and a toggle left on in a tenant that has not
    /// consented should degrade to that rather than complain on every page.
    private func enrichNames(for batch: [ManagedDeviceSummary]) {
        guard let nameResolver, settings?.userNamesEnabled == true else { return }
        let needed = UserNameResolver.upnsNeedingNames(in: batch).filter { !askedNames.contains($0) }
        guard !needed.isEmpty else { return }
        askedNames.formUnion(needed)
        Task { [weak self] in
            guard let names = try? await nameResolver.displayNames(forUserPrincipalNames: needed) else {
                // Asked again with the next page, or when the toggle is turned on again.
                self?.askedNames.subtract(needed)
                return
            }
            self?.applyFound(names)
        }
    }

    private func applyFound(_ names: [String: String]) {
        guard !names.isEmpty else { return }
        resolvedNames.merge(names) { _, new in new }
        refreshBuffer = UserNameResolver.enrich(refreshBuffer, names: names)
        let enriched = UserNameResolver.enrich(devices, names: names)
        guard enriched != devices else { return }
        // A name never moves a device: the list is in device-name order.
        devices = enriched
        devicesById = Dictionary(devices.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        resolveShortcuts()
        refilter()
    }

    // MARK: - favourites and recents

    private func resolveShortcuts() {
        favouriteDevices = shortcuts.favourites.compactMap { devicesById[$0] }
        recentDevices = shortcuts.recents.filter { !shortcuts.favourites.contains($0) }.compactMap { devicesById[$0] }
    }

    func isFavourite(_ device: ManagedDeviceSummary) -> Bool {
        shortcuts.isFavourite(device.id)
    }

    func toggleFavourite(_ device: ManagedDeviceSummary) {
        guard let shortcutStore, let tenantId else { return }
        shortcuts = shortcutStore.toggleFavourite(device.id, tenantId: tenantId)
    }

    /// Records that a device was opened. Called by the shell when the selection changes,
    /// which is the one event that means the same thing on iPhone and on iPad. The detail
    /// screen's disappearance used to be the hook, and in a split view it never disappears.
    func recordVisit(_ device: ManagedDeviceSummary) {
        guard let shortcutStore, let tenantId else { return }
        shortcuts = shortcutStore.recordVisit(device.id, tenantId: tenantId)
    }

    /// Re-reads the meter. Called by the shell on selection change and whenever the meter
    /// announces a charge, so the count beside the list is right while a detail screen
    /// stays open on iPad.
    func refreshRemaining() {
        remainingReveals = meter.remaining(isPro: isPro)
    }

    /// The line shown above the list. Nil for Pro, who have no meter to report.
    var allowanceNote: String? {
        guard !isPro else { return nil }
        switch remainingReveals {
        case 0:  return "No free reveals left this month."
        case 1:  return "1 free reveal left this month."
        default: return "\(remainingReveals) free reveals left this month."
        }
    }

    // MARK: - loading

    /// The first load, and a pull to refresh. A refresh with devices on screen keeps them
    /// there, with "Refreshing" in the fill note, until the tenant has been read again; it
    /// used to drop to the first page and lose an open device and its reveal for a while.
    ///
    /// A first load returns once the first page is on screen and the rest pages in behind
    /// it. A refresh returns only when the new list has replaced the old one, so the pull
    /// to refresh spinner stays up until then: with nothing typed, the fill note is the
    /// last row of the whole list and nobody would see it.
    func load() async {
        let refreshing = !devices.isEmpty
        if refreshing {
            switch fill {
            case .complete, .refreshFailed: refreshingWholeList = true
            // A refresh started over one still reading: the list on screen is the same one.
            case .refreshing: break
            case .idle, .filling, .incomplete: refreshingWholeList = false
            }
        }
        // A refresh replaces the cache underneath any running fill, so stop it first.
        fillTask?.cancel()
        loadGeneration += 1
        let generation = loadGeneration
        // Counted by the inventory in this same turn, so the load the list takes as the
        // latest is the one the inventory keeps in the cache, whichever reaches it first.
        let counted = inventory.countFirstPage()
        // What the list said before this load, put back if its first page is cancelled.
        let saidBefore = (message: errorMessage, ended: sessionEnded, linkRefused: nextLinkRefused)
        let fillBefore = fill
        cancelledBeforeAnAnswer = false
        isLoading = true
        errorMessage = nil
        nextLinkRefused = false
        let started = Date()
        // A load a later one overtook leaves the indicator to that one.
        defer { if generation == loadGeneration { isLoading = false } }
        // The first page cut off under this load has been recorded, once for the load.
        var cutOffRecorded = false
        do {
            let firstPageStarted = ContinuousClock.now
            var first: [ManagedDeviceSummary] = []
            var cutOffs = 0
            while true {
                do {
                    first = try await inventory.loadFirstPage(counted: counted).devices
                    break
                } catch let error where Self.isCancellation(error) && !(error is InventoryClosed)
                            && !Task.isCancelled && generation == loadGeneration {
                    // Cut off under the list while this load is still running and still the
                    // list's, as at the Intune App SDK's restart: a passing failure, asked
                    // again as the fill asks a page (`FillRetry`). This load's own task
                    // cancelled is its caller's stop, and a later load owns the list; both
                    // are taken below (loop task 33). So is an inventory whose session
                    // ended, a sign-out or a switch, which is never asked again (its first
                    // review, R1-1).
                    if !cutOffRecorded {
                        cutOffRecorded = true
                        await Self.record(.deviceListFirstPage, failure: error, since: started)
                    }
                    cutOffs += 1
                    guard let wait = FillRetry.wait(after: .transient, failures: cutOffs) else {
                        throw CutOffEveryTime()
                    }
                    // Throws only when this load's own task is cancelled meanwhile.
                    try await retryWait(wait)
                    guard generation == loadGeneration else { throw error }
                }
            }
            PerfProbe.mark("deviceFirstPage", since: firstPageStarted, "devices=" + String(first.count))
            let more = try await inventory.hasMore()
            // A later load started while this one was out: its answer or its failure is
            // what the list shows, and this one writes nothing over it (Q23c review, R1-2).
            guard generation == loadGeneration else {
                await Self.record(.deviceListFirstPage, .success, since: started)
                return
            }
            hasMore = more
            signInAgain.readAnswered()
            endedWithNoAnswerSince = nil
            // The refresh's own fill, which it waits for below.
            var refreshFill: Task<Void, Never>?
            if refreshing {
                refreshBuffer = applyNames(first).sorted(by: DeviceSearch.inNameOrder)
                if hasMore {
                    startFill(refreshing: true)
                    refreshFill = fillTask
                } else {
                    replaceDevices(refreshBuffer, sorted: true)
                    refreshBuffer = []
                    fill = .complete
                }
            } else {
                replaceDevices(first)
                if hasMore { startFill(refreshing: false) } else { fill = .complete }
            }
            // Recorded once the page and its fill are written: a load that started in this
            // await found them, rather than this load writing its page and starting a fill on
            // the later load's walk after it (R2's review, R2-1).
            await Self.record(.deviceListFirstPage, .success, since: started)
            await refreshFill?.value
        } catch {
            // Recorded once for the load: a cut-off already recorded is not recorded again
            // when the load ends on it.
            let alreadyRecorded = cutOffRecorded && (Self.isCancellation(error) || error is CutOffEveryTime)
            // A later load started while this one was out, and the list is its to say.
            guard generation == loadGeneration else {
                if !alreadyRecorded { await Self.record(.deviceListFirstPage, failure: error, since: started) }
                return
            }
            // Cancelled with this load: its own task was cancelled, as when the view goes away,
            // or its wait to ask again was (loop task 33). Not a failure, so no error line and
            // no Try again. A later load or the view's next appearance owns the screen (loop
            // task 32). What the list said before this load is put back: an earlier failure
            // keeps its line and Try again, and an empty list that had no answer yet stays
            // loading rather than saying the tenant has no devices. A fill this load stopped
            // is settled as a cancelled fill is.
            if Self.isCancellation(error) {
                errorMessage = saidBefore.message
                sessionEnded = saidBefore.ended
                nextLinkRefused = saidBefore.linkRefused
                switch fillBefore {
                case .filling:    settleCancelledFill(refreshing: false)
                case .refreshing: settleCancelledFill(refreshing: true)
                case .idle, .complete, .incomplete, .refreshFailed: break
                }
                // Only a tenant read to the end with no devices has said it has none.
                cancelledBeforeAnAnswer = devices.isEmpty && errorMessage == nil && fillBefore != .complete
                if !alreadyRecorded { await Self.record(.deviceListFirstPage, failure: error, since: started) }
                return
            }
            // From here a failure is said. A first page cut off every time it was asked says
            // the connection line with Try again, as build 17 did, and as any read the URL
            // system ended does (`describe`): never "No managed devices" from a read that
            // returned nothing. A refresh's keeps the list from before it, as below.
            failedRead = .firstPage
            // A refresh's first page failing is the refresh failing, with the list from
            // before it on screen. The fill it stopped above is not running any more.
            if refreshing {
                fill = refreshingWholeList ? .refreshFailed : .incomplete(loaded: devices.count)
            } else if isFilling {
                // A first load over a fill still reading, after a first page that had no
                // devices and a next link: that fill is stopped too, and the list does not
                // say it is still loading (R2's implementer note).
                fill = .incomplete(loaded: devices.count)
            }
            showFailure(error, line: signInAgain.readFailed(error) { [weak self] in await self?.load() })
            if !alreadyRecorded { await Self.record(.deviceListFirstPage, failure: error, since: started) }
        }
    }

    /// A first page cut off under the list every time it was asked, until `FillRetry` had
    /// no more waits. Said as the connection line; recorded as the cancellation it was, once.
    struct CutOffEveryTime: Error {}

    /// Try again, for whichever read failed. The devices on screen stay meanwhile.
    func tryAgain() async {
        switch failedRead {
        case .firstPage: await load()
        case .nextPage:  if nextLinkRefused { await load() } else { await loadMore() }
        case .fill:      await resumeFill()
        }
    }

    /// A search that may be part of a serial number, on a list that stopped short of the
    /// whole tenant: Intune finds a serial only whole, so asking it finds nothing for part
    /// of one, and the screen says the list is not all loaded and offers to load the rest
    /// (V2.1-PLAN.md, item 2). Not while the fill is still loading the rest by itself.
    var offersToLoadTheRest: Bool {
        guard case .incomplete = fill, hasMore, !isLoadingMore else { return false }
        return DeviceSearch.looksLikePartOfASerial(query)
    }

    /// Beneath search results: while the fill is running, after it stopped short, or after a
    /// refresh of the whole tenant failed, one line saying so. After that refresh the list
    /// is whole, from before it, and the line says so rather than "Not every device is
    /// loaded" (Q16).
    var partialSearchNote: String? {
        switch fill {
        case .filling(let loaded):
            return "Still loading devices, \(loaded) so far. Results update as they arrive."
        case .refreshing(let loaded):
            return "Refreshing the device list, \(loaded) read so far. These results are from before the refresh."
        case .incomplete(let loaded):
            return "Not every device is loaded (\(loaded) so far). Search also asks Microsoft for an exact device name, serial number or sign-in address, or a device name that starts with what you type."
        case .refreshFailed:
            return Self.refreshFailedNote
        case .idle, .complete:
            return nil
        }
    }

    static let refreshFailedNote = "The refresh didn't finish, so this is the list from before it, which had every device."

    /// Beneath "No match among the N devices loaded", after the list stopped short: how the
    /// rest can be read. "Clear the search and load more" only where clearing the search
    /// shows Load more (loop task 38). After a refresh of a partly loaded list stopped, there
    /// are no more pages to load and only a pull to refresh reads the rest; after a failure,
    /// the line above the devices says what went wrong, with what to do, and the end of
    /// the list says that in place of Load more. Nil outside `incomplete`.
    var noMatchNote: String? {
        guard case .incomplete = fill else { return nil }
        if isLookingUp { return "Asking Intune directly for an exact match." }
        if !hasMore { return Self.pullToRefreshNote }
        if problemOverRows != nil { return "Not every device is loaded. The top of the list says what went wrong." }
        return "Not every device is loaded yet. Clear the search and load more, then search again."
    }

    static let serialNote = "Not every device is loaded, and Intune finds a serial number only when all of it is typed. Load the rest to search every serial number."

    /// Load the rest, from a search for part of a serial: the fill carries on from where it
    /// stopped, at the cap or on a failure, with what is loaded kept. After a refresh that
    /// failed, the tenant is read again instead, since carrying on its walk would mix it
    /// into the list from before it.
    func loadTheRest() async {
        if errorMessage != nil, failedRead == .firstPage { await load() } else { await resumeFill() }
    }

    /// The background fill stopped on a failure: it starts again from where it stopped,
    /// with what is loaded kept, and returns when it stops again. When Graph refused the
    /// next-page link itself, the tenant is read again from the first page instead.
    func resumeFill() async {
        // Not while a load is out: after its first page and before its fill starts, the
        // inventory's walk is that load's, and a fill started here would page it beside the
        // load's own fill (fourth review, S5).
        guard hasMore, !isFilling, !isLoadingMore, !isLoading else { return }
        if nextLinkRefused {
            await load()
            return
        }
        errorMessage = nil
        startFill(refreshing: false)
        await fillTask?.value
    }

    /// Pages the rest of the tenant in the background so search covers all of it.
    ///
    /// Starts right after the first page rather than only once somebody types, because the
    /// working set should already be full by the time they do, a few seconds of background
    /// paging against a search that lies until then is not a close call.
    private func startFill(refreshing: Bool) {
        fillTask?.cancel()
        fill = refreshing ? .refreshing(loaded: refreshBuffer.count) : .filling(loaded: devices.count)
        let fillStarted = ContinuousClock.now
        fillTask = Task { [weak self] in
            guard let self else { return }
            let outcome = await InventoryFill.run(inventory, sleep: retryWait, onCutOff: { urlErrorCode in
                // Each page cut off under the fill, once, as loop task 32 recorded the read.
                // The fill asks it again; nothing is said on the list (loop task 33).
                await Self.record(.deviceListNextPage, Self.outcome(for: InventoryError.cancelled),
                                  urlErrorCode: urlErrorCode, since: Date())
            }) { @MainActor [weak self] added, total in
                guard let self else { return }
                // A page that landed after this fill was stopped, by a newer load, joins
                // nothing and says nothing of a fill that is not running, as in People and
                // Groups (fourth review's first round, R1-1).
                guard !Task.isCancelled else { return }
                if refreshing {
                    self.refreshBuffer = DeviceSearch.merged(self.refreshBuffer, adding: self.applyNames(added))
                    self.fill = .refreshing(loaded: total)
                } else {
                    self.receive(added)
                    self.fill = .filling(loaded: total)
                }
            }
            guard !Task.isCancelled else { return }
            PerfProbe.mark("deviceFill", since: fillStarted, "devices=" + String(refreshing ? refreshBuffer.count : devices.count) + " outcome=" + String(describing: outcome))
            let more = (try? await inventory.hasMore()) ?? hasMore
            // A refresh or a sign-out that came while this was asked has stopped this fill:
            // what it found, a failure among it, is not said over the refresh (fourth
            // review, S6).
            guard !Task.isCancelled else { return }
            hasMore = more
            if refreshing {
                switch outcome {
                case .complete, .capped:
                    // The tenant as it is now, replacing what was on screen: changed
                    // devices updated, new ones added, any gone from Intune dropped.
                    replaceDevices(refreshBuffer, sorted: true)
                case .cancelled, .cutOff:
                    // A page cut off under the refresh until its retries ran out: settled
                    // below with nothing said, and the list from before the refresh kept.
                    break
                case .failed, .signInRefused:
                    // The list on screen is kept rather than replaced by part of a tenant.
                    // Recorded below, once the failure is written: an await here let a
                    // refresh that started in it be written over (fourth review's first
                    // round, R1-1).
                    break
                }
                refreshBuffer = []
            }
            switch outcome {
            case .complete:
                fill = .complete
                endedWithNoAnswerSince = nil
                if failedRead != .firstPage { signInAgain.readAnswered() }
            case .capped:
                fill = .incomplete(loaded: devices.count)
                endedWithNoAnswerSince = nil
                if failedRead != .firstPage { signInAgain.readAnswered() }
            case .cutOff, .cancelled:
                // A page cut off under the fill, as at the Intune App SDK's restart, every
                // time it was asked (loop task 33). Not a failure: nothing is said on the
                // list, and the fill is not left saying it is still loading. Its own list
                // stops short, and Load more or Load the rest carries on from where it
                // stopped; a refresh's keeps the list from before it. Each cut-off page was
                // recorded as it happened (`onCutOff`). `cancelled` is the fill's own task
                // stopped, which returned above; it is settled the same way all the same.
                settleCancelledFill(refreshing: refreshing)
                return
            case .failed, .signInRefused:
                // The sign-in's own refusal arrives as the sign-in said it, the error the
                // first page gives, so an ended session says so here too (Q17b).
                guard let error = outcome.failure else { return }
                // Said above the devices on screen, which stay, with Try again or Sign in
                // again (fix 3, CAE-PLAN.md, section 6, finding 5). It was not said at all,
                // so after a revoke with the list open nobody met Sign in again. Recorded,
                // because a fill that keeps failing on one tenant is worth seeing in a
                // diagnostics report.
                // A failed refresh of the whole tenant leaves the whole tenant on screen, from
                // before the refresh: the list says that, not that devices are missing (Q16).
                fill = refreshing && refreshingWholeList ? .refreshFailed : .incomplete(loaded: devices.count)
                // A refresh's later page is the refresh failing: Try again and Sign in again
                // read the tenant again from the first page. Carrying on its walk into the
                // list from before it would mix the two (fix 3's first review, R1-12).
                failedRead = refreshing ? .firstPage : .fill
                if !refreshing { nextLinkRefused = (error as? InventoryError)?.refusesTheLink ?? false }
                showFailure(error, line: signInAgain.readFailed(error) { [weak self] in
                    if refreshing { await self?.load() } else { await self?.resumeFill() }
                })
                await Self.record(.deviceListNextPage, Self.outcome(for: error),
                                  urlErrorCode: outcome.urlErrorCode, since: Date())
            }
        }
    }

    /// A fill stopped by a cancellation, with nothing said on the list. A fill of the list's
    /// own walk stops short, and Load more carries that walk on. A refresh's fill leaves the
    /// list from before the refresh, as a failed refresh does, and nothing pages by itself:
    /// the inventory's walk is the refresh's, and paging it into the list from before would
    /// mix the two (fix 3's first review, R1-12; Q16). A pull to refresh reads it again.
    private func settleCancelledFill(refreshing: Bool) {
        if refreshing {
            fill = refreshingWholeList ? .refreshFailed : .incomplete(loaded: devices.count)
            refreshBuffer = []
            hasMore = false
        } else {
            fill = .incomplete(loaded: devices.count)
        }
    }

    deinit {
        fillTask?.cancel()
        debounceTask?.cancel()
        searchTask?.cancel()
        lookupTask?.cancel()
    }

    func loadMore() async {
        // Not while a load is out: between a refresh's first page and its fill, the next
        // link is the refresh's, and a page read here would be the second pager the fill
        // forbids, merged into the list the refresh then replaces (fourth review, S5).
        guard hasMore, !isLoadingMore, !isFilling, !isLoading else { return }
        isLoadingMore = true
        defer { isLoadingMore = false }
        // Asking again: a later page's failure goes while this one is out. A failed refresh
        // stays, as this page does not answer it.
        if failedRead != .firstPage { errorMessage = nil }
        let started = Date()
        do {
            let page = try await inventory.loadNextPage()
            receive(page?.devices ?? [])
            nextLinkRefused = false
            hasMore = try await inventory.hasMore()
            // A manual page after the fill stopped keeps the indicator honest.
            fill = hasMore ? .incomplete(loaded: devices.count) : .complete
            // A page answered, and a later page's challenge with it. A failed refresh's is
            // left: this page does not answer it.
            if failedRead != .firstPage { signInAgain.readAnswered() }
            endedWithNoAnswerSince = nil
            await Self.record(.deviceListNextPage, .success, since: started)
        } catch let error where Self.isCancellation(error) {
            // The inventory dropped this page because a newer load overtook it, or its
            // request was cancelled under it. That load's answer or the restart is what the
            // list says; this page says nothing (M1b), and is recorded as cancelled (loop
            // task 32).
            await Self.record(.deviceListNextPage, failure: error, since: started)
            return
        } catch {
            // A claims challenge offers Sign in again, as the first page does (fix 3).
            failedRead = .nextPage
            // A link Graph refused for itself is not asked for again: Try again reads the
            // tenant again from the first page (Q16).
            nextLinkRefused = (error as? InventoryError)?.refusesTheLink ?? false
            showFailure(error, line: signInAgain.readFailed(error) { [weak self] in await self?.loadMore() })
            await Self.record(.deviceListNextPage, failure: error, since: started)
        }
    }

    // MARK: - diagnostics

    /// Records an operation outcome. Typed fields only, no device names, no URLs, no
    /// response bodies, because DiagnosticEvent cannot carry them.
    ///
    /// Graph's `request-id` is filled in by `DiagnosticsRecorder` rather than passed here:
    /// this call site does not hold the HTTP response, and the typed errors deliberately
    /// carry no diagnostics payload. See `GraphResponseTracer`.
    static func record(
        _ op: DiagnosticOperation,
        _ outcome: DiagnosticOutcome,
        urlErrorCode: Int? = nil,
        since started: Date
    ) async {
        let ms = Int(Date().timeIntervalSince(started) * 1000)
        await DiagnosticsRecorder.shared.record(
            op, outcome,
            endpointTemplate: DiagnosticEndpoint.managedDevicesList,
            durationMs: ms,
            urlErrorCode: urlErrorCode
        )
    }

    /// Records a read that failed, by what it was (`outcome(for:)`), with the URL system's
    /// code when the read met one: offline, a dropped connection, a timeout or a cut-off,
    /// which were all one `transportError` in a report.
    static func record(_ op: DiagnosticOperation, failure error: Error, since started: Date) async {
        await record(op, outcome(for: error), urlErrorCode: DiagnosticEvent.urlErrorCode(of: error), since: started)
    }

    /// What a failed read shows: `line`, Sign in again's for a claims challenge, or the
    /// list's own words. The session's end, and a read straight after it that finds nobody
    /// signed in or asks for a permission or a prompt, say the ended sentence with Sign in: after the
    /// list's own read heard the end, or the window heard it elsewhere (W1).
    private func showFailure(_ error: Error, line: String?) {
        let heard = Self.endHeard(error)
            ?? (Self.followsAnEnd(error) ? (endedWithNoAnswerSince ?? signInAgain.windowEnd()) : nil)
        errorMessage = heard.map { SessionStanding.endedSentence(heard: $0) } ?? line ?? Self.describe(error)
        sessionEnded = heard != nil
        endedWithNoAnswerSince = heard
    }

    /// What a read meets once the session has ended: nobody signed in, or a token the
    /// sign-in says needs a permission or a prompt (`interactionRequired`, L13), as
    /// `SignInAgain.followsAnEnd` reads them, so the line and the Sign in beside it agree.
    static func followsAnEnd(_ error: Error) -> Bool {
        switch error {
        case let auth as AuthError: return auth == .noAccount || auth == .consentRequired || auth == .interactionRequired
        case let inventory as InventoryError: return inventory == .consentRequired
        default: return false
        }
    }

    /// For the diagnostics report. The sign-in's own refusals, which a page meets before
    /// any request is sent, by what they were, as the activation's failures are
    /// (`AppRootModel.outcome(for:)`): they were all recorded as unknown. A failure the
    /// inventory lets out as it came, the URL system's own error or a cancelled task, by
    /// what the background fill takes it to mean (`InventoryFill.failure(from:)`): it was
    /// recorded as unknown (loop task 32).
    static func outcome(for error: Error) -> DiagnosticOutcome {
        if let auth = error as? AuthError { return AppRootModel.outcome(for: auth) }
        guard let e = inventoryFailure(error) else { return .unknown }
        switch e {
        case .notAuthorized:      return .notAuthorized
        case .consentRequired:    return .consentRequired
        case .signInRenewal:      return .claimsChallenge
        case .throttled:          return .throttled
        case .serviceUnavailable: return .serviceUnavailable
        case .transport:          return .transportError
        case .decodeFailure:      return .decodeFailure
        case .cancelled:          return .userCancelled
        }
    }

    /// A read's failure as the inventory means it: its own error, or what the fill takes a
    /// failure the service let out as it came to mean. Nil for the sign-in's refusals.
    static func inventoryFailure(_ error: Error) -> InventoryError? {
        if error is AuthError { return nil }
        return (error as? InventoryError) ?? InventoryFill.failure(from: error)
    }

    /// A read cancelled under the list, which says nothing for it.
    static func isCancellation(_ error: Error) -> Bool {
        inventoryFailure(error) == .cancelled
    }

    /// Where Microsoft's end of the session was heard, when a read's failure is that end;
    /// nil for any other failure.
    static func endHeard(_ error: Error) -> SessionEndHeard? {
        (error as? AuthError)?.sessionEndHeard
    }

    /// The list's control after Microsoft ended the session: what the session check gives,
    /// the window's `signInAfterSessionEnded()`. While the window is live it acts on the
    /// recorded end, so the window's session ends and the sign-in screen says why, and never
    /// starts a sign-in over a live session; signed out, it is the sign-in screen's sign-in,
    /// with credentials after the end (fix 5b; fix 8). Nothing in demo.
    func signInAfterSessionEnded() async {
        guard sessionEnded, let signInAfterEnd else { return }
        await signInAfterEnd()
    }

    /// Whether the list offers the window's sign-in in place of Try again: after an ended
    /// session, and not in demo.
    var offersSignInAfterEnd: Bool { sessionEnded && signInAfterEnd != nil }

    /// The control `RowsProblemRow` offers in place of Try again, nil when it is not offered.
    var signInAfterEndControl: (@MainActor () async -> Void)? {
        guard offersSignInAfterEnd else { return nil }
        return { [weak self] in await self?.signInAfterSessionEnded() }
    }

    /// Nobody is signed in.
    static let signedOutLine = "You're signed out, so the device list can't load."

    /// The sign-in could not give the list a token without asking: Microsoft wants a new
    /// sign-in (MFA due again, a sign-in frequency policy), or the organization has not
    /// approved the permission. Asked silently, the sign-in library cannot tell the two
    /// apart (`SessionPinnedAuth` reports consent as interaction required).
    static let needsSignInLine = "Microsoft needs you to sign in again before the device list can load, or this organization hasn't approved TenantKeep reading Intune's managed devices. Sign out and sign in again, or ask an administrator."

    /// What the list says when Intune refuses the account: the roles that can read it.
    static let notAuthorizedLine = "Your account can't read Intune's managed devices. It needs an Intune role that can, such as Read Only Operator or Help Desk Operator, or Intune Administrator or Global Reader in Entra ID, and an Intune licence unless your organization lets unlicensed administrators in."

    /// Error copy that says what happened and what to do (§8). No apologies, no
    /// error codes in the user's face.
    static func describe(_ error: Error) -> String {
        // Microsoft ended the session: the sentence every screen says for it (Q17b).
        if let heard = endHeard(error) { return SessionStanding.endedSentence(heard: heard) }
        // The sign-in refused the page's token before anything was sent: not the network.
        switch error as? AuthError {
        case .noAccount?:
            return signedOutLine
        case .interactionRequired?, .consentRequired?:
            return needsSignInLine
        default:
            break
        }
        guard let e = error as? InventoryError else {
            return "Couldn't load devices. Check your connection and try again."
        }
        switch e {
        case .notAuthorized:
            // A 401 or 403 without a claims challenge (fix 3). Intune answered a 401 to an
            // account with no Intune role on step 0's first run, and the list said the
            // session had expired. Which of the two Intune sends for no role, no licence or
            // both is not yet known (verify).
            return notAuthorizedLine
        case .consentRequired:
            // Nobody signed in. Until 2026-11-25 a 401 too, worded as an expired session.
            return signedOutLine
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .throttled(let retryAfter):
            if let retryAfter {
                return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds."
            }
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft Intune isn't responding right now. This is on Microsoft's side. Try again shortly."
        case .transport(let status):
            return "The request failed (HTTP \(status)). Check your connection and try again."
        case .decodeFailure:
            return "Microsoft Graph returned something unexpected. Try again, and let us know if it keeps happening."
        case .cancelled:
            return "Cancelled."
        }
    }
}

struct DeviceListView: View {
    /// Owned by the shell, which also owns the selection, so the list and the detail column
    /// read one model and one answer to which device is open.
    @Bindable var model: DeviceListModel
    let isDemo: Bool
    /// The open device, by id. Set by a tap here, cleared by the shell when the module
    /// changes, and cleared by the system on the way back on iPhone.
    @Binding var selection: String?
    /// Driven by Cmd-K from the shell. `searchable(isPresented:)` is what lets a keyboard
    /// shortcut land in the search field at all.
    @Binding var searchPresented: Bool

    /// Which organization's devices these are, and whether that is the account's own.
    /// Nil in demo, where the demo banner already says there is no tenant, and for an MSP,
    /// whose banner and organization switcher the module shell shows above every module.
    var tenantBanner: (label: String, isAwayFromHome: Bool)? = nil
    /// Opens Settings. Nil whenever the shell's sidebar is on screen with its own gear,
    /// which is every regular-width layout. In a compact stack the sidebar is a swipe
    /// away, so the gear stays here where it has always been.
    var settingsBuilder: (() -> SettingsView)? = nil

    @State private var showingSettings = false

    var body: some View {
        let _ = PerfProbe.body("DeviceListView")
        Group {
            switch model.screen {
            case .loading:            loadingState
            case .failed(let error):  errorState(error)
            case .empty:              emptyState
            case .list:               deviceList
            }
        }
        .navigationTitle("Devices")
        // Opaque nav bar: otherwise list rows scroll visibly behind the title.
        .toolbarBackground(.visible, for: .navigationBar)
        .listSearch(text: $model.query, isPresented: $searchPresented, prompt: "Device, user, or serial")
        .refreshable { await model.load() }
        .onChange(of: model.userNamesEnabled) { _, on in
            if on { model.userNamesTurnedOn() }
        }
        .toolbar {
            if settingsBuilder != nil {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showingSettings = true
                    } label: {
                        Image(systemName: "gearshape")
                    }
                    .accessibilityLabel("Settings")
                }
            }
        }
        .sheet(isPresented: $showingSettings) {
            if let settingsBuilder { settingsBuilder() }
        }
        .task {
            guard model.devices.isEmpty else { return }
            await model.load()
            if let delay = PerfProbe.refreshAfter {
                try? await Task.sleep(for: .seconds(delay))
                PerfProbe.mark("deviceRefresh", "devices=" + String(model.devices.count))
                await model.load()
            }
        }
        .safeAreaInset(edge: .top) {
            if isDemo {
                DemoBanner()
            } else if let tenantBanner {
                TenantBanner(label: tenantBanner.label, isAwayFromHome: tenantBanner.isAwayFromHome)
            }
        }
    }

    // MARK: - states

    private var deviceList: some View {
        SelectionList(selection: $selection) {
            // A refresh, a page or the background fill failed with devices on screen: said
            // here, above them, with what fits, unless it was a page asked for by hand at the
            // end of the list, which is answered there. It used to show nothing at all.
            if let problem = model.problemOverRows, model.problemPlace == .aboveRows {
                RowsProblemRow(message: problem, signIn: model.signInAgain,
                               signInAfterEnd: model.signInAfterEndControl) { await model.tryAgain() }
            }

            // Scrolls away with the content rather than pinning to the top. Present on
            // arrival so nobody is surprised at a broken machine, absent once you are
            // working, because this audience is unusually allergic to being sold to.
            if let note = model.allowanceNote {
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(model.remainingReveals == 0 ? .orange : .secondary)
                    .listRowSeparator(.hidden)
                    .listRowBackground(Color.clear)
            }

            // Only when NOT searching. A search is a deliberate request for one device, and
            // pinned rows above the results would compete with the thing just asked for.
            if model.query.isEmpty {
                shortcutSection("Favourites", model.favouriteDevices, systemImage: "star.fill")
                shortcutSection("Recent", model.recentDevices, systemImage: "clock")
            }

            // Under a header of its own whenever a shortcut section is above it: with none,
            // the first recent device and the same device in the list read as one shown twice.
            if model.query.isEmpty && !(model.favouriteDevices.isEmpty && model.recentDevices.isEmpty) {
                ScrollingSection {
                    allDevices
                } header: {
                    sectionHeader("All Devices", systemImage: "list.bullet")
                }
            } else {
                allDevices
            }
        }
        .listStyle(.plain)
        // A style of its own, so the same one beside a detail as in a stack.
        .environment(\.listIsBesideDetail, false)
    }

    /// Every device the list shows, and what follows them: the offer to load the rest, the
    /// search notes and the paging row.
    @ViewBuilder
    private var allDevices: some View {
        ForEach(model.visibleDevices) { device in
            // A value link, not a destination link: the shell owns the selection and
            // builds the detail column from it, which is what makes the same row work
            // beside a detail pane on iPad and above a pushed one on iPhone.
            NavigationLink(value: device.id) {
                DeviceRow(device: device)
                    .legibleWhenSelected(device.id == selection)
            }
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                Button {
                    model.toggleFavourite(device)
                } label: {
                    Label(model.isFavourite(device) ? "Unpin" : "Pin",
                          systemImage: model.isFavourite(device) ? "star.slash" : "star")
                }
                .tint(Brand.accent)
            }
        }

        if model.offersToLoadTheRest {
            serialOffer
        }

        if !model.query.isEmpty && model.visibleDevices.isEmpty {
            noSearchResults
        } else if !model.query.isEmpty, let note = partialSearchNote {
            // Results exist but may not be all of them. Said beneath the results rather
            // than not at all: a list that looks complete and is not is the same lie as
            // an empty one, just harder to notice.
            Text(note)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .listRowSeparator(.hidden)
        }

        if model.hasMore && model.query.isEmpty {
            loadMoreRow
        } else if let note = model.partialListEndNote {
            // The list stopped short with no Load more: said at its end, so it does not look
            // whole. A plain line, read by VoiceOver as it reads the other end-of-list lines.
            Text(note)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .listRowSeparator(.hidden)
        }
    }

    /// Part of a serial number typed while the list stopped short: what Intune cannot find,
    /// and the button that loads the rest.
    private var serialOffer: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(DeviceListModel.serialNote)
                .font(.footnote)
                .foregroundStyle(.secondary)
            Button("Load the rest") {
                Task { await model.loadTheRest() }
            }
            .font(.footnote.weight(.medium))
            .accessibilityHint("Loads every device not loaded yet, so a search for part of a serial number covers the whole tenant.")
        }
        .listRowSeparator(.hidden)
        .selectionDisabled()
    }

    private var partialSearchNote: String? { model.partialSearchNote }

    /// A pinned or recent group. Renders nothing when empty, so a fresh install shows no
    /// scaffolding for lists that do not exist yet.
    @ViewBuilder
    private func shortcutSection(
        _ title: String,
        _ devices: [ManagedDeviceSummary],
        systemImage: String
    ) -> some View {
        if !devices.isEmpty {
            ScrollingSection {
                ForEach(devices) { device in
                    NavigationLink(value: device.id) {
                        DeviceRow(device: device)
                            .legibleWhenSelected(device.id == selection)
                    }
                }
            } header: {
                sectionHeader(title, systemImage: systemImage)
            }
        }
    }

    /// The header of Favourites, Recent and All Devices, one style for all three, and a header
    /// to VoiceOver: a list's own section header is read as plain text.
    private func sectionHeader(_ title: String, systemImage: String) -> some View {
        Label(title, systemImage: systemImage)
            .font(.footnote)
            .accessibilityAddTraits(.isHeader)
    }

    @ViewBuilder
    private var loadMoreRow: some View {
        if model.isFilling {
            // The fill is paging; a manual load would only duplicate a page. Show progress
            // instead of a button that does nothing.
            HStack(spacing: 8) {
                Spacer()
                ProgressView()
                if case .filling(let loaded) = model.fill {
                    Text("Loading all devices, \(loaded) so far")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else if case .refreshing(let loaded) = model.fill {
                    Text("Refreshing, \(loaded) read so far")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 8)
        } else if model.problemPlace == .atTheEnd, let problem = model.problemOverRows {
            // Not asked again by itself on appearing: Try again or Sign in again is a tap.
            RowsProblemRow(message: problem, signIn: model.signInAgain,
                           signInAfterEnd: model.signInAfterEndControl) { await model.tryAgain() }
        } else if let note = model.endOfListNote {
            // The failure is said above the devices. No Load more here, which would ask for
            // a page by itself as it came on screen.
            Text(note)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
        } else {
            HStack {
                Spacer()
                if model.isLoadingMore {
                    ProgressView()
                } else {
                    Button("Load more devices") {
                        Task { await model.loadMore() }
                    }
                    .font(.subheadline)
                }
                Spacer()
            }
            .padding(.vertical, 8)
            .task {
                // Auto-page when this row appears. Only reached with pages left and no failure
                // to say (the fill stopped at the cap, or a page by hand answered), so
                // scrolling still continues past it. After a failure nothing asks by itself.
                await model.loadMore()
            }
        }
    }

    private var noSearchResults: some View {
        VStack(spacing: 6) {
            switch model.fill {
            case .filling(let loaded):
                // NOT "no devices match". Nothing has been ruled out yet, and saying so
                // was the bug: an empty state during a partial load read as "this app
                // cannot find my machine".
                HStack(spacing: 8) {
                    ProgressView()
                    Text("Still looking, \(loaded) devices loaded so far")
                        .font(.subheadline.weight(.medium))
                }
                Text(model.isLookingUp
                     ? "Asking Intune directly while the rest of the tenant loads."
                     : "Results appear as the rest of the tenant loads.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            case .refreshing:
                Text("No devices match \"\(model.query)\"")
                    .font(.subheadline.weight(.medium))
                Text("The list is being refreshed; results update when it finishes.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            case .incomplete(let loaded):
                Text("No match among the \(loaded) devices loaded")
                    .font(.subheadline.weight(.medium))
                Text(model.noMatchNote ?? "")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            case .refreshFailed:
                Text("No devices match \"\(model.query)\"")
                    .font(.subheadline.weight(.medium))
                Text(DeviceListModel.refreshFailedNote)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            case .idle, .complete:
                Text("No devices match \"\(model.query)\"")
                    .font(.subheadline.weight(.medium))
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
    }

    private var loadingState: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text("Loading devices…").font(.subheadline).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// An empty screen is an invitation to act, not a shrug.
    private var emptyState: some View {
        ContentUnavailableView {
            Label("No managed devices", systemImage: "laptopcomputer.slash")
        } description: {
            Text("This tenant has no devices enrolled in Microsoft Intune, so there's nothing to look up yet.")
        } actions: {
            Button("Check again") { Task { await model.load() } }
        }
    }

    private func errorState(_ message: String) -> some View {
        ContentUnavailableView {
            Label("Couldn't load devices", systemImage: "exclamationmark.triangle")
        } description: {
            Text(message)
        } actions: {
            // Try again is for a read that can work on its own when asked again. One that met
            // a claims challenge needs the sign-in renewed first.
            if model.offersSignInAfterEnd {
                // Microsoft ended the session: the sign-in, as the session check gives it.
                // Try again would ask for a token nobody can be given.
                Button("Sign in") { Task { await model.signInAfterSessionEnded() } }
                    .accessibilityHint("Goes to the sign-in screen, which says why, then opens Microsoft's sign-in.")
            } else if model.signInAgain.offer.metChallenge {
                SignInAgainButton(signIn: model.signInAgain)
            } else {
                Button("Try again") { Task { await model.load() } }
            }
        }
    }
}

// MARK: - row

struct DeviceRow: View {
    let device: ManagedDeviceSummary
    @Environment(\.dynamicTypeSize) private var typeSize

    /// At the accessibility sizes one line cut every name to its first few characters, and
    /// two devices could not be told apart.
    private var lines: Int? { typeSize.isAccessibilitySize ? nil : 1 }

    private var icon: String {
        switch device.platform {
        case .windows: return "pc"
        case .macOS: return "macbook"
        case .other: return "iphone"
        }
    }

    private var staleDays: Int? {
        guard let sync = device.lastSyncDateTime else { return nil }
        let days = Int(Date().timeIntervalSince(sync) / 86_400)
        return days >= 30 ? days : nil
    }

    var body: some View {
        HStack(spacing: 10) {
            PlatformIcon(systemName: icon)

            VStack(alignment: .leading, spacing: 3) {
                // Device name is an identifier, so it's monospaced like other data.
                Text(device.deviceName)
                    .font(Brand.data(15, weight: .medium))
                    .lineLimit(lines)

                // primaryUserLabel prefers the display name, then UPN, then email. Search matches on
                // all three, so a row showing only the UPN could match on a field it never displayed,
                // which read as a phantom hit.
                if let user = device.primaryUserLabel {
                    Text(user)
                        .font(.caption)
                        .rowSecondary()
                        .lineLimit(lines)
                } else if let model = device.model {
                    Text(model)
                        .font(.caption)
                        .rowSecondary()
                        .lineLimit(lines)
                }

                HStack(spacing: 6) {
                    if device.complianceState?.lowercased() == "noncompliant" {
                        StatusPill(kind: .noncompliant)
                    }
                    if let days = staleDays {
                        StatusPill(kind: .stale(days: days))
                    }
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 3)
    }
}
