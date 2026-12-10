import SwiftUI
import AuthKit
import TenantPulseKit
import DiagnosticsKit

// Tenant pulse: the morning screen. Spec section 3.6.
//
// Four cards that load in parallel and fail on their own. A card that cannot load says
// what it needs: a permission, a role, or Microsoft, and the other three stay useful. The
// content column is the cards; the detail column is whichever item was tapped.

@MainActor
@Observable
final class TenantPulseModel {
    nonisolated deinit {} // DeinitPathTests

    enum Card<Value: Equatable>: Equatable {
        case idle
        case loading
        case loaded(Value)
        case failed(message: String, needsConsent: Bool)

        var isLoaded: Bool {
            if case .loaded = self { return true }
            return false
        }

        /// No read of it has ended by itself.
        var isUnread: Bool { self == .idle || self == .loading }
    }

    enum CardKind: Hashable { case health, expiring, messages, score }

    /// The expiring items in one bucket, worked out once per load.
    struct ExpiringGroup: Equatable, Identifiable {
        let bucket: ExpiringItem.Bucket
        let items: [ExpiringItem]
        var id: ExpiringItem.Bucket { bucket }
    }

    private(set) var health: Card<ServiceHealthReport> = .idle
    private(set) var messages: Card<[ServiceMessage]> = .idle
    private(set) var expiring: Card<[ExpiringItem]> = .idle {
        didSet { expiringGroups = Self.groups(expiring) }
    }
    /// The expiring card by bucket, rather than filtered again on every redraw.
    private(set) var expiringGroups: [ExpiringGroup] = []
    /// Cards whose last refresh failed while what they showed before stays on screen.
    private(set) var stale: Set<CardKind> = []
    private(set) var score: Card<SecureScoreSummary?> = .idle
    private var loads = LoadOrder()
    var isLoading: Bool { loads.isLoading }
    /// What the cards showed before the loads that are out, for a cancelled one to go back to.
    @ObservationIgnored private var beforeLoad = Shown()
    private struct Shown {
        var health: Card<ServiceHealthReport> = .idle
        var messages: Card<[ServiceMessage]> = .idle
        var expiring: Card<[ExpiringItem]> = .idle
        var score: Card<SecureScoreSummary?> = .idle
        var stale: Set<CardKind> = []
    }
    /// Sign in again, for cards Microsoft refused with a claims challenge. One tap is one
    /// sign-in, then every card is read again: one sign-in renews them all where they go
    /// through one registration, and a card still refused is offered on the next tap.
    let signInAgain = SignInAgain()
    /// What the screen says above the cards while a load has met a claims challenge, taken
    /// from the offer, so it goes with the button while the cards are read again after a
    /// sign-in rather than staying up alone until the load ends.
    var signInLine: String? { signInAgain.offer.line }
    /// How each card's read ended in one load, handed to `signInAgain` when it ends.
    @MainActor
    private final class Outcomes {
        nonisolated deinit {} // DeinitPathTests
        var failures: [CardKind: Error] = [:]
        var answered: Set<CardKind> = []
        /// The calls each card's read made, so the load's line can carry what the client saw
        /// for the call the chosen card failed on (C2, item 18f).
        var watches: [CardKind: GraphCallWatch] = [:]
    }
    /// The cards in the order the screen shows them and a load hands them on, so the card one
    /// tap signs in for does not depend on which read answered first. Expiring comes before
    /// Message Center: below a long Message Center list it was off the bottom and not found.
    static let cardOrder: [CardKind] = [.health, .expiring, .messages, .score]
    /// How far back the Secure Score change looks. Seven days or thirty; remembered.
    var scoreWindowDays: Int {
        didSet { UserDefaults.standard.set(scoreWindowDays, forKey: Self.scoreWindowKey) }
    }
    static let scoreWindowKey = "settings.secureScoreWindowDays"
    static let scoreWindows = SecureScoreSummary.windows

    private let provider: any TenantPulseProviding
    /// True over the demo data, so the load it records says demo (C10c item 3, W2 R1-1). From
    /// the provider itself, so no screen that builds the model can leave it out.
    let isDemo: Bool

    init(provider: any TenantPulseProviding) {
        self.provider = provider
        self.isDemo = provider is DemoTenantPulseProvider
        let stored = UserDefaults.standard.integer(forKey: Self.scoreWindowKey)
        self.scoreWindowDays = Self.scoreWindows.contains(stored) ? stored : 7
    }

    var needsConsent: Bool {
        [health.needsConsent, expiring.needsConsent, messages.needsConsent, score.needsConsent].contains(true)
    }

    var hasLoadedAnything: Bool {
        if case .loaded = health { return true }
        if case .loaded = expiring { return true }
        if case .loaded = messages { return true }
        if case .loaded = score { return true }
        return false
    }

    /// Whether a visit starts a load: no card has an answer, or one was not read to its end
    /// because its load was cancelled.
    var needsLoad: Bool {
        !hasLoadedAnything || health.isUnread || expiring.isUnread || messages.isUnread || score.isUnread
    }

    /// A card already on screen stays there while it is read again, and is replaced only
    /// when its new answer arrives: a refresh no longer blanks the cards, or the item open
    /// in the iPad detail. A load that was cancelled, or that a newer one overtook, shows
    /// nothing more; with none other out, the cards it had not answered go back to what
    /// they said.
    func load() async {
        if !loads.isLoading { beforeLoad = Shown(health: health, messages: messages, expiring: expiring, score: score, stale: stale) }
        let mine = loads.begin()
        let outcomes = Outcomes()
        if !health.isLoaded { health = .loading }
        if !expiring.isLoaded { expiring = .loading }
        if !messages.isLoaded { messages = .loading }
        if !score.isLoaded { score = .loading }
        let started = Date()
        // Each card fills as its own read finishes, so a slow Expiring card no longer
        // holds back Secure Score.
        await withTaskGroup(of: Void.self) { group in
            group.addTask { @MainActor in
                guard let new = await self.card(.health, mine, outcomes, { try await self.provider.health() }) else { return }
                self.health = self.refreshed(self.health, new, .health)
            }
            group.addTask { @MainActor in
                guard let new = await self.card(.expiring, mine, outcomes, { ExpiryWindow.relevant(try await self.provider.expiringItems()) }) else { return }
                self.expiring = self.refreshed(self.expiring, new, .expiring)
            }
            group.addTask { @MainActor in
                guard let new = await self.card(.messages, mine, outcomes, { try await self.provider.messages() }) else { return }
                self.messages = self.refreshed(self.messages, new, .messages)
            }
            group.addTask { @MainActor in
                guard let new = await self.card(.score, mine, outcomes, { try await self.provider.secureScore() }) else { return }
                self.score = self.refreshed(self.score, new, .score)
            }
        }
        guard loads.ended(mine) else {
            if !loads.isLoading { goBack(to: beforeLoad) }
            return
        }
        let ended: [(read: String, failure: Error?)] = Self.cardOrder.compactMap { kind in
            if outcomes.answered.contains(kind) { return (read: String(describing: kind), failure: nil) }
            return outcomes.failures[kind].map { (read: String(describing: kind), failure: $0) }
        }
        _ = signInAgain.readsEnded(ended) { [weak self] in await self?.load() }
        // A card that answered does not stop the end reaching the others. The Expiring card
        // can load on a cached token while one of its quiet extras hears Microsoft's end; the
        // cards read beside it then find nobody signed in, which reaches here as consent
        // required, and an answered card kept them saying so until the next load (L7's
        // review, R1-2). When a failed card follows an end and the window has heard one, the
        // failed cards alone are handed on, so the end, and its Sign in, are said now.
        if signInAgain.endHeard == nil,
           ended.contains(where: { $0.failure.map(Self.followsTheEnd) ?? false }),
           signInAgain.windowEnd() != nil {
            _ = signInAgain.readsEnded(ended.filter { $0.failure != nil }) { [weak self] in await self?.load() }
        }
        // Only the first read Microsoft refuses hears why; the cards read beside it or after
        // it find nobody signed in, which reaches here as consent required. Once the end is
        // heard they say it too, and ask for no permission (M4's first review, R1-2).
        if let ended = signInAgain.endedLine {
            health = Self.saysTheEnd(health, outcomes.failures[.health], ended)
            expiring = Self.saysTheEnd(expiring, outcomes.failures[.expiring], ended)
            messages = Self.saysTheEnd(messages, outcomes.failures[.messages], ended)
            score = Self.saysTheEnd(score, outcomes.failures[.score], ended)
        }
        let durationMs = Int(Date().timeIntervalSince(started) * 1000)
        // The end is heard and the cards that say it failed for it: one session end, whichever
        // card heard it and on a load after it too, its line naming every call of those cards
        // the end refused or that found nobody signed in. The load's line was the first
        // card's in the screen's order, consent required when another card heard the end
        // first or when nothing heard it on this load, and the other cards' calls kept lines
        // of their own saying consent required (L6's review, R1-1; L7).
        if signInAgain.endedLine != nil {
            let endedCards = Self.cardOrder.filter { outcomes.failures[$0].map(Self.followsTheEnd) ?? false }
            if !endedCards.isEmpty {
                let named = GraphCallWatch.callsBehindAnEndedSession(in: endedCards.compactMap { outcomes.watches[$0] })
                // Not authorized, as `outcome(for:)` records `sessionEnded`.
                await DiagnosticsRecorder.shared.record(GraphDiagnostics.screenEvent(
                    .notAuthorized,
                    endpointTemplate: "/v1.0/admin/serviceAnnouncement", durationMs: durationMs,
                    call: named?.call, others: named?.others ?? []).markedDemo(isDemo))
                return
            }
        }
        let reason = hasLoadedAnything ? nil : Self.reason(outcomes.failures)
        // The line is the outcome of the card `reason` chose, and carries what the client saw
        // for the call that card failed on, whose own line then points at this one (C2, item
        // 18f; C2's first review, R1-2). A card's calls run side by side, so the call is
        // chosen by `concurrentCall`, not as the last to end, and only from calls whose own
        // line would say what the card's does (C2's second review, R2-1 and R2-3).
        let named = reason.flatMap { reason in
            outcomes.watches[reason.kind].flatMap { Self.calls(behind: reason, in: $0) }
        }
        await DiagnosticsRecorder.shared.record(GraphDiagnostics.screenEvent(
            hasLoadedAnything ? .success : (reason?.outcome ?? .unknown),
            endpointTemplate: "/v1.0/admin/serviceAnnouncement",
            durationMs: durationMs,
            urlErrorCode: reason?.urlErrorCode, call: named?.call, others: named?.others ?? []).markedDemo(isDemo))
    }

    /// The call a card's failure was, from the watch around its read, for any failure but the
    /// session's end, which `load` names across the cards: the one call that could have
    /// failed the card as it failed, never a call refused for an ended session, so a 403
    /// beside one is named as the 403 (C2's third review, R3-3).
    static func calls(behind reason: (kind: CardKind, outcome: DiagnosticOutcome, urlErrorCode: Int?),
                      in watch: GraphCallWatch) -> (call: GraphCallRecord, others: [GraphCallRecord])? {
        watch.concurrentCall(behindFailureThatDecoded: reason.outcome == .decodeFailure,
                             cancelled: reason.outcome == .userCancelled,
                             matching: { !$0.refusedForEndedSession && GraphDiagnostics.call($0, couldEndAs: reason.outcome) })
            .map { (call: $0, others: []) }
    }

    /// Why a load that showed nothing showed nothing, for its one diagnostics event: the
    /// first card's failure in the screen's order, passing over a cancelled read while
    /// another card failed for a reason. One event, as before, rather than one per card: the
    /// shared client already records each read with its own endpoint and status, so four
    /// more lines would say the same thing twice. It was recorded as unknown, whatever the
    /// reads met (loop task 39). Nil when no card failed. `kind` is the card chosen.
    static func reason(_ failures: [CardKind: Error]) -> (kind: CardKind, outcome: DiagnosticOutcome, urlErrorCode: Int?)? {
        let ordered = cardOrder.compactMap { kind in failures[kind].map { (kind: kind, error: $0) } }
        guard let first = ordered.first(where: { outcome(for: $0.error) != .userCancelled }) ?? ordered.first else { return nil }
        return (first.kind, outcome(for: first.error), DiagnosticEvent.urlErrorCode(of: first.error))
    }

    /// A card's failure for the diagnostics report: `TenantPulseDiagnostics.outcome(for:)` in
    /// DiagnosticsKit, where the Mac menu bar app can use it too (C10a).
    static func outcome(for error: Error) -> DiagnosticOutcome {
        TenantPulseDiagnostics.outcome(for: error)
    }

    /// After a cancelled load: a card that has an answer keeps it, and any other says what it
    /// said before.
    private func goBack(to before: Shown) {
        if !health.isLoaded { health = before.health }
        if !expiring.isLoaded { expiring = before.expiring }
        if !messages.isLoaded { messages = before.messages }
        if !score.isLoaded { score = before.score }
        stale.formIntersection(before.stale)
    }

    /// A failed card whose read met the end, or found nobody signed in after it, says
    /// `ended`; any other card is as it was.
    private static func saysTheEnd<T>(_ card: Card<T>, _ failure: Error?, _ ended: String) -> Card<T> {
        guard case .failed = card, let failure, followsTheEnd(failure) else { return card }
        return .failed(message: ended, needsConsent: false)
    }

    /// A card's failure that met the end, or found nobody signed in after it: once the end is
    /// heard, the card says it, and its calls are the one end's.
    private static func followsTheEnd(_ failure: Error) -> Bool {
        SessionEndHeard.carried(by: failure) != nil || SignInAgain.followsAnEnd(failure)
    }

    /// What the screen says above the cards beside its Sign in, while the end is heard and a
    /// card still shows what it read before: that card says only that it could not refresh
    /// (M4's first review, R1-1). Nil when every card that failed says it itself.
    var endedLineAboveCards: String? {
        hasLoadedAnything ? signInAgain.endedLine : nil
    }

    /// A refresh that failed keeps what was on screen, marked as not refreshed.
    private func refreshed<T>(_ old: Card<T>, _ new: Card<T>, _ kind: CardKind) -> Card<T> {
        if case .failed = new, old.isLoaded {
            stale.insert(kind)
            return old
        }
        stale.remove(kind)
        return new
    }

    private static func groups(_ card: Card<[ExpiringItem]>) -> [ExpiringGroup] {
        guard case .loaded(let items) = card else { return [] }
        let now = Date()
        let byBucket = Dictionary(grouping: items) { $0.bucket(now: now) }
        return ExpiringItem.Bucket.allCases.compactMap { bucket in
            byBucket[bucket].map { ExpiringGroup(bucket: bucket, items: $0) }
        }
    }

    /// What a card's read came to, or nil when its load has nothing more to show.
    private func card<T: Equatable>(_ kind: CardKind, _ load: Int, _ outcomes: Outcomes, _ work: @escaping () async throws -> T) async -> Card<T>? {
        let watch = GraphCallWatch()
        outcomes.watches[kind] = watch
        do {
            let value = try await watch.watching { try await work() }
            guard loads.isCurrent(load) else { return nil }
            outcomes.answered.insert(kind)
            return .loaded(value)
        } catch {
            guard loads.isCurrent(load) else { return nil }
            outcomes.failures[kind] = error
            let typed = error as? TenantPulseError
            return .failed(message: Self.describe(error), needsConsent: typed == .consentRequired)
        }
    }

    func issue(_ id: String) -> ServiceIssue? {
        if case .loaded(let report) = health { return report.activeIssues.first { $0.id == id } }
        return nil
    }

    func message(_ id: String) -> ServiceMessage? {
        if case .loaded(let list) = messages { return list.first { $0.id == id } }
        return nil
    }

    func expiringItem(_ id: String) -> ExpiringItem? {
        if case .loaded(let list) = expiring { return list.first { $0.id == id } }
        return nil
    }

    static func describe(_ error: Error) -> String {
        guard let e = error as? TenantPulseError else {
            return "Couldn't load this. Check your connection and try again."
        }
        switch e {
        case .consentRequired:
            return "Needs a permission this organization hasn't granted yet."
        case .sessionEnded(let heard):
            return SessionStanding.endedSentence(heard: heard)
        case .signInRenewal:
            return "Microsoft asked for your sign-in to be renewed before it answers this."
        case .notAuthorized:
            return "Your account can't read this. Global Reader covers every card; Service Support Administrator covers health and messages."
        case .throttled(let retryAfter):
            if let retryAfter { return "Rate limited by Microsoft Graph. Try again in about \(Int(retryAfter)) seconds." }
            return "Rate limited by Microsoft Graph. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft isn't responding for this one right now. Try again shortly."
        case .transport(let status):
            return "The request failed (HTTP \(status))."
        case .decodeFailure:
            return "Microsoft Graph returned something unexpected here."
        case .cancelled:
            return "Cancelled."
        case .differentAccount:
            return GraphError.differentAccountLine
        }
    }
}

extension TenantPulseModel.Card {
    var needsConsent: Bool {
        if case .failed(_, let needsConsent) = self { return needsConsent }
        return false
    }
}

/// What the detail column shows. A string so the split view can select it.
enum TenantPulseSelection {
    static func issue(_ id: String) -> String { "issue:" + id }
    static func message(_ id: String) -> String { "message:" + id }
    static func expiring(_ id: String) -> String { "expiring:" + id }

    static func split(_ value: String) -> (kind: String, id: String)? {
        guard let colon = value.firstIndex(of: ":") else { return nil }
        return (String(value[..<colon]), String(value[value.index(after: colon)...]))
    }
}

// MARK: - content column

struct TenantPulseView: View {
    @Bindable var model: TenantPulseModel
    let isDemo: Bool
    @Binding var selection: String?
    /// Interactive consent for the module's scopes. Nil in demo.
    var requestConsent: (() async -> String?)? = nil

    @State private var consentMessage: String?
    /// The window's sign-in, offered once above the cards when a card's read met
    /// Microsoft's end of the session (M4). Nil in demo.
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        SelectionList(selection: $selection) {
            if model.signInAgain.endHeard != nil, model.endedLineAboveCards != nil || signInAfterEnd != nil {
                Section {
                    if let line = model.endedLineAboveCards { Text(line).font(.footnote) }
                    SignInAfterEndButton(signIn: model.signInAgain)
                }
            }
            if let line = model.signInLine { signInSection(line) }
            if model.needsConsent, requestConsent != nil { consentSection }
            // In `TenantPulseModel.cardOrder`.
            healthSection
            expiringSection
            messagesSection
            scoreSection
        }
        .navigationTitle("Tenant Pulse")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .refreshable { await model.load() }
        .task {
            if model.needsLoad { await model.load() }
        }
        .safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }

    /// A card met a claims challenge. Its own section rather than a button on each card:
    /// one sign-in answers all of them.
    private func signInSection(_ line: String) -> some View {
        Section {
            Text(line).font(.footnote)
            SignInAgainButton(signIn: model.signInAgain)
        }
    }

    private var consentSection: some View {
        Section {
            Text("Some cards need permissions this organization hasn't granted TenantKeep yet.")
                .font(.footnote)
            ConsentRequestButton(title: "Request permissions", request: { await requestConsent?() }) { refusal in
                consentMessage = refusal
                if refusal == nil { await model.load() }
            }
            if let consentMessage {
                Text(consentMessage).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    // MARK: health

    @ViewBuilder
    private var healthSection: some View {
        ScrollingSection {
            switch model.health {
            case .idle, .loading:
                loadingRow("Checking service health…")
            case .failed(let message, _):
                failedRow(message)
            case .loaded(let report):
                if report.degraded.isEmpty && report.activeIssues.isEmpty {
                    Label("All \(report.overviews.count) services operational", systemImage: "checkmark.circle")
                        .foregroundStyle(.green)
                } else {
                    ForEach(report.degraded) { service in
                        HStack {
                            Text(service.service)
                            Spacer()
                            Text(service.statusLabel)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.orange)
                        }
                    }
                    // Tagged: a selectable List takes the row's identity as the selection,
                    // not the link's value, so without the tag the prefix never arrives.
                    ForEach(report.activeIssues) { issue in
                        NavigationLink(value: TenantPulseSelection.issue(issue.id)) {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(issue.isIncident ? "Incident" : "Advisory")
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 6).padding(.vertical, 2)
                                        .background((issue.isIncident ? Color.orange : Color.secondary).opacity(0.16), in: Capsule())
                                    Text(issue.service ?? "").font(.caption).rowSecondary()
                                }
                                Text(issue.title ?? issue.id).font(.subheadline)
                            }
                            .legibleWhenSelected(selection == TenantPulseSelection.issue(issue.id))
                        }
                        .tag(TenantPulseSelection.issue(issue.id))
                    }
                    if report.operationalCount > 0 {
                        Text("\(report.operationalCount) other services operational")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
            if model.stale.contains(.health) { staleRow }
        } header: {
            Text("Service Health")
        }
    }

    // MARK: Message Center

    @ViewBuilder
    private var messagesSection: some View {
        ScrollingSection(note: messagesNote) {
            switch model.messages {
            case .idle, .loading:
                loadingRow("Reading Message Center…")
            case .failed(let message, _):
                failedRow(message)
            case .loaded(let messages):
                if messages.isEmpty {
                    Text("Nothing needs action or planning right now.").foregroundStyle(.secondary)
                } else {
                    ForEach(messages.prefix(20)) { message in
                        NavigationLink(value: TenantPulseSelection.message(message.id)) {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    // Overdue is in the words, not only the red.
                                    if let due = message.dueLabel() {
                                        Text(due)
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6).padding(.vertical, 2)
                                            .background((message.isOverdue() ? Color.red : Color.orange).opacity(0.16), in: Capsule())
                                    } else {
                                        Text(message.categoryLabel)
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6).padding(.vertical, 2)
                                            .background(Color.secondary.opacity(0.16), in: Capsule())
                                    }
                                    if message.isMajorChange == true {
                                        Text("Major change").font(.caption2).rowSecondary()
                                    }
                                }
                                Text(message.title ?? message.id).font(.subheadline)
                            }
                            .legibleWhenSelected(selection == TenantPulseSelection.message(message.id))
                        }
                        .tag(TenantPulseSelection.message(message.id))
                    }
                }
            }
            if model.stale.contains(.messages) { staleRow }
        } header: {
            Text("Message Center")
        }
    }

    private var messagesNote: String? {
        guard case .loaded = model.messages else { return nil }
        return "Action required and plan-for-change posts, deadlines first."
    }

    // MARK: expiring

    @ViewBuilder
    private var expiringSection: some View {
        ScrollingSection {
            switch model.expiring {
            case .idle, .loading:
                loadingRow("Checking secrets, certificates and tokens…")
            case .failed(let message, _):
                failedRow(message)
            case .loaded(let items):
                if items.isEmpty {
                    Text("Nothing expires in the next 90 days.").foregroundStyle(.secondary)
                } else {
                    ForEach(model.expiringGroups) { group in
                        let bucket = group.bucket
                        Text(bucket.label.uppercased())
                            .font(Brand.fieldLabel)
                            .foregroundStyle(bucket == .expired ? .red : .secondary)
                            .listRowSeparator(.hidden)
                        ForEach(group.items) { item in
                            NavigationLink(value: TenantPulseSelection.expiring(item.id)) {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.owner).font(.subheadline.weight(.medium))
                                    HStack(spacing: 6) {
                                        Text(item.kind.label)
                                            .font(.caption)
                                            .rowSecondary()
                                        // A pill rather than red text: red on the selection
                                        // highlight was unreadable.
                                        Text(daysText(item))
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6).padding(.vertical, 2)
                                            .background((bucket == .expired ? Color.red : Color.secondary).opacity(0.16), in: Capsule())
                                    }
                                }
                                .legibleWhenSelected(selection == TenantPulseSelection.expiring(item.id))
                            }
                            .tag(TenantPulseSelection.expiring(item.id))
                        }
                    }
                }
            }
            if model.stale.contains(.expiring) { staleRow }
        } header: {
            Text("Expiring")
        }
    }

    private func daysText(_ item: ExpiringItem) -> String {
        let days = item.daysLeft()
        if days < 0 { return "expired \(-days) days ago" }
        if days == 0 { return "expires today" }
        if days == 1 { return "expires tomorrow" }
        return "expires in \(days) days"
    }

    // MARK: Secure Score

    @ViewBuilder
    private var scoreSection: some View {
        ScrollingSection {
            switch model.score {
            case .idle, .loading:
                loadingRow("Reading Secure Score…")
            case .failed(let message, _):
                failedRow(message)
            case .loaded(let summary):
                if let summary {
                    let days = model.scoreWindowDays
                    scoreRow("Secure Score", current: summary.latest.currentScore, max: summary.latest.maxScore, change: summary.change(overDays: days))
                    if let identity = summary.latest.identityScore {
                        scoreRow("Identity", current: identity, max: nil, change: summary.identityChange(overDays: days))
                    }
                    Picker("Change over", selection: $model.scoreWindowDays) {
                        ForEach(TenantPulseModel.scoreWindows, id: \.self) { window in
                            Text("\(window) days").tag(window)
                        }
                    }
                    .pickerStyle(.segmented)
                    if let date = summary.latest.createdDateTime {
                        let since = summary.comparison(daysBack: days)?.createdDateTime
                        Text("As of " + date.formatted(date: .abbreviated, time: .omitted)
                             + (since.map { ". Change since " + $0.formatted(date: .abbreviated, time: .omitted) + "." } ?? ". No earlier score to compare."))
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                } else {
                    Text("No Secure Score yet for this tenant.").foregroundStyle(.secondary)
                }
            }
            if model.stale.contains(.score) { staleRow }
        } header: {
            Text("Secure Score")
        }
    }

    private func scoreRow(_ label: String, current: Double?, max: Double?, change: Double?) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
            Spacer()
            if let current {
                Text(max.map { "\(Int(current.rounded())) of \(Int($0.rounded()))" } ?? "\(Int(current.rounded())) points")
                    .font(Brand.data(15, weight: .medium))
            }
            if let change, change != 0 {
                Text((change > 0 ? "+" : "") + "\(Int(change.rounded()))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(change > 0 ? .green : .orange)
            }
        }
    }

    // MARK: shared rows

    private func loadingRow(_ text: String) -> some View {
        HStack(spacing: 8) {
            ProgressView()
            Text(text).font(.footnote).foregroundStyle(.secondary)
        }
    }

    private var staleRow: some View {
        Label("Couldn't refresh this. Showing what was read before.", systemImage: "clock.arrow.circlepath")
            .font(.footnote)
            .foregroundStyle(.secondary)
    }

    private func failedRow(_ message: String) -> some View {
        Label {
            Text(message).font(.footnote)
        } icon: {
            Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
        }
    }
}

// MARK: - detail column

struct TenantPulseDetailView: View {
    let model: TenantPulseModel
    let selection: String

    var body: some View {
        Group {
            if let parts = TenantPulseSelection.split(selection) {
                switch parts.kind {
                case "issue":
                    if let issue = model.issue(parts.id) { IssueDetail(issue: issue) } else { gone }
                case "message":
                    if let message = model.message(parts.id) { MessageDetail(message: message) } else { gone }
                case "expiring":
                    if let item = model.expiringItem(parts.id) { ExpiringDetail(item: item) } else { gone }
                default:
                    gone
                }
            } else {
                gone
            }
        }
    }

    private var gone: some View {
        ContentUnavailableView("Not loaded", systemImage: "waveform.path.ecg", description: Text("Pull to refresh the list."))
    }
}

private struct IssueDetail: View {
    let issue: ServiceIssue

    var body: some View {
        List {
            Section {
                Text(issue.title ?? issue.id).font(.headline)
                DataRow(label: "Service", value: issue.service, monospaced: false)
                DataRow(label: "Feature", value: issue.feature, monospaced: false)
                DataRow(label: "Type", value: issue.isIncident ? "Incident" : "Advisory", monospaced: false)
                DataRow(label: "Status", value: issue.status.map(TenantPulseVocabulary.healthStatusLabel), monospaced: false)
                DataRow(label: "Started", value: issue.startDateTime?.formatted(date: .abbreviated, time: .shortened), monospaced: false)
                DataRow(label: "Updated", value: issue.lastModifiedDateTime?.formatted(date: .abbreviated, time: .shortened), monospaced: false)
                DataRow(label: "ID", value: issue.id)
            }
            if let impact = issue.impactDescription, !impact.isEmpty {
                Section("Impact") {
                    Text(impact).textSelection(.enabled)
                }
            }
        }
        .navigationTitle(issue.service ?? "Issue")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct MessageDetail: View {
    let message: ServiceMessage

    var body: some View {
        List {
            Section {
                Text(message.title ?? message.id).font(.headline)
                DataRow(label: "Category", value: message.categoryLabel, monospaced: false)
                DataRow(label: "Severity", value: message.severity?.capitalized, monospaced: false)
                if message.isMajorChange == true {
                    DataRow(label: "Major change", value: "Yes", monospaced: false)
                }
                DataRow(label: "Action by", value: message.actionByLabel(), monospaced: false)
                DataRow(label: "Published", value: message.startDateTime?.formatted(date: .abbreviated, time: .omitted), monospaced: false)
                DataRow(label: "Updated", value: message.lastModifiedDateTime?.formatted(date: .abbreviated, time: .omitted), monospaced: false)
                DataRow(label: "Services", value: message.services?.joined(separator: ", "), monospaced: false)
                DataRow(label: "Tags", value: message.tags?.joined(separator: ", "), monospaced: false)
                DataRow(label: "ID", value: message.id)
            } footer: {
                Text("The full post, with its body and attachments, is in the Microsoft 365 admin center under Message center.")
            }
        }
        .navigationTitle("Message Center")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct ExpiringDetail: View {
    let item: ExpiringItem

    var body: some View {
        List {
            Section {
                Text(item.owner).font(.headline)
                DataRow(label: "Kind", value: item.kind.label, monospaced: false)
                DataRow(label: "Name", value: item.detail, monospaced: false)
                DataRow(label: "Expires", value: item.expiresAt.formatted(date: .long, time: .shortened), monospaced: false)
                DataRow(label: "Status", value: item.bucket().label, monospaced: false)
            } footer: {
                Text(footer)
            }
        }
        .navigationTitle(item.kind.label)
        .navigationBarTitleDisplayMode(.inline)
    }

    private var footer: String {
        switch item.kind {
        case .appSecret, .appCertificate:
            return "Renew it in the Entra admin center under App registrations, then update whatever uses it before the old one lapses."
        case .samlCertificate:
            return "Rotate it in the Entra admin center under Enterprise applications, Single sign-on, and give the other side the new certificate first."
        case .applePushCertificate:
            return "Renew it in the Intune admin center with the same Apple ID that created it. A new Apple ID means re-enrolling every Apple device."
        case .vppToken:
            return "Download a new token from Apple Business Manager or Apple School Manager and upload it in the Intune admin center."
        }
    }
}

#Preview("Tenant pulse (demo)") {
    NavigationStack {
        TenantPulseView(
            model: TenantPulseModel(provider: DemoTenantPulseProvider(latency: .milliseconds(1))),
            isDemo: true,
            selection: .constant(nil))
    }
}
