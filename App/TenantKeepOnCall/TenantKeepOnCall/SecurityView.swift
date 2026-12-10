import SwiftUI
import AuthKit
import SecurityKit
import DiagnosticsKit

// Security, read-only. Spec section 3.12. The security portal's "what just happened" on
// the phone.
//
// Content column: incidents newest first, open only by default, with a severity floor.
// Detail column: the incident, its alerts with their recommended actions, and the
// evidence grouped by kind, each person a tap from their sign-ins and each device a tap
// from the device list. The one way to act on an incident is the portal, and the screen
// says so with a link rather than pretending.
//
// Pro, by decision in the phase 2 plan, like People. Demo shows it in full.

@MainActor
@Observable
final class SecurityListModel {
    /// Sign in again, for a list Microsoft refused with a claims challenge.
    let signInAgain = SignInAgain()
    private(set) var incidents: [SecurityIncident] = [] {
        didSet {
            openHighCount = incidents.filter { $0.isOpen && $0.severity == .high }.count
            refilter()
        }
    }
    /// What is typed. The list searches with it once typing pauses.
    var query = "" {
        didSet { if query != oldValue { scheduleSearch() } }
    }
    var openOnly: Bool {
        didSet {
            UserDefaults.standard.set(openOnly, forKey: Self.openOnlyKey)
            if openOnly != oldValue { filterChanged() }
        }
    }
    var severity: SecurityFilter.SeverityFloor {
        didSet {
            UserDefaults.standard.set(severity.rawValue, forKey: Self.severityKey)
            if severity != oldValue { filterChanged() }
        }
    }
    private(set) var visible: [SecurityIncident] = []
    /// Open incidents at high severity, for the sidebar badge. Stored, so the sidebar
    /// redraws when the count changes and not on every change to the incidents.
    private(set) var openHighCount = 0
    /// Where the list continues when more incidents matched than were read. The screen
    /// says so, with a way to read on, rather than presenting part of the list as all of it.
    private(set) var more: URL?
    private(set) var isLoadingMore = false
    private var loads = LoadOrder()
    var isLoading: Bool { loads.isLoading }
    /// The lean list is on screen and the full read with the alerts failed.
    private(set) var alertsMissing = false
    /// How the last load that ended by itself failed. A load that is out hides it, and one
    /// that is cancelled brings it back.
    private var failure: (message: String, consent: Bool)?
    var errorMessage: String? { isLoading ? nil : failure?.message }
    var lastFailureWasConsent: Bool { !isLoading && failure?.consent == true }

    /// A read failed while incidents are on screen: what the list says above them, with Try
    /// again or Sign in again. Nil when nothing failed, and while the list is empty, where
    /// the error state says it instead (fix 3, CAE-PLAN.md, section 6, finding 5).
    var problemOverRows: String? { incidents.isEmpty ? nil : errorMessage }
    /// Set once the module has loaded at least once this session; the sidebar badge
    /// reads it, so the badge costs no call of its own.
    private(set) var hasLoaded = false
    /// The filter the last load that ended by itself asked with. Nil before one has.
    @ObservationIgnored private var settledFilter: SecurityFilter?
    /// Whether a visit starts a load: nothing is on screen, or what is there is not how a
    /// load ended. That is the lean list of a load cancelled before its full read, or a list
    /// read under another filter.
    var needsLoad: Bool { incidents.isEmpty || settledFilter != filter }
    /// Nothing to show yet: a load is out, or the next visit starts one.
    var showsLoading: Bool { incidents.isEmpty && errorMessage == nil && (isLoading || !hasLoaded) }

    static let openOnlyKey = "settings.securityOpenOnly"
    static let severityKey = "settings.securitySeverity"

    private let provider: any SecurityProviding
    /// The query `visible` was searched with: `query` once typing pauses.
    @ObservationIgnored private var appliedQuery = ""
    @ObservationIgnored private var searchTask: Task<Void, Never>?
    /// How many times the filter has changed, so a load that answered knows whether a change
    /// made after it set `hasLoaded` has started a load of its own (L12 review R1-1).
    @ObservationIgnored private var filterChanges = 0
    /// Where each load records its line: the diagnostics recorder (`record`). A test passes a
    /// stand-in to `init`, to act at the moment a load records (L15 review R1-2); fixed once
    /// made (L2 leftover, Q1).
    private let recordLoad: @MainActor (DiagnosticOutcome, Int?, Date, GraphCallRecord?) async -> Void
    /// True over the demo incidents, so every load it records says demo (C10c item 3, W2 R1-1).
    /// From the provider itself, so no screen that builds the model can leave it out.
    let isDemo: Bool

    /// - Parameter recordLoad: a test's stand-in for the recorder; nil, as every screen
    ///   passes it, records through `record`.
    init(provider: any SecurityProviding,
         recordLoad: (@MainActor (DiagnosticOutcome, Int?, Date, GraphCallRecord?) async -> Void)? = nil) {
        self.provider = provider
        let isDemo = provider is DemoSecurityProvider
        self.isDemo = isDemo
        self.recordLoad = recordLoad ?? { outcome, urlErrorCode, started, call in
            await SecurityListModel.record(outcome, urlErrorCode: urlErrorCode, since: started, call: call, demo: isDemo)
        }
        let defaults = UserDefaults.standard
        self.openOnly = defaults.object(forKey: Self.openOnlyKey) as? Bool ?? true
        self.severity = SecurityFilter.SeverityFloor(rawValue: defaults.string(forKey: Self.severityKey) ?? "") ?? .all
    }

    deinit { searchTask?.cancel() }

    var isFiltered: Bool { openOnly || severity != .all }

    var filter: SecurityFilter { SecurityFilter(openOnly: openOnly, severity: severity) }

    /// The filter is applied by Graph, so a change of filter is a new read: turning "open
    /// only" off has to fetch the resolved incidents it never asked for. What is loaded
    /// is refiltered at once meanwhile.
    private func filterChanged() {
        filterChanges += 1
        refilter()
        guard hasLoaded else { return }
        Task { await load() }
    }

    private func scheduleSearch() {
        searchTask?.cancel()
        searchTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled, let self, self.query != self.appliedQuery else { return }
            self.appliedQuery = self.query
            self.refilter()
        }
    }

    private func refilter() {
        visible = Self.search(filter.apply(incidents), query: appliedQuery)
    }

    /// Against each incident's search key, worked out once when it was read, rather than
    /// flattening every alert's evidence again on every keystroke.
    static func search(_ incidents: [SecurityIncident], query: String) -> [SecurityIncident] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return incidents }
        let folded = SecurityIncident.fold(trimmed)
        return incidents.filter { $0.matches(folded: folded) }
    }

    func incident(_ id: String) -> SecurityIncident? {
        incidents.first { $0.id == id }
    }

    func load() async {
        // A slower load that started under the previous filter cannot land on top of the
        // current one, and a cancelled one shows nothing.
        let mine = loads.begin()
        let started = Date()
        var asked = filter
        // The calls the full list makes, so a failure's line carries what the client saw.
        let watch = GraphCallWatch()
        // Whether this load painted the lean list, whose missing alerts the screen says.
        var paintedLean = false
        // The filter the lean list was read with. On a fresh screen a change of filter while
        // it is out starts no load of its own, so it can differ from the filter the full read
        // then asks with (C6 review R4-1).
        var leanAsked: SecurityFilter?
        do {
            // With nothing on screen, the lean list paints first and the full list, with
            // every alert's evidence, replaces it. Its cursor is not kept: more rows read
            // from it would never get their alerts.
            if incidents.isEmpty {
                let leanFilter = filter
                if let lean = try? await provider.incidentSummaries(matching: leanFilter), loads.isCurrent(mine) {
                    incidents = lean.incidents
                    paintedLean = true
                    leanAsked = leanFilter
                }
            }
            asked = filter
            let list = try await watch.watching { try await provider.incidents(matching: asked) }
            guard loads.ended(mine) else { return }
            incidents = list.incidents
            failure = nil
            settledFilter = asked
            more = list.more
            alertsMissing = false
            hasLoaded = true
            signInAgain.readAnswered()
            // Taken before the recorder's await: a change of filter from here on starts its own
            // load, which may not have begun when the recorder answers (L12 review R1-1).
            let changesAtAnswer = filterChanges
            await recordLoad(.success, nil, started, nil)
            // On a fresh screen a change of filter while this read was out started no load of
            // its own, so this answer is the old filter's: read the new one now, rather than
            // leave these rows under a footer naming it until the next appearance (L9 review
            // R1-4). The rows stay meanwhile, as for any change of filter after a load. Not
            // when a newer load is already out, or when the filter changed during the recorder's
            // await: a change made after this one ended starts its own.
            if filter != asked, filterChanges == changesAtAnswer, !loads.isLoading, !Task.isCancelled {
                await load()
            }
        } catch {
            guard loads.ended(mine) else { return }
            // Rows the lean list painted above may be on screen without their alerts.
            alertsMissing = incidents.contains { !$0.alertsIncluded }
            // A read cancelled under the screen while this load was still its own (a session
            // ended elsewhere, a request stopped): not a failure, so no line, as the device list
            // says nothing for one. What the screen said before stays, and the filter is not
            // settled, so the next appearance reads it. Recorded as cancelled (item 18e).
            // Only when what is on screen is still true of the filter asked for: an answer
            // read under that same filter, this load's own lean rows, or a line. An empty
            // screen with no answer yet, or rows and an empty state read under another filter
            // (open only turned off, a lower severity), says the cancelled line with Try again,
            // so it is never left loading with nothing in flight (review R1-2) and never shows
            // the old filter's answer as the new one's (review R2-1). A lean list that answered
            // with no rows on a screen with no earlier answer painted nothing, so it counts as
            // nothing to keep (review R3-1). Lean rows read under a filter changed before the
            // full read asked are not true of the filter asked for either (review R4-1).
            let stillTrue = failure != nil || (paintedLean && leanAsked == asked && (!incidents.isEmpty || hasLoaded))
                || (settledFilter == asked && (hasLoaded || !incidents.isEmpty))
            if Self.isCancellation(error), stillTrue {
                await recordLoad(.userCancelled, DiagnosticEvent.urlErrorCode(of: error), started,
                                 GraphDiagnostics.call(behind: .userCancelled, in: watch))
                return
            }
            settledFilter = asked
            let line = signInAgain.readFailed(error) { [weak self] in await self?.load() }
            // After Microsoft's end, a read that finds nobody signed in says the end, not a
            // permission (M4's first review, R1-2).
            failure = (message: signInAgain.endedLine ?? line ?? Self.describe(error),
                       consent: (error as? SecurityError) == .consentRequired && signInAgain.endHeard == nil)
            let outcome = Self.outcome(for: error)
            await recordLoad(outcome, DiagnosticEvent.urlErrorCode(of: error), started,
                             GraphDiagnostics.call(behind: outcome, in: watch))
        }
    }

    /// Reads on from where the list stopped. A failure leaves the row in place to try again.
    func loadMore() async {
        guard let cursor = more, !isLoadingMore else { return }
        let begun = loads.begun
        isLoadingMore = true
        defer { isLoadingMore = false }
        guard let list = try? await provider.moreIncidents(after: cursor, matching: filter),
              begun == loads.begun else { return }
        let known = Set(incidents.map(\.id))
        incidents = (incidents + list.incidents.filter { !known.contains($0.id) }).sorted(by: SecurityService.newestFirst)
        more = list.more
    }

    /// Re-reads one incident and swaps it into the list. Silent on failure: the row is
    /// already on screen.
    func refresh(id: String) async {
        guard let fresh = try? await provider.incident(id: id),
              let index = incidents.firstIndex(where: { $0.id == id }) else { return }
        incidents[index] = fresh
    }

    /// The screen's line for a read, the outcome of `call` when one failed (C2, item 18f).
    static func record(_ outcome: DiagnosticOutcome, urlErrorCode: Int? = nil, since started: Date,
                       call: GraphCallRecord? = nil, demo: Bool) async {
        await DiagnosticsRecorder.shared.record(GraphDiagnostics.screenEvent(
            outcome,
            endpointTemplate: "/v1.0" + SecurityService.incidentsPath,
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            urlErrorCode: urlErrorCode, call: call).markedDemo(demo))
    }

    /// The sign-in's refusals, the URL system's errors and a cancelled task by what the app
    /// records them as everywhere (`AppRootModel.outcome(ofSignInOrConnection:)`): they were
    /// recorded as unknown (loop task 39).
    static func outcome(for error: Error) -> DiagnosticOutcome {
        if let shared = AppRootModel.outcome(ofSignInOrConnection: error) { return shared }
        guard let e = error as? SecurityError else { return .unknown }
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

    /// A read cancelled under the screen, which says nothing for it: what the app records as
    /// cancelled, but not the sign-in's own refusal, as for the device list
    /// (`DeviceListModel.isCancellation`).
    static func isCancellation(_ error: Error) -> Bool {
        !(error is AuthError) && outcome(for: error) == .userCancelled
    }

    static func describe(_ error: Error) -> String {
        guard let e = error as? SecurityError else {
            return "Couldn't load incidents. Check your connection and try again."
        }
        switch e {
        case .consentRequired:
            return "This organization hasn't granted TenantKeep permission to read security incidents yet."
        case .sessionEnded(let heard):
            return SessionStanding.endedSentence(heard: heard)
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .notAuthorized:
            return "Your account can't read security incidents. You'll need a role such as Security Reader, Security Operator or Global Reader, and the tenant needs a Defender plan."
        case .throttled(let retryAfter):
            if let retryAfter {
                return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds."
            }
            return "Microsoft Graph is rate limiting this tenant. Try again shortly."
        case .serviceUnavailable:
            return "Microsoft Graph is unavailable right now. Try again shortly."
        case .transport(let status):
            return "Microsoft Graph returned an error (\(status))."
        case .decodeFailure:
            return "Microsoft Graph returned something the app couldn't read."
        case .cancelled:
            return "Cancelled."
        case .differentAccount:
            return GraphError.differentAccountLine
        }
    }
}

// MARK: - content column

struct SecurityListView: View {
    @Bindable var model: SecurityListModel
    let isDemo: Bool
    @Binding var selection: String?
    /// Requests the module's scope interactively. Nil in demo.
    var requestConsent: (() async -> String?)? = nil

    @State private var consentMessage: String?
    /// The window's sign-in after a read met Microsoft's end of the session (M4). Nil in demo.
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        let _ = PerfProbe.body("SecurityListView")
        Group {
            if model.showsLoading {
                loadingState
            } else if let error = model.errorMessage, model.incidents.isEmpty {
                errorState(error)
            } else if model.incidents.isEmpty && !model.isFiltered {
                emptyState
            } else {
                incidentList
            }
        }
        .navigationTitle("Security")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .listSearch(text: $model.query, prompt: "Incident, alert, user or device")
        .refreshable { await model.load() }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Toggle("Open only", isOn: $model.openOnly)
                    Picker("Severity", selection: $model.severity) {
                        ForEach(SecurityFilter.SeverityFloor.allCases) { floor in
                            Text(floor.label).tag(floor)
                        }
                    }
                } label: {
                    Image(systemName: model.openOnly && model.severity == .all
                          ? "line.3.horizontal.decrease.circle"
                          : "line.3.horizontal.decrease.circle.fill")
                }
                .accessibilityLabel("Filter incidents")
            }
        }
        .task {
            if model.needsLoad { await model.load() }
        }
        .safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }

    private var incidentList: some View {
        SelectionList(selection: $selection) {
            Section {
                // A refresh failed with incidents on screen: said here, above them, with what
                // fits. It used to show nothing at all.
                if let problem = model.problemOverRows {
                    RowsProblemRow(message: problem, signIn: model.signInAgain,
                                   consentRequired: model.lastFailureWasConsent, requestConsent: requestConsent) { await model.load() }
                }
                if model.visible.isEmpty {
                    Text(model.query.isEmpty
                         ? "No incidents match the filter."
                         : "No incidents match \"\(model.query)\"")
                        .font(.subheadline.weight(.medium))
                        .frame(maxWidth: .infinity)
                        .listRowSeparator(.hidden)
                }
                ForEach(model.visible) { incident in
                    NavigationLink(value: incident.id) {
                        SecurityIncidentRow(incident: incident)
                            .legibleWhenSelected(incident.id == selection)
                    }
                }
                // A row, not the section's footer, for the same reason as the Threat Digest's
                // note: with Load more below it, a pinned footer's scroll edge blur covered the
                // whole section at the end of a short list.
                Text(footer)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
                    .listRowBackground(Color.clear)
            }
            if model.more != nil {
                ScrollingSection(note: "More incidents match than were loaded.") {
                    Button {
                        Task { await model.loadMore() }
                    } label: {
                        HStack {
                            Text(model.isLoadingMore ? "Loading more…" : "Load more incidents")
                            Spacer()
                            if model.isLoadingMore { ProgressView() }
                        }
                    }
                    .disabled(model.isLoadingMore)
                }
            }
        }
    }

    private var footer: String {
        var parts = model.alertsMissing ? ["The alerts and evidence couldn't be read. Pull to refresh."] : []
        parts.append("Read-only.")
        parts.append(model.openOnly ? "Open incidents only;" : "Open and resolved incidents;")
        parts.append(model.severity == .all ? "every severity." : model.severity.label.lowercased() + ".")
        parts.append("Updated in the last \(SecurityService.windowDays) days, newest first.")
        return parts.joined(separator: " ")
    }

    private var loadingState: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text("Loading incidents…").font(.subheadline).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No incidents", systemImage: "checkmark.shield")
        } description: {
            Text("Nothing was updated in the last \(SecurityService.windowDays) days, or none your account can read.")
        } actions: {
            Button("Check again") { Task { await model.load() } }
        }
    }

    private func errorState(_ message: String) -> some View {
        ContentUnavailableView {
            Label("Couldn't load incidents", systemImage: "exclamationmark.triangle")
        } description: {
            VStack(spacing: 8) {
                Text(message)
                if let consentMessage {
                    Text(consentMessage).foregroundStyle(.secondary)
                }
            }
        } actions: {
            if model.lastFailureWasConsent, let requestConsent {
                ConsentRequestButton(request: requestConsent) { refusal in
                    consentMessage = refusal
                    if refusal == nil { await model.load() }
                }
            }
            // A claims challenge needs the sign-in renewed; Try again would send the token
            // Microsoft refused.
            if model.signInAgain.endHeard != nil, signInAfterEnd != nil {
                // Microsoft ended the session: Try again would ask for a token nobody can
                // be given (M4).
                SignInAfterEndButton(signIn: model.signInAgain)
            } else if model.signInAgain.offer.metChallenge {
                SignInAgainButton(signIn: model.signInAgain)
            } else {
                Button("Try again") { Task { await model.load() } }
            }
        }
    }
}

struct SecurityIncidentRow: View {
    let incident: SecurityIncident
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(incident.title)
                .font(.body.weight(.medium))
                .lineLimit(2)
            // Side by side, or one under another at the accessibility sizes, where side by
            // side broke the status mid-word.
            let layout = typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(HStackLayout(spacing: 6))
            layout {
                SeverityPill(severity: incident.severity)
                Text(incident.status.label)
                    .font(.caption)
                    .rowTextColor(incident.isOpen ? .primary : .secondary)
                if incident.alertsIncluded {
                    if !typeSize.isAccessibilitySize { Text("·").rowSecondary() }
                    Text(alertCount)
                        .font(.caption)
                        .rowSecondary()
                }
                if !typeSize.isAccessibilitySize { Spacer(minLength: 0) }
                Text(relative(incident.lastActivity))
                    .font(.caption)
                    .rowSecondary()
            }
            // The summary wraps rather than truncates: "1 user, 3 mailboxes, 1 IP
            // address" cut to "1 user, 3 mailb…" tells the reader nothing.
            if !incident.evidenceSummary.isEmpty {
                Text(incident.evidenceSummary)
                    .font(.caption)
                    .rowSecondary()
                    .lineLimit(2)
            }
            if let assignedTo = incident.assignedTo, !assignedTo.isEmpty {
                Text("Assigned to " + assignedTo)
                    .font(.caption)
                    .rowSecondary()
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }

    private var alertCount: String {
        let n = incident.alerts.count
        return n == 1 ? "1 alert" : "\(n) alerts"
    }

    private func relative(_ date: Date?) -> String {
        guard let date else { return "" }
        return RelativeDates.abbreviated(date)
    }
}

/// Severity as text as well as colour, so it survives colour blindness and a selected row.
struct SeverityPill: View {
    let severity: SecuritySeverity

    private var color: Color {
        switch severity {
        case .high:          return .red
        case .medium:        return .orange
        case .low:           return .yellow
        case .informational: return .blue
        case .unknown:       return .secondary
        }
    }

    var body: some View {
        // Primary text on a tinted capsule, not coloured text: on a selected row the
        // background is the accent, and red-on-blue made "High" vanish exactly where
        // somebody had just tapped. The colour stays in the capsule, the word carries
        // the meaning.
        Text(severity.label)
            .font(.caption2.weight(.semibold))
            // One word, never broken: what is beside it gives way.
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.28), in: Capsule())
            .foregroundStyle(.primary)
    }
}

struct VerdictPill: View {
    let verdict: AlertEvidence.Verdict

    private var color: Color {
        switch verdict {
        case .malicious:      return .red
        case .suspicious:     return .orange
        case .noThreatsFound: return .green
        case .unknown, .other: return .secondary
        }
    }

    var body: some View {
        Text(verdict.label)
            .font(.caption2.weight(.medium))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.24), in: Capsule())
            .foregroundStyle(.primary)
    }
}

// MARK: - detail column

struct SecurityDetailView: View {
    let incident: SecurityIncident
    let isDemo: Bool
    /// Opens People with this address in the search box. Nil where People is off.
    let openUser: ((String) -> Void)?
    /// Opens the device list with this host name in the search box. Nil where it is off.
    let openDevice: ((String) -> Void)?
    var refresh: (() async -> Void)? = nil

    static let quarantineURL = URL(string: "https://security.microsoft.com/quarantine")!

    var body: some View {
        List {
            summarySection
            portalSection
            if !incident.alertsIncluded {
                Section {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Reading the alerts and evidence…").foregroundStyle(.secondary)
                    }
                }
            }
            ForEach(incident.alerts) { alert in
                alertSection(alert)
            }
            evidenceSections
            quarantineSection
        }
        .navigationTitle(incident.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .refreshable { await refresh?() }
        .safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }

    private var summarySection: some View {
        Section {
            HStack {
                Text("Severity")
                Spacer()
                SeverityPill(severity: incident.severity)
            }
            LabeledContent("Status", value: incident.status.label)
            if let assignedTo = incident.assignedTo, !assignedTo.isEmpty {
                LabeledContent("Assigned to", value: assignedTo)
            }
            if let classification = SecurityVocabulary.verdictLabel(incident.classification) {
                LabeledContent("Classification", value: classification)
            }
            if let determination = SecurityVocabulary.verdictLabel(incident.determination) {
                LabeledContent("Determination", value: determination)
            }
            if let score = incident.priorityScore {
                LabeledContent("Priority", value: "\(score) of 100")
            }
            LabeledContent("Last updated", value: absolute(incident.lastUpdateDateTime))
            if let created = incident.createdDateTime {
                LabeledContent("Created", value: absolute(created))
            }
            if let summary = incident.summary, !summary.isEmpty {
                Text(summary)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Incident \(incident.id)")
        }
    }

    @ViewBuilder
    private var portalSection: some View {
        if let raw = incident.incidentWebUrl, let url = URL(string: raw), url.scheme == "https" {
            Section {
                Link(destination: url) {
                    Label("Open in Defender", systemImage: "arrow.up.right.square")
                }
            } footer: {
                Text("Assigning, classifying and resolving happen in the portal. This app reads.")
            }
        }
    }

    private func alertSection(_ alert: SecurityAlert) -> some View {
        Section {
            HStack {
                Text("Severity")
                Spacer()
                SeverityPill(severity: alert.severity)
            }
            LabeledContent("Status", value: alert.status.label)
            if let source = SecurityVocabulary.sourceLabel(alert.serviceSource) {
                LabeledContent("Service", value: source)
            }
            if let detection = SecurityVocabulary.sourceLabel(alert.detectionSource), detection != SecurityVocabulary.sourceLabel(alert.serviceSource) {
                LabeledContent("Detected by", value: detection)
            }
            if let span = activitySpan(alert) {
                LabeledContent("Activity", value: span)
            }
            if !alert.allCategories.isEmpty {
                chipRow("Categories", alert.allCategories.map(SecurityVocabulary.categoryLabel))
            }
            if !alert.mitreTechniques.isEmpty {
                chipRow("MITRE ATT&CK", alert.mitreTechniques)
            }
            if let description = alert.description, !description.isEmpty {
                Text(description)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            if !alert.recommendedActionLines.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Recommended Actions")
                        .font(.subheadline.weight(.semibold))
                    ForEach(Array(alert.recommendedActionLines.enumerated()), id: \.offset) { _, line in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Text("•")
                            Text(line)
                        }
                        .font(.subheadline)
                    }
                }
                .padding(.vertical, 2)
            }
            if let raw = alert.alertWebUrl, let url = URL(string: raw), url.scheme == "https" {
                Link(destination: url) {
                    Label("Open alert in Defender", systemImage: "arrow.up.right.square")
                }
            }
        } header: {
            Text(alert.displayTitle)
        }
    }

    @ViewBuilder
    private var evidenceSections: some View {
        let grouped = Dictionary(grouping: incident.evidence, by: \.kindTitle)
        ForEach(AlertEvidence.Kind.displayOrder, id: \.title) { kind in
            if let items = grouped[kind.title], !items.isEmpty {
                Section(kind.title) {
                    ForEach(items) { evidence in
                        evidenceRow(evidence)
                    }
                }
            }
        }
    }

    private func evidenceRow(_ evidence: AlertEvidence) -> some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(evidence.label)
                    .font(.body)
                    .textSelection(.enabled)
                if let detail = evidence.detail, !detail.isEmpty {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                        .textSelection(.enabled)
                }
                HStack(spacing: 6) {
                    VerdictPill(verdict: evidence.verdict)
                    if !evidence.roles.isEmpty {
                        Text(evidence.roles.map(SecurityVocabulary.categoryLabel).joined(separator: ", "))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if let remediation = evidence.remediationStatus, remediation != "none" {
                        Text(SecurityVocabulary.categoryLabel(remediation))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Spacer(minLength: 0)
            if let upn = evidence.userPrincipalName, let openUser {
                Button {
                    openUser(upn)
                } label: {
                    Image(systemName: "person.crop.circle.badge.questionmark")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Sign-ins for \(upn)")
            } else if let host = evidence.deviceHostName, let openDevice {
                Button {
                    openDevice(host)
                } label: {
                    Image(systemName: "laptopcomputer.and.arrow.down")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Find \(host) in the device list")
            }
        }
        .padding(.vertical, 2)
    }

    private var quarantineSection: some View {
        Section {
            Link(destination: Self.quarantineURL) {
                Label("Quarantine in the portal", systemImage: "arrow.up.right.square")
            }
        } header: {
            Text("Quarantine")
        } footer: {
            Text("Quarantined mail is not available through Microsoft Graph, so it cannot be listed or released here.")
        }
    }

    private func chipRow(_ title: String, _ values: [String]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.subheadline.weight(.semibold))
            FlowChips(values: values)
        }
        .padding(.vertical, 2)
    }

    private func activitySpan(_ alert: SecurityAlert) -> String? {
        switch (alert.firstActivityDateTime, alert.lastActivityDateTime) {
        case let (first?, last?) where first != last:
            return absolute(first) + " to " + absolute(last)
        case let (first?, _):
            return absolute(first)
        case let (nil, last?):
            return absolute(last)
        default:
            return nil
        }
    }

    private func absolute(_ date: Date?) -> String {
        guard let date else { return "Unknown" }
        return date.formatted(date: .abbreviated, time: .shortened)
    }
}

/// Short values laid out as wrapping chips, each as wide as its text.
struct FlowChips: View {
    let values: [String]

    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        FlowLayout(spacing: 6) {
            ForEach(Array(values.enumerated()), id: \.offset) { _, value in
                Text(value)
                    .font(.caption)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    // A chip on more than one line would lose its corners to a capsule.
                    .background(Color.secondary.opacity(0.12),
                                in: typeSize.isAccessibilitySize ? AnyShape(RoundedRectangle(cornerRadius: 16)) : AnyShape(Capsule()))
            }
        }
    }
}

/// Left-to-right, wrapping to a new line when the next item does not fit. A grid with
/// adaptive columns was tried first and clipped "Credential access" to "Credential ac…"
/// because every column takes the width of the narrowest fit, not of its own chip. An item
/// wider than the whole line wraps inside itself: at its own width it made the row wider than
/// the screen, which cut the row off at both edges.
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        return place(in: width, subviews: subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let placed = place(in: bounds.width, subviews: subviews)
        for (index, origin) in placed.origins.enumerated() {
            subviews[index].place(
                at: CGPoint(x: bounds.minX + origin.x, y: bounds.minY + origin.y),
                proposal: placed.proposals[index])
        }
    }

    private func place(in width: CGFloat, subviews: Subviews) -> (size: CGSize, origins: [CGPoint], proposals: [ProposedViewSize]) {
        var origins: [CGPoint] = []
        var proposals: [ProposedViewSize] = []
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var maxX: CGFloat = 0
        for subview in subviews {
            var proposal = ProposedViewSize.unspecified
            var size = subview.sizeThatFits(proposal)
            if size.width > width {
                proposal = ProposedViewSize(width: width, height: nil)
                size = subview.sizeThatFits(proposal)
            }
            if x > 0, x + size.width > width {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            origins.append(CGPoint(x: x, y: y))
            proposals.append(proposal)
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
            maxX = max(maxX, x - spacing)
        }
        return (CGSize(width: maxX, height: y + rowHeight), origins, proposals)
    }
}

#Preview("Security (demo)") {
    NavigationStack {
        SecurityListView(
            model: SecurityListModel(provider: DemoSecurityProvider(latency: .milliseconds(1))),
            isDemo: true,
            selection: .constant(nil))
    }
}
