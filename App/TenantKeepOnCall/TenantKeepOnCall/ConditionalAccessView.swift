import SwiftUI
import AuthKit
import ConditionalAccessKit
import DiagnosticsKit

// Conditional Access, read-only. Spec section 3.7.
//
// Two columns: the policy list sorted by last change with a badge on anything changed in
// the last seven days, and the policy itself with its assignments resolved to names. The
// one deliberate absence is any way to edit: if an administrator wants to change a policy
// from a parking lot, the app should not help them.
//
// Names are a courtesy, not a requirement. The list renders the moment the policies
// arrive; names fill in afterwards, and an id that could not be resolved is shown
// shortened rather than hidden, so a policy never looks narrower than it is.

@MainActor
@Observable
final class ConditionalAccessListModel {
    private(set) var policies: [ConditionalAccessPolicy] = [] {
        didSet { refilter() }
    }
    /// What is typed. The list searches with it once typing pauses.
    var query = "" {
        didSet { if query != oldValue { scheduleSearch() } }
    }
    /// Last change first, or by name. Remembered between launches.
    var sortOrder: SortOrder {
        didSet {
            UserDefaults.standard.set(sortOrder.rawValue, forKey: Self.sortKey)
            if sortOrder != oldValue { refilter() }
        }
    }
    static let sortKey = "settings.conditionalAccessSort"

    enum SortOrder: String, CaseIterable, Identifiable {
        case lastChanged
        case name
        var id: String { rawValue }
        var label: String {
            switch self {
            case .lastChanged: return "Last changed"
            case .name:        return "Name"
            }
        }
    }
    private(set) var visible: [ConditionalAccessPolicy] = []
    private var loads = LoadOrder()
    var isLoading: Bool { loads.isLoading }
    /// How the last load that ended by itself failed. A load that is out hides it, and one
    /// that is cancelled brings it back.
    private var failure: (message: String, consent: Bool)?
    var errorMessage: String? { isLoading ? nil : failure?.message }
    /// True when the failure was a missing consent, so the screen can offer the prompt.
    var lastFailureWasConsent: Bool { !isLoading && failure?.consent == true }
    /// A load was answered, so an empty list is an empty tenant. Before that it is a list
    /// not read yet: a cancelled first load is no answer.
    private var hasAnswered = false
    /// Nothing to show yet: a load is out, or the next visit starts one.
    var showsLoading: Bool { policies.isEmpty && errorMessage == nil && (isLoading || !hasAnswered) }
    /// Sign in again, for a list Microsoft refused with a claims challenge.
    let signInAgain = SignInAgain()
    private(set) var names: [DirectoryReference: String] = [:]

    /// A read failed while policies are on screen: what the list says above them, with Try
    /// again or Sign in again. Nil when nothing failed, and while the list is empty, where
    /// the error state says it instead (fix 3, CAE-PLAN.md, section 6, finding 5).
    var problemOverRows: String? { policies.isEmpty ? nil : errorMessage }

    static let recentWindowDays = 7

    /// True over the demo policies, so every read it records says demo (C10c item 3, W2 R1-1).
    /// From the provider itself, so no screen that builds the model can leave it out.
    let isDemo: Bool
    private let provider: any ConditionalAccessProviding
    /// The query `visible` was searched with: `query` once typing pauses.
    @ObservationIgnored private var appliedQuery = ""
    @ObservationIgnored private var searchTask: Task<Void, Never>?

    init(provider: any ConditionalAccessProviding) {
        self.provider = provider
        self.isDemo = provider is DemoConditionalAccessProvider
        self.sortOrder = SortOrder(rawValue: UserDefaults.standard.string(forKey: Self.sortKey) ?? "") ?? .lastChanged
    }

    deinit { searchTask?.cancel() }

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
        visible = Self.sorted(Self.filter(policies, query: appliedQuery), by: sortOrder)
    }

    static func filter(_ policies: [ConditionalAccessPolicy], query: String) -> [ConditionalAccessPolicy] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return policies }
        return policies.filter { $0.displayName.localizedCaseInsensitiveContains(trimmed) }
    }

    /// The provider already delivers last-change order; by name is applied here.
    static func sorted(_ policies: [ConditionalAccessPolicy], by order: SortOrder) -> [ConditionalAccessPolicy] {
        switch order {
        case .lastChanged: return policies
        case .name:        return policies.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
        }
    }

    func policy(_ id: String) -> ConditionalAccessPolicy? {
        policies.first { $0.id == id }
    }

    func load() async {
        let mine = loads.begin()
        let started = Date()
        // The calls the read makes, so a failure's line carries what the client saw.
        let watch = GraphCallWatch()
        do {
            let read = try await watch.watching { try await provider.policies() }
            guard loads.ended(mine) else { return }
            policies = read
            failure = nil
            hasAnswered = true
            signInAgain.readAnswered()
            await Self.record(.success, since: started, demo: isDemo)
            await resolveNames()
        } catch {
            guard loads.ended(mine) else { return }
            // A read cancelled under the screen while this load was still its own (a session
            // ended elsewhere, a request stopped): not a failure, so no line, as the device list
            // says nothing for one. What the screen said before stays. Recorded as cancelled
            // (item 18e). Only when something is on screen to stay: policies, a line, or an
            // answer. An empty screen with no answer yet says the cancelled line with Try
            // again below, so it is never left loading with nothing in flight (review R1-2).
            if Self.isCancellation(error), !policies.isEmpty || failure != nil || hasAnswered {
                await Self.record(.userCancelled, urlErrorCode: DiagnosticEvent.urlErrorCode(of: error), since: started,
                                  call: GraphDiagnostics.call(behind: .userCancelled, in: watch), demo: isDemo)
                return
            }
            let typed = error as? ConditionalAccessError
            let line = signInAgain.readFailed(error) { [weak self] in await self?.load() }
            // After Microsoft's end, a read that finds nobody signed in says the end, not a
            // permission (M4's first review, R1-2).
            failure = (message: signInAgain.endedLine ?? line ?? Self.describe(error),
                       consent: typed == .consentRequired && signInAgain.endHeard == nil)
            let outcome = Self.outcome(for: error)
            await Self.record(outcome, urlErrorCode: DiagnosticEvent.urlErrorCode(of: error), since: started,
                              call: GraphDiagnostics.call(behind: outcome, in: watch), demo: isDemo)
        }
    }

    /// The read after the person granted the permission. The consent line is no longer true,
    /// so it is not what a read cut off now keeps: policies on screen stay with no line over
    /// them, and an empty screen with no answer says the cancelled line with Try again, as the
    /// audit trail does after its own permission (L12 item 2, L14 item 1).
    func loadAfterConsent() async {
        failure = nil
        await load()
    }

    /// Fills in names for every reference across the loaded policies. Silent on failure:
    /// the ids are already on screen.
    private func resolveNames() async {
        let refs = policies.reduce(into: Set<DirectoryReference>()) { $0.formUnion($1.references) }
        guard !refs.isEmpty, let resolved = try? await provider.names(for: refs) else { return }
        names.merge(resolved) { _, new in new }
    }

    func name(for reference: DirectoryReference) -> String {
        names[reference] ?? ConditionalAccessVocabulary.shortId(reference.id)
    }

    /// The screen's line for a read, the outcome of `call` when one failed (C2, item 18f).
    static func record(_ outcome: DiagnosticOutcome, urlErrorCode: Int? = nil, since started: Date,
                       call: GraphCallRecord? = nil, demo: Bool) async {
        await DiagnosticsRecorder.shared.record(GraphDiagnostics.screenEvent(
            outcome,
            endpointTemplate: "/v1.0" + ConditionalAccessService.policiesPath,
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            urlErrorCode: urlErrorCode, call: call).markedDemo(demo))
    }

    /// The sign-in's refusals, the URL system's errors and a cancelled task by what the app
    /// records them as everywhere (`AppRootModel.outcome(ofSignInOrConnection:)`): they were
    /// recorded as unknown (loop task 39).
    static func outcome(for error: Error) -> DiagnosticOutcome {
        if let shared = AppRootModel.outcome(ofSignInOrConnection: error) { return shared }
        guard let e = error as? ConditionalAccessError else { return .unknown }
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
        guard let e = error as? ConditionalAccessError else {
            // A cancellation that arrives as the URL system's or a task's says what it is, as
            // ConditionalAccessError.cancelled does, not the connection line (L12 review R1-4).
            if isCancellation(error) { return describe(ConditionalAccessError.cancelled) }
            return "Couldn't load Conditional Access policies. Check your connection and try again."
        }
        switch e {
        case .consentRequired:
            return "This organization hasn't granted TenantKeep permission to read Conditional Access policies yet."
        case .sessionEnded(let heard):
            return SessionStanding.endedSentence(heard: heard)
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .notAuthorized:
            return "Your account can't read Conditional Access policies. You'll need a role such as Security Reader or Global Reader."
        case .throttled(let retryAfter):
            if let retryAfter {
                return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds."
            }
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft Entra isn't responding right now. This is on Microsoft's side. Try again shortly."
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

/// One policy's audit trail, loaded on request because it costs a scope the list does not.
@MainActor
@Observable
final class ConditionalAccessDetailModel {
    nonisolated deinit {} // DeinitPathTests
    let policy: ConditionalAccessPolicy
    private(set) var changes: [PolicyChange]?
    private(set) var isLoadingChanges = false
    private(set) var changesError: String?
    private(set) var changesNeedConsent = false
    /// Sign in again, for an audit-log read Microsoft refused with a claims challenge.
    let signInAgain = SignInAgain()

    private let provider: any ConditionalAccessProviding

    init(policy: ConditionalAccessPolicy, provider: any ConditionalAccessProviding) {
        self.policy = policy
        self.provider = provider
    }

    func loadChanges() async {
        let before = (error: changesError, needConsent: changesNeedConsent)
        isLoadingChanges = true
        changesError = nil
        changesNeedConsent = false
        defer { isLoadingChanges = false }
        do {
            changes = try await provider.changes(forPolicyId: policy.id)
            signInAgain.readAnswered()
        } catch {
            // A read cancelled under the screen says nothing when what the trail showed is
            // still true: the changes already read, or the line it said before, with its
            // control. As the policies list does (item 18e). With nothing read and no line
            // yet it says the cancelled line with Try again, as before.
            if ConditionalAccessListModel.isCancellation(error), changes != nil || before.error != nil {
                changesError = before.error
                changesNeedConsent = before.needConsent
                return
            }
            let challenged = signInAgain.readFailed(error, readAgain: { [weak self] in await self?.loadChanges() })
            // After Microsoft's end, a read that finds nobody signed in says the end, not a
            // permission (M4's first review, R1-2).
            changesNeedConsent = (error as? ConditionalAccessError) == .consentRequired && signInAgain.endHeard == nil
            if let ended = signInAgain.endedLine {
                changesError = ended
            } else if let line = challenged {
                changesError = line
            } else if changesNeedConsent {
                changesError = "Reading the audit log needs a permission this organization hasn't granted yet."
            } else if (error as? ConditionalAccessError) == .notAuthorized {
                // The policies were read: it is the audit log the account cannot read. Since
                // fix 3 a plain 401 lands here as well as a 403, and it said the account
                // could not read policies (fix 3's first review, R1-10).
                changesError = Self.auditLogNotAuthorizedLine
            } else {
                changesError = ConditionalAccessListModel.describe(error)
            }
        }
    }

    /// The read after the person granted the audit-log permission. The consent line is no
    /// longer true, so it is not what a read cut off now puts back: with nothing read, that
    /// read says the cancelled line with Try again (L9 review R1-2).
    func loadChangesAfterConsent() async {
        changesError = nil
        changesNeedConsent = false
        await loadChanges()
    }

    /// What the audit trail says when the account cannot read the audit log: the roles that
    /// can (verify against Microsoft's page for `directoryAudits`).
    static let auditLogNotAuthorizedLine = "Your account can't read the audit log, so who changed this policy can't be shown. Reports Reader, Security Reader or Global Reader can read it."
}

// MARK: - list column

struct ConditionalAccessListView: View {
    @Bindable var model: ConditionalAccessListModel
    let isDemo: Bool
    @Binding var selection: String?
    /// Requests the module's scopes interactively. Nil in demo.
    var requestConsent: (() async -> String?)? = nil

    @State private var consentMessage: String?
    /// The window's sign-in after a read met Microsoft's end of the session (M4). Nil in demo.
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        Group {
            if model.showsLoading {
                loadingState
            } else if let error = model.errorMessage, model.policies.isEmpty {
                errorState(error)
            } else if model.policies.isEmpty {
                emptyState
            } else {
                policyList
            }
        }
        .navigationTitle("Conditional Access")
        // Inline: the large title truncates to "Conditional Acce…" in a 290 pt column.
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .listSearch(text: $model.query, prompt: "Policy name")
        .refreshable { await model.load() }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Picker("Sort by", selection: $model.sortOrder) {
                        ForEach(ConditionalAccessListModel.SortOrder.allCases) { order in
                            Text(order.label).tag(order)
                        }
                    }
                } label: {
                    Image(systemName: "arrow.up.arrow.down")
                }
                .accessibilityLabel("Sort policies")
            }
        }
        .task {
            if model.policies.isEmpty { await model.load() }
        }
        .safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }

    private var policyList: some View {
        SelectionList(selection: $selection) {
            ScrollingSection(note: model.sortOrder == .name
                             ? "Read-only. Sorted by name; anything changed in the last \(ConditionalAccessListModel.recentWindowDays) days carries a badge."
                             : "Read-only. Sorted by last change, newest first; anything changed in the last \(ConditionalAccessListModel.recentWindowDays) days carries a badge.") {
                // A refresh failed with policies on screen: said here, above them, with what
                // fits. It used to show nothing at all.
                if let problem = model.problemOverRows {
                    // The row calls this after a granted permission as well as for Try again.
                    // While the problem is the missing permission and the row offers to ask
                    // for it, only the permission reaches it (L14 item 1). Decided from what
                    // the row offered when it was drawn, not by asking the model again once
                    // Microsoft's prompt returns: a load still out then hides the consent
                    // failure, and a plain load cut off would put the consent line back (L14
                    // review R1-1).
                    let offersPermission = model.lastFailureWasConsent && requestConsent != nil
                    RowsProblemRow(message: problem, signIn: model.signInAgain,
                                   consentRequired: model.lastFailureWasConsent, requestConsent: requestConsent) {
                        if offersPermission {
                            await model.loadAfterConsent()
                        } else {
                            await model.load()
                        }
                    }
                }
                ForEach(model.visible) { policy in
                    NavigationLink(value: policy.id) {
                        ConditionalAccessRow(policy: policy)
                            .legibleWhenSelected(policy.id == selection)
                    }
                }
            }
            if !model.query.isEmpty && model.visible.isEmpty {
                Text("No policies match \"\(model.query)\"")
                    .font(.subheadline.weight(.medium))
                    .frame(maxWidth: .infinity)
                    .listRowSeparator(.hidden)
            }
        }
    }

    private var loadingState: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text("Loading policies…").font(.subheadline).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No Conditional Access policies", systemImage: "checkmark.shield")
        } description: {
            Text("This tenant has no Conditional Access policies, or none your account can read.")
        } actions: {
            Button("Check again") { Task { await model.load() } }
        }
    }

    private func errorState(_ message: String) -> some View {
        ContentUnavailableView {
            Label("Couldn't load policies", systemImage: "exclamationmark.triangle")
        } description: {
            VStack(spacing: 8) {
                Text(message)
                if let consentMessage {
                    Text(consentMessage).foregroundStyle(.secondary)
                }
            }
        } actions: {
            // Recoverable right here. Consent is granted per organization, so somebody who
            // works across tenants meets this every time they reach a new one.
            if model.lastFailureWasConsent, let requestConsent {
                ConsentRequestButton(request: requestConsent) { refusal in
                    consentMessage = refusal
                    if refusal == nil { await model.loadAfterConsent() }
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

struct ConditionalAccessRow: View {
    let policy: ConditionalAccessPolicy

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(policy.displayName)
                .font(.body.weight(.medium))
                .lineLimit(2)
            HStack(spacing: 6) {
                PolicyStatePill(state: policy.state)
                if policy.changed(withinDays: ConditionalAccessListModel.recentWindowDays) {
                    // Primary text, not accent: on a selected row the background is the
                    // accent, and accent-on-accent made the badge vanish exactly where
                    // somebody had just tapped.
                    Text("Changed " + relative(policy.lastChanged))
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Brand.accent.opacity(0.18), in: Capsule())
                        .foregroundStyle(.primary)
                } else if let date = policy.lastChanged {
                    Text("Changed " + relative(date))
                        .font(.caption)
                        .rowSecondary()
                }
            }
        }
        .padding(.vertical, 3)
    }

    private func relative(_ date: Date?) -> String {
        guard let date else { return "at an unknown time" }
        return RelativeDates.full(date)
    }
}

/// On, off, or report-only. Text as well as colour, so the state survives colour blindness.
struct PolicyStatePill: View {
    let state: ConditionalAccessPolicy.State

    private var color: Color {
        switch state {
        case .enabled:    return .green
        case .disabled:   return .secondary
        case .reportOnly: return .orange
        case .unknown:    return .secondary
        }
    }

    var body: some View {
        Text(state.label)
            .font(.caption2.weight(.medium))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.14), in: Capsule())
            .rowTextColor(color)
    }
}

// MARK: - detail column

struct ConditionalAccessDetailView: View {
    @StateModel var model: ConditionalAccessDetailModel
    /// Resolves an id to a name, from the list model's cache.
    let name: (DirectoryReference) -> String
    let isDemo: Bool
    /// Requests the audit scope interactively. Nil in demo.
    var requestChangesConsent: (() async -> String?)? = nil

    @State private var consentMessage: String?
    /// The window's sign-in after a read met Microsoft's end of the session (M4). Nil in demo.
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    private var policy: ConditionalAccessPolicy { model.policy }

    var body: some View {
        List {
            summarySection
            usersSection
            applicationsSection
            conditionsSection
            grantSection
            sessionSection
            changesSection
            identitySection
        }
        .navigationTitle(policy.displayName)
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }

    private var summarySection: some View {
        Section {
            HStack {
                Text("State")
                Spacer()
                PolicyStatePill(state: policy.state)
            }
            LabeledContent("Last changed", value: absolute(policy.lastChanged))
            if let created = policy.createdDateTime {
                LabeledContent("Created", value: absolute(created))
            }
        } footer: {
            if policy.state == .reportOnly {
                Text("Report-only: the policy is evaluated and logged but never enforced.")
            }
        }
    }

    // MARK: assignments

    private var usersSection: some View {
        Section("Users") {
            assignmentRows("Include", keywords: policy.conditions.users.includeUsers, label: ConditionalAccessVocabulary.userLabel, kind: .user)
            assignmentRows("Include groups", keywords: policy.conditions.users.includeGroups, label: { $0 }, kind: .group)
            assignmentRows("Include roles", keywords: policy.conditions.users.includeRoles, label: { $0 }, kind: .role)
            assignmentRows("Exclude", keywords: policy.conditions.users.excludeUsers, label: ConditionalAccessVocabulary.userLabel, kind: .user)
            assignmentRows("Exclude groups", keywords: policy.conditions.users.excludeGroups, label: { $0 }, kind: .group)
            assignmentRows("Exclude roles", keywords: policy.conditions.users.excludeRoles, label: { $0 }, kind: .role)
        }
    }

    private var applicationsSection: some View {
        Section("Target Resources") {
            assignmentRows("Include", keywords: policy.conditions.applications.includeApplications, label: ConditionalAccessVocabulary.applicationLabel, kind: .application)
            assignmentRows("Exclude", keywords: policy.conditions.applications.excludeApplications, label: ConditionalAccessVocabulary.applicationLabel, kind: .application)
            if !policy.conditions.applications.includeUserActions.isEmpty {
                row("User actions", policy.conditions.applications.includeUserActions.joined(separator: ", "))
            }
            if !policy.conditions.applications.includeAuthenticationContextClassReferences.isEmpty {
                row("Authentication contexts", policy.conditions.applications.includeAuthenticationContextClassReferences.joined(separator: ", "))
            }
        }
    }

    /// Keywords read as English; ids read as names, or as shortened ids when no name came
    /// back. Nothing is dropped: an unresolved id still counts.
    @ViewBuilder
    private func assignmentRows(
        _ title: String,
        keywords: [String],
        label: (String) -> String,
        kind: DirectoryReference.Kind
    ) -> some View {
        if !keywords.isEmpty {
            let values = keywords.map { token -> String in
                ConditionalAccessVocabulary.isDirectoryId(token)
                    ? name(DirectoryReference(kind: kind, id: token))
                    : label(token)
            }
            row(title, values.joined(separator: "\n"))
        }
    }

    // MARK: conditions

    @ViewBuilder
    private var conditionsSection: some View {
        let c = policy.conditions
        let hasAny = !(c.platforms?.includePlatforms.isEmpty ?? true)
            || !(c.locations?.includeLocations.isEmpty ?? true)
            || !c.clientAppTypes.isEmpty
            || !c.signInRiskLevels.isEmpty
            || !c.userRiskLevels.isEmpty
            || c.devices?.deviceFilter != nil
        if hasAny {
            Section("Conditions") {
                if let platforms = c.platforms, !platforms.includePlatforms.isEmpty {
                    row("Platforms", platforms.includePlatforms.map(ConditionalAccessVocabulary.platformLabel).joined(separator: ", "))
                    if !platforms.excludePlatforms.isEmpty {
                        row("Exclude platforms", platforms.excludePlatforms.map(ConditionalAccessVocabulary.platformLabel).joined(separator: ", "))
                    }
                }
                if let locations = c.locations, !locations.includeLocations.isEmpty {
                    assignmentRows("Locations", keywords: locations.includeLocations, label: ConditionalAccessVocabulary.locationLabel, kind: .location)
                    assignmentRows("Exclude locations", keywords: locations.excludeLocations, label: ConditionalAccessVocabulary.locationLabel, kind: .location)
                }
                if !c.clientAppTypes.isEmpty {
                    row("Client apps", c.clientAppTypes.map(ConditionalAccessVocabulary.clientAppLabel).joined(separator: "\n"))
                }
                if !c.signInRiskLevels.isEmpty {
                    row("Sign-in risk", c.signInRiskLevels.map(ConditionalAccessVocabulary.riskLabel).joined(separator: ", "))
                }
                if !c.userRiskLevels.isEmpty {
                    row("User risk", c.userRiskLevels.map(ConditionalAccessVocabulary.riskLabel).joined(separator: ", "))
                }
                if let filter = c.devices?.deviceFilter {
                    row("Device filter (" + filter.mode + ")", filter.rule, monospaced: true)
                }
            }
        }
    }

    // MARK: controls

    @ViewBuilder
    private var grantSection: some View {
        if let grant = policy.grantControls {
            Section {
                if !grant.builtInControls.isEmpty {
                    row(grant.builtInControls.count > 1 ? "Require " + (grant.operator == "AND" ? "all of" : "one of") : "Require",
                        grant.builtInControls.map(ConditionalAccessVocabulary.grantControlLabel).joined(separator: "\n"))
                }
                if let strength = grant.authenticationStrength?.displayName {
                    row("Authentication strength", strength)
                }
                if !grant.termsOfUse.isEmpty {
                    row("Terms of use", grant.termsOfUse.count == 1 ? "1 agreement" : "\(grant.termsOfUse.count) agreements")
                }
                if !grant.customAuthenticationFactors.isEmpty {
                    row("Custom controls", grant.customAuthenticationFactors.joined(separator: ", "))
                }
            } header: {
                Text("Grant")
            }
        } else {
            Section("Grant") {
                Text("No grant controls. Session controls only.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var sessionSection: some View {
        if let session = policy.sessionControls {
            Section("Session") {
                if let frequency = session.signInFrequency, frequency.isEnabled == true {
                    if frequency.frequencyInterval == "everyTime" {
                        row("Sign-in frequency", "Every time")
                    } else if let value = frequency.value, let unit = frequency.type {
                        row("Sign-in frequency", "Every \(value) \(unit)")
                    }
                }
                if let browser = session.persistentBrowser, browser.isEnabled == true, let mode = browser.mode {
                    row("Persistent browser session", mode == "always" ? "Always persist" : "Never persist")
                }
                if session.applicationEnforcedRestrictions?.isEnabled == true {
                    row("App-enforced restrictions", "On")
                }
                if let cas = session.cloudAppSecurity, cas.isEnabled == true {
                    row("Defender for Cloud Apps", cas.cloudAppSecurityType ?? "On")
                }
                if session.disableResilienceDefaults == true {
                    row("Resilience defaults", "Disabled")
                }
            }
        }
    }

    // MARK: who changed this

    private var changesSection: some View {
        Section {
            if let changes = model.changes {
                if changes.isEmpty {
                    Text("No audit entries for this policy in the retained window.")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(changes) { change in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(change.activity)
                                .font(.subheadline.weight(.medium))
                            if let actor = change.actor {
                                Text(actor)
                                    .font(Brand.data(13))
                            }
                            HStack(spacing: 6) {
                                Text(absolute(change.at))
                                if change.result == "failure" {
                                    Text("Failed")
                                        .font(.caption2.weight(.medium))
                                        .foregroundStyle(.orange)
                                }
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } else if model.isLoadingChanges {
                HStack { ProgressView(); Text("Reading the audit log…").padding(.leading, 6) }
            } else if let error = model.changesError {
                Text(error).font(.footnote).foregroundStyle(.secondary)
                if model.changesNeedConsent, let requestChangesConsent {
                    ConsentRequestButton(request: requestChangesConsent) { refusal in
                        consentMessage = refusal
                        if refusal == nil { await model.loadChangesAfterConsent() }
                    }
                    if let consentMessage {
                        Text(consentMessage).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                if model.signInAgain.endHeard != nil, signInAfterEnd != nil {
                    SignInAfterEndButton(signIn: model.signInAgain)
                } else if model.signInAgain.offer.metChallenge {
                    SignInAgainButton(signIn: model.signInAgain)
                } else {
                    Button("Try again") { Task { await model.loadChanges() } }
                }
            } else {
                Button("Who changed this") { Task { await model.loadChanges() } }
            }
        } header: {
            Text("Changes")
        } footer: {
            if model.changes == nil && !model.isLoadingChanges && model.changesError == nil {
                Text("Reads your organization's directory audit log for entries that touched this policy. Asks for audit-log permission the first time.")
            }
        }
    }

    private var identitySection: some View {
        Section("Policy") {
            DataRow(label: "Policy ID", value: policy.id)
        }
    }

    // MARK: helpers

    private func row(_ label: String, _ value: String, monospaced: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label.uppercased())
                .font(Brand.fieldLabel)
                .foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? Brand.data(13) : .body)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }

    private func absolute(_ date: Date?) -> String {
        guard let date else { return "Unknown" }
        return date.formatted(date: .abbreviated, time: .shortened)
    }
}

#Preview("Conditional Access list (demo)") {
    NavigationStack {
        ConditionalAccessListView(
            model: ConditionalAccessListModel(provider: DemoConditionalAccessProvider(latency: .milliseconds(1))),
            isDemo: true,
            selection: .constant(nil))
    }
}

#Preview("Policy detail (demo)") {
    NavigationStack {
        ConditionalAccessDetailView(
            model: ConditionalAccessDetailModel(
                policy: DemoConditionalAccessProvider.policies(now: Date())[4],
                provider: DemoConditionalAccessProvider(latency: .milliseconds(1))),
            name: { DemoConditionalAccessProvider.names[$0.id] ?? ConditionalAccessVocabulary.shortId($0.id) },
            isDemo: true)
    }
}
