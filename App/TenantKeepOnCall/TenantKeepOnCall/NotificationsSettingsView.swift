import SwiftUI
import NotificationsKit
import RelayKit

// Settings, Notifications. Spec section 3.11.
//
// One switch per organization the admin works in, and under each a switch per kind. Off by
// default. The first switch turned on asks iOS for permission to notify, at that moment and
// not before. The break-glass accounts live here, per organization. The two limits of a
// phone-only design are stated under the switches, not buried.

struct NotificationTenant: Identifiable, Equatable {
    let id: String
    let label: String
}

@MainActor
@Observable
final class NotificationsSettingsModel {
    nonisolated deinit {} // DeinitPathTests
    private(set) var preferences = NotificationPreferences()
    var permissionMessage: String?
    /// Shown under the field it is about, per organization.
    var upnMessage: [String: String] = [:]
    var newUPN: [String: String] = [:]

    /// A removal that would clear the organization's break-glass list on Kainor's alert
    /// service, waiting for the administrator's answer (V2.1-PLAN.md, item 6).
    struct ListClearing: Equatable {
        let upn: String
        let tenant: NotificationTenant
    }
    var confirmingClear: ListClearing?
    /// "Notify me" being turned off for the organization Instant alerts are on for, when that
    /// would leave them nothing they could show on this phone, waiting for the
    /// administrator's answer: turn them off too, or cancel and keep "Notify me" on. Notify
    /// me off quiets the organization's Instant alerts (decided by Connor 2026-12-04, which
    /// replaced the 2026-12-02 choice to keep them showing).
    var confirmingInstantAlertsOff: NotificationTenant?

    let tenants: [NotificationTenant]
    @ObservationIgnored private let store: any NotificationPreferencesStoring
    @ObservationIgnored private var loaded = false
    /// Whether leaving these accounts in this organization clears its list on the alert
    /// service: Instant alerts' answer, `RelayCoordinator.clearsBreakGlassList`. Nil in demo.
    @ObservationIgnored private let clearsOrganizationList: (@MainActor (_ tenantId: String, _ own: [String]) -> Bool)?
    /// Instant alerts, asked whether they are on for an organization whose "Notify me" is
    /// being turned off, and turned off through their own turn-off when the answer says so.
    /// The app's is `RelayCoordinator.shared`. Nil in demo.
    @ObservationIgnored private let instantAlerts: RelayCoordinator?
    /// Asks iOS whether this app may show notifications. The app's asks iOS; a test says.
    @ObservationIgnored private let askToNotify: @MainActor () async -> Bool

    /// Reads nothing: Settings builds one of these on every redraw and keeps the first, so
    /// the Keychain read waits for `loadIfNeeded`, once, when the section appears.
    init(tenants: [NotificationTenant], store: any NotificationPreferencesStoring,
         clearsOrganizationList: (@MainActor (_ tenantId: String, _ own: [String]) -> Bool)? = nil,
         instantAlerts: RelayCoordinator? = nil,
         askToNotify: (@MainActor () async -> Bool)? = nil) {
        self.tenants = tenants
        self.store = store
        self.clearsOrganizationList = clearsOrganizationList
        self.instantAlerts = instantAlerts
        self.askToNotify = askToNotify ?? { await AlertsRunner.requestAuthorization() }
    }

    func loadIfNeeded() {
        guard !loaded else { return }
        loaded = true
        preferences = (try? store.load()) ?? NotificationPreferences()
    }

    func prefs(for tenant: NotificationTenant) -> TenantAlertPreferences {
        preferences.tenant(tenant.id) ?? TenantAlertPreferences(tenantId: tenant.id, label: tenant.label)
    }

    /// Whether Notify me is on for any organization listed, as the person left it. Without
    /// Pro the section says these are paused, since a lapse no longer turns them off.
    var anyNotifyMeOn: Bool {
        tenants.contains { prefs(for: $0).enabled }
    }

    /// What is kept for `tenant` now, read again before each change. Since this screen read
    /// the item, Instant alerts can have ended a pending clear of the organization's list
    /// (V2.1-PLAN.md, item 6), and writing back this screen's older copy would send the
    /// empty list again, over a list another phone may have set since.
    private func current(_ tenant: NotificationTenant) -> TenantAlertPreferences {
        loadIfNeeded()
        if let stored = try? store.load() { preferences = stored }
        return prefs(for: tenant)
    }

    /// Whether Instant alerts for `tenant` are part way through a turn-on or an Update. Their
    /// own switch cannot be changed then, so "Notify me" for that organization waits too:
    /// nothing here asks or runs their turn-off until they finish (R2-1).
    func waitsForInstantAlerts(_ tenant: NotificationTenant) -> Bool {
        guard let instantAlerts, instantAlerts.areOn(arrivingFor: tenant.id) else { return false }
        if case .working = instantAlerts.status { return true }
        return false
    }

    /// Said under "Notify me" while it waits for Instant alerts.
    static let waitingLine = "Instant alerts are being updated. You can change this when they finish."

    func setEnabled(_ on: Bool, for tenant: NotificationTenant) async {
        if waitsForInstantAlerts(tenant) { return }
        if !on, let instantAlerts, instantAlerts.areOn(arrivingFor: tenant.id) {
            // Notify me off quiets this organization's Instant alerts, at the save below. When
            // that leaves them nothing to show on this phone, a registration that can show
            // nothing should not keep running: asked first, and nothing changes until the
            // answer, turn them off too or cancel. Decided from the state after the change,
            // whichever organization alerts arrive for was tapped, so the order of two taps
            // does not decide whether the person is asked (R1-1).
            _ = current(tenant)
            if !instantAlerts.showsAnythingWithNotifyMeOff(for: tenant.id, in: preferences) {
                confirmingInstantAlertsOff = tenant
                return
            }
        }
        if on {
            guard await askToNotify() else {
                permissionMessage = "Notifications are turned off for TenantKeep in iOS Settings. Turn them on there, then come back."
                return
            }
            permissionMessage = nil
        }
        var value = current(tenant)
        value.enabled = on
        value.label = tenant.label
        value.paused = false
        save(value)
    }

    /// The question's "Turn off": "Notify me" goes off for `tenant`, and Instant alerts are
    /// turned off by their own turn-off, the one their switch uses, saying and doing what it
    /// does there.
    func turnOffNotifications(for tenant: NotificationTenant) async {
        confirmingInstantAlertsOff = nil
        // A turn-on or Update began while the question was up: nothing changes, as their
        // switch's Turn Off cannot be reached then either. "Notify me" stays on.
        if waitsForInstantAlerts(tenant) { return }
        var value = current(tenant)
        value.enabled = false
        value.label = tenant.label
        value.paused = false
        save(value)
        // Asked again at the answer: the organization may have turned Notifications off
        // while the question was up, and its own turn-off then keeps the key until the
        // service is told.
        if let instantAlerts, instantAlerts.areOn(arrivingFor: tenant.id) {
            await instantAlerts.turnOff()
        }
    }

    /// Cancelled: "Notify me" stays on, and Instant alerts as they are.
    func cancelInstantAlertsQuestion() {
        confirmingInstantAlertsOff = nil
    }

    func setKind(_ kind: AlertKind, on: Bool, for tenant: NotificationTenant) {
        var value = current(tenant)
        if on { value.kinds.insert(kind) } else { value.kinds.remove(kind) }
        save(value)
    }

    /// Which security incidents `tenant` is told about (V2.1-PLAN.md, item 16). Saved like a
    /// kind switch, so the background check reads it and Instant alerts' floor follows it.
    func setIncidentSeverity(_ choice: IncidentSeverityChoice, for tenant: NotificationTenant) {
        var value = current(tenant)
        guard value.incidentSeverity != choice else { return }
        value.incidentSeverity = choice
        save(value)
    }

    /// The label of the choice under the security incidents switch.
    static let incidentSeverityLabel = "Severity"

    func addUPN(for tenant: NotificationTenant) {
        let typed = newUPN[tenant.id] ?? ""
        var value = current(tenant)
        let cleaned = TenantAlertPreferences.cleanUPNs(value.breakGlassUPNs + [typed])
        guard cleaned.count > value.breakGlassUPNs.count else {
            upnMessage[tenant.id] = typed.isEmpty ? nil : "That doesn't look like a sign-in address, or it's already listed."
            return
        }
        value.breakGlassUPNs = cleaned
        // The accounts are sent at the next registration and replace the organization's
        // list, so no clear waits any more.
        value.breakGlassClearPending = false
        newUPN[tenant.id] = ""
        upnMessage[tenant.id] = nil
        save(value)
    }

    /// Removing the last account, on a phone whose Instant alerts can change the
    /// organization's list, clears that list for the whole organization, so it is asked
    /// first and nothing changes until the answer. Any other removal is made at once.
    func removeUPN(_ upn: String, for tenant: NotificationTenant) {
        var value = current(tenant)
        let left = value.breakGlassUPNs.filter { $0 != upn }
        if left.isEmpty, left.count < value.breakGlassUPNs.count, clearsOrganizationList?(tenant.id, left) == true {
            confirmingClear = ListClearing(upn: upn, tenant: tenant)
            return
        }
        value.breakGlassUPNs = left
        save(value)
    }

    /// Confirmed: the account goes, and the next registration sends the alert service an
    /// empty list, once, which clears the organization's list. Given the removal the
    /// question showed, since the question's binding can be reset before its button runs.
    /// Instant alerts are asked again: turned off while the question was up, they have no
    /// registration for the clear to go with, so the account goes and nothing waits.
    func confirmClear(_ clearing: ListClearing) {
        confirmingClear = nil
        var value = current(clearing.tenant)
        value.breakGlassUPNs.removeAll { $0 == clearing.upn }
        if value.breakGlassUPNs.isEmpty, clearsOrganizationList?(clearing.tenant.id, value.breakGlassUPNs) == true {
            value.breakGlassClearPending = true
        }
        save(value)
    }

    /// Cancelled: the account stays, and nothing is sent.
    func cancelClear() {
        confirmingClear = nil
    }

    func preview(label: String) async {
        guard await AlertsRunner.requestAuthorization() else {
            permissionMessage = "Notifications are turned off for TenantKeep in iOS Settings. Turn them on there, then come back."
            return
        }
        await AlertsRunner.postPreview(label: label)
    }

    private func save(_ value: TenantAlertPreferences) {
        // Never write over what is stored with defaults the section has not read yet.
        loadIfNeeded()
        preferences.upsert(value)
        try? store.save(preferences)
        AlertsRunner.scheduleIfNeeded()
        // Instant alerts of a kind turned off arrive quieted, so the kinds quieted follow
        // Notify me and every kind switch (V2.1-ITEM11-PLAN.md). On the main actor, as
        // every write of the relay's item is.
        instantAlerts?.writeQuietKinds(preferences)
    }

    /// Said under a kind's switch while Instant alerts are on for the organization and carry
    /// that kind. Nil for every other kind and organization.
    func instantAlertsLine(for kind: AlertKind, tenant: NotificationTenant) -> String? {
        guard let instantAlerts, QuietKinds.relayed.contains(kind.rawValue),
              instantAlerts.areOn(actingOn: tenant.id) else { return nil }
        if kind == .breakGlassSignIn, instantAlerts.breakGlassNamedThroughIntune(tenant.id) {
            return Self.breakGlassStillShown
        }
        return Self.alsoQuietsLine
    }

    static let alsoQuietsLine = "Turning this off also quiets Instant alerts of this kind."
    static let breakGlassStillShown = "Instant alerts still show break-glass sign-ins, because your organization names break-glass accounts through Intune."

}

struct NotificationsSettingsSection: View {
    @State private var model: NotificationsSettingsModel
    let isPro: Bool
    let isDemo: Bool
    var openPlans: (() -> Void)?

    init(model: NotificationsSettingsModel, isPro: Bool, isDemo: Bool, openPlans: (() -> Void)? = nil) {
        _model = State(initialValue: model)
        self.isPro = isPro
        self.isDemo = isDemo
        self.openPlans = openPlans
    }

    var body: some View {
        Group { content }
            .onAppear { model.loadIfNeeded() }
    }

    @ViewBuilder
    private var content: some View {
        if !isPro && !isDemo {
            Section {
                Text(Self.partOfPro)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if model.anyNotifyMeOn {
                    Label(Self.pausedWithThePlan, systemImage: "pause.circle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            } header: {
                Text("Notifications")
            }
        } else {
            ForEach(model.tenants) { tenant in
                tenantSection(tenant)
            }
            Section {
                Button {
                    Task { await model.preview(label: model.tenants.first?.label ?? "Your organization") }
                } label: {
                    Label("Preview a notification", systemImage: "bell.badge")
                }
                if let message = model.permissionMessage {
                    Text(message).font(.footnote).foregroundStyle(.red)
                }
            } footer: {
                Text("iOS decides when TenantKeep checks, usually every few minutes to every few tens of minutes, and not at all in Low Power Mode. A Conditional Access sign-in frequency policy on your account can stop the checks; when it does, you get one notification asking you to sign in again, and checking resumes when you do. Notifications name the kind and the organization, never a person, a title or a policy.")
            }
        }
    }

    private func tenantSection(_ tenant: NotificationTenant) -> some View {
        let prefs = model.prefs(for: tenant)
        return Section {
            Toggle(isOn: Binding(
                get: { prefs.enabled },
                set: { on in Task { await model.setEnabled(on, for: tenant) } })) {
                Text("Notify me")
            }
            .disabled(model.waitsForInstantAlerts(tenant))
            // On this organization's own row, as the clear question is, for the same reason.
            .alert("Turn Off Instant Alerts Too?", isPresented: Binding(
                get: { model.confirmingInstantAlertsOff?.id == tenant.id },
                set: { if !$0 { model.cancelInstantAlertsQuestion() } }), presenting: model.confirmingInstantAlertsOff) { asked in
                Button("Turn off", role: .destructive) {
                    Task { await model.turnOffNotifications(for: asked) }
                }
                Button("Cancel", role: .cancel) { model.cancelInstantAlertsQuestion() }
            } message: { asked in
                Text(Self.instantAlertsQuestion(asked))
            }
            if model.waitsForInstantAlerts(tenant) {
                Text(NotificationsSettingsModel.waitingLine)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if prefs.enabled && prefs.paused {
                Label("Paused until you sign in again", systemImage: "pause.circle")
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
            if prefs.enabled {
                ForEach(AlertKind.allCases) { kind in
                    Toggle(isOn: Binding(
                        get: { prefs.kinds.contains(kind) },
                        set: { model.setKind(kind, on: $0, for: tenant) })) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(kind.title(incidents: prefs.incidentSeverity))
                            Text(kind.detail(incidents: prefs.incidentSeverity)).font(.caption).foregroundStyle(.secondary)
                            if let line = model.instantAlertsLine(for: kind, tenant: tenant) {
                                Text(line).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    if kind == .securityIncident, prefs.kinds.contains(.securityIncident) {
                        Picker(NotificationsSettingsModel.incidentSeverityLabel, selection: Binding(
                            get: { prefs.incidentSeverity },
                            set: { model.setIncidentSeverity($0, for: tenant) })) {
                            ForEach(IncidentSeverityChoice.allCases) { choice in
                                Text(choice.label).tag(choice)
                            }
                        }
                    }
                }
                if prefs.kinds.contains(.breakGlassSignIn) {
                    breakGlassRows(tenant, prefs: prefs)
                }
            }
        } header: {
            Text(tenant.label)
        } footer: {
            if prefs.enabled && !prefs.paused {
                Text(Self.lastChecked(tenant.id))
            }
        }
    }

    /// What the section says without Pro.
    static let partOfPro = "Notifications are part of Pro: service health, Message Center deadlines, break-glass sign-ins, expiring credentials, Secure Score, Conditional Access changes and security incidents, per organization."
    /// Said beneath it while Notify me is on for any organization: a lapse pauses them and
    /// changes no switch (decided by Connor 2026-12-04).
    static let pausedWithThePlan = "They are paused until Pro is active again. Your choices are kept, and notifications come back as you left them, with nothing to turn back on."

    /// What the question before clearing the organization's list says. It does not promise
    /// the list stays empty: another administrator's phone that still lists accounts sends
    /// them at its next check-in, and the service takes them. It is asked only for the
    /// person's own organization, the one this phone's Instant alerts register as whichever
    /// organization is being worked in (D1), so this phone's next check-in sends it.
    static func clearMessage(_ clearing: NotificationsSettingsModel.ListClearing) -> String {
        clearing.upn + " is the last break-glass account for " + clearing.tenant.label
            + ". Removing it clears the break-glass list on Kainor's alert service for the whole organization, not only on this phone, so no phone there gets Instant alerts for break-glass sign-ins. That lasts until a phone signed in as a Global Administrator or Security Administrator sends accounts again, which another such phone that still lists accounts does at its next daily check-in, without anyone acting. This phone clears the list the next time it checks in: at its daily check-in, or when you tap Update under Instant Alerts. If Instant alerts are turned off before then, signing out included, nothing is cleared."
    }

    /// What the question before "Notify me" goes off says, while Instant alerts are on for
    /// that organization and would have nothing left to show. What turning them off does is
    /// said in the words their own Turn Off question uses.
    static func instantAlertsQuestion(_ tenant: NotificationTenant) -> String {
        let off = RelaySettingsSection.turnOffQuestion
        return "With Notify me off for " + tenant.label + ", Instant alerts have nothing to show on this phone, so turning off Notify me turns them off too. Cancel keeps both on. "
            + off
    }

    /// When the background check last read everything due for this organization. iOS
    /// decides when the check runs, so an MSP can see every customer is being reached.
    static func lastChecked(_ tenantId: String) -> String {
        guard let when = AlertsRunner.checkLog.lastFinished(tenantId: tenantId) else {
            return "Not checked yet. iOS decides when the check runs."
        }
        return "Last checked " + RelativeDates.full(when) + "."
    }

    @ViewBuilder
    private func breakGlassRows(_ tenant: NotificationTenant, prefs: TenantAlertPreferences) -> some View {
        ForEach(prefs.breakGlassUPNs, id: \.self) { upn in
            HStack {
                Text(upn).font(.subheadline.monospaced())
                Spacer()
                Button(role: .destructive) {
                    model.removeUPN(upn, for: tenant)
                } label: {
                    Image(systemName: "minus.circle")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Remove " + upn)
            }
        }
        HStack {
            TextField("Break-glass account", text: Binding(
                get: { model.newUPN[tenant.id] ?? "" },
                set: { model.newUPN[tenant.id] = $0 }))
                .textInputAutocapitalization(.never)
                .keyboardType(.emailAddress)
                .autocorrectionDisabled()
                .onSubmit { model.addUPN(for: tenant) }
            Button("Add") { model.addUPN(for: tenant) }
                .disabled((model.newUPN[tenant.id] ?? "").isEmpty)
        }
        // On one row of this organization's section, not on each account's row or the
        // Section, whose modifiers are copied onto every row and race to present; and only
        // for this organization, since every section has a row like this one.
        .alert("Clear the Break-Glass List?", isPresented: Binding(
            get: { model.confirmingClear?.tenant.id == tenant.id },
            set: { if !$0 { model.cancelClear() } }), presenting: model.confirmingClear) { clearing in
            Button("Remove and clear", role: .destructive) { model.confirmClear(clearing) }
            Button("Cancel", role: .cancel) { model.cancelClear() }
        } message: { clearing in
            Text(Self.clearMessage(clearing))
        }
        if let message = model.upnMessage[tenant.id] {
            Text(message).font(.footnote).foregroundStyle(.red)
        }
        Text("The sign-in addresses of your emergency access accounts. Any interactive sign-in by one of them sends a notification with sound that can break through Focus.")
            .font(.caption)
            .foregroundStyle(.secondary)
    }
}
