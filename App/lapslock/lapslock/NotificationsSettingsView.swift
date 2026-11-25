import SwiftUI
import NotificationsKit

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

    let tenants: [NotificationTenant]
    @ObservationIgnored private let store: any NotificationPreferencesStoring
    @ObservationIgnored private var loaded = false
    /// Whether leaving these accounts in this organization clears its list on the alert
    /// service: Instant alerts' answer, `RelayCoordinator.clearsBreakGlassList`. Nil in demo.
    @ObservationIgnored private let clearsOrganizationList: (@MainActor (_ tenantId: String, _ own: [String]) -> Bool)?

    /// Reads nothing: Settings builds one of these on every redraw and keeps the first, so
    /// the Keychain read waits for `loadIfNeeded`, once, when the section appears.
    init(tenants: [NotificationTenant], store: any NotificationPreferencesStoring,
         clearsOrganizationList: (@MainActor (_ tenantId: String, _ own: [String]) -> Bool)? = nil) {
        self.tenants = tenants
        self.store = store
        self.clearsOrganizationList = clearsOrganizationList
    }

    func loadIfNeeded() {
        guard !loaded else { return }
        loaded = true
        preferences = (try? store.load()) ?? NotificationPreferences()
    }

    func prefs(for tenant: NotificationTenant) -> TenantAlertPreferences {
        preferences.tenant(tenant.id) ?? TenantAlertPreferences(tenantId: tenant.id, label: tenant.label)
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

    func setEnabled(_ on: Bool, for tenant: NotificationTenant) async {
        if on {
            guard await AlertsRunner.requestAuthorization() else {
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

    func setKind(_ kind: AlertKind, on: Bool, for tenant: NotificationTenant) {
        var value = current(tenant)
        if on { value.kinds.insert(kind) } else { value.kinds.remove(kind) }
        save(value)
    }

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
    }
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
                Text("Notifications are part of Pro: service health, Message Center deadlines, break-glass sign-ins, expiring credentials, Secure Score, Conditional Access changes and security incidents, per organization.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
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
                            Text(kind.title)
                            Text(kind.detail).font(.caption).foregroundStyle(.secondary)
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

    /// What the question before clearing the organization's list says. It does not promise
    /// the list stays empty: another administrator's phone that still lists accounts sends
    /// them at its next check-in, and the service takes them. Nor that this phone's next
    /// check-in sends it: the question can be asked for an organization other than the one
    /// being worked in, and the clear goes only with a registration for its own (R4-3).
    static func clearMessage(_ clearing: NotificationsSettingsModel.ListClearing) -> String {
        clearing.upn + " is the last break-glass account for " + clearing.tenant.label
            + ". Removing it clears the break-glass list on Kainor's alert service for the whole organization, not only on this phone, so no phone there gets Instant alerts for break-glass sign-ins. That lasts until a phone signed in as a Global Administrator or Security Administrator sends accounts again, which another such phone that still lists accounts does at its next daily check-in, without anyone acting. This phone clears the list the next time it checks in while you are working in " + clearing.tenant.label + ": at its daily check-in, or when you tap Update under Instant Alerts. If Instant alerts are turned off before then, signing out included, nothing is cleared."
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
