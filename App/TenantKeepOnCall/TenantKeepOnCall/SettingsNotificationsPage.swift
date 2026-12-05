import SwiftUI
import NotificationsKit

/// The app's own alerts, the Threat Digest's, and alerts relayed from the organization's
/// automation.
struct SettingsNotificationsPage: View {
    /// The organizations offered a switch, and where the choices are kept.
    let notificationTenants: [NotificationTenant]
    let isPro: Bool
    let isDemo: Bool
    private let notificationsStore: (any NotificationPreferencesStoring)?
    private let relay: RelayCoordinator
    private let askToNotify: (@MainActor () async -> Bool)?
    /// One for the page, so Instant Alerts below reads the "Notify me" the section above
    /// changes. Built as the section built it before, reading nothing until it appears, and
    /// built again when the organizations change while the page is open.
    @State private var model: NotificationsSettingsModel?

    /// The app's relay is `RelayCoordinator.shared`, and iOS is asked before notifications
    /// go on; a test gives its own of each.
    init(notificationTenants: [NotificationTenant], notificationsStore: (any NotificationPreferencesStoring)?,
         isPro: Bool, isDemo: Bool, relay: RelayCoordinator? = nil, askToNotify: (@MainActor () async -> Bool)? = nil) {
        let relay = relay ?? .shared
        self.notificationTenants = notificationTenants
        self.notificationsStore = notificationsStore
        self.isPro = isPro
        self.isDemo = isDemo
        self.relay = relay
        self.askToNotify = askToNotify
        _model = State(initialValue: Self.makeModel(tenants: notificationTenants, store: notificationsStore,
                                                    isDemo: isDemo, relay: relay, askToNotify: askToNotify))
    }

    /// Nil when there is nothing to offer: no store, or no organization, as when the
    /// organization has turned Notifications off.
    private static func makeModel(tenants: [NotificationTenant], store: (any NotificationPreferencesStoring)?,
                                  isDemo: Bool, relay: RelayCoordinator,
                                  askToNotify: (@MainActor () async -> Bool)?) -> NotificationsSettingsModel? {
        guard let store, !tenants.isEmpty else { return nil }
        // Removing the last break-glass account may clear the organization's list on Kainor's
        // alert service (V2.1-PLAN.md, item 6). Never in demo, and nothing of Instant alerts.
        var clears: (@MainActor (_ tenantId: String, _ own: [String]) -> Bool)?
        if !isDemo {
            clears = { tenant, own in relay.clearsBreakGlassList(of: tenant, leaving: own) }
        }
        return NotificationsSettingsModel(tenants: tenants, store: store, clearsOrganizationList: clears,
                                          instantAlerts: isDemo ? nil : relay, askToNotify: askToNotify)
    }

    var body: some View {
        Form {
            // Decided on every redraw, as before the page kept one model: the organizations
            // go to none when the organization turns Notifications off, and the rows go with them.
            if let model, !notificationTenants.isEmpty {
                NotificationsSettingsSection(model: model, isPro: isPro, isDemo: isDemo)
                    .id(ObjectIdentifier(model))
            }
            DigestAlertsSection(isPro: isPro, isDemo: isDemo)
            RelaySettingsSection(isPro: isPro, isDemo: isDemo, notificationsOn: notificationsOn,
                                 organizationLabel: actingOn?.label, shownHere: shownHere, relay: relay)
        }
        .navigationTitle("Notifications")
        .onChange(of: notificationTenants) {
            model = Self.makeModel(tenants: notificationTenants, store: notificationsStore, isDemo: isDemo,
                                   relay: relay, askToNotify: askToNotify)
        }
    }

    /// The organization Instant alerts act on, as Notifications lists it: the person's own (D1).
    private var actingOn: NotificationTenant? {
        guard let tenant = relay.actingOnTenant else { return nil }
        return notificationTenants.first { $0.id.lowercased() == tenant }
    }

    /// Whether "Notify me" is on there.
    private var notificationsOn: Bool {
        guard let model, let actingOn else { return false }
        return model.prefs(for: actingOn).enabled
    }

    /// What this phone shows as Instant alerts there, from the choices above. Never in demo.
    private var shownHere: (text: String, warning: Bool)? {
        guard !isDemo, let model, let actingOn else { return nil }
        return relay.shownHere(for: actingOn.id, in: model.preferences)
    }
}
