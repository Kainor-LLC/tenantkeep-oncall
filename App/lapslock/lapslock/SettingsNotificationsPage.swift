import SwiftUI
import NotificationsKit

/// The app's own alerts, the Threat Digest's, and alerts relayed from the organization's
/// automation.
struct SettingsNotificationsPage: View {
    /// The organizations offered a switch, and where the choices are kept.
    let notificationTenants: [NotificationTenant]
    let notificationsStore: (any NotificationPreferencesStoring)?
    let isPro: Bool
    let isDemo: Bool

    var body: some View {
        Form {
            if let notificationsStore, !notificationTenants.isEmpty {
                NotificationsSettingsSection(
                    model: NotificationsSettingsModel(tenants: notificationTenants, store: notificationsStore,
                                                      clearsOrganizationList: clearsOrganizationList),
                    isPro: isPro,
                    isDemo: isDemo)
            }
            DigestAlertsSection(isPro: isPro, isDemo: isDemo)
            RelaySettingsSection(isPro: isPro, isDemo: isDemo)
        }
        .navigationTitle("Notifications")
    }

    /// Removing the last break-glass account may clear the organization's list on Kainor's
    /// alert service (V2.1-PLAN.md, item 6). Never in demo.
    private var clearsOrganizationList: (@MainActor (_ tenantId: String, _ own: [String]) -> Bool)? {
        guard !isDemo else { return nil }
        return { tenant, own in RelayCoordinator.shared.clearsBreakGlassList(of: tenant, leaving: own) }
    }
}
