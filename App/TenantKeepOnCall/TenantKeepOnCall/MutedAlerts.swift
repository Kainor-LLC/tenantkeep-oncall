import SwiftUI
import UserNotifications
import RelayKit

// Instant alerts of a kind the person turned off arrive as a quiet stub on their own thread
// (`RelayStub.quiet`, V2.1-ITEM11-PLAN.md): no sound, passive, nothing from the alert. They
// say only that something was quieted, so the app clears them when it comes to the front.
// Nothing else on the phone is touched: not the alerts that showed, not the app's own
// notifications.

/// The notifications already on the phone, as much as clearing the quiet ones needs. The
/// notification center in the app; a stand-in in a test.
protocol DeliveredNotifications: AnyObject {
    /// Each delivered notification's identifier and thread.
    func deliveredThreads() async -> [(identifier: String, thread: String)]
    func removeDelivered(withIdentifiers identifiers: [String])
}

extension UNUserNotificationCenter: DeliveredNotifications {
    func deliveredThreads() async -> [(identifier: String, thread: String)] {
        await deliveredNotifications().map { ($0.request.identifier, $0.request.content.threadIdentifier) }
    }

    func removeDelivered(withIdentifiers identifiers: [String]) {
        removeDeliveredNotifications(withIdentifiers: identifiers)
    }
}

enum MutedAlerts {
    static let thread = RelayStub.quiet.threadIdentifier

    /// Removes the delivered notifications on the quiet thread, and only those.
    static func clear(in center: DeliveredNotifications) async {
        let quieted = await center.deliveredThreads().filter { $0.thread == thread }.map(\.identifier)
        guard !quieted.isEmpty else { return }
        center.removeDelivered(withIdentifiers: quieted)
    }

    /// How a notification on `thread` is presented while the app is in front: not at all for
    /// a quiet stub, which would otherwise slide down as a banner (loop 2 review, R1-1), and
    /// as a banner and in the list for everything else, as before.
    static func presentation(forThread thread: String) -> UNNotificationPresentationOptions {
        thread == Self.thread ? [] : [.banner, .list]
    }
}

/// Clears the quiet stubs each time the scene becomes active, the launch included. Its own
/// modifier, reading the scene phase itself, so the root does not redraw.
struct MutedAlertsClearing: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        content
            .onChange(of: scenePhase, initial: true) { _, phase in
                guard phase == .active else { return }
                Task { await MutedAlerts.clear(in: UNUserNotificationCenter.current()) }
            }
    }
}
