import Foundation
import UIKit
import SwiftUI
import UserNotifications
import ManagedConfigKit

// Notify me of replies (release 2.2, loop F7b): the app's part. The switch, the sends and the
// organization's off are `FeedbackPush`, in FeedbackKit (loop F6a); here are the app's one,
// on the seventh Keychain item, this build's service address and Apple's push registration,
// the route a tapped reply takes, and the notification delegate.

extension FeedbackPush {
    /// The app's, on the seventh Keychain item and this build's service address.
    static let shared = FeedbackPush.live()

    /// The routes are always this build's. A test gives its own item, App Attest and sender
    /// (loop FS1c, FS1b's review note R1-2), to see the address the routes hand the sender.
    static func live(store: (any FeedbackRecordStoring)? = nil, attest: (any FeedbackAttesting)? = nil,
                     makeSender: (@MainActor (URL) -> FeedbackSender)? = nil) -> FeedbackPush {
        let attest = attest ?? DeviceAppAttest()
        let supported = attest.isSupported
        return FeedbackPush(store: store ?? KeychainFeedbackStore(), route: {
            FeedbackRoute.decide(feedbackDisabled: ManagedConfigStore.shared.config.feedbackDisabled,
                                 serviceAddress: FeedbackRoute.bundledAddress, attestSupported: supported)
        }, serviceBase: {
            if case .inApp(let base) = FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: FeedbackRoute.bundledAddress,
                                                            attestSupported: supported) { return base }
            return nil
        }, makeSender: makeSender ?? { FeedbackSender(base: $0, attest: attest, store: KeychainFeedbackStore()) },
        // The same rule as Instant alerts': an Xcode build's address is Apple's sandbox's.
        environment: RelayCoordinator.environment,
        notificationStatus: { await UNUserNotificationCenter.current().notificationSettings().authorizationStatus },
        askToNotify: { await AlertsRunner.requestAuthorization() },
        register: { UIApplication.shared.registerForRemoteNotifications() })
    }
}

/// A tapped notification of a reply, until a window opens its thread.
@MainActor
enum FeedbackReplyRoute {
    /// Kept as well as posted: a tap that launches the app arrives before any window listens.
    static var pending: String?

    /// Takes a tapped notification. True when it was a reply's, which is then opened.
    static func tapped(_ userInfo: [AnyHashable: Any]) -> Bool {
        guard let reference = FeedbackReplyNotification.reference(in: userInfo) else { return false }
        pending = reference
        NotificationCenter.default.post(name: FeedbackReplyNotification.open, object: reference)
        return true
    }

    /// The reference to open, once: the first window to ask takes it.
    static func take() -> String? {
        defer { pending = nil }
        return pending
    }

    /// The thread a window opens now for a tapped reply: the reference as this phone holds it
    /// (`held`), or nil. In the demo nothing is taken, so the tap waits until the demo ends; a
    /// reference this phone does not hold is taken and opens nothing.
    static func takeToOpen(inDemo: Bool, held: (String) -> String?) -> String? {
        guard !inDemo, let reference = take() else { return nil }
        return held(reference)
    }
}

/// Shows a reply's thread over whatever its window is showing: the app with nothing open, a
/// sheet such as Settings, or a sheet on a sheet (F7b R1-3). A sheet on the root view is not
/// presented while another sheet is up, so the thread is presented by the controller on top,
/// as `LinkNoticePresenter` does for a registration link's notice. A sheet already closing is
/// passed over, and a presentation still moving is waited for. The app lock is a window of its
/// own above this one, so the thread never shows over it.
@MainActor
final class FeedbackThreadPresenter {
    nonisolated deinit {} // DeinitPathTests

    /// The window this presenter shows in: the one `AppRootView` is drawn in.
    weak var window: UIWindow?

    init(window: UIWindow? = nil) { self.window = window }

    /// The controller the thread is presented by now, or nil while the window has none.
    func presenter() -> UIViewController? {
        guard var top = window?.rootViewController else { return nil }
        while let next = top.presentedViewController, !next.isBeingDismissed { top = next }
        return top
    }

    /// Opens the thread of a tapped reply once this window can show it (F7d, R2-2). Until the
    /// window has a controller to present from, the tap is left waiting rather than taken, so
    /// one that arrives before the window is ready opens when it is.
    func openPending(inDemo: Bool, held: (String) -> String?, animated: Bool = true) {
        guard presenter() != nil, let reference = FeedbackReplyRoute.takeToOpen(inDemo: inDemo, held: held) else { return }
        show(reference, animated: animated)
    }

    /// Presents the thread of `reference`, once any presentation under way has finished.
    func show(_ reference: String, animated: Bool = true) {
        guard let top = presenter() else { return }
        if let moving = top.transitionCoordinator ?? top.presentedViewController?.transitionCoordinator {
            moving.animate(alongsideTransition: nil) { [weak self] _ in self?.show(reference, animated: animated) }
            return
        }
        let host = UIHostingController(rootView: FeedbackThreadFromNotification(reference: reference, close: {}))
        host.rootView = FeedbackThreadFromNotification(reference: reference, close: { [weak host] in
            host?.dismiss(animated: true)
        })
        top.present(host, animated: animated)
    }
}

/// The app's notification delegate: a reply's notification is shown and opens its thread;
/// everything else goes to Instant alerts' delegate, unchanged.
final class AppNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    nonisolated deinit {} // DeinitPathTests
    static let shared = AppNotificationDelegate()

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        if FeedbackReplyNotification.reference(in: notification.request.content.userInfo) != nil { return [.banner, .list] }
        return await AlertsNotificationDelegate.shared.userNotificationCenter(center, willPresent: notification)
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        if FeedbackReplyRoute.tapped(response.notification.request.content.userInfo) { return }
        await AlertsNotificationDelegate.shared.userNotificationCenter(center, didReceive: response)
    }
}
