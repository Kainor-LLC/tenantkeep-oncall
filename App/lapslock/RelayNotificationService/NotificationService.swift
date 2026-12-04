import UserNotifications
import Security
import RelayKit

// Decrypts a relayed TenantKeep Watch alert before iOS shows it. docs/RELAY-API.md, section 10.
//
// The relay sends a neutral placeholder with `mutable-content` and the encrypted envelope
// under `e`. This opens it with the phone's Secure Enclave key and the sender pinned for the
// tenant, and rewrites the notification. Anything that fails (wrong sender, wrong phone,
// tampering, a key rotated since, a repeat) is shown as a notice with no content, until
// Apple grants the filtering entitlement that lets it be dropped. Nothing decrypted is
// written anywhere except a day of alert ids.

final class NotificationService: UNNotificationServiceExtension {
    private var handler: ((UNNotificationContent) -> Void)?
    private var content: UNMutableNotificationContent?

    override func didReceive(_ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        handler = contentHandler
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        self.content = content
        guard let envelope = request.content.userInfo["e"] as? [String: Any],
              let enc = envelope["enc"] as? String, let ct = envelope["ct"] as? String else {
            contentHandler(content)
            return
        }
        let prefix = (Bundle.main.object(forInfoDictionaryKey: "TKAppIdentifierPrefix") as? String).flatMap { $0.isEmpty || $0.contains("$(") ? nil : $0 }
        let phone = RelayPhone(store: KeychainRelayStateStore(teamPrefix: prefix))
        let seenURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.kainor.tenantkeep.oncall")?.appendingPathComponent("relay-seen.json")
        do {
            let alert = try phone.open(enc: enc, ct: ct, seen: RelaySeenStore(url: seenURL))
            // What the organization's Intune policy lets a notification show. The app
            // writes it for this extension, which does not link Microsoft's SDK. An
            // extension cannot stop a notification that has already been sent, so where
            // the policy allows none, the app unregisters this phone instead and one that
            // was already on its way shows no details. While the organization has turned
            // Notifications off in TenantKeep, the app writes no details here too (Q10).
            //
            // A kind the person turned off for the organization is quieted before anything
            // from the alert is written (V2.1-ITEM11-PLAN.md): a stub with no sound, passive,
            // on the relay-muted thread the app clears when it comes to the front. Dropped
            // only once Apple grants the filtering entitlement, never in this build. So is a
            // security incident below the severity chosen for the organization (V2.1-PLAN.md,
            // item 16), with its own stub on the same thread.
            let detail = NotificationDetail.current()
            let display = RelayPresenter.present(alert, on: content, detail: detail, quiet: phone.quietKinds(),
                                                 incidentFloor: phone.incidentFloors())
            if display == .drop {
                contentHandler(UNNotificationContent())
                return
            }
        } catch RelayError.keychain(errSecInteractionNotAllowed) {
            // The phone has not been unlocked since it restarted, so the relay key cannot be
            // read yet. Not a forgery: keep the envelope, and the app opens it on a tap.
            Self.lockedSinceRestart(content, envelope: ["enc": enc, "ct": ct])
        } catch RelayError.duplicate {
            // The alert service tries an alert the relay did not take once more, with the same
            // sealed alert, and both copies can arrive. Not a forgery: said quietly, once.
            Self.repeated(content)
        } catch {
            Self.discard(content)
        }
        contentHandler(content)
    }

    override func serviceExtensionTimeWillExpire() {
        if let handler, let content {
            Self.discard(content)
            handler(content)
        }
    }

    static func lockedSinceRestart(_ content: UNMutableNotificationContent, envelope: [String: String]) {
        content.title = "TenantKeep"
        content.body = "An alert arrived before this iPhone was unlocked after a restart. Unlock and tap to read it."
        content.userInfo = ["e": envelope]
    }

    static func repeated(_ content: UNMutableNotificationContent) {
        content.title = "TenantKeep"
        content.body = "An alert arrived twice. It is shown once."
        content.userInfo = [:]
        content.interruptionLevel = .passive
        content.sound = nil
    }

    static func discard(_ content: UNMutableNotificationContent) {
        content.title = "TenantKeep"
        content.body = "An alert could not be verified and was discarded."
        content.userInfo = [:]
    }
}

// The fields RelayKit's `RelayPresenter` writes. UNMutableNotificationContent already has
// the five properties; the two calls set what RelayKit cannot name without UserNotifications.
extension UNMutableNotificationContent: @retroactive RelayNotificationContent {
    public func silence() { sound = nil }
    public func makePassive() { interruptionLevel = .passive }
}
