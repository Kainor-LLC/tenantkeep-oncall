import Foundation

// Instant alerts follow the kinds turned off (V2.1-ITEM11-PLAN.md, approved by Connor on
// 2026-12-03). The alert service sends every kind it watches; the phone decides what shows.
// The app works out which kinds to quiet for each organization and records them in the
// relay's Keychain item (the sixth, `RelayState.quiet`), which the notification extension
// already reads. The extension, after opening an alert, asks `RelayDisplay.decide` what to
// do with it.
//
// This lives in RelayKit because the extension links RelayKit and nothing else, so the
// inputs here are plain values rather than NotificationsKit's or ManagedConfigKit's types.

public enum QuietKinds {
    /// The kinds the alert service sends, by the names it sends them under. They match the
    /// raw values of NotificationsKit's `AlertKind` and `watch/function/TenantWatch.cs`.
    /// Only these can be quieted: a kind not listed here always shows.
    public static let relayed: Set<String> = ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]

    public static let breakGlass = "breakGlassSignIn"

    /// The kinds to quiet for one organization.
    ///
    /// - `notifyMe`: the organization's Notify me switch. With it off, nothing is quieted:
    ///   the person turned the phone's own checks off, not Instant alerts.
    /// - `kindsOn`: the kinds switched on for the organization, by raw value.
    /// - `breakGlassNamedThroughIntune`: the organization names break-glass accounts through
    ///   managed configuration (`breakGlass.upns`) for this organization. Then a break-glass
    ///   sign-in is never quieted, whatever the switch says.
    ///
    /// A kind is quieted only while Notify me is on and the kind is off. Sorted, so the same
    /// choice is written the same way every time.
    public static func toQuiet(notifyMe: Bool, kindsOn: Set<String>, breakGlassNamedThroughIntune: Bool) -> [String] {
        guard notifyMe else { return [] }
        return relayed
            .subtracting(kindsOn)
            .filter { !(breakGlassNamedThroughIntune && $0 == breakGlass) }
            .sorted()
    }
}

/// What the notification extension does with an alert it has opened.
public enum RelayDisplay: Sendable, Equatable {
    /// Shown as it is today.
    case show
    /// Replaced by `RelayStub.quiet`: no sound, passive, nothing from the alert.
    case quiet
    /// Not shown at all. Only once Apple grants the filtering entitlement.
    case drop

    /// Whether this build holds `com.apple.developer.usernotifications.filtering`, which lets
    /// the extension drop a notification. Not granted yet, so off.
    public static let filteringEntitled = false

    /// The choice for an alert of `kind` from `tenant`, given the stored quiet kinds. An
    /// organization with no entry, or a kind it has not quieted, or a kind the service is not
    /// known to send, shows. A quieted kind is dropped only when `canFilter` is true.
    public static func decide(kind: String, tenant: String, quiet: [String: [String]]?, canFilter: Bool = filteringEntitled) -> RelayDisplay {
        guard QuietKinds.relayed.contains(kind),
              let kinds = quiet?[tenant.lowercased()], kinds.contains(kind) else { return .show }
        return canFilter ? .drop : .quiet
    }
}

/// What a stub notification says in place of an alert, as data, so the extension only copies
/// it onto the notification and a test can check it.
public struct RelayStub: Sendable, Equatable {
    public var title: String
    public var body: String
    public var threadIdentifier: String
    /// Always empty: a tap opens the app and nothing from the alert travels with it.
    public var userInfo: [String: String]
    /// True for `.passive`: delivered to the list without lighting the screen.
    public var passive: Bool
    public var sound: Bool

    /// An alert of a kind the person turned off, styled on the repeat notice: no sound,
    /// passive, and grouped in its own thread so the app can clear them together.
    public static let quiet = RelayStub(
        title: "TenantKeep",
        body: "An Instant alert arrived for a kind you turned off.",
        threadIdentifier: "relay-muted",
        userInfo: [:],
        passive: true,
        sound: false)
}

/// The parts of a notification the extension writes after opening an alert. The extension's
/// `UNMutableNotificationContent` conforms; RelayKit links Foundation, CryptoKit and Security
/// only, so it names the fields here instead of importing UserNotifications, and a test can
/// run the steps on a plain object.
public protocol RelayNotificationContent: AnyObject {
    var title: String { get set }
    var subtitle: String { get set }
    var body: String { get set }
    var threadIdentifier: String { get set }
    var userInfo: [AnyHashable: Any] { get set }
    /// No sound.
    func silence()
    /// The passive interruption level: into the list without lighting the screen.
    func makePassive()
}

public enum RelayPresenter {
    /// Writes an opened alert onto the notification and returns what the extension does with
    /// it. The quiet choice comes first, before anything from the alert is written, so a
    /// quieted alert carries none of its words, its lateness or its link.
    ///
    /// - `.show`: the alert as allowed by `detail`, exactly as the extension showed every
    ///   alert before kinds could be quieted.
    /// - `.quiet`: `RelayStub.quiet`, with no subtitle, no sound and the passive level.
    /// - `.drop`: everything cleared; the extension hands iOS empty content, which is how an
    ///   extension holding the filtering entitlement drops a notification. Only reachable
    ///   when `canFilter` is true, which this build never is.
    @discardableResult
    public static func present(_ alert: RelayAlert, on content: some RelayNotificationContent,
                               detail: NotificationDetail, quiet: [String: [String]]?,
                               canFilter: Bool = RelayDisplay.filteringEntitled,
                               now: Date = Date()) -> RelayDisplay {
        let display = RelayDisplay.decide(kind: alert.kind, tenant: alert.tenant, quiet: quiet, canFilter: canFilter)
        switch display {
        case .show:
            let shown = detail.shown(title: alert.title, body: alert.body)
                ?? (NotificationDetail.withheldTitle, NotificationDetail.withheldBody)
            content.title = shown.0
            content.body = shown.1
            if detail == .full, let late = alert.lateness(now: now) { content.subtitle = late }
            content.threadIdentifier = "relay-" + alert.tenant
            var info: [AnyHashable: Any] = ["tenantId": alert.tenant, "relayKind": alert.kind]
            if let link = alert.link { info["link"] = link }
            content.userInfo = info
        case .quiet:
            let stub = RelayStub.quiet
            content.title = stub.title
            content.subtitle = ""
            content.body = stub.body
            content.threadIdentifier = stub.threadIdentifier
            content.userInfo = stub.userInfo
            if !stub.sound { content.silence() }
            if stub.passive { content.makePassive() }
        case .drop:
            content.title = ""
            content.subtitle = ""
            content.body = ""
            content.userInfo = [:]
        }
        return display
    }
}
