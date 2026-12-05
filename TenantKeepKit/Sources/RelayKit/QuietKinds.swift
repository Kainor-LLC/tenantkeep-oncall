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
    public static let securityIncident = "securityIncident"

    /// The kinds to quiet for one organization.
    ///
    /// - `notifyMe`: the organization's Notify me switch, the one switch per organization
    ///   (decided by Connor 2026-12-04). With it off, every kind is quieted: nothing from
    ///   that organization notifies this phone, Instant alerts included.
    /// - `kindsOn`: the kinds switched on for the organization, by raw value. They apply
    ///   only while Notify me is on.
    /// - `breakGlassNamedThroughIntune`: the organization names break-glass accounts through
    ///   managed configuration (`breakGlass.upns`) for this organization. Then a break-glass
    ///   sign-in is never quieted, whatever either switch says.
    ///
    /// - `planAllows`: whether the plan allows notifications (they are part of Pro). While
    ///   it does not, every kind is quieted, a break-glass sign-in named through Intune
    ///   included, whatever the switches say, and the switches themselves are left as the
    ///   person set them, so the same call with the plan back gives their choice again
    ///   (decided by Connor 2026-12-04). The Intune exception overrides the person's
    ///   switches, not the plan: the phone's own break-glass check never ran without the
    ///   plan either, Intune list or not.
    ///
    /// A kind is quieted when the plan does not allow notifications, when Notify me is off,
    /// or when the kind is off. Sorted, so the same choice is written the same way every time.
    public static func toQuiet(notifyMe: Bool, kindsOn: Set<String>, breakGlassNamedThroughIntune: Bool,
                               planAllows: Bool = true) -> [String] {
        guard planAllows else { return relayed.sorted() }
        return relayed
            .subtracting(notifyMe ? kindsOn : [])
            .filter { !(breakGlassNamedThroughIntune && $0 == breakGlass) }
            .sorted()
    }

    /// The kinds to quiet for an organization removed from this phone: one still pinned, so
    /// its alerts still arrive and open, that is neither the person's own organization nor a
    /// saved customer any more. Every kind the service sends, as Notify me off writes them,
    /// with no break-glass exception: the person removed the organization, and its Intune
    /// configuration is not this phone's to read. Its pin is kept, so an alert from it still
    /// opens and is quieted, rather than failing as one that could not be verified.
    public static var forRemovedOrganization: [String] { relayed.sorted() }

    /// The lowest severity of security incident to show for one organization
    /// (V2.1-PLAN.md, item 16). `highOnly` is the organization's choice under the incidents
    /// switch. Like the kinds, it applies only while Notify me is on: with it off, nil, since
    /// `toQuiet` then quiets every security incident whatever its severity. High and medium
    /// is nil too: the service sends no lower severity, so no floor is needed.
    public static func incidentFloor(notifyMe: Bool, highOnly: Bool) -> RelayIncidentSeverity? {
        notifyMe && highOnly ? .high : nil
    }
}

/// What the notification extension does with an alert it has opened.
public enum RelayDisplay: Sendable, Equatable {
    /// Shown as it is today.
    case show
    /// Replaced by `RelayStub.quiet` or `RelayStub.belowSeverity`: no sound, passive, nothing
    /// from the alert.
    case quiet
    /// Not shown at all. Only once Apple grants the filtering entitlement.
    case drop

    /// Whether this build holds `com.apple.developer.usernotifications.filtering`, which lets
    /// the extension drop a notification. Not granted yet, so off.
    public static let filteringEntitled = false

    /// Why an alert is quieted.
    public enum Reason: Sendable, Equatable {
        /// Its kind is turned off for the organization.
        case kindOff
        /// A security incident below the severity the organization chose (V2.1-PLAN.md, item 16).
        case belowSeverity
    }

    /// The choice for an alert of `kind` from `tenant`, given the stored quiet kinds and
    /// incident severity floors. An organization with no entry, or a kind it has not
    /// quieted, or a kind the service is not known to send, shows. A security incident whose
    /// `severity` is below the organization's floor is quieted too; one with no severity, or
    /// one that cannot be read, shows. A quieted alert is dropped only when `canFilter` is true.
    public static func decide(kind: String, tenant: String, severity: RelayIncidentSeverity? = nil,
                              quiet: [String: [String]]?, incidentFloor: [String: RelayIncidentSeverity]? = nil,
                              canFilter: Bool = filteringEntitled) -> RelayDisplay {
        guard reason(kind: kind, tenant: tenant, severity: severity, quiet: quiet, incidentFloor: incidentFloor) != nil else { return .show }
        return canFilter ? .drop : .quiet
    }

    /// Why `decide` quiets the alert, or nil when it shows.
    public static func reason(kind: String, tenant: String, severity: RelayIncidentSeverity?,
                              quiet: [String: [String]]?, incidentFloor: [String: RelayIncidentSeverity]?) -> Reason? {
        guard QuietKinds.relayed.contains(kind) else { return nil }
        let key = tenant.lowercased()
        if let kinds = quiet?[key], kinds.contains(kind) { return .kindOff }
        if kind == QuietKinds.securityIncident, let floor = incidentFloor?[key], let severity, severity.isBelow(floor) {
            return .belowSeverity
        }
        return nil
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

    /// A security incident below the severity the person chose for the organization, styled
    /// and grouped as `quiet`. It does not say the severity or anything else from the alert.
    public static let belowSeverity = RelayStub(
        title: "TenantKeep",
        body: "An Instant alert arrived for a security incident below the severity you chose.",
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
    /// - `.quiet`: `RelayStub.quiet` for a kind turned off, or `RelayStub.belowSeverity` for
    ///   a security incident below the organization's floor, with no subtitle, no sound and
    ///   the passive level.
    /// - `.drop`: everything cleared; the extension hands iOS empty content, which is how an
    ///   extension holding the filtering entitlement drops a notification. Only reachable
    ///   when `canFilter` is true, which this build never is.
    @discardableResult
    public static func present(_ alert: RelayAlert, on content: some RelayNotificationContent,
                               detail: NotificationDetail, quiet: [String: [String]]?,
                               incidentFloor: [String: RelayIncidentSeverity]?,
                               canFilter: Bool = RelayDisplay.filteringEntitled,
                               now: Date = Date()) -> RelayDisplay {
        let reason = RelayDisplay.reason(kind: alert.kind, tenant: alert.tenant, severity: alert.severity,
                                         quiet: quiet, incidentFloor: incidentFloor)
        let display = RelayDisplay.decide(kind: alert.kind, tenant: alert.tenant, severity: alert.severity,
                                          quiet: quiet, incidentFloor: incidentFloor, canFilter: canFilter)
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
            let stub = reason == .belowSeverity ? RelayStub.belowSeverity : RelayStub.quiet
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
