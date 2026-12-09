import Foundation

/// The early price line on the Pro and MSP purchase rows (decided by Connor 2026-12-09).
///
/// The line names no amount. The price on the row is StoreKit's, live, and this module never
/// holds one: an amount written here would be wrong the day App Store Connect changes it.
///
/// The line goes away by itself at `endsAt`, read in the person's own time zone, so no app
/// update is needed to take it down.
public enum EarlyPrice {

    /// When the early price ends: 1 February 2027 at 00:00, in the person's time zone. The
    /// one place the date is written.
    public static let endsAt = DateComponents(year: 2027, month: 2, day: 1, hour: 0, minute: 0, second: 0)

    /// The words under each plan while the early price runs.
    public static let line = "Early price. Subscribe by January 31 and keep this price for as long as you stay subscribed."

    /// Whether the early price is still running at `now`, read in `timeZone`.
    public static func isRunning(at now: Date, timeZone: TimeZone = .current) -> Bool {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        guard let end = calendar.date(from: endsAt) else { return false }
        return now < end
    }

    /// The line for a purchase row, or nil when it is not shown: after `endsAt`, or to
    /// someone Apple already says is subscribed.
    public static func line(
        for entitlement: SubscriptionEntitlement,
        at now: Date,
        timeZone: TimeZone = .current
    ) -> String? {
        guard !entitlement.isActive, isRunning(at: now, timeZone: timeZone) else { return nil }
        return line
    }

    /// What VoiceOver reads for a purchase row: the plan, its introductory offer, the price
    /// with its period, then the early price line, in the order they are drawn.
    public static func rowAccessibilityLabel(
        displayName: String,
        introductoryOffer: String?,
        displayPrice: String,
        periodLabel: String,
        earlyPriceLine: String?
    ) -> String {
        var parts = [displayName]
        if let introductoryOffer { parts.append(introductoryOffer) }
        parts.append(periodLabel.isEmpty ? displayPrice : displayPrice + " per " + periodLabel)
        if let earlyPriceLine { parts.append(earlyPriceLine) }
        return parts.joined(separator: ", ")
    }
}
