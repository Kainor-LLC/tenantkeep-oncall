import Foundation

/// The early price line on the Pro and MSP purchase rows (decided by Connor 2026-12-09).
///
/// The line names no amount. The price on the row is StoreKit's, live, and this module never
/// holds one: an amount written here would be wrong the day App Store Connect changes it.
///
/// The line goes away by itself at `endsAt`, so no app update is needed to take it down.
public enum EarlyPrice {

    /// When the line stops showing: 31 January 2027 at 10:00 UTC, one instant for everyone.
    /// The one place the end is written.
    ///
    /// **Not midnight in the person's own time zone, on purpose** (PR3b, R1-4). The line must
    /// never sit beside a price that is no longer the early one. Ending at local midnight would
    /// keep it up for most of a day in the western zones after February 1 had begun in the
    /// eastern ones, where the full price may already be in force. Losing the line for some
    /// hours of January 31 costs less than labelling a higher price "Early price".
    ///
    /// **10:00 UTC, not 12:00** (PR3c, PR3b's R2-1). 10:00 UTC is February 1 00:00 in UTC+14
    /// (Kiritimati), the first zone on Earth to reach February 1. 12:00 UTC is midnight only in
    /// UTC+12, and UTC+13 (New Zealand daylight time, Tonga, Samoa) and UTC+14 begin February 1
    /// one and two hours before it.
    public static let endsAt = Date(timeIntervalSince1970: 1_801_389_600)

    /// The words under each plan while the early price runs.
    public static let line = "Early price. Subscribe by January 31 and keep this price for as long as you stay subscribed."

    /// Whether the early price line may still show at `now`.
    public static func isRunning(at now: Date, endsAt: Date = EarlyPrice.endsAt) -> Bool {
        now < endsAt
    }

    /// The line for a purchase row, or nil when it is not shown. It is for someone who could
    /// buy at the early price, so it is not shown:
    /// - before the App Store has answered in this launch (`appStoreHasAnswered`), because
    ///   until then "no subscription" means not yet asked, and a subscriber would see it;
    /// - to someone Apple says is subscribed (`subscription`);
    /// - to someone who is Pro by any other route, an organization licence included
    ///   (`isPro`, the app's merged plan);
    /// - from `endsAt`.
    public static func line(
        subscription: SubscriptionEntitlement,
        appStoreHasAnswered: Bool,
        isPro: Bool,
        at now: Date,
        endsAt: Date = EarlyPrice.endsAt
    ) -> String? {
        guard appStoreHasAnswered,
              !subscription.isActive,
              !isPro,
              isRunning(at: now, endsAt: endsAt) else { return nil }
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
