import XCTest
@testable import SubscriptionKit

final class EarlyPriceTests: XCTestCase {

    private let utc = TimeZone(identifier: "UTC")!

    private func date(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int, _ second: Int = 0, in zone: TimeZone) throws -> Date {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        return try XCTUnwrap(calendar.date(from: DateComponents(year: year, month: month, day: day, hour: hour, minute: minute, second: second)))
    }

    /// The line for someone who could buy: the App Store has answered, no subscription, no
    /// organization licence.
    private func lineForABuyer(at now: Date, endsAt: Date = EarlyPrice.endsAt) -> String? {
        EarlyPrice.line(subscription: .none, appStoreHasAnswered: true, isPro: false, at: now, endsAt: endsAt)
    }

    func test_theEndIsJanuary31At1000UTC() throws {
        XCTAssertEqual(EarlyPrice.endsAt, try XCTUnwrap(ISO8601DateFormatter().date(from: "2027-01-31T10:00:00Z")))
        // Which is February 1 00:00 in UTC+14, the first zone to reach February 1.
        let plusFourteen = try XCTUnwrap(TimeZone(secondsFromGMT: 14 * 3600))
        XCTAssertEqual(EarlyPrice.endsAt, try date(2027, 2, 1, 0, 0, in: plusFourteen))
    }

    func test_goneBeforeFebruary1BeginsInAnyZone() throws {
        // Kiritimati (UTC+14), Tonga (UTC+13), New Zealand in daylight time (UTC+13) and Fiji
        // (UTC+12): the line is gone by the first instant of February 1 in each, and shown at
        // 23:59 on January 31 in Kiritimati.
        for identifier in ["Pacific/Kiritimati", "Pacific/Tongatapu", "Pacific/Auckland", "Pacific/Fiji"] {
            let zone = try XCTUnwrap(TimeZone(identifier: identifier), identifier)
            XCTAssertNil(lineForABuyer(at: try date(2027, 2, 1, 0, 0, in: zone)), identifier)
        }
        let kiritimati = try XCTUnwrap(TimeZone(identifier: "Pacific/Kiritimati"))
        XCTAssertEqual(lineForABuyer(at: try date(2027, 1, 31, 23, 59, in: kiritimati)), EarlyPrice.line)
        XCTAssertEqual(lineForABuyer(at: try date(2027, 1, 31, 23, 59, 59, in: kiritimati)), EarlyPrice.line)
    }

    func test_shownAt0959UTC_goneAt1000UTC() throws {
        XCTAssertEqual(lineForABuyer(at: try date(2027, 1, 31, 9, 59, in: utc)), EarlyPrice.line)
        XCTAssertEqual(lineForABuyer(at: try date(2027, 1, 31, 9, 59, 59, in: utc)), EarlyPrice.line)
        XCTAssertNil(lineForABuyer(at: try date(2027, 1, 31, 10, 0, in: utc)))
        XCTAssertNil(lineForABuyer(at: try date(2027, 1, 31, 11, 59, in: utc)), "the old 12:00 end no longer holds")
        XCTAssertNil(lineForABuyer(at: try date(2027, 1, 31, 10, 0, in: utc).addingTimeInterval(86_400 * 400)))
    }

    func test_theEndIsOneInstantWhateverTheZone() throws {
        // In Los Angeles 10:00 UTC is 02:00 on January 31, and the line is gone from then,
        // never kept to local midnight.
        let end = try date(2027, 1, 31, 10, 0, in: utc)
        let losAngeles = TimeZone(identifier: "America/Los_Angeles")!
        XCTAssertEqual(end, try date(2027, 1, 31, 2, 0, in: losAngeles))
        XCTAssertEqual(lineForABuyer(at: try date(2027, 1, 31, 1, 59, in: losAngeles)), EarlyPrice.line)
        XCTAssertNil(lineForABuyer(at: try date(2027, 1, 31, 2, 0, in: losAngeles)))
        XCTAssertNil(lineForABuyer(at: try date(2027, 1, 31, 23, 59, in: losAngeles)), "never kept to local midnight")
    }

    func test_shownToday() throws {
        let zone = TimeZone(identifier: "America/New_York")!
        XCTAssertEqual(lineForABuyer(at: try date(2026, 12, 9, 12, 0, in: zone)), EarlyPrice.line)
    }

    func test_notShownToASubscriber() throws {
        let before = try date(2027, 1, 31, 9, 59, in: utc)
        for product in SubscriptionProduct.allCases {
            XCTAssertNil(EarlyPrice.line(subscription: SubscriptionEntitlement(activeProducts: [product]),
                                         appStoreHasAnswered: true, isPro: false, at: before), product.rawValue)
            XCTAssertNil(EarlyPrice.line(subscription: SubscriptionEntitlement(activeProducts: [product]),
                                         appStoreHasAnswered: true, isPro: true, at: before), product.rawValue)
        }
        XCTAssertNil(EarlyPrice.line(subscription: SubscriptionEntitlement(activeProducts: Set(SubscriptionProduct.allCases)),
                                     appStoreHasAnswered: true, isPro: false, at: before))
    }

    func test_notShownToSomeoneProThroughAnOrganizationLicence() throws {
        // No Apple subscription, Pro all the same: the line is for people who could buy.
        let before = try date(2027, 1, 31, 9, 59, in: utc)
        XCTAssertNil(EarlyPrice.line(subscription: .none, appStoreHasAnswered: true, isPro: true, at: before))
        XCTAssertNil(EarlyPrice.line(subscription: .none, appStoreHasAnswered: false, isPro: true, at: before))
    }

    func test_waitsForTheAppStoresAnswer() throws {
        let before = try date(2027, 1, 31, 9, 59, in: utc)
        XCTAssertNil(EarlyPrice.line(subscription: .none, appStoreHasAnswered: false, isPro: false, at: before),
                     "before the App Store answers, none means not yet asked")
        XCTAssertEqual(EarlyPrice.line(subscription: .none, appStoreHasAnswered: true, isPro: false, at: before), EarlyPrice.line)
    }

    func test_aGivenEndIsHonoured() {
        let now = Date()
        XCTAssertEqual(lineForABuyer(at: now, endsAt: now.addingTimeInterval(1)), EarlyPrice.line)
        XCTAssertNil(lineForABuyer(at: now, endsAt: now))
    }

    func test_theLineNamesNoAmount() {
        XCTAssertEqual(EarlyPrice.line, "Early price. Subscribe by January 31 and keep this price for as long as you stay subscribed.")
        let digitsOutsideTheDate = EarlyPrice.line.replacingOccurrences(of: "January 31", with: "")
        XCTAssertNil(digitsOutsideTheDate.rangeOfCharacter(from: .decimalDigits), "no amount in the line")
        for symbol in ["$", "€", "£", "¥", "USD"] {
            XCTAssertFalse(EarlyPrice.line.contains(symbol), symbol)
        }
        XCTAssertFalse(EarlyPrice.line.contains("\u{2014}"), "no em dash")
    }

    func test_voiceOverReadsTheLineAfterThePrice() {
        XCTAssertEqual(
            EarlyPrice.rowAccessibilityLabel(displayName: "TenantKeep Pro", introductoryOffer: "1 month free",
                                             displayPrice: "$2.99", periodLabel: "month", earlyPriceLine: EarlyPrice.line),
            "TenantKeep Pro, 1 month free, $2.99 per month, " + EarlyPrice.line)
        XCTAssertEqual(
            EarlyPrice.rowAccessibilityLabel(displayName: "TenantKeep MSP", introductoryOffer: nil,
                                             displayPrice: "$49.99", periodLabel: "year", earlyPriceLine: nil),
            "TenantKeep MSP, $49.99 per year")
        XCTAssertEqual(
            EarlyPrice.rowAccessibilityLabel(displayName: "TenantKeep MSP", introductoryOffer: nil,
                                             displayPrice: "$49.99", periodLabel: "", earlyPriceLine: EarlyPrice.line),
            "TenantKeep MSP, $49.99, " + EarlyPrice.line)
    }
}
