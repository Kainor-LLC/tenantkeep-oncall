import XCTest
@testable import SubscriptionKit

final class EarlyPriceTests: XCTestCase {

    private func date(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int, _ second: Int = 0, in zone: TimeZone) throws -> Date {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        return try XCTUnwrap(calendar.date(from: DateComponents(year: year, month: month, day: day, hour: hour, minute: minute, second: second)))
    }

    private let zones: [TimeZone] = [
        TimeZone(identifier: "America/Los_Angeles")!,
        TimeZone(identifier: "Europe/London")!,
        TimeZone(identifier: "Asia/Tokyo")!,
        TimeZone(identifier: "Pacific/Kiritimati")!,
    ]

    func test_theEndIsFebruaryFirstAtMidnight() {
        XCTAssertEqual(EarlyPrice.endsAt, DateComponents(year: 2027, month: 2, day: 1, hour: 0, minute: 0, second: 0))
    }

    func test_shownOnJanuary31At2359_goneOnFebruary1At0000_inThePersonsZone() throws {
        let free = SubscriptionEntitlement.none
        for zone in zones {
            let lastMinute = try date(2027, 1, 31, 23, 59, in: zone)
            let lastSecond = try date(2027, 1, 31, 23, 59, 59, in: zone)
            let midnight = try date(2027, 2, 1, 0, 0, in: zone)
            XCTAssertEqual(EarlyPrice.line(for: free, at: lastMinute, timeZone: zone), EarlyPrice.line, zone.identifier)
            XCTAssertEqual(EarlyPrice.line(for: free, at: lastSecond, timeZone: zone), EarlyPrice.line, zone.identifier)
            XCTAssertNil(EarlyPrice.line(for: free, at: midnight, timeZone: zone), zone.identifier)
            XCTAssertNil(EarlyPrice.line(for: free, at: midnight.addingTimeInterval(86_400 * 400), timeZone: zone), zone.identifier)
        }
    }

    func test_theBoundaryFollowsTheZone() throws {
        // February 1 00:00 in Tokyo is still January 31 in Los Angeles.
        let tokyo = TimeZone(identifier: "Asia/Tokyo")!
        let losAngeles = TimeZone(identifier: "America/Los_Angeles")!
        let tokyoMidnight = try date(2027, 2, 1, 0, 0, in: tokyo)
        XCTAssertFalse(EarlyPrice.isRunning(at: tokyoMidnight, timeZone: tokyo))
        XCTAssertTrue(EarlyPrice.isRunning(at: tokyoMidnight, timeZone: losAngeles))
    }

    func test_shownToday() throws {
        let zone = TimeZone(identifier: "America/New_York")!
        XCTAssertEqual(EarlyPrice.line(for: .none, at: try date(2026, 12, 9, 12, 0, in: zone), timeZone: zone), EarlyPrice.line)
    }

    func test_notShownToASubscriber() throws {
        let zone = TimeZone(identifier: "America/New_York")!
        let before = try date(2027, 1, 31, 23, 59, in: zone)
        for product in SubscriptionProduct.allCases {
            XCTAssertNil(EarlyPrice.line(for: SubscriptionEntitlement(activeProducts: [product]), at: before, timeZone: zone), product.rawValue)
        }
        XCTAssertNil(EarlyPrice.line(for: SubscriptionEntitlement(activeProducts: Set(SubscriptionProduct.allCases)), at: before, timeZone: zone))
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
