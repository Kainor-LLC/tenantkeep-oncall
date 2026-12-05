import XCTest
@testable import TenantPulseKit

// A Message Center post whose action date has passed says so in words (Connor's iPhone,
// 2026-12-01: a past date read "Due Jul 31, 2026" like a future one). The day is taken in
// the device's calendar and time zone, the day the row shows, so each test names its own.

final class MessageOverdueTests: XCTestCase {

    private func calendar(_ zone: String) throws -> Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try XCTUnwrap(TimeZone(identifier: zone))
        return calendar
    }

    private let english = Locale(identifier: "en_US")

    private func instant(_ iso: String) throws -> Date {
        try XCTUnwrap(ISO8601DateFormatter().date(from: iso))
    }

    private func post(due: Date?) -> ServiceMessage {
        ServiceMessage(id: "MC1", title: "t", category: "preventOrFixIssue", isMajorChange: false,
                       actionRequiredByDateTime: due, lastModifiedDateTime: nil)
    }

    func test_beforeOnAndAfterToday() throws {
        let utc = try calendar("UTC")
        let due = post(due: try instant("2026-07-31T07:00:00Z"))
        let dayBefore = try instant("2026-07-30T12:00:00Z")
        let sameDay = try instant("2026-07-31T18:00:00Z")
        let dayAfter = try instant("2026-08-01T09:00:00Z")

        XCTAssertFalse(due.isOverdue(now: dayBefore, calendar: utc))
        XCTAssertEqual(due.dueLabel(now: dayBefore, calendar: utc, locale: english), "Due Jul 31, 2026")
        XCTAssertEqual(due.actionByLabel(now: dayBefore, calendar: utc, locale: english), "Jul 31, 2026")

        XCTAssertFalse(due.isOverdue(now: sameDay, calendar: utc), "due today, and later in the day than its time, is not overdue")
        XCTAssertEqual(due.dueLabel(now: sameDay, calendar: utc, locale: english), "Due Jul 31, 2026")

        XCTAssertTrue(due.isOverdue(now: dayAfter, calendar: utc))
        XCTAssertEqual(due.dueLabel(now: dayAfter, calendar: utc, locale: english), "Overdue, due Jul 31, 2026")
        XCTAssertEqual(due.actionByLabel(now: dayAfter, calendar: utc, locale: english), "Jul 31, 2026, overdue")
    }

    func test_aroundMidnight() throws {
        let utc = try calendar("UTC")
        let due = post(due: try instant("2026-07-31T00:00:00Z"))
        XCTAssertFalse(due.isOverdue(now: try instant("2026-07-31T23:59:59Z"), calendar: utc), "the last second of the day it is due")
        XCTAssertTrue(due.isOverdue(now: try instant("2026-08-01T00:00:00Z"), calendar: utc), "the first second of the next day")

        let lateOnTheDay = post(due: try instant("2026-07-31T23:59:59Z"))
        XCTAssertTrue(lateOnTheDay.isOverdue(now: try instant("2026-08-01T00:00:01Z"), calendar: utc), "two seconds later, but a day later")
        XCTAssertFalse(lateOnTheDay.isOverdue(now: try instant("2026-07-31T00:00:00Z"), calendar: utc))
    }

    /// The same two instants across a time zone change: in UTC the action date was yesterday;
    /// in Los Angeles both are on July 31, so it is due today, and the row shows that day.
    func test_acrossATimeZoneChange() throws {
        let due = post(due: try instant("2026-07-31T20:00:00Z"))
        let now = try instant("2026-08-01T02:00:00Z")
        let utc = try calendar("UTC")
        let losAngeles = try calendar("America/Los_Angeles")
        let tokyo = try calendar("Asia/Tokyo")

        XCTAssertTrue(due.isOverdue(now: now, calendar: utc))
        XCTAssertEqual(due.dueLabel(now: now, calendar: utc, locale: english), "Overdue, due Jul 31, 2026")

        XCTAssertFalse(due.isOverdue(now: now, calendar: losAngeles))
        XCTAssertEqual(due.dueLabel(now: now, calendar: losAngeles, locale: english), "Due Jul 31, 2026")

        // In Tokyo the action date is August 1 and so is now.
        XCTAssertFalse(due.isOverdue(now: now, calendar: tokyo))
        XCTAssertEqual(due.dueLabel(now: now, calendar: tokyo, locale: english), "Due Aug 1, 2026")
    }

    func test_aFutureDateIsUnchangedAndNoDateIsNeverOverdue() throws {
        let utc = try calendar("UTC")
        let now = try instant("2026-12-01T10:00:00Z")
        let future = post(due: try instant("2027-01-15T07:00:00Z"))
        XCTAssertFalse(future.isOverdue(now: now, calendar: utc))
        XCTAssertEqual(future.dueLabel(now: now, calendar: utc, locale: english), "Due Jan 15, 2027")

        let none = post(due: nil)
        XCTAssertFalse(none.isOverdue(now: now, calendar: utc))
        XCTAssertNil(none.dueLabel(now: now, calendar: utc, locale: english))
        XCTAssertNil(none.actionByLabel(now: now, calendar: utc, locale: english))
    }

    /// The tag reads the same date the row showed before this change, in the device's own
    /// calendar, time zone and locale.
    func test_theDateIsTheOneTheRowShowed() throws {
        let due = try instant("2026-07-31T07:00:00Z")
        XCTAssertEqual(post(due: due).actionDay(), due.formatted(date: .abbreviated, time: .omitted))
        XCTAssertEqual(post(due: due).dueLabel(now: due.addingTimeInterval(-86_400)), "Due " + due.formatted(date: .abbreviated, time: .omitted))
    }
}
