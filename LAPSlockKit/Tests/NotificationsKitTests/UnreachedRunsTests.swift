import XCTest
@testable import NotificationsKit

/// The background check pauses and asks for a sign-in only when Microsoft says one is
/// needed (fix 5a, CAE-PLAN.md, section 6). A run that cannot reach Microsoft only waits for
/// the next, and once several in a row could not, one line says so, so a break-glass monitor
/// never stops without a word. The run itself is in the app, where its tests run it; these
/// run the rule and the words it uses.
final class UnreachedRunsTests: XCTestCase {

    private let tenant = "22222222-2222-4222-8222-222222222222"

    func testTheNoticeComesOnceAfterSeveralRunsInARow() {
        var count = 0
        var notices: [Int] = []
        for run in 1 ... 7 {
            let (next, notice) = AlertSchedule.unreached(after: count)
            XCTAssertEqual(next, run)
            if notice { notices.append(run) }
            count = next
        }
        XCTAssertEqual(notices, [AlertSchedule.unreachedRunsBeforeNotice], "once for the stretch")
        XCTAssertGreaterThan(AlertSchedule.unreachedRunsBeforeNotice, 1, "one lost connection says nothing")
        // A run that gets through starts the count again, so a later stretch is said too.
        XCTAssertEqual(AlertSchedule.unreached(after: 0).count, 1)
    }

    func testTheWordsSayWhatHappenedAndAskForNothing() {
        let alert = AlertCopy.cannotReach(tenantId: tenant, label: "contoso.com")
        XCTAssertNil(alert.kind)
        XCTAssertNil(alert.moduleId)
        XCTAssertFalse(alert.timeSensitive)
        XCTAssertTrue(alert.body.hasPrefix("contoso.com: "))
        XCTAssertTrue(alert.title.contains("reach Microsoft"))
        for text in [alert.title, alert.body] {
            XCTAssertFalse(text.contains("\u{2014}"), text)
            XCTAssertFalse(text.contains("!"), text)
            XCTAssertFalse(text.lowercased().contains("sign in"), "no sign-in is asked for: " + text)
        }
        XCTAssertNotEqual(alert.threadIdentifier, AlertCopy.needsSignIn(tenantId: tenant, label: "contoso.com").threadIdentifier)
    }

    func testTheCountIsKeptPerTenantAndClearedWithIt() {
        let defaults = UserDefaults(suiteName: "unreached-" + UUID().uuidString)!
        let store = UserDefaultsLastSeenStore(defaults: defaults)
        XCTAssertEqual(store.unreachedRuns(tenantId: tenant), 0)
        store.setUnreachedRuns(2, tenantId: tenant.uppercased())
        store.setUnreachedRuns(1, tenantId: "other")
        XCTAssertEqual(store.unreachedRuns(tenantId: tenant), 2)
        store.setUnreachedRuns(0, tenantId: tenant)
        XCTAssertEqual(store.unreachedRuns(tenantId: tenant), 0)
        XCTAssertEqual(store.unreachedRuns(tenantId: "other"), 1)
        store.clearChecks(tenantId: "other")
        XCTAssertEqual(store.unreachedRuns(tenantId: "other"), 0)
    }
}
