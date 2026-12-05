import XCTest
import RelayKit
@testable import TenantKeepOnCall

// Coming to the front clears the quiet stubs of Instant alerts of a kind turned off, and
// nothing else (V2.1-ITEM11-PLAN.md, loop 2). Run on a stand-in for the notification center,
// never the simulator's own.

private final class StandInCenter: DeliveredNotifications {
    var delivered: [(identifier: String, thread: String)]
    var removeCalls: [[String]] = []

    init(_ delivered: [(identifier: String, thread: String)]) { self.delivered = delivered }

    func deliveredThreads() async -> [(identifier: String, thread: String)] { delivered }

    func removeDelivered(withIdentifiers identifiers: [String]) {
        removeCalls.append(identifiers)
        delivered.removeAll { identifiers.contains($0.identifier) }
    }
}

@MainActor
final class MutedAlertsClearingTests: XCTestCase {

    func testOnlyTheQuietThreadIsCleared() async {
        let center = StandInCenter([
            ("a", "relay-muted"),
            ("b", "relay-c0ffee00-1111-2222-3333-444455556666"),
            ("c", "relay-muted"),
            ("d", ""),
            ("e", "pim-approvals"),
            ("f", "relay-muted-not"),
        ])
        await MutedAlerts.clear(in: center)
        XCTAssertEqual(center.removeCalls, [["a", "c"]])
        XCTAssertEqual(center.delivered.map(\.identifier), ["b", "d", "e", "f"])
    }

    func testTheThreadIsTheStubsThread() {
        XCTAssertEqual(MutedAlerts.thread, RelayStub.quiet.threadIdentifier)
        XCTAssertEqual(MutedAlerts.thread, "relay-muted")
    }

    func testNothingQuietedRemovesNothing() async {
        let center = StandInCenter([("b", "relay-c0ffee00-1111-2222-3333-444455556666")])
        await MutedAlerts.clear(in: center)
        XCTAssertTrue(center.removeCalls.isEmpty)
    }
}
