import XCTest
import AuthKit
@testable import DeviceActionsKit

// M4: the shared client's end of the session reaches this module's record read as its own
// `sessionEnded`, with where it was heard, not as consent required.

final class DeviceActionsSessionEndedTests: XCTestCase {
    func testTheClientsEndIsThisModulesEndNotConsentRequired() {
        for heard in [SessionEndHeard.home, .customer("Contoso"), .customer(nil)] {
            let mapped = DeviceActionsError(GraphError.sessionEnded(heard))
            XCTAssertEqual(mapped, .sessionEnded(heard))
            XCTAssertEqual(mapped.sessionEndHeard, heard)
            XCTAssertEqual(SessionEndHeard.carried(by: mapped), heard)
        }
        XCTAssertEqual(DeviceActionsError(GraphError.consentRequired), .consentRequired, "consent required is unchanged")
        XCTAssertNil(DeviceActionsError.consentRequired.sessionEndHeard)
    }
}
