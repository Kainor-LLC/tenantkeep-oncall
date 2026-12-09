import XCTest
import AuthKit
import DiagnosticsKit
@testable import TenantKeepOnCall

// A4, from A3b R1-5 and R1-4: the organization picker's "Customer Organizations" section and
// its wiring, and a refused customer switch in the diagnostics report.
//
// The picker's sections are read from `TenantSwitcherView.sections`, which its body draws
// from, and the wiring from `AppRootModel.liveTenantSwitcher()`, which the live shell builds
// the picker with. A refused switch is read back from the process's diagnostics recorder.
// What no test reaches: SwiftUI drawing the sections.

@MainActor
final class TenantSwitcherCustomerSectionTests: A4RootTestCase {

    func testTheSectionsUnderEachSource() {
        XCTAssertEqual(TenantSwitcherView.sections(customersUnavailable: true, hasFailure: false),
                       [.current, .customersUnavailable])
        XCTAssertEqual(TenantSwitcherView.sections(customersUnavailable: true, hasFailure: true),
                       [.current, .customersUnavailable], "nothing to add, switch to or forget")
        XCTAssertEqual(TenantSwitcherView.sections(customersUnavailable: false, hasFailure: false),
                       [.current, .add, .saved, .explanation])
        XCTAssertEqual(TenantSwitcherView.sections(customersUnavailable: false, hasFailure: true),
                       [.current, .add, .failure, .saved, .explanation])
    }

    func testThePickerIsBuiltWithCustomersUnavailableUnderTheOrganizationsOwn() async throws {
        let organization = try await makeWindow(saved: try organization(), live: true)
        let picker = organization.root.liveTenantSwitcher()
        XCTAssertTrue(picker.customersUnavailable)
        XCTAssertEqual(picker.homeTenantId.lowercased(), a4Home)
        XCTAssertEqual(TenantSwitcherView.sections(customersUnavailable: picker.customersUnavailable, hasFailure: false),
                       [.current, .customersUnavailable])

        let kainors = try await makeWindow(live: true)
        XCTAssertFalse(kainors.root.liveTenantSwitcher().customersUnavailable)
    }

    /// The picker's switch goes through the root: under the organization's own, a customer
    /// is refused before the sign-in manager is asked.
    func testThePickersSwitchIsTheRootsAndRefusesACustomer() async throws {
        let window = try await makeWindow(saved: try organization(), live: true)
        let answer = await window.root.liveTenantSwitcher().switchTo(a4Customer)
        XCTAssertEqual(answer, .failed(RegistrationSource.customersUnavailable))
        let switches = await window.signIn.switches
        XCTAssertEqual(switches, [])
    }

    func testARefusedCustomerSwitchIsRecordedByKindWithNoTenant() async throws {
        let window = try await makeWindow(saved: try organization(), live: true)
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))

        _ = await window.root.switchTenant(to: a4Customer)

        let added = await DiagnosticsRecorder.shared.recentEvents().filter { !before.contains($0.id) }
        let refused = added.filter { $0.operation == .tenantSwitch }
        XCTAssertEqual(refused.map(\.outcome), [.customersUnavailable])
        XCTAssertFalse(refused.first?.reportLine.contains(a4Customer) ?? true, "the customer is not recorded")
    }

    func testWithTenantKeepsRegistrationsNoRefusalIsRecorded() async throws {
        let window = try await makeWindow(live: true)
        let before = Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))

        let answer = await window.root.switchTenant(to: a4Customer)

        XCTAssertEqual(answer, .switched)
        let added = await DiagnosticsRecorder.shared.recentEvents().filter { !before.contains($0.id) }
        XCTAssertFalse(added.contains { $0.outcome == .customersUnavailable })
    }

    /// The sign-in manager's own refusal, reaching the switch's failure record, is the same
    /// kind, not unknown.
    func testTheManagersOwnRefusalIsTheSameKind() {
        XCTAssertEqual(AppRootModel.outcome(for: RegistrationSource.customersUnavailable), .customersUnavailable)
        XCTAssertEqual(AppRootModel.outcome(for: RegistrationSource.customersUnavailable, urlErrorCode: nil),
                       .customersUnavailable)
        XCTAssertEqual(AppRootModel.outcome(for: .underlying("something else")), .unknown)
    }
}
