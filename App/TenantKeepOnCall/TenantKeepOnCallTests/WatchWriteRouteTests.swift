import XCTest
import AuthKit
@testable import TenantKeepOnCall

// The watch's write routes (AUTH-5, the watch half; Q8). A request from the wrist that wakes
// the app in the background restores a sign-in manager of its own, which started with no
// write routes, so every write asked for its own registration: in an organization that
// approved only TenantKeep Actions, Approve and Activate from the wrist asked for an app it
// never approved. These run `WatchConnector.headlessStart`, the start of that session, with
// the manager stood in for, since an app test cannot sign in to make a real one.

@MainActor
final class WatchWriteRouteTests: XCTestCase {

    /// Stands in for the sign-in manager the watch's background launch restores.
    private actor Manager: WriteRouteSetting {
        let account: AdminAccount?
        let operating: String?
        let waiting: ReadUpdate?
        private(set) var set: [(registrations: Set<AppRegistration>, tenant: String)] = []

        init(account: AdminAccount?, operating: String? = nil, waiting: ReadUpdate? = nil) {
            self.account = account
            self.operating = operating
            self.waiting = waiting
        }

        var currentAccount: AdminAccount? { account }
        var operatingTenantId: String? { operating ?? account?.tenantId }
        var pendingReadUpdate: ReadUpdate? { waiting }
        func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) {
            set.append((registrations, tenantId))
        }
        func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw AuthError.noAccount }
        func silentToken(scopes: [String], tenantId: String) async throws -> String { throw AuthError.noAccount }
        func objectId(inTenant tenantId: String) async -> String? { nil }
        func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
        func signOut(account: AdminAccount) async throws {}
    }

    private var tenants: [String] = []

    /// A tenant id no other test or install uses, forgotten again afterwards.
    private func newTenant() -> String {
        let tenant = "watch-route-test-" + UUID().uuidString.lowercased()
        tenants.append(tenant)
        return tenant
    }

    override func tearDown() {
        for tenant in tenants { WriteRoutes.forget(tenant) }
        tenants = []
        super.tearDown()
    }

    private func person(in tenant: String) -> AdminAccount {
        AdminAccount(id: "aaaaaaaa-0000-4000-8000-000000000001." + tenant, tenantId: tenant, username: "tech@example.com")
    }

    /// The registration a write's token is asked through, from the routes the session was given.
    private func client(for registration: AppRegistration, after manager: Manager) async -> AppRegistration {
        let combined = await manager.set.last?.registrations ?? []
        return RegistrationRoute(combined: combined).client(for: registration)
    }

    func testAnOrganizationThatApprovedOnlyTheOneAppActsThroughItFromTheWrist() async throws {
        let tenant = newTenant()
        // What the phone last read of this organization's approvals: TenantKeep Actions only.
        WriteRoutes.store(combined: Set(AppRegistration.separateWrites), for: tenant)
        let manager = Manager(account: person(in: tenant))

        let started = await WatchConnector.headlessStart(on: manager, pin: nil, windows: [])
        let start = try XCTUnwrap(started)

        XCTAssertEqual(start.tenant, tenant)
        let set = await manager.set
        XCTAssertEqual(set.count, 1)
        XCTAssertEqual(set.first?.tenant, tenant)
        XCTAssertEqual(set.first?.registrations, WriteRoutes.startingRoute(for: tenant, beforeTheSplit: false))
        let activating = await client(for: .roleActivation, after: manager)
        XCTAssertEqual(activating, .actions)
    }

    func testAnOrganizationThatApprovedTheSeparateAppsKeepsThem() async throws {
        let tenant = newTenant()
        WriteRoutes.store(combined: [], for: tenant)
        let manager = Manager(account: person(in: tenant))

        let started = await WatchConnector.headlessStart(on: manager, pin: nil, windows: [])
        XCTAssertNotNil(started)

        let activating = await client(for: .roleActivation, after: manager)
        XCTAssertEqual(activating, .roleActivation)
    }

    func testTheChoiceInSettingsIsFollowed() async throws {
        let tenant = newTenant()
        WriteRoutes.store(combined: [], for: tenant)
        WriteRoutes.setChoice(.combined, for: tenant)
        let manager = Manager(account: person(in: tenant))

        let started = await WatchConnector.headlessStart(on: manager, pin: nil, windows: [])
        XCTAssertNotNil(started)

        let activating = await client(for: .roleActivation, after: manager)
        XCTAssertEqual(activating, .actions)
    }

    func testAnInstallFromBeforeTheSplitKeepsTheOriginalAppUntilItsApprovalsAreRead() async throws {
        let tenant = newTenant()
        let manager = Manager(account: person(in: tenant), waiting: .ownOrganization)

        let started = await WatchConnector.headlessStart(on: manager, pin: nil, windows: [])
        XCTAssertNotNil(started)

        let set = await manager.set
        XCTAssertEqual(set.first?.registrations, Set(AppRegistration.separateWrites))
        XCTAssertEqual(set.first?.registrations, WriteRoutes.startingRoute(for: tenant, beforeTheSplit: true))
    }

    func testTheRoutesAreForTheOrganizationTheManagerIsIn() async throws {
        let home = newTenant()
        let customer = newTenant()
        WriteRoutes.store(combined: [], for: home)
        WriteRoutes.store(combined: [.roleActivation], for: customer)
        let manager = Manager(account: person(in: home), operating: customer)

        let started = await WatchConnector.headlessStart(on: manager, pin: nil, windows: [])
        let start = try XCTUnwrap(started)

        XCTAssertEqual(start.tenant, customer)
        let set = await manager.set
        XCTAssertEqual(set.first?.tenant, customer)
        XCTAssertEqual(set.first?.registrations, [.roleActivation])
    }

    func testOutsideThePinNothingStartsAndNoRouteIsSet() async {
        let tenant = newTenant()
        let manager = Manager(account: person(in: tenant))

        let start = await WatchConnector.headlessStart(on: manager, pin: "another-tenant", windows: [])

        XCTAssertNil(start)
        let set = await manager.set
        XCTAssertTrue(set.isEmpty)
    }

    /// Q8's review: a request from the wrist while a window is signed in is handled on that
    /// window's manager, whose routes its window settles from the organization's approvals.
    /// The watch's start leaves them alone, so the last stored choice cannot overwrite a
    /// fresher settle. Another window's manager does not count as this one.
    func testAWindowsManagerKeepsTheRoutesItsWindowSet() async throws {
        let tenant = newTenant()
        WriteRoutes.store(combined: Set(AppRegistration.separateWrites), for: tenant)
        let manager = Manager(account: person(in: tenant))
        let otherWindow = Manager(account: person(in: tenant))

        let started = await WatchConnector.headlessStart(on: manager, pin: nil, windows: [otherWindow, manager])
        let start = try XCTUnwrap(started, "the request is still handled")

        XCTAssertEqual(start.tenant, tenant)
        let set = await manager.set
        XCTAssertTrue(set.isEmpty, "the window's routes are the window's")

        let restored = await WatchConnector.headlessStart(on: otherWindow, pin: nil, windows: [manager])
        XCTAssertNotNil(restored)
        let setOnRestored = await otherWindow.set
        XCTAssertEqual(setOnRestored.count, 1, "a manager no window holds is given the routes")
    }

    func testNobodySignedInStartsNothing() async {
        let manager = Manager(account: nil)

        let start = await WatchConnector.headlessStart(on: manager, pin: nil, windows: [])

        XCTAssertNil(start)
        let set = await manager.set
        XCTAssertTrue(set.isEmpty)
    }
}
