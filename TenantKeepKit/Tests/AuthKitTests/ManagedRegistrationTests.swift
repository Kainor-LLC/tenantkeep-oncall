import XCTest
@testable import AuthKit

// A3 (CUSTOM-APP-PLAN.md, The Design 2 and 3): the organization's own app registrations from
// managed configuration, as AuthKit reads them (`ManagedSignIn`), which configuration is
// wanted (`RegistrationSource.choosing`), and the token requests a change waits for
// (`TokenRequestsInFlight`).

final class ManagedRegistrationTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

    // MARK: - ManagedSignIn

    func testNoKeysIsAbsentAndDoesNotLock() {
        let managed = ManagedSignIn.reading(tenantId: nil, readClientId: nil, writeClientId: nil, tenantPin: tenant)
        XCTAssertEqual(managed, .absent)
        XCTAssertFalse(managed.locks)
    }

    func testGoodKeysAreTheOrganizationsManagedConfiguration() throws {
        let managed = ManagedSignIn.reading(tenantId: tenant.uppercased(), readClientId: readApp, writeClientId: writeApp, tenantPin: nil)
        let expected = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: writeApp,
                                                    origin: .managedConfiguration)
        XCTAssertEqual(managed, .configured(expected))
        XCTAssertTrue(managed.locks)
        XCTAssertEqual(RegistrationSource.choosing(managed: managed, entered: nil).resolve(.read)?.authority.absoluteString,
                       "https://login.microsoftonline.com/" + tenant)
    }

    func testMalformedKeysAreRefusedByKindAndStillLock() {
        let cases: [(String?, String?, String?, OrganizationRegistration.Problem)] = [
            (nil, readApp, nil, .tenantMissing),
            ("common", readApp, nil, .tenantNotRecognized),
            (tenant, nil, nil, .readClientIdMissing),
            (tenant, "", nil, .readClientIdMissing),
            (tenant, "x", nil, .readClientIdNotGUID),
            (tenant, readApp, "x", .writeClientIdNotGUID),
            (tenant, readApp, readApp, .writeClientIdSameAsRead),
            (nil, nil, writeApp, .tenantMissing),
        ]
        for (tenantId, read, write, problem) in cases {
            let managed = ManagedSignIn.reading(tenantId: tenantId, readClientId: read, writeClientId: write, tenantPin: nil)
            XCTAssertEqual(managed, .refused(.invalid(problem)), "\(String(describing: tenantId)) \(String(describing: read)) \(String(describing: write))")
            XCTAssertTrue(managed.locks)
        }
    }

    func testATenantThatIsNotThePinClashes() {
        XCTAssertEqual(ManagedSignIn.reading(tenantId: otherTenant, readClientId: readApp, writeClientId: nil, tenantPin: tenant),
                       .refused(.clashesWithTenantPin))
        XCTAssertEqual(ManagedSignIn.reading(tenantId: "contoso.com", readClientId: readApp, writeClientId: nil, tenantPin: tenant),
                       .refused(.clashesWithTenantPin), "a domain cannot be compared with a pin on the device")
        if case .configured = ManagedSignIn.reading(tenantId: tenant, readClientId: readApp, writeClientId: nil,
                                                    tenantPin: tenant.uppercased()) {} else {
            XCTFail("the pinned tenant itself is no clash")
        }
    }

    /// Managed wins and locks: whatever the managed keys say, the configuration entered in
    /// the app is not what is wanted while any of them is present.
    func testWhileManagedKeysArePresentWhatWasEnteredIsNotWanted() throws {
        let entered = try OrganizationRegistration(tenant: "contoso.com", readClientId: writeApp, writeClientId: nil, origin: .enteredInApp)
        let good = ManagedSignIn.reading(tenantId: tenant, readClientId: readApp, writeClientId: nil, tenantPin: nil)
        let clash = ManagedSignIn.reading(tenantId: otherTenant, readClientId: readApp, writeClientId: nil, tenantPin: tenant)
        let bad = ManagedSignIn.reading(tenantId: tenant, readClientId: nil, writeClientId: nil, tenantPin: nil)

        XCTAssertEqual(RegistrationSource.choosing(managed: good, entered: entered).organization?.readClientId, readApp)
        XCTAssertEqual(RegistrationSource.choosing(managed: good, entered: entered).organization?.origin, .managedConfiguration)
        XCTAssertEqual(RegistrationSource.choosing(managed: clash, entered: entered), .kainor)
        XCTAssertEqual(RegistrationSource.choosing(managed: bad, entered: entered), .kainor)
        // Removing the managed keys returns to what was entered.
        XCTAssertEqual(RegistrationSource.choosing(managed: .absent, entered: entered).organization, entered)
    }

    // MARK: - TokenRequestsInFlight

    func testNoRequestInFlightIsNoWait() async {
        let inFlight = TokenRequestsInFlight()
        XCTAssertTrue(inFlight.isEmpty)
        let none = await inFlight.waitUntilNone(within: .seconds(5))
        XCTAssertTrue(none)
    }

    /// A request counted until the library calls back: the wait lasts until then.
    func testTheWaitLastsUntilTheLastRequestIsAnswered() async {
        let inFlight = TokenRequestsInFlight()
        inFlight.begin()
        inFlight.begin()
        let waiting = Task { await inFlight.waitUntilNone(within: .seconds(30)) }
        try? await Task.sleep(for: .milliseconds(100))
        inFlight.end()
        XCTAssertFalse(inFlight.isEmpty)
        try? await Task.sleep(for: .milliseconds(100))
        inFlight.end()
        let none = await waiting.value
        XCTAssertTrue(none)
        XCTAssertTrue(inFlight.isEmpty)
    }

    func testARequestStillInFlightAtTheLimitIsReportedAsSuch() async {
        let inFlight = TokenRequestsInFlight()
        inFlight.begin()
        let none = await inFlight.waitUntilNone(within: .milliseconds(100))
        XCTAssertFalse(none)
        inFlight.end()
        inFlight.end()
        XCTAssertTrue(inFlight.isEmpty, "an extra end never makes the count negative")
        inFlight.begin()
        XCTAssertFalse(inFlight.isEmpty)
    }
}
