import XCTest
@testable import AuthKit

/// A3b: whether a request for an organization may go through the source in use. Kainor's
/// registrations reach every organization; an organization's own reach only the person's
/// own organization, so a customer's request is refused before any client is chosen and
/// never goes through the organization's client ID. `MSALAuthManager` asks this rule before
/// it chooses a client for any token request, a switch or a probe; that call itself needs
/// MSAL and a device, so it is not run here. The app's side is run in the app's
/// MSPUnderConfigurationTests.
final class MSPUnderConfigurationTests: XCTestCase {

    private let home = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let customer = "9b1e3c55-0d7a-4f43-8e57-2a6c0f4d9e11"
    private let readId = "11111111-2222-3333-4444-555555555555"

    private func organization(tenant: String) throws -> RegistrationSource {
        RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readId, writeClientId: nil, origin: .enteredInApp))
    }

    func testKainorsRegistrationsReachEveryOrganization() {
        XCTAssertTrue(RegistrationSource.kainor.reachesCustomers)
        XCTAssertTrue(RegistrationSource.kainor.reaches(home, home: home))
        XCTAssertTrue(RegistrationSource.kainor.reaches(customer, home: home))
        XCTAssertTrue(RegistrationSource.kainor.reaches(customer, home: nil))
    }

    func testTheOrganizationsOwnReachItsOwnOrganizationAlone() throws {
        let source = try organization(tenant: home)
        XCTAssertFalse(source.reachesCustomers)
        XCTAssertTrue(source.reaches(home, home: home))
        XCTAssertTrue(source.reaches(home.uppercased(), home: home), "a tenant ID in any case")
        XCTAssertFalse(source.reaches(customer, home: home))
        XCTAssertFalse(source.reaches(home, home: nil), "nobody signed in to compare against")
    }

    /// The configuration's tenant given as a domain: the person's own organization is still
    /// the one compared against, by the tenant ID they signed in with.
    func testTheConfigurationGivenAsADomainStillComparesThePersonsOwnTenant() throws {
        let source = try organization(tenant: "contoso.com")
        XCTAssertTrue(source.reaches(home, home: home))
        XCTAssertFalse(source.reaches(customer, home: home))
    }

    /// The refusal is told apart from Microsoft's by its value, and names no tenant or ID.
    func testTheRefusalIsItsOwnValue() {
        guard case .underlying(let reason) = RegistrationSource.customersUnavailable else {
            return XCTFail("an underlying failure")
        }
        XCTAssertNotEqual(RegistrationSource.customersUnavailable, .underlying("tenant switch failed"))
        XCTAssertFalse(reason.contains(home))
        XCTAssertFalse(reason.contains(readId))
    }
}
