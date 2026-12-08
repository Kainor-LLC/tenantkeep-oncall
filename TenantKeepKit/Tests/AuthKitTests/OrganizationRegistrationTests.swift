import XCTest
@testable import AuthKit

/// An organization's own app registrations (CUSTOM-APP-PLAN.md, A1): each field's
/// validation, and where one entered in the app is kept.
final class OrganizationRegistrationTests: XCTestCase {

    private let tenantId = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let readId = "11111111-2222-3333-4444-555555555555"
    private let writeId = "66666666-7777-8888-9999-aaaaaaaaaaaa"

    private func problem(tenant: String? = nil, read: String? = nil, write: String?? = nil) -> OrganizationRegistration.Problem? {
        do {
            _ = try OrganizationRegistration(tenant: tenant ?? tenantId, readClientId: read ?? readId,
                                             writeClientId: write ?? writeId, origin: .enteredInApp)
            return nil
        } catch let problem as OrganizationRegistration.Problem {
            return problem
        } catch {
            XCTFail("unexpected error \(error)")
            return nil
        }
    }

    // MARK: - validation

    func testAValidConfigurationIsNormalized() throws {
        let made = try OrganizationRegistration(tenant: "  " + tenantId.uppercased() + "\n",
                                                readClientId: readId.uppercased(),
                                                writeClientId: " " + writeId.uppercased() + " ",
                                                origin: .managedConfiguration)
        XCTAssertEqual(made.tenant, tenantId)
        XCTAssertEqual(made.readClientId, readId)
        XCTAssertEqual(made.writeClientId, writeId)
        XCTAssertEqual(made.origin, .managedConfiguration)
        XCTAssertTrue(made.tenantIsId)
        XCTAssertEqual(made.authority.absoluteString, "https://login.microsoftonline.com/" + tenantId)
    }

    func testADomainIsATenant() throws {
        for domain in ["contoso.com", "Contoso.OnMicrosoft.com", "a-b.example.co.uk", "example.xn--p1ai", "x1.io"] {
            let made = try OrganizationRegistration(tenant: domain, readClientId: readId, writeClientId: nil, origin: .enteredInApp)
            XCTAssertEqual(made.tenant, domain.lowercased())
            XCTAssertFalse(made.tenantIsId, domain)
            XCTAssertEqual(made.authority.absoluteString, "https://login.microsoftonline.com/" + domain.lowercased())
        }
    }

    func testTheWriteAppIsOptional() throws {
        for none in [nil, "", "   "] as [String?] {
            let made = try OrganizationRegistration(tenant: tenantId, readClientId: readId, writeClientId: none, origin: .enteredInApp)
            XCTAssertNil(made.writeClientId, String(describing: none))
        }
    }

    func testAMissingTenantIsRefused() {
        XCTAssertEqual(problem(tenant: ""), .tenantMissing)
        XCTAssertEqual(problem(tenant: "  \n"), .tenantMissing)
    }

    /// Neither a GUID nor a domain. The multi-tenant names are not one organization, so a
    /// configuration can never send a sign-in to them.
    func testATenantThatIsNeitherAnIdNorADomainIsRefused() {
        let refused = [
            "common", "organizations", "consumers", "contoso", "contoso.", ".contoso.com",
            "contoso..com", "-contoso.com", "contoso-.com", "contoso.c", "contoso.123",
            "con toso.com", "contoso.com/evil", "https://contoso.com", "contoso.com?x=1",
            "{" + tenantId + "}", tenantId.replacingOccurrences(of: "-", with: ""),
            tenantId + "0", String(repeating: "a", count: 64) + ".com",
            String(repeating: "abcdefghi.", count: 26) + "com"
        ]
        for tenant in refused {
            XCTAssertEqual(problem(tenant: tenant), .tenantNotRecognized, tenant)
        }
    }

    func testAMissingReadAppIsRefused() {
        XCTAssertEqual(problem(read: ""), .readClientIdMissing)
        XCTAssertEqual(problem(read: "   "), .readClientIdMissing)
    }

    func testAReadAppThatIsNotAGUIDIsRefused() {
        for read in ["contoso.com", "1111111122223333444455555555555", "{" + readId + "}", readId + "x", "not-a-guid"] {
            XCTAssertEqual(problem(read: read), .readClientIdNotGUID, read)
        }
    }

    func testAWriteAppThatIsNotAGUIDIsRefused() {
        for write in ["contoso.com", "{" + writeId + "}", writeId + "x"] {
            XCTAssertEqual(problem(write: .some(write)), .writeClientIdNotGUID, write)
        }
    }

    /// The read sign-in cannot write, so the read app is never the write app, in any case.
    func testTheWriteAppCannotBeTheReadApp() {
        XCTAssertEqual(problem(read: readId, write: .some(readId)), .writeClientIdSameAsRead)
        XCTAssertEqual(problem(read: readId, write: .some(" " + readId.uppercased())), .writeClientIdSameAsRead)
    }

    /// Checked in field order, so the first problem is the one said.
    func testTheFirstProblemIsTheOneReported() {
        XCTAssertEqual(problem(tenant: "", read: "x", write: .some("y")), .tenantMissing)
        XCTAssertEqual(problem(tenant: "common", read: "", write: .some("y")), .tenantNotRecognized)
        XCTAssertEqual(problem(read: "x", write: .some("y")), .readClientIdNotGUID)
    }

    // MARK: - storage

    private var suite: String!
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suite = "OrganizationRegistrationTests." + UUID().uuidString
        defaults = UserDefaults(suiteName: suite)!
    }

    override func tearDown() {
        UserDefaults().removePersistentDomain(forName: suite)
        super.tearDown()
    }

    func testAnEnteredConfigurationRoundTrips() throws {
        let store = OrganizationRegistrationStore(defaults: defaults)
        XCTAssertNil(store.load())
        let entered = try OrganizationRegistration(tenant: "Contoso.com", readClientId: readId, writeClientId: writeId, origin: .enteredInApp)
        XCTAssertTrue(store.save(entered))
        // Read back by a second store over the same defaults, as the next launch does.
        XCTAssertEqual(OrganizationRegistrationStore(defaults: defaults).load(), entered)

        let readOnly = try OrganizationRegistration(tenant: tenantId, readClientId: readId, writeClientId: nil, origin: .enteredInApp)
        XCTAssertTrue(store.save(readOnly))
        XCTAssertEqual(store.load(), readOnly)
        XCTAssertNil(store.load()?.writeClientId)

        store.clear()
        XCTAssertNil(store.load())
        XCTAssertNil(defaults.object(forKey: OrganizationRegistrationStore.key))
    }

    /// A managed configuration is read from the management channel each launch and never
    /// copied, so taking it away there takes it away from the device.
    func testAManagedConfigurationIsNeverKept() throws {
        let store = OrganizationRegistrationStore(defaults: defaults)
        let managed = try OrganizationRegistration(tenant: tenantId, readClientId: readId, writeClientId: writeId, origin: .managedConfiguration)
        XCTAssertFalse(store.save(managed))
        XCTAssertNil(store.load())
        XCTAssertNil(defaults.object(forKey: OrganizationRegistrationStore.key))
    }

    /// What is kept passes validation again on the way out: an edited or damaged value is
    /// no configuration, never a half one.
    func testAKeptValueThatNoLongerValidatesIsNotLoaded() throws {
        let store = OrganizationRegistrationStore(defaults: defaults)
        let bad = try JSONSerialization.data(withJSONObject: ["tenant": "common", "readClientId": readId])
        defaults.set(bad, forKey: OrganizationRegistrationStore.key)
        XCTAssertNil(store.load())
        defaults.set(Data("not json".utf8), forKey: OrganizationRegistrationStore.key)
        XCTAssertNil(store.load())
        let sameApp = try JSONSerialization.data(withJSONObject: ["tenant": tenantId, "readClientId": readId, "writeClientId": readId])
        defaults.set(sameApp, forKey: OrganizationRegistrationStore.key)
        XCTAssertNil(store.load())
    }

    func testTheEmptyStoreKeepsNothing() throws {
        let entered = try OrganizationRegistration(tenant: tenantId, readClientId: readId, writeClientId: nil, origin: .enteredInApp)
        XCTAssertFalse(OrganizationRegistrationStore.none.save(entered))
        XCTAssertNil(OrganizationRegistrationStore.none.load())
    }
}
