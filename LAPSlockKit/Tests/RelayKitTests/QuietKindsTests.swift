import XCTest
import CryptoKit
@testable import RelayKit

final class QuietKindsTests: XCTestCase {

    private let tenant = "c0ffee00-1111-2222-3333-444455556666"
    private let otherTenant = "c0ffee00-9999-2222-3333-444455556666"
    private let token = Data((0..<32).map { UInt8($0) })

    private func pairedPhone(_ store: MemoryRelayStateStore = MemoryRelayStateStore()) throws -> RelayPhone {
        let phone = RelayPhone(store: store)
        try phone.turnOn(environment: "sandbox")
        try phone.setDeviceToken(token, environment: "sandbox")
        return phone
    }

    // MARK: - the stored field

    /// The item as written before the field existed: no `quiet` key at all.
    func testStateSavedBeforeTheFieldDecodesAndShowsEverything() throws {
        let json = """
        {"keyReference":"AAEC","enclave":false,"deviceToken":"abcd","environment":"production","pins":{"\(tenant)":"key"}}
        """
        let state = try JSONDecoder().decode(RelayState.self, from: Data(json.utf8))
        XCTAssertNil(state.quiet)
        XCTAssertEqual(state.pins, [tenant: "key"])
        XCTAssertEqual(RelayDisplay.decide(kind: "conditionalAccessChange", tenant: tenant, quiet: state.quiet), .show)

        let phone = RelayPhone(store: MemoryRelayStateStore(state))
        XCTAssertEqual(phone.quietKinds(), [:])
    }

    func testTheFieldRoundTripsAndNoneIsLeftOutOfTheItem() throws {
        var state = RelayState(keyReference: Data([1, 2]), enclave: false, deviceToken: nil, environment: "sandbox")
        let without = try JSONEncoder().encode(state)
        XCTAssertFalse(String(decoding: without, as: UTF8.self).contains("quiet"), "nothing quieted writes the item as before")
        state.quiet = [tenant: ["conditionalAccessChange"]]
        let decoded = try JSONDecoder().decode(RelayState.self, from: JSONEncoder().encode(state))
        XCTAssertEqual(decoded, state)
    }

    func testQuietKindsSurvivePinAndANewDeviceToken() throws {
        let phone = try pairedPhone()
        try phone.setQuietKinds(["securityIncident", "conditionalAccessChange"], for: tenant.uppercased())
        XCTAssertEqual(phone.quietKinds(), [tenant: ["conditionalAccessChange", "securityIncident"]])

        let sender = P256.KeyAgreement.PrivateKey()
        try phone.pin(SenderPin(tenant: tenant, senderKey: sender.publicKey.x963Representation))
        XCTAssertEqual(phone.quietKinds(), [tenant: ["conditionalAccessChange", "securityIncident"]])

        XCTAssertTrue(try phone.setDeviceToken(Data((0..<32).map { UInt8(255 - $0) }), environment: "production"))
        XCTAssertEqual(phone.quietKinds(), [tenant: ["conditionalAccessChange", "securityIncident"]])
        XCTAssertEqual(phone.pinnedTenants(), [tenant])
    }

    func testOneOrganizationsKindsLeaveTheOthersAloneAndAnEmptyListRemovesTheEntry() throws {
        let store = MemoryRelayStateStore()
        let phone = try pairedPhone(store)
        try phone.setQuietKinds(["securityIncident"], for: tenant)
        try phone.setQuietKinds(["breakGlassSignIn"], for: otherTenant)
        XCTAssertEqual(phone.quietKinds(), [tenant: ["securityIncident"], otherTenant: ["breakGlassSignIn"]])

        try phone.setQuietKinds([], for: tenant)
        XCTAssertEqual(phone.quietKinds(), [otherTenant: ["breakGlassSignIn"]])
        try phone.setQuietKinds([], for: otherTenant)
        XCTAssertNil(try store.load()?.quiet, "with nothing quieted the field goes, as before it existed")
    }

    func testTurningOffErasesTheQuietKindsWithTheKey() throws {
        let store = MemoryRelayStateStore()
        let phone = try pairedPhone(store)
        try phone.setQuietKinds(["securityIncident"], for: tenant)
        try phone.turnOff()
        XCTAssertNil(try store.load())
        XCTAssertEqual(phone.quietKinds(), [:])
        XCTAssertThrowsError(try phone.setQuietKinds(["securityIncident"], for: tenant)) {
            XCTAssertEqual($0 as? RelayError, .notPaired)
        }
    }

    // MARK: - the rule

    func testAKindIsQuietedOnlyWhileNotifyMeIsOnAndTheKindIsOff() {
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: ["breakGlassSignIn"], breakGlassNamedThroughIntune: false),
                       ["conditionalAccessChange", "securityIncident"])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"], breakGlassNamedThroughIntune: false), [])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: [], breakGlassNamedThroughIntune: false),
                       ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"])
    }

    func testWithNotifyMeOffNothingIsQuieted() {
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: [], breakGlassNamedThroughIntune: false), [])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: ["securityIncident"], breakGlassNamedThroughIntune: true), [])
    }

    func testBreakGlassIsNeverQuietedWhenTheOrganizationNamesItsAccountsThroughIntune() {
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: [], breakGlassNamedThroughIntune: true),
                       ["conditionalAccessChange", "securityIncident"])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: [], breakGlassNamedThroughIntune: false).first, "breakGlassSignIn",
                       "without Intune naming accounts, break-glass follows its switch")
    }

    func testOnlyKindsTheServiceSendsAreEverQuieted() {
        // Kinds the phone checks itself, and ones nobody knows, are never written as quiet.
        let quiet = QuietKinds.toQuiet(notifyMe: true, kindsOn: ["serviceIncident", "someFutureKind"], breakGlassNamedThroughIntune: false)
        XCTAssertEqual(Set(quiet), QuietKinds.relayed)
        XCTAssertFalse(quiet.contains("serviceIncident"))
        XCTAssertFalse(quiet.contains("someFutureKind"))
    }

    // MARK: - the extension's choice

    func testTheExtensionsChoice() {
        let stored = [tenant: ["conditionalAccessChange"]]
        XCTAssertEqual(RelayDisplay.decide(kind: "conditionalAccessChange", tenant: tenant, quiet: stored), .quiet)
        XCTAssertEqual(RelayDisplay.decide(kind: "conditionalAccessChange", tenant: tenant.uppercased(), quiet: stored), .quiet)
        XCTAssertEqual(RelayDisplay.decide(kind: "breakGlassSignIn", tenant: tenant, quiet: stored), .show, "a kind left on shows")
        XCTAssertEqual(RelayDisplay.decide(kind: "conditionalAccessChange", tenant: otherTenant, quiet: stored), .show, "an unlisted organization shows")
        XCTAssertEqual(RelayDisplay.decide(kind: "conditionalAccessChange", tenant: tenant, quiet: nil), .show, "nothing stored shows")
    }

    func testAnUnknownKindShowsEvenIfItWasStored() {
        let stored = [tenant: ["someFutureKind", "securityIncident"]]
        XCTAssertEqual(RelayDisplay.decide(kind: "someFutureKind", tenant: tenant, quiet: stored), .show)
        XCTAssertEqual(RelayDisplay.decide(kind: "securityIncident", tenant: tenant, quiet: stored), .quiet)
    }

    func testAQuietedKindIsDroppedOnlyWithTheFilteringEntitlement() {
        XCTAssertFalse(RelayDisplay.filteringEntitled, "Apple has not granted it: the stub, not a drop")
        let stored = [tenant: ["securityIncident"]]
        XCTAssertEqual(RelayDisplay.decide(kind: "securityIncident", tenant: tenant, quiet: stored), .quiet)
        XCTAssertEqual(RelayDisplay.decide(kind: "securityIncident", tenant: tenant, quiet: stored, canFilter: true), .drop)
        XCTAssertEqual(RelayDisplay.decide(kind: "breakGlassSignIn", tenant: tenant, quiet: stored, canFilter: true), .show)
    }

    func testTheQuietStubSaysNothingFromTheAlert() {
        let stub = RelayStub.quiet
        XCTAssertEqual(stub.title, "TenantKeep")
        XCTAssertEqual(stub.body, "An Instant alert arrived for a kind you turned off.")
        XCTAssertEqual(stub.threadIdentifier, "relay-muted")
        XCTAssertTrue(stub.userInfo.isEmpty)
        XCTAssertTrue(stub.passive)
        XCTAssertFalse(stub.sound)
    }
}
