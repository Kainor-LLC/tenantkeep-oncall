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

    /// Notify me is the one switch per organization (decided by Connor 2026-12-04): with it
    /// off every kind is quieted, whatever the kind switches say.
    func testWithNotifyMeOffEveryKindIsQuieted() {
        let every = ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: [], breakGlassNamedThroughIntune: false), every)
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: Set(every), breakGlassNamedThroughIntune: false), every,
                       "kinds left on do not show with Notify me off")
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: ["serviceIncident"], breakGlassNamedThroughIntune: false), every)
        // And the extension quiets each of them for that organization, and only that one.
        let stored = [tenant: QuietKinds.toQuiet(notifyMe: false, kindsOn: Set(every), breakGlassNamedThroughIntune: false)]
        for kind in every {
            XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: tenant, severity: .high, quiet: stored), .quiet, kind)
            XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: otherTenant, severity: .high, quiet: stored), .show, kind)
        }
    }

    /// The one exception: a break-glass sign-in the organization names through Intune shows
    /// with Notify me off too.
    func testWithNotifyMeOffBreakGlassNamedThroughIntuneStillShows() {
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: [], breakGlassNamedThroughIntune: true),
                       ["conditionalAccessChange", "securityIncident"])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: ["securityIncident"], breakGlassNamedThroughIntune: true),
                       ["conditionalAccessChange", "securityIncident"])
        let stored = [tenant: QuietKinds.toQuiet(notifyMe: false, kindsOn: [], breakGlassNamedThroughIntune: true)]
        XCTAssertEqual(RelayDisplay.decide(kind: "breakGlassSignIn", tenant: tenant, quiet: stored), .show)
    }

    func testBreakGlassIsNeverQuietedWhenTheOrganizationNamesItsAccountsThroughIntune() {
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: [], breakGlassNamedThroughIntune: true),
                       ["conditionalAccessChange", "securityIncident"])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: [], breakGlassNamedThroughIntune: false).first, "breakGlassSignIn",
                       "without Intune naming accounts, break-glass follows its switch")
    }

    /// While the plan does not allow notifications, every kind is quieted for every choice
    /// of the switches, a break-glass sign-in named through Intune included (2026-12-04).
    func testWithoutThePlanEveryKindIsQuietedWhateverTheSwitches() {
        let every = ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"]
        for notifyMe in [true, false] {
            for intune in [true, false] {
                for kinds in [Set<String>(), ["securityIncident"], QuietKinds.relayed] {
                    XCTAssertEqual(QuietKinds.toQuiet(notifyMe: notifyMe, kindsOn: kinds, breakGlassNamedThroughIntune: intune,
                                                      planAllows: false), every,
                                   "notifyMe \(notifyMe), intune \(intune), kinds \(kinds.sorted())")
                }
            }
        }
        let stored = [tenant: QuietKinds.toQuiet(notifyMe: true, kindsOn: QuietKinds.relayed, breakGlassNamedThroughIntune: true,
                                                 planAllows: false)]
        for kind in every {
            XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: tenant, quiet: stored), .quiet, kind)
        }
    }

    /// The plan back gives the switches' own answer again: the same inputs with the plan give
    /// exactly what they gave before the plan was an input.
    func testWithThePlanTheSwitchesDecideAsBefore() {
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: ["breakGlassSignIn"], breakGlassNamedThroughIntune: false,
                                          planAllows: true), ["conditionalAccessChange", "securityIncident"])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: true, kindsOn: QuietKinds.relayed, breakGlassNamedThroughIntune: false,
                                          planAllows: true), [])
        XCTAssertEqual(QuietKinds.toQuiet(notifyMe: false, kindsOn: [], breakGlassNamedThroughIntune: true,
                                          planAllows: true), ["conditionalAccessChange", "securityIncident"])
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

    // MARK: - the incident severity floor (V2.1-PLAN.md, item 16)

    func testDecideWithTheFloor() {
        let high: [String: RelayIncidentSeverity] = [tenant: .high]
        func decide(_ severity: RelayIncidentSeverity?, floor: [String: RelayIncidentSeverity]?, kind: String = "securityIncident",
                    for organization: String? = nil) -> RelayDisplay {
            RelayDisplay.decide(kind: kind, tenant: organization ?? tenant, severity: severity, quiet: nil, incidentFloor: floor)
        }
        XCTAssertEqual(decide(.high, floor: high), .show, "high shows at high only")
        XCTAssertEqual(decide(.high, floor: nil), .show, "high shows at high and medium")
        XCTAssertEqual(decide(.medium, floor: high), .quiet, "medium is quiet at high only")
        XCTAssertEqual(decide(.medium, floor: nil), .show, "medium shows at high and medium")
        XCTAssertEqual(decide(.medium, floor: [:]), .show)
        XCTAssertEqual(decide(nil, floor: high), .show, "no severity shows, the safe side")
        XCTAssertEqual(decide(.unknown, floor: high), .show, "a severity that cannot be read shows")
        XCTAssertEqual(decide(.medium, floor: high, for: tenant.uppercased()), .quiet, "organization IDs in any case")
        XCTAssertEqual(decide(.medium, floor: high, for: otherTenant), .show, "the floor is per organization")
        XCTAssertEqual(decide(.medium, floor: high, kind: "conditionalAccessChange"), .show, "other kinds ignore the floor")
        XCTAssertEqual(decide(.medium, floor: [tenant: .unknown]), .show, "nothing is below an unknown floor")
        XCTAssertEqual(RelayDisplay.decide(kind: "securityIncident", tenant: tenant, severity: .medium, quiet: nil,
                                           incidentFloor: high, canFilter: true), .drop, "dropped only with filtering")
    }

    func testWhyAnAlertIsQuieted() {
        let high: [String: RelayIncidentSeverity] = [tenant: .high]
        XCTAssertEqual(RelayDisplay.reason(kind: "securityIncident", tenant: tenant, severity: .medium, quiet: nil, incidentFloor: high),
                       .belowSeverity)
        XCTAssertEqual(RelayDisplay.reason(kind: "securityIncident", tenant: tenant, severity: .medium,
                                           quiet: [tenant: ["securityIncident"]], incidentFloor: high), .kindOff,
                       "a kind turned off is said as that, whatever the severity")
        XCTAssertNil(RelayDisplay.reason(kind: "securityIncident", tenant: tenant, severity: .high, quiet: nil, incidentFloor: high))
    }

    func testSeverityOrder() {
        XCTAssertTrue(RelayIncidentSeverity.medium.isBelow(.high))
        XCTAssertFalse(RelayIncidentSeverity.high.isBelow(.high))
        XCTAssertFalse(RelayIncidentSeverity.high.isBelow(.medium))
        XCTAssertFalse(RelayIncidentSeverity.medium.isBelow(.medium))
        XCTAssertFalse(RelayIncidentSeverity.unknown.isBelow(.high))
        XCTAssertFalse(RelayIncidentSeverity.medium.isBelow(.unknown))
    }

    func testTheFloorRule() {
        XCTAssertEqual(QuietKinds.incidentFloor(notifyMe: true, highOnly: true), .high)
        XCTAssertNil(QuietKinds.incidentFloor(notifyMe: true, highOnly: false), "high and medium: no floor")
        XCTAssertNil(QuietKinds.incidentFloor(notifyMe: false, highOnly: true), "Notify me off: no floor, since every incident is quieted")
        XCTAssertNil(QuietKinds.incidentFloor(notifyMe: false, highOnly: false))
    }

    /// The item as written before the floor existed, with quiet kinds: it decodes, keeps the
    /// kinds, has no floor, and a medium incident shows.
    func testStateSavedBeforeTheFloorDecodesAndShowsMedium() throws {
        let json = """
        {"keyReference":"AAEC","enclave":false,"deviceToken":"abcd","environment":"production","pins":{"\(tenant)":"key"},"quiet":{"\(tenant)":["conditionalAccessChange"]}}
        """
        let state = try JSONDecoder().decode(RelayState.self, from: Data(json.utf8))
        XCTAssertNil(state.incidentFloor)
        XCTAssertEqual(state.quiet, [tenant: ["conditionalAccessChange"]])
        XCTAssertEqual(RelayDisplay.decide(kind: "securityIncident", tenant: tenant, severity: .medium,
                                           quiet: state.quiet, incidentFloor: state.incidentFloor), .show)
        XCTAssertEqual(RelayPhone(store: MemoryRelayStateStore(state)).incidentFloors(), [:])
    }

    func testTheFloorRoundTripsAndNoneIsLeftOutOfTheItem() throws {
        var state = RelayState(keyReference: Data([1, 2]), enclave: false, deviceToken: nil, environment: "sandbox")
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(state), as: UTF8.self).contains("incidentFloor"))
        state.incidentFloor = [tenant: .high]
        let encoded = try JSONEncoder().encode(state)
        XCTAssertTrue(String(decoding: encoded, as: UTF8.self).contains("\"high\""))
        XCTAssertEqual(try JSONDecoder().decode(RelayState.self, from: encoded), state)
    }

    func testTheFloorIsWrittenBesideTheKindsAndClearedWithThem() throws {
        let store = MemoryRelayStateStore()
        let phone = try pairedPhone(store)
        try phone.setQuietKinds([], incidentFloor: .high, for: tenant.uppercased())
        XCTAssertEqual(phone.incidentFloors(), [tenant: .high])
        XCTAssertEqual(phone.quietKinds(), [:], "a floor alone writes no kinds")

        try phone.setQuietKinds(["conditionalAccessChange"], incidentFloor: .high, for: otherTenant)
        XCTAssertEqual(phone.incidentFloors(), [tenant: .high, otherTenant: .high])
        XCTAssertEqual(phone.quietKinds(), [otherTenant: ["conditionalAccessChange"]])

        try phone.setQuietKinds(["conditionalAccessChange"], for: otherTenant)
        XCTAssertEqual(phone.incidentFloors(), [tenant: .high], "no floor given: none kept")
        XCTAssertEqual(phone.quietKinds(), [otherTenant: ["conditionalAccessChange"]], "the kinds stay")

        try phone.setQuietKinds([], for: tenant)
        XCTAssertNil(try store.load()?.incidentFloor, "with no floor left the field goes, as before it existed")

        try phone.turnOff()
        XCTAssertEqual(phone.incidentFloors(), [:])
    }

    /// Nothing is written when neither the kinds nor the floor change.
    func testAnUnchangedFloorWritesNothing() throws {
        final class CountingStore: RelayStateStoring, @unchecked Sendable {
            var state: RelayState?
            var saves = 0
            func load() throws -> RelayState? { state }
            func save(_ state: RelayState) throws { self.state = state; saves += 1 }
            func delete() throws { state = nil }
        }
        let store = CountingStore()
        store.state = RelayState(keyReference: Data([1]), enclave: false, deviceToken: "ab", environment: "sandbox")
        let phone = RelayPhone(store: store)
        try phone.setQuietKinds([], incidentFloor: .high, for: tenant)
        try phone.setQuietKinds([], incidentFloor: .high, for: tenant)
        XCTAssertEqual(store.saves, 1)
        try phone.setQuietKinds([], incidentFloor: nil, for: tenant)
        XCTAssertEqual(store.saves, 2, "a floor removed is a change")
    }

    func testTheBelowSeverityStubSaysNothingFromTheAlert() {
        let stub = RelayStub.belowSeverity
        XCTAssertEqual(stub.title, "TenantKeep")
        XCTAssertEqual(stub.body, "An Instant alert arrived for a security incident below the severity you chose.")
        XCTAssertEqual(stub.threadIdentifier, RelayStub.quiet.threadIdentifier, "the thread the app clears")
        XCTAssertTrue(stub.userInfo.isEmpty)
        XCTAssertTrue(stub.passive)
        XCTAssertFalse(stub.sound)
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

    // MARK: - an organization removed from the phone

    /// An organization still pinned but no longer on the phone quiets every kind the service
    /// sends, as Notify me off does, and with no break-glass exception, whatever its kinds or
    /// its severity.
    func testARemovedOrganizationQuietsEveryKindWithNoBreakGlassException() {
        XCTAssertEqual(QuietKinds.forRemovedOrganization, ["breakGlassSignIn", "conditionalAccessChange", "securityIncident"])
        XCTAssertEqual(QuietKinds.forRemovedOrganization,
                       QuietKinds.toQuiet(notifyMe: false, kindsOn: QuietKinds.relayed, breakGlassNamedThroughIntune: false))
        XCTAssertTrue(QuietKinds.forRemovedOrganization.contains(QuietKinds.breakGlass), "no break-glass exception")
        let stored = [tenant: QuietKinds.forRemovedOrganization]
        for kind in QuietKinds.relayed {
            for severity in [RelayIncidentSeverity.high, .medium] {
                XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: tenant, severity: severity, quiet: stored), .quiet, kind)
                XCTAssertEqual(RelayDisplay.reason(kind: kind, tenant: tenant, severity: severity, quiet: stored, incidentFloor: nil),
                               .kindOff, kind)
                XCTAssertEqual(RelayDisplay.decide(kind: kind, tenant: otherTenant, severity: severity, quiet: stored), .show, kind)
            }
        }
    }
}
