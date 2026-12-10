import XCTest
@testable import ManagedConfigKit

// A3 (CUSTOM-APP-PLAN.md, The Design 2 and 3): the `signIn.` keys, the organization's own app
// registrations from Intune app configuration. Read by value, refused by kind, clashing with
// `tenant.pin`, and, since A6b, read from both channels (A3 R1-1 is answered by keeping the
// app channel's through a change of app registrations, `AppChannelKeep`).

final class SignInKeysTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"

    private func keys(tenantId: Any? = nil, read: Any? = nil, write: Any? = nil) -> [String: Any] {
        var dictionary: [String: Any] = [:]
        if let tenantId { dictionary["signIn.tenantId"] = tenantId }
        if let read { dictionary["signIn.readClientId"] = read }
        if let write { dictionary["signIn.writeClientId"] = write }
        return dictionary
    }

    // MARK: - read by value

    func testNoSignInKeysLeaveItAbsentAndUnlocked() {
        let config = ManagedConfiguration.parse(["tenant.pin": tenant])
        XCTAssertFalse(config.signIn.isPresent)
        XCTAssertFalse(config.signIn.isUsable)
        XCTAssertNil(config.signIn.refusal)
        XCTAssertEqual(ManagedConfiguration.parse(nil).signIn, SignInSettings())
    }

    func testTheThreeKeysAreReadTrimmedAndLowercased() {
        let config = ManagedConfiguration.parse(keys(tenantId: " " + tenant.uppercased() + " ",
                                                     read: readApp.uppercased(), write: " " + writeApp))
        XCTAssertTrue(config.signIn.isPresent)
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertNil(config.signIn.refusal)
        XCTAssertEqual(config.signIn.tenantId, tenant)
        XCTAssertEqual(config.signIn.readClientId, readApp)
        XCTAssertEqual(config.signIn.writeClientId, writeApp)
        XCTAssertEqual(config.appliedKeys, ["signIn.tenantId", "signIn.readClientId", "signIn.writeClientId"])
        XCTAssertEqual(config.problems, [])
        XCTAssertEqual(config.summaryLines, ["Signs in through your organization's own app registrations"])
        XCTAssertTrue(config.isManaged)
    }

    func testADomainNameIsATenantAndTheWriteAppIsOptional() {
        let config = ManagedConfiguration.parse(keys(tenantId: "Contoso.onmicrosoft.com", read: readApp))
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertEqual(config.signIn.tenantId, "contoso.onmicrosoft.com")
        XCTAssertNil(config.signIn.writeClientId)

        let blankWrite = ManagedConfiguration.parse(keys(tenantId: tenant, read: readApp, write: "  "))
        XCTAssertTrue(blankWrite.signIn.isUsable, "an empty write app counts as none, the field is optional")
    }

    // MARK: - refused by kind

    func testEachMalformedValueIsRefusedByKind() {
        let cases: [([String: Any], SignInSettings.Refusal)] = [
            (keys(read: readApp), .tenantIdMissing),
            (keys(tenantId: "", read: readApp), .tenantIdMissing),
            (keys(tenantId: "common", read: readApp), .tenantIdNotRecognized),
            (keys(tenantId: "organizations", read: readApp), .tenantIdNotRecognized),
            (keys(tenantId: "{" + tenant + "}", read: readApp), .tenantIdNotRecognized),
            (keys(tenantId: 42, read: readApp), .tenantIdNotRecognized),
            (keys(tenantId: tenant), .readClientIdMissing),
            (keys(tenantId: tenant, read: ""), .readClientIdMissing),
            (keys(tenantId: tenant, read: "   "), .readClientIdMissing),
            (keys(tenantId: tenant, read: "not-a-guid"), .readClientIdNotGUID),
            (keys(tenantId: tenant, read: readApp.replacingOccurrences(of: "-", with: "")), .readClientIdNotGUID),
            (keys(tenantId: tenant, read: true), .readClientIdNotGUID),
            (keys(tenantId: tenant, read: readApp, write: "write"), .writeClientIdNotGUID),
            (keys(tenantId: tenant, read: readApp, write: 7), .writeClientIdNotGUID),
            (keys(tenantId: tenant, read: readApp, write: readApp.uppercased()), .writeClientIdSameAsRead),
            (keys(write: writeApp), .tenantIdMissing),
        ]
        for (dictionary, refusal) in cases {
            let config = ManagedConfiguration.parse(dictionary)
            XCTAssertTrue(config.signIn.isPresent, "\(dictionary)")
            XCTAssertFalse(config.signIn.isUsable, "\(dictionary)")
            XCTAssertEqual(config.signIn.refusal, refusal, "\(dictionary)")
            XCTAssertEqual(config.problems.filter { $0.hasPrefix("signIn") }.count, 1, "\(dictionary)")
            XCTAssertTrue(config.summaryLines.isEmpty, "\(dictionary)")
        }
    }

    func testTheRefusalLineNamesTheKeyAndNoValue() {
        let config = ManagedConfiguration.parse(keys(tenantId: tenant, read: "bad-" + writeApp))
        XCTAssertEqual(config.problems, ["signIn.readClientId: expected an application (client) ID (a GUID), so TenantKeep's own app registrations are used"])
        XCTAssertEqual(config.reportLines, ["Managed configuration",
                                            "  signIn.readClientId: expected an application (client) ID (a GUID), so TenantKeep's own app registrations are used"])
        for line in config.problems + config.reportLines {
            XCTAssertFalse(line.contains(tenant))
            XCTAssertFalse(line.contains(writeApp))
            XCTAssertFalse(line.contains("\u{2014}"))
        }
    }

    func testEveryRefusalHasItsOwnLine() {
        let lines = SignInSettings.Refusal.allCases.map(ManagedConfiguration.signInLine)
        XCTAssertEqual(Set(lines).count, SignInSettings.Refusal.allCases.count)
        for line in lines { XCTAssertTrue(line.hasPrefix("signIn")) }
    }

    // MARK: - the clash with tenant.pin

    func testATenantThatIsNotThePinIsAClash() {
        let config = ManagedConfiguration.parse(keys(tenantId: otherTenant, read: readApp).merging(["tenant.pin": tenant]) { a, _ in a })
        XCTAssertTrue(config.signIn.isPresent)
        XCTAssertEqual(config.signIn.refusal, .clashesWithTenantPin)
        XCTAssertEqual(config.tenantPin, tenant, "the pin itself still holds")
        XCTAssertEqual(config.reportLines, ["Managed configuration",
                                            "  signIn.tenantId: not the tenant ID in tenant.pin, so TenantKeep's own app registrations are used"])
        XCTAssertFalse(config.reportLines.joined().contains(otherTenant))
        XCTAssertFalse(config.reportLines.joined().contains(tenant))
    }

    func testTheSameTenantAsThePinIsNoClash() {
        let config = ManagedConfiguration.parse(keys(tenantId: tenant.uppercased(), read: readApp).merging(["tenant.pin": tenant]) { a, _ in a })
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertTrue(config.reportLines.isEmpty)
    }

    func testADomainWithAPinSetIsAClash() {
        let config = ManagedConfiguration.parse(keys(tenantId: "contoso.com", read: readApp).merging(["tenant.pin": tenant]) { a, _ in a })
        XCTAssertEqual(config.signIn.refusal, .clashesWithTenantPin)
    }

    /// A pin that is not a tenant ID is ignored and listed, as it always was, so it pins
    /// nothing and is no clash (R1-4, as `docs/MANAGED-CONFIG.md` says).
    func testAPinThatIsNotATenantIdIsNoClash() {
        let config = ManagedConfiguration.parse(keys(tenantId: tenant, read: readApp).merging(["tenant.pin": "contoso"]) { a, _ in a })
        XCTAssertNil(config.tenantPin)
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertEqual(config.problems, ["tenant.pin: expected a tenant ID (a GUID)"])
    }

    /// The pin in one channel and the tenant in the other are checked against each other.
    func testThePinFromTheOtherChannelIsCheckedToo() {
        let config = ManagedConfiguration.parse(device: keys(tenantId: otherTenant, read: readApp),
                                                appPolicies: [["tenant.pin": tenant]])
        XCTAssertEqual(config.signIn.refusal, .clashesWithTenantPin)
        XCTAssertEqual(config.problems.filter { $0.hasPrefix("signIn") }.count, 1)
    }

    // MARK: - two channels and several policies

    /// The `signIn.` keys are read from the app channel too (A6b, decided by Connor
    /// 2026-12-09): the app keeps them through the unenrolment a change of app registrations
    /// makes (`AppChannelKeep`), so they no longer vanish before they apply (A3 R1-1).
    func testTheAppChannelsSignInKeysAreUsed() {
        let policies = ManagedConfiguration.appChannelPolicies([["signIn.tenantId": tenant, "signIn.readClientId": readApp]])
        XCTAssertEqual(policies.count, 1)
        let config = ManagedConfiguration.parse(device: nil, appPolicies: policies)
        XCTAssertTrue(config.signIn.isPresent)
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertEqual(config.signIn.tenantId, tenant)
        XCTAssertEqual(config.signIn.readClientId, readApp)
        XCTAssertEqual(config.appliedKeys, ["signIn.tenantId", "signIn.readClientId"])
        XCTAssertEqual(config.problems, [])
        XCTAssertTrue(config.reportLines.isEmpty)

        let single = ManagedConfiguration.parse(device: nil, appChannel: keys(tenantId: tenant, read: readApp, write: writeApp))
        XCTAssertTrue(single.signIn.isUsable)
        XCTAssertEqual(single.signIn.writeClientId, writeApp)
        XCTAssertEqual(single.problems, [])
    }

    /// A malformed key from the app channel is refused by kind, as from the device channel.
    func testTheAppChannelsSignInKeysAreRefusedByKind() {
        let config = ManagedConfiguration.parse(device: nil, appChannel: keys(tenantId: tenant, read: "not-a-guid"))
        XCTAssertTrue(config.signIn.isPresent, "present, so it locks")
        XCTAssertEqual(config.signIn.refusal, .readClientIdNotGUID)
        XCTAssertFalse(config.signIn.isUsable)
    }

    func testTheDeviceChannelAloneIsEnough() {
        let config = ManagedConfiguration.parse(device: keys(tenantId: tenant, read: readApp), appChannel: nil)
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertEqual(config.signIn.readClientId, readApp)
        XCTAssertEqual(config.appliedKeys, ["signIn.tenantId", "signIn.readClientId"])
        XCTAssertEqual(config.problems, [])
    }

    /// Where the two channels set the keys differently, none of them is used, as for two
    /// policies (A6b): one channel cannot quietly override the other's registrations.
    func testTwoChannelsThatDisagreeUseNeither() {
        let config = ManagedConfiguration.parse(device: keys(tenantId: tenant, read: readApp),
                                                appChannel: keys(tenantId: otherTenant, read: writeApp))
        XCTAssertTrue(config.signIn.isPresent)
        XCTAssertEqual(config.signIn.refusal, .settingsDisagree)
        XCTAssertFalse(config.signIn.isUsable)
        XCTAssertEqual(config.problems.filter { $0.hasPrefix("signIn") },
                       ["signIn: two policies set different values, so TenantKeep's own app registrations are used"])

        let same = ManagedConfiguration.parse(device: keys(tenantId: tenant, read: readApp),
                                              appChannel: keys(tenantId: tenant, read: readApp))
        XCTAssertTrue(same.signIn.isUsable)
        XCTAssertEqual(same.problems, [])
    }

    /// A `tenant.pin` from the app channel is checked against the app channel's own tenant.
    func testTheAppChannelsPinIsCheckedAgainstItsOwnSignInKeys() {
        var both = keys(tenantId: otherTenant, read: readApp)
        both["tenant.pin"] = tenant
        let config = ManagedConfiguration.parse(device: nil, appChannel: both)
        XCTAssertEqual(config.signIn.refusal, .clashesWithTenantPin)
    }

    // The rule for two sources that set the keys differently, checked on sources as parsed.

    private func combined(_ sources: [String: Any]...) -> ManagedConfiguration {
        ManagedConfiguration.settled(ManagedConfiguration.combine(sources.map { ManagedConfiguration.parseKeys($0) }) { key, _ in
            ManagedConfiguration.Clash(key: key, between: .channels)
        })
    }

    func testTheSameValuesInTwoSourcesAgree() {
        let config = combined(keys(tenantId: tenant, read: readApp), keys(tenantId: tenant.uppercased(), read: readApp))
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertTrue(config.reportLines.isEmpty)
    }

    func testDifferentValuesInTwoSourcesAreRefused() {
        let config = combined(keys(tenantId: tenant, read: readApp), keys(tenantId: tenant, read: writeApp))
        XCTAssertTrue(config.signIn.isPresent)
        XCTAssertEqual(config.signIn.refusal, .settingsDisagree)
        XCTAssertEqual(config.reportLines, ["Managed configuration",
                                            "  signIn: two policies set different values, so TenantKeep's own app registrations are used"])
        XCTAssertEqual(config.problems.filter { $0.hasPrefix("signIn") }.count, 1)
    }

    func testAWriteAppInOnlyOneSourceIsADisagreement() {
        let config = combined(keys(tenantId: tenant, read: readApp, write: writeApp), keys(tenantId: tenant, read: readApp))
        XCTAssertEqual(config.signIn.refusal, .settingsDisagree)
    }

    func testAMalformedValueFromOneChannelIsRefusedByKind() {
        let config = ManagedConfiguration.parse(device: keys(tenantId: tenant, read: "bad"),
                                                appChannel: nil)
        XCTAssertEqual(config.signIn.refusal, .readClientIdNotGUID)
        XCTAssertEqual(config.problems.filter { $0.hasPrefix("signIn") }.count, 1)
    }

    func testSignInKeysAreKnownKeysNotTypos() {
        let config = ManagedConfiguration.parse(keys(tenantId: tenant, read: readApp).merging(["signIn.readClientID": readApp]) { a, _ in a })
        XCTAssertEqual(config.problems, ["signIn.readClientID: not a TenantKeep setting"])
        XCTAssertTrue(config.signIn.isUsable)
    }

    /// The rest of the configuration is unchanged by the new family.
    func testOtherKeysAreUnchangedBySignInKeys() {
        let config = ManagedConfiguration.parse(keys(tenantId: tenant, read: readApp).merging(["appLock.required": true]) { a, _ in a })
        XCTAssertTrue(config.appLockRequired)
        XCTAssertEqual(config.appliedKeys, ["appLock.required", "signIn.tenantId", "signIn.readClientId"])
    }
}
