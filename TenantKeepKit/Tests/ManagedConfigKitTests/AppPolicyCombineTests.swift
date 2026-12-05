import XCTest
@testable import ManagedConfigKit

/// Q14: several managed apps policies can reach one person through Intune's app channel,
/// the organization-wide default and the ones targeted at them. They combine by the same
/// rules as the two channels (ChannelCombineTests) instead of the later one winning. For
/// every key: one policy alone, two agreeing, two disagreeing each way, and a bad value in
/// one beside a good value in the other.
final class AppPolicyCombineTests: XCTestCase {

    private let pinA = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let pinB = "11111111-2222-3333-4444-555555555555"

    /// Two policies as Intune hands them over, through the same filtering the app uses.
    private func two(_ first: [String: Any], _ second: [String: Any], device: [String: Any]? = nil) -> ManagedConfiguration {
        ManagedConfiguration.parse(device: device, appPolicies: ManagedConfiguration.appChannelPolicies([first, second]))
    }

    private func one(_ policy: [String: Any]) -> ManagedConfiguration {
        ManagedConfiguration.parse(device: nil, appPolicies: ManagedConfiguration.appChannelPolicies([policy]))
    }

    private func assertAppliedOnce(_ config: ManagedConfiguration, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(config.appliedKeys.count, Set(config.appliedKeys).count, "\(config.appliedKeys)", file: file, line: line)
    }

    // MARK: - the keys that combine

    func test_modulesDisabled_isTheUnion() {
        let key = "modules.disabled"
        XCTAssertEqual(one([key: ["people"]]).disabledIds, ["people"])
        XCTAssertEqual(two([key: ["people"]], [key: ["people"]]).disabledIds, ["people"])
        for (a, b) in [("people", "privilegedAccess"), ("privilegedAccess", "people")] {
            let config = two([key: [a]], [key: [b]])
            XCTAssertEqual(config.disabledIds, ["people", "privilegedAccess"], "a later policy cannot turn a module back on")
            XCTAssertEqual(config.appliedKeys, [key])
            XCTAssertTrue(config.problems.isEmpty)
        }
        let bad = two([key: ["people"]], [key: 7])
        XCTAssertEqual(bad.disabledIds, ["people"])
        XCTAssertEqual(bad.problems, ["modules.disabled: expected a list of module ids (managed apps policy)"])
        XCTAssertEqual(two([key: 7], [key: ["people"]]).disabledIds, ["people"])
        assertAppliedOnce(bad)
    }

    func test_confirmationLevel_strictIfEitherIsStrict() {
        let key = "confirmation.level"
        XCTAssertEqual(one([key: "strict"]).confirmationLevel, .strict)
        XCTAssertEqual(two([key: "standard"], [key: "standard"]).confirmationLevel, .standard)
        XCTAssertEqual(two([key: "strict"], [key: "strict"]).confirmationLevel, .strict)
        XCTAssertEqual(two([key: "strict"], [key: "standard"]).confirmationLevel, .strict, "a later policy cannot turn strict back to standard")
        XCTAssertEqual(two([key: "standard"], [key: "strict"]).confirmationLevel, .strict)
        let bad = two([key: "strict"], [key: "paranoid"])
        XCTAssertEqual(bad.confirmationLevel, .strict)
        XCTAssertEqual(bad.problems, ["confirmation.level: expected standard or strict (managed apps policy)"])
        XCTAssertEqual(two([key: "paranoid"], [key: "strict"]).confirmationLevel, .strict)
    }

    func test_appLockRequired_trueIfEitherIsTrue() {
        let key = "appLock.required"
        XCTAssertTrue(one([key: true]).appLockRequired)
        XCTAssertFalse(two([key: false], [key: false]).appLockRequired)
        XCTAssertTrue(two([key: true], [key: true]).appLockRequired)
        XCTAssertTrue(two([key: true], [key: false]).appLockRequired, "a later policy cannot turn the app lock off")
        XCTAssertTrue(two([key: false], [key: true]).appLockRequired)
        let bad = two([key: true], [key: "maybe"])
        XCTAssertTrue(bad.appLockRequired)
        XCTAssertEqual(bad.problems, ["appLock.required: expected true or false (managed apps policy)"])
        XCTAssertTrue(two([key: "maybe"], [key: true]).appLockRequired)
    }

    func test_watchAllowed_falseIfEitherIsFalse() {
        let key = "watch.allowed"
        XCTAssertTrue(one([key: true]).watchAllowed)
        XCTAssertTrue(two([key: true], [key: true]).watchAllowed)
        XCTAssertFalse(two([key: false], [key: false]).watchAllowed)
        XCTAssertFalse(two([key: false], [key: true]).watchAllowed, "a later policy cannot let the watch through")
        XCTAssertFalse(two([key: true], [key: false]).watchAllowed)
        XCTAssertTrue(two([key: true], ["confirmation.level": "strict"]).watchAllowed, "a policy that leaves the key out does not count as false")
        let bad = two([key: true], [key: "maybe"])
        XCTAssertTrue(bad.watchAllowed)
        XCTAssertEqual(bad.problems, ["watch.allowed: expected true or false (managed apps policy)"])
    }

    func test_groupWriteScope_isTheNarrowest() {
        let key = "groupWrite.scope"
        XCTAssertEqual(one([key: "all"]).groupWriteScope, .all)
        XCTAssertEqual(two([key: "all"], [key: "all"]).groupWriteScope, .all)
        for (a, b, narrowest) in [("all", "tagged", ManagedConfiguration.GroupWriteScope.tagged), ("tagged", "all", .tagged),
                                  ("tagged", "none", .none), ("none", "all", .none)] {
            XCTAssertEqual(two([key: a], [key: b]).groupWriteScope, narrowest, a + " and " + b)
        }
        let bad = two([key: "none"], [key: "everything"])
        XCTAssertEqual(bad.groupWriteScope, .none)
        XCTAssertEqual(bad.problems, ["groupWrite.scope: expected tagged, all or none (managed apps policy)"])
        XCTAssertEqual(two([key: "everything"], [key: "all"]).groupWriteScope, .all)
    }

    func test_breakGlassUPNs_isTheUnion() {
        let key = "breakGlass.upns"
        XCTAssertEqual(one([key: ["bg1@contoso.com"]]).breakGlassUPNs, ["bg1@contoso.com"])
        XCTAssertEqual(two([key: ["bg1@contoso.com"]], [key: ["BG1@contoso.com"]]).breakGlassUPNs, ["bg1@contoso.com"])
        XCTAssertEqual(two([key: ["bg1@contoso.com"]], [key: ["bg2@contoso.com"]]).breakGlassUPNs, ["bg1@contoso.com", "bg2@contoso.com"],
                       "a later policy does not stop the first one's account being watched")
        XCTAssertEqual(two([key: ["bg2@contoso.com"]], [key: ["bg1@contoso.com"]]).breakGlassUPNs, ["bg2@contoso.com", "bg1@contoso.com"])
        let bad = two([key: ["bg1@contoso.com"]], [key: 3])
        XCTAssertEqual(bad.breakGlassUPNs, ["bg1@contoso.com"])
        XCTAssertEqual(bad.problems, ["breakGlass.upns: expected a list of sign-in addresses (managed apps policy)"])
    }

    // MARK: - tenant.pin: the default policy's, and the clash reported

    func test_tenantPin_theDefaultPolicysIsUsedAndTheClashReported() {
        let key = "tenant.pin"
        XCTAssertEqual(one([key: pinA.uppercased()]).tenantPin, pinA)
        let agree = two([key: pinA], [key: pinA.uppercased()])
        XCTAssertEqual(agree.tenantPin, pinA)
        XCTAssertTrue(agree.clashes.isEmpty, "the same tenant written in another case is not a clash")

        let expected = "tenant.pin: two managed apps policies set different values, so the default policy's is used"
        for (targeted, byDefault) in [(pinA, pinB), (pinB, pinA)] {
            // The targeted policy is listed first, as Intune may: the default's pin is still used.
            let config = two([key: targeted], ["__IsDefault": true, key: byDefault])
            XCTAssertEqual(config.tenantPin, byDefault, "the default policy's pin is used")
            XCTAssertEqual(config.problems, [expected])
            XCTAssertEqual(config.clashes, [key])
            XCTAssertEqual(config.appliedKeys, [key])
            XCTAssertFalse(config.problems.joined().contains(pinA), "no tenant ID in the problem")
            XCTAssertFalse(config.problems.joined().contains(pinB))
        }

        let noDefault = two([key: pinA], [key: pinB])
        XCTAssertEqual(noDefault.tenantPin, pinA, "with no default, the first one listed")
        XCTAssertEqual(noDefault.problems, ["tenant.pin: two managed apps policies set different values, so the first one listed is used"])
        let defaultSetsNone = two([key: pinB], ["__IsDefault": true, "appLock.required": true], device: nil)
        XCTAssertEqual(defaultSetsNone.tenantPin, pinB)
        XCTAssertTrue(defaultSetsNone.clashes.isEmpty)

        let bad = two([key: "contoso.com"], [key: pinB])
        XCTAssertEqual(bad.tenantPin, pinB, "a bad pin does not erase another policy's good one")
        XCTAssertEqual(bad.problems, ["tenant.pin: expected a tenant ID (a GUID) (managed apps policy)"])
        XCTAssertTrue(bad.clashes.isEmpty)
    }

    // MARK: - groupWrite.administrativeUnit and groupWrite.prefix: a clash turns group changes off

    func test_administrativeUnit_aClashTurnsGroupChangesOff() {
        let key = "groupWrite.administrativeUnit"
        XCTAssertEqual(one([key: "HD One"]).groupWriteAdministrativeUnit, "HD One")
        let agree = two([key: "HD One", "groupWrite.scope": "all"], [key: "HD One"])
        XCTAssertEqual(agree.groupWriteScope, .all)
        XCTAssertTrue(agree.problems.isEmpty)

        let expected = "groupWrite.administrativeUnit: two managed apps policies set different values, so group changes are off"
        for (a, b) in [("HD One", "HD Two"), ("HD Two", "HD One")] {
            let config = two([key: a, "groupWrite.scope": "all"], [key: b, "groupWrite.scope": "all"])
            XCTAssertEqual(config.groupWriteScope, .none)
            XCTAssertEqual(config.problems, [expected])
            XCTAssertEqual(config.clashes, [key])
            XCTAssertEqual(config.appliedKeys, ["groupWrite.scope", key])
        }
        let unsetScope = two([key: "HD One"], [key: "HD Two"])
        XCTAssertEqual(unsetScope.groupWriteScope, .none)
        XCTAssertTrue(unsetScope.appliedKeys.contains("groupWrite.scope"))

        let bad = two([key: "HD One"], [key: ""])
        XCTAssertEqual(bad.groupWriteAdministrativeUnit, "HD One")
        XCTAssertEqual(bad.groupWriteScope, .tagged)
        XCTAssertEqual(bad.problems, ["groupWrite.administrativeUnit: expected a name (managed apps policy)"])
    }

    func test_prefix_aClashTurnsGroupChangesOff() {
        let key = "groupWrite.prefix"
        XCTAssertEqual(one([key: "HD-"]).groupWritePrefix, "HD-")
        let agree = two([key: "HD-"], [key: "HD-"])
        XCTAssertEqual(agree.groupWriteScope, .tagged)
        XCTAssertTrue(agree.problems.isEmpty)

        let expected = "groupWrite.prefix: two managed apps policies set different values, so group changes are off"
        for (a, b) in [("HD-", "IT-"), ("IT-", "HD-")] {
            let config = two([key: a], [key: b, "groupWrite.scope": "tagged"])
            XCTAssertEqual(config.groupWriteScope, .none)
            XCTAssertEqual(config.problems, [expected])
            XCTAssertEqual(config.clashes, [key])
        }

        let bad = two([key: ""], [key: "IT-"])
        XCTAssertEqual(bad.groupWritePrefix, "IT-")
        XCTAssertEqual(bad.groupWriteScope, .tagged)
        XCTAssertEqual(bad.problems, ["groupWrite.prefix: expected a short prefix (managed apps policy)"])
    }

    // MARK: - with the device channel

    /// The app policies are combined with each other first, then with the device channel,
    /// so neither a policy nor a channel loosens another. A clash among the app policies
    /// and one between the channels are each listed, in Settings and the support report.
    func test_appPoliciesThenTheDeviceChannel() {
        let config = two(
            ["confirmation.level": "standard", "tenant.pin": pinB, "groupWrite.prefix": "HD-", "groupWrite.scope": "all"],
            ["__IsDefault": true, "tenant.pin": pinA, "groupWrite.prefix": "IT-"],
            device: ["confirmation.level": "strict", "tenant.pin": pinB, "groupWrite.scope": "all"])
        XCTAssertEqual(config.confirmationLevel, .strict)
        XCTAssertEqual(config.tenantPin, pinB, "the device channel's pin over the app policies' default")
        XCTAssertEqual(config.groupWriteScope, .none)
        XCTAssertEqual(config.clashes, ["groupWrite.prefix", "tenant.pin"])
        XCTAssertEqual(config.reportLines, [
            "Managed configuration",
            "  groupWrite.prefix: two managed apps policies set different values, so group changes are off",
            "  tenant.pin: two managed apps policies set different values, so the default policy's is used",
            "  tenant.pin: the managed devices policy and the managed apps policy set different values, so the managed devices policy's is used"
        ])
        XCTAssertEqual(config.problems, Array(config.reportLines.dropFirst()).map { String($0.dropFirst(2)) })
        XCTAssertFalse(config.reportLines.joined().contains(pinA))
        XCTAssertFalse(config.reportLines.joined().contains(pinB))
        assertAppliedOnce(config)
        for line in config.problems { XCTAssertFalse(line.contains("\u{2014}")) }
    }

    /// Two policies with the same mistake give one line, since Settings lists each once.
    func test_aSharedMistakeIsListedOnce() {
        let config = two(["watch.alowed": 1, "appLock.required": true], ["watch.alowed": 1])
        XCTAssertEqual(config.problems, ["watch.alowed: not a TenantKeep setting (managed apps policy)"])
    }

    // MARK: - what the app keeps in its defaults

    /// The policies are kept as a list, which survives a property list round trip as the
    /// defaults store it. An earlier build kept one flattened dictionary; it still reads as
    /// one policy, so its settings hold at launch until the app channel is read again.
    func test_storedPoliciesReadBackAndAnEarlierBuildsDictionaryStillReads() throws {
        let kept = ManagedConfiguration.appChannelPolicies([
            ["tenant.pin": pinA, "__IsDefault": true], ["confirmation.level": "strict"]
        ])
        let data = try PropertyListSerialization.data(fromPropertyList: kept, format: .binary, options: 0)
        let stored = try PropertyListSerialization.propertyList(from: data, format: nil)
        let back = ManagedConfiguration.parse(device: nil, appPolicies: ManagedConfiguration.storedAppPolicies(stored))
        XCTAssertEqual(back.tenantPin, pinA)
        XCTAssertEqual(back.confirmationLevel, .strict)
        XCTAssertTrue(back.problems.isEmpty)

        let earlier = ManagedConfiguration.storedAppPolicies(["appLock.required": "true"] as NSDictionary)
        XCTAssertTrue(ManagedConfiguration.parse(device: nil, appPolicies: earlier).appLockRequired)
        XCTAssertTrue(ManagedConfiguration.storedAppPolicies(nil).isEmpty)
        XCTAssertTrue(ManagedConfiguration.storedAppPolicies("nonsense").isEmpty)
    }
}
