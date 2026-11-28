import XCTest
@testable import ManagedConfigKit

/// Third review S1: the device channel (iOS, an enrolled device) and the app channel
/// (Intune's app protection) are each read on their own and combined key by key to the
/// stricter value, so neither channel can loosen what the other set. For every key: each
/// channel alone, both agreeing, both disagreeing each way, and a bad value in one channel
/// beside a good value in the other.
final class ChannelCombineTests: XCTestCase {

    private let pinA = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let pinB = "11111111-2222-3333-4444-555555555555"

    private func both(_ device: [String: Any]?, _ app: [String: Any]?) -> ManagedConfiguration {
        ManagedConfiguration.parse(device: device, appChannel: app)
    }

    private func assertAppliedOnce(_ config: ManagedConfiguration, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(config.appliedKeys.count, Set(config.appliedKeys).count, "\(config.appliedKeys)", file: file, line: line)
    }

    // MARK: - modules.disabled: the union

    func test_modulesDisabled_isTheUnion() {
        let key = "modules.disabled"
        XCTAssertEqual(both([key: ["people"]], nil).disabledIds, ["people"])
        XCTAssertEqual(both(nil, [key: ["people"]]).disabledIds, ["people"])
        XCTAssertEqual(both([key: ["people"]], [key: ["people"]]).disabledIds, ["people"])

        let deviceFirst = both([key: ["privilegedAccess"]], [key: ["people"]])
        XCTAssertEqual(deviceFirst.disabledIds, ["privilegedAccess", "people"], "the app channel cannot turn Privileged Access back on")
        XCTAssertEqual(deviceFirst.appliedKeys, [key])
        XCTAssertTrue(deviceFirst.problems.isEmpty)
        XCTAssertEqual(both([key: ["people"]], [key: ["privilegedAccess"]]).disabledIds, ["privilegedAccess", "people"])

        let badApp = both([key: ["privilegedAccess"]], [key: 7])
        XCTAssertEqual(badApp.disabledIds, ["privilegedAccess"])
        XCTAssertEqual(badApp.problems, ["modules.disabled: expected a list of module ids (managed apps policy)"])
        let badDevice = both([key: 7], [key: ["people"]])
        XCTAssertEqual(badDevice.disabledIds, ["people"])
        XCTAssertEqual(badDevice.problems, ["modules.disabled: expected a list of module ids (managed devices policy)"])
        assertAppliedOnce(badDevice)
    }

    // MARK: - confirmation.level: strict if either is

    func test_confirmationLevel_strictIfEitherIsStrict() {
        let key = "confirmation.level"
        XCTAssertEqual(both([key: "strict"], nil).confirmationLevel, .strict)
        XCTAssertEqual(both(nil, [key: "strict"]).confirmationLevel, .strict)
        XCTAssertEqual(both([key: "standard"], [key: "standard"]).confirmationLevel, .standard)
        XCTAssertEqual(both([key: "strict"], [key: "strict"]).confirmationLevel, .strict)

        let appLoosens = both([key: "strict"], [key: "standard"])
        XCTAssertEqual(appLoosens.confirmationLevel, .strict, "the app channel cannot turn strict back to standard")
        XCTAssertEqual(appLoosens.appliedKeys, [key])
        XCTAssertEqual(both([key: "standard"], [key: "strict"]).confirmationLevel, .strict)

        let badApp = both([key: "strict"], [key: "paranoid"])
        XCTAssertEqual(badApp.confirmationLevel, .strict)
        XCTAssertEqual(badApp.problems, ["confirmation.level: expected standard or strict (managed apps policy)"])
        let badDevice = both([key: "paranoid"], [key: "strict"])
        XCTAssertEqual(badDevice.confirmationLevel, .strict)
        XCTAssertEqual(badDevice.problems, ["confirmation.level: expected standard or strict (managed devices policy)"])
    }

    // MARK: - appLock.required: true if either is

    func test_appLockRequired_trueIfEitherIsTrue() {
        let key = "appLock.required"
        XCTAssertTrue(both([key: true], nil).appLockRequired)
        XCTAssertTrue(both(nil, [key: "true"]).appLockRequired)
        XCTAssertFalse(both([key: false], [key: "false"]).appLockRequired)
        XCTAssertTrue(both([key: true], [key: true]).appLockRequired)

        let appLoosens = both([key: true], [key: "false"])
        XCTAssertTrue(appLoosens.appLockRequired, "the app channel cannot lift the app lock")
        XCTAssertEqual(appLoosens.appliedKeys, [key])
        XCTAssertTrue(both([key: false], [key: true]).appLockRequired)

        let badApp = both([key: true], [key: "sometimes"])
        XCTAssertTrue(badApp.appLockRequired)
        XCTAssertEqual(badApp.problems, ["appLock.required: expected true or false (managed apps policy)"])
        let badDevice = both([key: "sometimes"], [key: true])
        XCTAssertTrue(badDevice.appLockRequired)
        XCTAssertEqual(badDevice.problems, ["appLock.required: expected true or false (managed devices policy)"])
    }

    // MARK: - watch.allowed: false if either is false; unset is unset

    func test_watchAllowed_falseIfEitherIsFalse() {
        let key = "watch.allowed"
        XCTAssertTrue(both([key: true], nil).watchAllowed, "an unset key in the other channel is not a false")
        XCTAssertTrue(both(nil, [key: "true"]).watchAllowed)
        XCTAssertFalse(both(nil, nil).watchAllowed, "the default stays false")
        XCTAssertTrue(both([key: true], [key: "true"]).watchAllowed)
        XCTAssertFalse(both([key: false], [key: false]).watchAllowed)

        let appLoosens = both([key: false], [key: "true"])
        XCTAssertFalse(appLoosens.watchAllowed, "the app channel cannot let the watch through")
        XCTAssertEqual(appLoosens.appliedKeys, [key])
        XCTAssertFalse(both([key: true], [key: false]).watchAllowed)

        let badApp = both([key: true], [key: "maybe"])
        XCTAssertTrue(badApp.watchAllowed, "a bad value counts as unset, not as false")
        XCTAssertEqual(badApp.problems, ["watch.allowed: expected true or false (managed apps policy)"])
        let badDevice = both([key: "maybe"], [key: true])
        XCTAssertTrue(badDevice.watchAllowed)
        XCTAssertEqual(badDevice.problems, ["watch.allowed: expected true or false (managed devices policy)"])
    }

    // MARK: - groupWrite.scope: the narrowest

    func test_groupWriteScope_isTheNarrowest() {
        let key = "groupWrite.scope"
        XCTAssertEqual(both([key: "all"], nil).groupWriteScope, .all)
        XCTAssertEqual(both(nil, [key: "all"]).groupWriteScope, .all)
        XCTAssertEqual(both([key: "all"], [key: "all"]).groupWriteScope, .all)

        let pairs: [(String, String, ManagedConfiguration.GroupWriteScope)] = [
            ("none", "tagged", .none), ("tagged", "none", .none),
            ("none", "all", .none), ("all", "none", .none),
            ("tagged", "all", .tagged), ("all", "tagged", .tagged)
        ]
        for (device, app, expected) in pairs {
            let config = both([key: device], [key: app])
            XCTAssertEqual(config.groupWriteScope, expected, device + " and " + app)
            XCTAssertEqual(config.appliedKeys, [key])
            XCTAssertTrue(config.problems.isEmpty)
        }

        let badApp = both([key: "none"], [key: 3])
        XCTAssertEqual(badApp.groupWriteScope, .none)
        XCTAssertEqual(badApp.problems, ["groupWrite.scope: expected tagged, all or none (managed apps policy)"])
        let badDevice = both([key: 3], [key: "all"])
        XCTAssertEqual(badDevice.groupWriteScope, .all)
        XCTAssertEqual(badDevice.problems, ["groupWrite.scope: expected tagged, all or none (managed devices policy)"])
    }

    // MARK: - breakGlass.upns: the union

    func test_breakGlassUPNs_isTheUnion() {
        let key = "breakGlass.upns"
        XCTAssertEqual(both([key: ["a@contoso.com"]], nil).breakGlassUPNs, ["a@contoso.com"])
        XCTAssertEqual(both(nil, [key: "a@contoso.com"]).breakGlassUPNs, ["a@contoso.com"])
        XCTAssertEqual(both([key: ["A@contoso.com"]], [key: "a@contoso.com"]).breakGlassUPNs, ["a@contoso.com"], "listed once")

        let union = both([key: ["a@contoso.com"]], [key: ["b@contoso.com", "a@contoso.com"]])
        XCTAssertEqual(union.breakGlassUPNs, ["a@contoso.com", "b@contoso.com"], "the app channel cannot drop the device channel's account")
        XCTAssertEqual(union.appliedKeys, [key])
        XCTAssertEqual(both([key: ["b@contoso.com"]], [key: ["a@contoso.com"]]).breakGlassUPNs, ["b@contoso.com", "a@contoso.com"])

        let badApp = both([key: ["a@contoso.com"]], [key: 42])
        XCTAssertEqual(badApp.breakGlassUPNs, ["a@contoso.com"])
        XCTAssertEqual(badApp.problems, ["breakGlass.upns: expected a list of sign-in addresses (managed apps policy)"])
        let badDevice = both([key: 42], [key: ["b@contoso.com"]])
        XCTAssertEqual(badDevice.breakGlassUPNs, ["b@contoso.com"])
        XCTAssertEqual(badDevice.problems, ["breakGlass.upns: expected a list of sign-in addresses (managed devices policy)"])
    }

    // MARK: - tenant.pin: the device channel's, and the clash reported

    func test_tenantPin_deviceWinsAndAClashIsReported() {
        let key = "tenant.pin"
        XCTAssertEqual(both([key: pinA], nil).tenantPin, pinA)
        XCTAssertEqual(both(nil, [key: pinA.uppercased()]).tenantPin, pinA)

        let agree = both([key: pinA.uppercased()], [key: pinA])
        XCTAssertEqual(agree.tenantPin, pinA)
        XCTAssertTrue(agree.problems.isEmpty, "the same tenant written in another case is not a clash")
        XCTAssertTrue(agree.clashes.isEmpty)

        let expectedClash = "tenant.pin: the managed devices policy and the managed apps policy set different values, so the managed devices policy's is used"
        for (device, app) in [(pinA, pinB), (pinB, pinA)] {
            let config = both([key: device], [key: app])
            XCTAssertEqual(config.tenantPin, device, "the device channel's pin is used")
            XCTAssertEqual(config.problems, [expectedClash])
            XCTAssertEqual(config.clashes, [key])
            XCTAssertEqual(config.appliedKeys, [key])
            XCTAssertFalse(config.problems.joined().contains(pinA), "no tenant ID in the problem")
            XCTAssertFalse(config.problems.joined().contains(pinB))
        }

        let badApp = both([key: pinA], [key: "contoso.com"])
        XCTAssertEqual(badApp.tenantPin, pinA)
        XCTAssertEqual(badApp.problems, ["tenant.pin: expected a tenant ID (a GUID) (managed apps policy)"])
        let badDevice = both([key: "contoso.com"], [key: pinB])
        XCTAssertEqual(badDevice.tenantPin, pinB, "a bad device pin does not erase the app channel's good one")
        XCTAssertEqual(badDevice.problems, ["tenant.pin: expected a tenant ID (a GUID) (managed devices policy)"])
        XCTAssertTrue(badDevice.clashes.isEmpty)
    }

    // MARK: - groupWrite.administrativeUnit and groupWrite.prefix: a clash turns group changes off

    func test_administrativeUnit_aClashTurnsGroupChangesOff() {
        let key = "groupWrite.administrativeUnit"
        let alone = both([key: "HD One"], nil)
        XCTAssertEqual(alone.groupWriteAdministrativeUnit, "HD One")
        XCTAssertEqual(alone.groupWriteScope, .tagged)
        XCTAssertEqual(both(nil, [key: "HD One"]).groupWriteAdministrativeUnit, "HD One")

        let agree = both([key: "HD One", "groupWrite.scope": "all"], [key: "HD One"])
        XCTAssertEqual(agree.groupWriteAdministrativeUnit, "HD One")
        XCTAssertEqual(agree.groupWriteScope, .all)
        XCTAssertTrue(agree.problems.isEmpty)

        let expectedClash = "groupWrite.administrativeUnit: the managed devices policy and the managed apps policy set different values, so group changes are off"
        for (device, app) in [("HD One", "HD Two"), ("HD Two", "HD One")] {
            let config = both([key: device, "groupWrite.scope": "all"], [key: app, "groupWrite.scope": "all"])
            XCTAssertEqual(config.groupWriteScope, .none)
            XCTAssertEqual(config.problems, [expectedClash])
            XCTAssertEqual(config.clashes, [key])
            XCTAssertEqual(config.appliedKeys, ["groupWrite.scope", key])
        }
        let unsetScope = both([key: "HD One"], [key: "HD Two"])
        XCTAssertEqual(unsetScope.groupWriteScope, .none)
        XCTAssertTrue(unsetScope.appliedKeys.contains("groupWrite.scope"), "so the app reads the organization's scope, not the device's choice")

        let badApp = both([key: "HD One"], [key: ""])
        XCTAssertEqual(badApp.groupWriteAdministrativeUnit, "HD One")
        XCTAssertEqual(badApp.groupWriteScope, .tagged)
        XCTAssertEqual(badApp.problems, ["groupWrite.administrativeUnit: expected a name (managed apps policy)"])
        let badDevice = both([key: 5], [key: "HD Two"])
        XCTAssertEqual(badDevice.groupWriteAdministrativeUnit, "HD Two")
        XCTAssertEqual(badDevice.groupWriteScope, .tagged)
        XCTAssertEqual(badDevice.problems, ["groupWrite.administrativeUnit: expected a name (managed devices policy)"])
    }

    func test_prefix_aClashTurnsGroupChangesOff() {
        let key = "groupWrite.prefix"
        XCTAssertEqual(both([key: "HD-"], nil).groupWritePrefix, "HD-")
        XCTAssertEqual(both(nil, [key: "HD-"]).groupWritePrefix, "HD-")

        let agree = both([key: "HD-"], [key: "HD-"])
        XCTAssertEqual(agree.groupWritePrefix, "HD-")
        XCTAssertEqual(agree.groupWriteScope, .tagged)
        XCTAssertTrue(agree.problems.isEmpty)

        let expectedClash = "groupWrite.prefix: the managed devices policy and the managed apps policy set different values, so group changes are off"
        for (device, app) in [("HD-", "IT-"), ("IT-", "HD-")] {
            let config = both([key: device], [key: app, "groupWrite.scope": "tagged"])
            XCTAssertEqual(config.groupWriteScope, .none)
            XCTAssertEqual(config.problems, [expectedClash])
            XCTAssertEqual(config.clashes, [key])
            XCTAssertEqual(config.appliedKeys, ["groupWrite.scope", key])
        }

        let badApp = both([key: "HD-"], [key: ""])
        XCTAssertEqual(badApp.groupWritePrefix, "HD-")
        XCTAssertEqual(badApp.groupWriteScope, .tagged)
        XCTAssertEqual(badApp.problems, ["groupWrite.prefix: expected a short prefix (managed apps policy)"])
        let badDevice = both([key: ""], [key: "IT-"])
        XCTAssertEqual(badDevice.groupWritePrefix, "IT-")
        XCTAssertEqual(badDevice.problems, ["groupWrite.prefix: expected a short prefix (managed devices policy)"])
    }

    // MARK: - together

    /// A key only one channel sets is used as it is, each key is listed once in the order
    /// Settings lists them, and an unknown key says which channel it came from.
    func test_keysFromEachChannelAreListedOnceInOrder() {
        let config = both(
            ["watch.allowed": true, "confirmation.level": "strict", "lapslock.typo": 1],
            ["modules.disabled": ["people"], "confirmation.level": "standard", "lapslock.typo": 1])
        XCTAssertEqual(config.appliedKeys, ["modules.disabled", "confirmation.level", "watch.allowed"])
        XCTAssertTrue(config.watchAllowed)
        XCTAssertEqual(config.problems, ["lapslock.typo: not a TenantKeep setting (managed devices policy)",
                                         "lapslock.typo: not a TenantKeep setting (managed apps policy)"])
        assertAppliedOnce(config)
    }

    /// The clash shows in Settings with the other problems, and in the support report in
    /// fixed words with neither tenant ID.
    func test_aClashShowsInSettingsAndTheSupportReport() {
        let config = both(["tenant.pin": pinA, "groupWrite.prefix": "HD-"], ["tenant.pin": pinB, "groupWrite.prefix": "IT-"])
        XCTAssertEqual(config.clashes, ["groupWrite.prefix", "tenant.pin"])
        XCTAssertEqual(config.problems.count, 2)
        XCTAssertTrue(config.isManaged)
        XCTAssertEqual(config.reportLines, [
            "Managed configuration",
            "  groupWrite.prefix: the managed devices policy and the managed apps policy set different values, so group changes are off",
            "  tenant.pin: the managed devices policy and the managed apps policy set different values, so the managed devices policy's is used"
        ])
        XCTAssertFalse(config.reportLines.joined().contains(pinA))
        XCTAssertFalse(config.reportLines.joined().contains(pinB))
        XCTAssertTrue(both(["tenant.pin": pinA], ["tenant.pin": pinA]).reportLines.isEmpty)
        XCTAssertTrue(config.summaryLines.contains("Group changes: none"))
        for line in config.problems + config.reportLines { XCTAssertFalse(line.contains("\u{2014}")) }
    }
}
