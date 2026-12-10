import XCTest
@testable import ManagedConfigKit

// A6b (decided by Connor 2026-12-09): `signIn.appProtectionClientId` joins the `signIn.`
// family, and the app channel's `signIn.` keys and `tenant.pin` are kept through the
// unenrolment a change of app registrations makes, until the next enrolment's configuration
// answers. Run by value on the policies as `appChannelPolicies` keeps them. The app channel's
// `signIn.` keys are read as the device channel's are, so what is kept is checked both as kept
// and by its effect.

final class AppChannelKeepTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"
    private let protectionApp = "cccccccc-0000-4000-8000-000000000003"

    private func policies(_ raw: [[String: Any]]) -> [[String: Any]] {
        ManagedConfiguration.appChannelPolicies(raw)
    }

    private func same(_ one: [[String: Any]], _ other: [[String: Any]], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue((one as NSArray).isEqual(to: other), "\(one) is not \(other)", file: file, line: line)
    }

    // MARK: - the new key

    func testTheAppProtectionKeyIsReadWithTheOthers() {
        let config = ManagedConfiguration.parse(["signIn.tenantId": tenant, "signIn.readClientId": readApp,
                                                 "signIn.appProtectionClientId": " " + protectionApp.uppercased()])
        XCTAssertTrue(config.signIn.isUsable)
        XCTAssertEqual(config.signIn.appProtectionClientId, protectionApp)
        XCTAssertEqual(config.appliedKeys, ["signIn.tenantId", "signIn.readClientId", "signIn.appProtectionClientId"])
        XCTAssertEqual(config.problems, [])
        XCTAssertTrue(SignInSettings.keys.contains("signIn.appProtectionClientId"))
    }

    func testTheAppProtectionKeyIsRefusedByKindAndLocksAlone() {
        let cases: [([String: Any], SignInSettings.Refusal)] = [
            (["signIn.appProtectionClientId": protectionApp], .tenantIdMissing),
            (["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.appProtectionClientId": "nope"], .appProtectionClientIdNotGUID),
            (["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.appProtectionClientId": 4], .appProtectionClientIdNotGUID),
            (["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.appProtectionClientId": readApp], .appProtectionClientIdSameAsAnother),
            (["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.writeClientId": writeApp,
              "signIn.appProtectionClientId": writeApp.uppercased()], .appProtectionClientIdSameAsAnother),
        ]
        for (dictionary, refusal) in cases {
            let config = ManagedConfiguration.parse(dictionary)
            XCTAssertTrue(config.signIn.isPresent, "\(dictionary)")
            XCTAssertEqual(config.signIn.refusal, refusal, "\(dictionary)")
            XCTAssertEqual(config.problems.filter { $0.hasPrefix("signIn") }.count, 1, "\(dictionary)")
        }
        let empty = ManagedConfiguration.parse(["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.appProtectionClientId": " "])
        XCTAssertTrue(empty.signIn.isUsable, "empty counts as none: it is optional")
    }

    func testTheNewRefusalsHaveLinesNamingTheKeyAndNoValue() {
        let line = ManagedConfiguration.signInLine(.appProtectionClientIdSameAsAnother)
        XCTAssertEqual(line, "signIn.appProtectionClientId: the same app as signIn.readClientId or signIn.writeClientId, so TenantKeep's own app registrations are used")
        XCTAssertEqual(ManagedConfiguration.signInLine(.appProtectionClientIdNotGUID),
                       "signIn.appProtectionClientId: expected an application (client) ID (a GUID), so TenantKeep's own app registrations are used")
    }

    /// A3's clash rules: an app protection app in one source only is a disagreement, and a
    /// tenant that is not the pin clashes with it as before.
    func testTheClashRulesHoldForTheNewKey() {
        let sources: [[String: Any]] = [["signIn.tenantId": tenant, "signIn.readClientId": readApp],
                                        ["signIn.tenantId": tenant, "signIn.readClientId": readApp,
                                         "signIn.appProtectionClientId": protectionApp]]
        let config = ManagedConfiguration.settled(ManagedConfiguration.combine(sources.map { ManagedConfiguration.parseKeys($0) }) { key, _ in
            ManagedConfiguration.Clash(key: key, between: .channels)
        })
        XCTAssertEqual(config.signIn.refusal, .settingsDisagree)

        let pinned = ManagedConfiguration.parse(device: ["signIn.tenantId": otherTenant, "signIn.readClientId": readApp,
                                                         "signIn.appProtectionClientId": protectionApp],
                                                appChannel: ["tenant.pin": tenant])
        XCTAssertEqual(pinned.signIn.refusal, .clashesWithTenantPin)
    }

    /// The new key is read from the app channel as the other three are, and alone it is
    /// present and refused by kind (no tenant, no read app).
    func testTheAppChannelsAppProtectionKeyIsRead() {
        let alone = ManagedConfiguration.parse(device: nil, appChannel: ["signIn.appProtectionClientId": protectionApp])
        XCTAssertTrue(alone.signIn.isPresent)
        XCTAssertEqual(alone.signIn.refusal, .tenantIdMissing)

        let whole = ManagedConfiguration.parse(device: nil, appChannel: ["signIn.tenantId": tenant, "signIn.readClientId": readApp,
                                                                       "signIn.appProtectionClientId": protectionApp])
        XCTAssertTrue(whole.signIn.isUsable)
        XCTAssertEqual(whole.signIn.appProtectionClientId, protectionApp)
        XCTAssertEqual(whole.problems, [])
    }

    // MARK: - what is kept

    func testOnlySignInKeysAndThePinAreKeptWithTheDefaultMarker() {
        let held = policies([
            ["__IsDefault": true, "signIn.tenantId": tenant, "signIn.readClientId": readApp, "appLock.required": true],
            ["tenant.pin": tenant, "modules.disabled": "credentials"],
            ["watch.allowed": true],
        ])
        let kept = AppChannelKeep.trimmed(held)
        same(kept, [["__IsDefault": true, "signIn.tenantId": tenant, "signIn.readClientId": readApp],
                    ["tenant.pin": tenant]])
        XCTAssertTrue(AppChannelKeep.isKept("signIn.appProtectionClientId"))
        XCTAssertTrue(AppChannelKeep.isKept("tenant.pin"))
        XCTAssertFalse(AppChannelKeep.isKept("appLock.required"))
    }

    func testAnOrdinarySignOutKeepsNothing() {
        let held = policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp]])
        let before = AppChannelKeep.beforeUnenrolment(changeOfRegistrations: false, stored: held)
        XCTAssertNil(before.state)
        same(before.policies, held)
        // Once unenrolled, the SDK has no answer, and nothing is kept.
        let after = AppChannelKeep.settle(answer: nil, stored: before.policies, state: before.state)
        XCTAssertTrue(after.policies.isEmpty)
        XCTAssertNil(after.state)
    }

    /// A3 R1-1: the keys that asked for a change survive the change's unenrolment, until the
    /// next enrolment's configuration answers.
    func testAChangeKeepsTheKeysUntilTheNextEnrolmentAnswers() {
        let held = policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp,
                              "signIn.appProtectionClientId": protectionApp, "appLock.required": true]])
        let before = AppChannelKeep.beforeUnenrolment(changeOfRegistrations: true, stored: held)
        XCTAssertEqual(before.state, .untilEnrolment)
        same(before.policies, [["signIn.tenantId": tenant, "signIn.readClientId": readApp, "signIn.appProtectionClientId": protectionApp]])

        // Unenrolled: no answer. Kept.
        let unenrolled = AppChannelKeep.settle(answer: nil, stored: before.policies, state: before.state)
        XCTAssertEqual(unenrolled.state, .untilEnrolment)
        same(unenrolled.policies, before.policies)

        // An answer still from the old enrolment, before the next one is asked for, ends nothing.
        let stale = AppChannelKeep.settle(answer: policies([["appLock.required": true]]), stored: unenrolled.policies,
                                          state: unenrolled.state)
        XCTAssertEqual(stale.state, .untilEnrolment)
        same(stale.policies, unenrolled.policies)

        // The next enrolment is asked for; until its configuration arrives, still kept.
        let enrolling = AppChannelKeep.enrolling(stale.state)
        XCTAssertEqual(enrolling, .untilAnswer)
        let waiting = AppChannelKeep.settle(answer: nil, stored: stale.policies, state: enrolling)
        XCTAssertEqual(waiting.state, .untilAnswer)
        same(waiting.policies, stale.policies)

        // Its configuration answers: that answer rules, whatever it says.
        let answered = policies([["signIn.tenantId": tenant, "signIn.readClientId": writeApp]])
        let ruled = AppChannelKeep.settle(answer: answered, stored: waiting.policies, state: waiting.state)
        XCTAssertNil(ruled.state)
        same(ruled.policies, answered)

        // An answer holding the organization's other keys and none of the kept ones rules too.
        let otherKeys = AppChannelKeep.settle(answer: policies([["appLock.required": true]]), stored: waiting.policies,
                                              state: .untilAnswer)
        XCTAssertNil(otherKeys.state)
        same(otherKeys.policies, policies([["appLock.required": true]]))
    }

    /// A6b R1-2: an empty answer after the enrolment is asked for (nothing yet, or only the
    /// SDK's own keys, which `appChannelPolicies` leaves out) is no answer: the keeping goes
    /// on, so the change is not undone and the person not signed out again.
    func testAnEmptyAnswerWhileWaitingEndsNothing() {
        let kept = policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp]])
        let empty = AppChannelKeep.settle(answer: [], stored: kept, state: .untilAnswer)
        XCTAssertEqual(empty.state, .untilAnswer)
        same(empty.policies, kept)

        let onlyTheSDKs = ManagedConfiguration.appChannelPolicies([["IntuneMAMUPN": "x"]])
        let filtered = AppChannelKeep.settle(answer: onlyTheSDKs, stored: kept, state: .untilAnswer)
        XCTAssertEqual(filtered.state, .untilAnswer)
        same(filtered.policies, kept)
    }

    /// A3 R2-1: a `tenant.pin` sent only in a managed apps policy clashed with the device
    /// channel's `signIn.` keys, then vanished in the sign-out the clash caused, and the
    /// change turned back. Kept, the clash stays until the next enrolment answers.
    func testAPinFromTheAppChannelOnlyStillClashesThroughTheChange() {
        let device: [String: Any] = ["signIn.tenantId": otherTenant, "signIn.readClientId": readApp]
        let held = policies([["tenant.pin": tenant, "watch.allowed": true]])
        XCTAssertEqual(ManagedConfiguration.parse(device: device, appPolicies: held).signIn.refusal, .clashesWithTenantPin)

        let before = AppChannelKeep.beforeUnenrolment(changeOfRegistrations: true, stored: held)
        let unenrolled = AppChannelKeep.settle(answer: nil, stored: before.policies, state: before.state)
        let config = ManagedConfiguration.parse(device: device, appPolicies: unenrolled.policies)
        XCTAssertEqual(config.signIn.refusal, .clashesWithTenantPin, "the clash does not vanish with the unenrolment")
        XCTAssertEqual(config.tenantPin, tenant)
        XCTAssertFalse(config.watchAllowed, "only the pin and the signIn. keys are kept")
    }

    func testAChangeWithNothingToKeepKeepsNothing() {
        let held = policies([["appLock.required": true]])
        let before = AppChannelKeep.beforeUnenrolment(changeOfRegistrations: true, stored: held)
        XCTAssertNil(before.state)
        XCTAssertTrue(before.policies.isEmpty)
    }

    func testWithNothingKeptAnAnswerIsUsedAsBefore() {
        let answered = policies([["appLock.required": true]])
        let read = AppChannelKeep.settle(answer: answered, stored: [], state: nil)
        same(read.policies, answered)
        XCTAssertNil(read.state)
        XCTAssertNil(AppChannelKeep.enrolling(nil))
    }

    // MARK: - A6c item 1: kept keys do not lock, and a change made in the app ends the keeping

    /// While a keeping is under way, everything held is only kept, so a policy delivers none of
    /// it; with nothing kept, all of it is a policy's answer.
    func testOnlyWhatAPolicyDeliversNowCountsAsDelivered() {
        let kept = AppChannelKeep.beforeUnenrolment(
            changeOfRegistrations: true, stored: policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp]]))
        XCTAssertEqual(kept.state, .untilEnrolment)
        XCTAssertTrue(AppChannelKeep.delivered(kept.policies, state: .untilEnrolment).isEmpty)
        XCTAssertTrue(AppChannelKeep.delivered(kept.policies, state: .untilAnswer).isEmpty)
        same(AppChannelKeep.delivered(kept.policies, state: nil), kept.policies)

        // Read as the registration setting reads it: the keys held set the registrations, and
        // what is delivered sets none.
        XCTAssertTrue(ManagedConfiguration.parse(device: nil, appPolicies: kept.policies).signIn.isPresent)
        XCTAssertFalse(ManagedConfiguration.parse(
            device: nil, appPolicies: AppChannelKeep.delivered(kept.policies, state: kept.state)).signIn.isPresent)
    }

    func testAChangeMadeInTheAppEndsAKeepingAndLeavesAnAnswerAlone() {
        let kept = policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp, "tenant.pin": tenant]])
        for state in [AppChannelKeep.State.untilEnrolment, .untilAnswer] {
            let ended = AppChannelKeep.endedByAChangeInApp(stored: kept, state: state)
            XCTAssertTrue(ended.policies.isEmpty, "\(state)")
            XCTAssertNil(ended.state, "\(state)")
        }
        let answered = policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp, "appLock.required": true]])
        let untouched = AppChannelKeep.endedByAChangeInApp(stored: answered, state: nil)
        same(untouched.policies, answered)
        XCTAssertNil(untouched.state)
    }

    // MARK: - A6d: delivered keys win over kept ones

    /// A managed devices policy that sets the kept `signIn.` keys to other values ends the
    /// keeping: the kept keys are not read beside it, so its own are used, not refused as two
    /// policies that disagree.
    func testDeviceSignInKeysThatDisagreeWinOverKeptOnes() {
        let kept = AppChannelKeep.beforeUnenrolment(
            changeOfRegistrations: true,
            stored: policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp, "tenant.pin": tenant]]))
        let device: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": writeApp]
        XCTAssertEqual(ManagedConfiguration.parse(device: device, appPolicies: kept.policies).signIn.refusal, .settingsDisagree,
                       "read together, neither is used")
        for state in [AppChannelKeep.State.untilEnrolment, .untilAnswer] {
            XCTAssertTrue(AppChannelKeep.deliveredDisagrees(device: device, stored: kept.policies, state: state, besideDisagreement: nil), "\(state)")
            let inForce = AppChannelKeep.inForce(device: device, stored: kept.policies, state: state, besideDisagreement: nil)
            XCTAssertTrue(inForce.isEmpty, "\(state)")
            let read = ManagedConfiguration.parse(device: device, appPolicies: inForce)
            XCTAssertTrue(read.signIn.isUsable, "\(state)")
            XCTAssertEqual(read.signIn.readClientId, writeApp, "the delivered keys are the ones read")
        }
    }

    /// A delivered `tenant.pin` for another tenant than the kept one ends the keeping too.
    func testADevicePinThatDisagreesWinsOverAKeptOne() {
        let kept = policies([["tenant.pin": tenant, "signIn.tenantId": tenant, "signIn.readClientId": readApp]])
        XCTAssertTrue(AppChannelKeep.deliveredDisagrees(device: ["tenant.pin": otherTenant], stored: kept, state: .untilEnrolment, besideDisagreement: nil))
        XCTAssertFalse(AppChannelKeep.deliveredDisagrees(device: ["tenant.pin": tenant], stored: kept, state: .untilEnrolment, besideDisagreement: nil))
    }

    /// R1-3: a delivered `signIn.tenantId` that a kept `tenant.pin` refuses ends the keeping,
    /// so the delivered keys are used, not refused by the kept pin. Until A6d R1-3 the kept pin
    /// went on refusing them (A3 R2-1).
    func testADeviceSignInTenantThatAKeptPinRefusesWins() {
        let pinAlone = policies([["tenant.pin": tenant]])
        let otherSignIn: [String: Any] = ["signIn.tenantId": otherTenant, "signIn.readClientId": readApp]
        XCTAssertEqual(ManagedConfiguration.parse(device: otherSignIn, appPolicies: pinAlone).signIn.refusal, .clashesWithTenantPin,
                       "read together, the kept pin refuses the delivered keys")
        XCTAssertTrue(AppChannelKeep.deliveredDisagrees(device: otherSignIn, stored: pinAlone, state: .untilEnrolment, besideDisagreement: nil))
        let read = ManagedConfiguration.parse(
            device: otherSignIn,
            appPolicies: AppChannelKeep.inForce(device: otherSignIn, stored: pinAlone, state: .untilEnrolment, besideDisagreement: nil))
        XCTAssertTrue(read.signIn.isUsable)
        XCTAssertNil(read.tenantPin, "the kept pin is not read beside them")
        // The same tenant agrees, and stays kept.
        let sameSignIn: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp]
        XCTAssertFalse(AppChannelKeep.deliveredDisagrees(device: sameSignIn, stored: pinAlone, state: .untilEnrolment, besideDisagreement: nil))
    }

    /// R1-3: a delivered `tenant.pin` that refuses a kept `signIn.tenantId` ends the keeping, so
    /// the kept keys do not come back into use if the device policy later drops its pin.
    func testADevicePinThatRefusesAKeptSignInTenantWins() {
        let keptSignIn = policies([["signIn.tenantId": otherTenant, "signIn.readClientId": readApp]])
        let pin: [String: Any] = ["tenant.pin": tenant]
        XCTAssertEqual(ManagedConfiguration.parse(device: pin, appPolicies: keptSignIn).signIn.refusal, .clashesWithTenantPin)
        XCTAssertTrue(AppChannelKeep.deliveredDisagrees(device: pin, stored: keptSignIn, state: .untilAnswer, besideDisagreement: nil))
        XCTAssertTrue(AppChannelKeep.inForce(device: pin, stored: keptSignIn, state: .untilAnswer, besideDisagreement: nil).isEmpty)
        let samePin: [String: Any] = ["tenant.pin": otherTenant]
        XCTAssertFalse(AppChannelKeep.deliveredDisagrees(device: samePin, stored: keptSignIn, state: .untilAnswer, besideDisagreement: nil))
    }

    /// Delivered keys that agree, or that set other keys only, leave the keeping alone. With
    /// nothing kept, what is held is an answer and is always read.
    func testAgreementOtherKeysAndNothingKeptLeaveTheKeepingAlone() {
        let keys: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp]
        let kept = policies([keys])
        for device: [String: Any]? in [nil, [:], keys, ["appLock.required": true], ["tenant.pin": tenant]] {
            XCTAssertFalse(AppChannelKeep.deliveredDisagrees(device: device, stored: kept, state: .untilEnrolment, besideDisagreement: nil),
                           "\(String(describing: device))")
            same(AppChannelKeep.inForce(device: device, stored: kept, state: .untilEnrolment, besideDisagreement: nil), kept)
        }
        let disagreeing: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": writeApp]
        XCTAssertFalse(AppChannelKeep.deliveredDisagrees(device: disagreeing, stored: kept, state: nil, besideDisagreement: nil), "an answer is not kept")
        same(AppChannelKeep.inForce(device: disagreeing, stored: kept, state: nil, besideDisagreement: nil), kept)
    }

    /// R1-1: keys kept while the device policy already disagreed with them go on counting as
    /// that disagreement: what is recorded when the keeping begins is the device policy's kept
    /// keys, and while it still delivers those, the two are read together and refused as
    /// before. When the policy changes, the disagreement is a new one and the delivered keys win.
    func testKeysKeptBesideADisagreementGoOnCountingAsIt() {
        let device: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": writeApp, "appLock.required": true]
        let kept = AppChannelKeep.beforeUnenrolment(
            changeOfRegistrations: true, stored: policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp]])).policies
        let beside = AppChannelKeep.besideDisagreement(device: device, kept: kept)
        XCTAssertEqual(beside.map(NSDictionary.init(dictionary:)),
                       NSDictionary(dictionary: ["signIn.tenantId": tenant, "signIn.readClientId": writeApp]),
                       "only the kept keys are recorded")
        for state in [AppChannelKeep.State.untilEnrolment, .untilAnswer] {
            XCTAssertFalse(AppChannelKeep.deliveredDisagrees(device: device, stored: kept, state: state, besideDisagreement: beside))
            let read = ManagedConfiguration.parse(
                device: device, appPolicies: AppChannelKeep.inForce(device: device, stored: kept, state: state, besideDisagreement: beside))
            XCTAssertEqual(read.signIn.refusal, .settingsDisagree, "as it was before the keeping")
        }
        // The device policy changes: a disagreement that arises now ends the keeping.
        let changed: [String: Any] = ["signIn.tenantId": otherTenant, "signIn.readClientId": writeApp]
        XCTAssertTrue(AppChannelKeep.deliveredDisagrees(device: changed, stored: kept, state: .untilEnrolment, besideDisagreement: beside))
        // Nothing is recorded where the device policy agreed, set none of the keys, or was absent.
        XCTAssertNil(AppChannelKeep.besideDisagreement(device: ["signIn.tenantId": tenant, "signIn.readClientId": readApp], kept: kept))
        XCTAssertNil(AppChannelKeep.besideDisagreement(device: ["appLock.required": true], kept: kept))
        XCTAssertNil(AppChannelKeep.besideDisagreement(device: nil, kept: kept))
        XCTAssertNil(AppChannelKeep.besideDisagreement(device: device, kept: []))
    }

    /// The app channel's own delivered keys already win: an answer that holds any key ends a
    /// keeping that waits for it, whatever was kept.
    func testTheAppChannelsAnswerWinsOverKeptKeys() {
        let kept = policies([["signIn.tenantId": tenant, "signIn.readClientId": readApp, "tenant.pin": tenant]])
        let answer = policies([["signIn.tenantId": otherTenant, "signIn.readClientId": writeApp]])
        let settled = AppChannelKeep.settle(answer: answer, stored: kept, state: .untilAnswer)
        same(settled.policies, answer)
        XCTAssertNil(settled.state)
    }

    func testTheStateIsReadFromTheDefaultsAndAnUnknownValueIsNone() throws {
        let suite = "AppChannelKeepTests." + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        XCTAssertNil(AppChannelKeep.state(in: defaults))
        defaults.set(AppChannelKeep.State.untilAnswer.rawValue, forKey: AppChannelKeep.defaultsKey)
        XCTAssertEqual(AppChannelKeep.state(in: defaults), .untilAnswer)
        defaults.set("somethingElse", forKey: AppChannelKeep.defaultsKey)
        XCTAssertNil(AppChannelKeep.state(in: defaults))
    }
}
