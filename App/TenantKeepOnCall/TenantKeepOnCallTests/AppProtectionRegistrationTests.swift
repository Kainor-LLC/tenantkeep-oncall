import XCTest
import AuthKit
import ManagedConfigKit
@testable import TenantKeepOnCall

// A6b (decided by Connor 2026-12-09), the app's side: the app protection app on the typed
// entry and the confirmation screen, the managed key read into what the sign-in side reads,
// and the app channel's `signIn.` keys and `tenant.pin` kept in the app's defaults through the
// unenrolment of a change of app registrations, a change the confirmation screen marks.
// Microsoft's Intune App SDK itself (who is enrolled, what it answers) is reached by no test
// here: `storeAppChannel`, `beforeUnenrolment` and `beforeEnrolment` are what `refresh`,
// `signingOut` and `signedIn` call around it.

@MainActor
final class AppProtectionRegistrationTests: XCTestCase {

    private let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
    private let otherTenant = "9b1f0e8a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"
    private let readApp = "11111111-2222-4333-8444-555555555555"
    private let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"
    private let protectionApp = "cccccccc-0000-4000-8000-000000000003"

    private var suite = ""
    private var defaults: UserDefaults!

    override func setUp() async throws {
        suite = "AppProtectionRegistrationTests." + UUID().uuidString
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    override func tearDown() async throws {
        UserDefaults().removePersistentDomain(forName: suite)
    }

    private var held: [[String: Any]] {
        ManagedConfiguration.storedAppPolicies(defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey))
    }

    private var keepState: String? { defaults.string(forKey: AppChannelKeep.defaultsKey) }

    private func appChannel(_ raw: [String: Any]) -> [[String: Any]] {
        ManagedConfiguration.appChannelPolicies([raw])
    }

    // MARK: - kept through a change's unenrolment

    /// The kept keys, as the app holds them.
    private var heldKeys: Set<String> { Set(held.flatMap(\.keys)) }

    /// The whole path, as `refresh`, `signingOut` and `signedIn` take it: the keys asking for
    /// the organization's apps arrive, the change's sign-out unenrols, the keys stay, then
    /// the next enrolment answers. The sign-in side reads the organization's apps from the
    /// kept keys throughout, so the change they asked for is not undone by the unenrolment.
    func testAChangesUnenrolmentKeepsTheKeysUntilTheNextEnrolmentAnswers() throws {
        let keys: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp,
                                   "signIn.appProtectionClientId": protectionApp, "tenant.pin": tenant, "appLock.required": true]
        AppProtection.storeAppChannel(answer: appChannel(keys), in: defaults)
        let kept: Set<String> = ["signIn.tenantId", "signIn.readClientId", "signIn.appProtectionClientId", "tenant.pin"]

        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        XCTAssertEqual(keepState, "untilEnrolment")
        // Unenrolled: the SDK has no answer, and the keys are still held.
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(heldKeys, kept, "only the signIn. keys and tenant.pin are kept")
        XCTAssertEqual(held.first?["signIn.appProtectionClientId"] as? String, protectionApp)
        XCTAssertEqual(ManagedConfiguration.parse(device: nil, appPolicies: held).tenantPin, tenant)
        let theirs = ManagedSignIn.configured(try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil,
                                                                            appProtectionClientId: protectionApp, origin: .managedConfiguration))
        func signInSide() -> ManagedSignIn {
            ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: nil, appPolicies: held))
        }
        XCTAssertEqual(signInSide(), theirs)

        // An answer from the old enrolment before the next is asked for ends nothing.
        AppProtection.storeAppChannel(answer: appChannel(["appLock.required": true]), in: defaults)
        XCTAssertEqual(heldKeys, kept)

        AppProtection.beforeEnrolment(in: defaults)
        XCTAssertEqual(keepState, "untilAnswer")
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(heldKeys, kept)
        XCTAssertEqual(signInSide(), theirs)

        // The new enrolment's configuration answers, and rules.
        AppProtection.storeAppChannel(answer: appChannel(["appLock.required": true]), in: defaults)
        XCTAssertNil(keepState)
        XCTAssertEqual(heldKeys, ["appLock.required"])
        XCTAssertEqual(signInSide(), .absent)
    }

    func testAnOrdinarySignOutKeepsNothing() {
        AppProtection.storeAppChannel(answer: appChannel(["signIn.tenantId": tenant, "signIn.readClientId": readApp]), in: defaults)
        XCTAssertNotEqual(ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: nil, appPolicies: held)), .absent)
        AppProtection.beforeUnenrolment(changeOfRegistrations: false, in: defaults)
        XCTAssertNil(keepState)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertNil(defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey))
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: nil, appPolicies: held)), .absent)
    }

    /// An ordinary sign-out while keys are still kept from an earlier change ends the keeping.
    func testAnOrdinarySignOutEndsAKeepingUnderWay() {
        AppProtection.storeAppChannel(answer: appChannel(["tenant.pin": tenant]), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(keepState, "untilEnrolment")
        AppProtection.beforeUnenrolment(changeOfRegistrations: false, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertNil(keepState)
        XCTAssertTrue(held.isEmpty)
    }

    /// A6b R1-1: an ordinary sign-out ends a keeping under way whether or not the SDK still
    /// holds the account (after a change whose next sign-in got no app protection token,
    /// nobody is registered), and the SDK is asked to unenrol only when it holds one.
    func testAnOrdinarySignOutEndsAKeepingWhateverTheSDKHolds() {
        for registered in [false, true] {
            AppProtection.storeAppChannel(answer: appChannel(["signIn.tenantId": tenant, "signIn.readClientId": readApp]), in: defaults)
            AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
            AppProtection.storeAppChannel(answer: nil, in: defaults)
            XCTAssertEqual(keepState, "untilEnrolment")

            XCTAssertEqual(AppProtection.atSignOut(registered: registered, changeOfRegistrations: false, in: defaults), registered)
            XCTAssertNil(keepState, "registered \(registered)")
            // The refresh after the sign-out: nobody enrolled, no answer.
            AppProtection.storeAppChannel(answer: nil, in: defaults)
            XCTAssertTrue(held.isEmpty, "registered \(registered)")
            XCTAssertEqual(ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: nil, appPolicies: held)), .absent)
        }
    }

    /// A sign-out that is a change keeps the keys, registered or not.
    func testAChangesSignOutKeepsWhateverTheSDKHolds() {
        for registered in [false, true] {
            AppProtection.storeAppChannel(answer: appChannel(["tenant.pin": tenant]), in: defaults)
            XCTAssertEqual(AppProtection.atSignOut(registered: registered, changeOfRegistrations: true, in: defaults), registered)
            XCTAssertEqual(keepState, "untilEnrolment")
            AppProtection.storeAppChannel(answer: nil, in: defaults)
            XCTAssertEqual(Set(held.flatMap(\.keys)), ["tenant.pin"])
            AppProtection.atSignOut(registered: false, changeOfRegistrations: false, in: defaults)
            AppProtection.storeAppChannel(answer: nil, in: defaults)
        }
    }

    /// A6b R2-2: signed in again with the account still enrolled (a change's unenrolment did
    /// not complete, and the same app protection app is used), so no enrolment is asked for.
    /// The enrolment in force answers, and rules: the organization's other keys come back.
    func testStillEnrolledTheAnswerInForceEndsAKeeping() {
        let keys: [String: Any] = ["signIn.tenantId": tenant, "signIn.readClientId": readApp, "appLock.required": true]
        AppProtection.storeAppChannel(answer: appChannel(keys), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(keepState, "untilEnrolment")
        XCTAssertEqual(heldKeys, ["signIn.tenantId", "signIn.readClientId"])

        AppProtection.stillEnrolled(in: defaults)
        XCTAssertEqual(keepState, "untilAnswer")
        // The refresh that follows reads the enrolled account's configuration.
        AppProtection.storeAppChannel(answer: appChannel(keys), in: defaults)
        XCTAssertNil(keepState)
        XCTAssertEqual(heldKeys, ["signIn.tenantId", "signIn.readClientId", "appLock.required"])
        XCTAssertEqual(ManagedConfiguration.parse(device: nil, appPolicies: held).appLockRequired, true)
    }

    /// With nothing kept, the path changes nothing.
    func testStillEnrolledWithNothingKeptChangesNothing() {
        AppProtection.stillEnrolled(in: defaults)
        XCTAssertNil(keepState)
        AppProtection.storeAppChannel(answer: appChannel(["appLock.required": true]), in: defaults)
        XCTAssertEqual(heldKeys, ["appLock.required"])
    }

    // MARK: - the words name the app the token comes from (A6b R1-3)

    func testTheWordsNameKainorsAppWithNoOrganizationApp() throws {
        let noProtectionApp = RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readApp, writeClientId: nil, appProtectionClientId: nil, origin: .managedConfiguration))
        for source in [RegistrationSource.kainor, noProtectionApp] {
            XCTAssertEqual(AppProtectionWords.footer(source), "For organizations that protect apps with Microsoft Intune. Turning this on signs you in to TenantKeep App Protection, which your organization approves separately, and asks Intune whether a policy applies to you. With no policy, nothing changes.")
            XCTAssertEqual(AppProtectionWords.approvalNeeded(source), "Your organization hasn't approved TenantKeep App Protection. An Entra administrator can approve it at tenantkeep.app/consent.")
            XCTAssertEqual(AppProtectionWords.approvalNeeded(source), AppRootModel.approvalNeeded(.appProtection), "unchanged from before")
            XCTAssertEqual(AppProtectionWords.cancelled(source), "Sign-in wasn't completed. If Microsoft said approval is needed: Your organization hasn't approved TenantKeep App Protection. An Entra administrator can approve it at tenantkeep.app/consent.")
            XCTAssertEqual(AppProtectionWords.couldNotSignIn(source), "Couldn't sign in to TenantKeep App Protection. Check your connection and try again.")
        }
    }

    func testTheWordsNameTheOrganizationsAppWhenItNamesOne() throws {
        let theirs = RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readApp, writeClientId: nil, appProtectionClientId: protectionApp, origin: .managedConfiguration))
        XCTAssertEqual(AppProtectionWords.footer(theirs), "For organizations that protect apps with Microsoft Intune. Turning this on signs you in to your organization's own app protection app, which an Entra administrator in your organization approves, and asks Intune whether a policy applies to you. With no policy, nothing changes.")
        XCTAssertEqual(AppProtectionWords.approvalNeeded(theirs), "Your organization hasn't approved its own app protection app. An Entra administrator in your organization can approve it in the Microsoft Entra admin center.")
        XCTAssertEqual(AppProtectionWords.cancelled(theirs), "Sign-in wasn't completed. If Microsoft said approval is needed: Your organization hasn't approved its own app protection app. An Entra administrator in your organization can approve it in the Microsoft Entra admin center.")
        XCTAssertEqual(AppProtectionWords.couldNotSignIn(theirs), "Couldn't sign in to your organization's app protection app. Check your connection and try again.")
        for line in [AppProtectionWords.footer(theirs), AppProtectionWords.approvalNeeded(theirs), AppProtectionWords.couldNotSignIn(theirs)] {
            XCTAssertFalse(line.contains("TenantKeep App Protection") || line.contains("tenantkeep.app"), line)
        }
    }

    /// A selective wipe erases every setting, the kept keys and the keeping with them.
    func testAWipeClearsWhatIsKept() throws {
        let domain = suite
        AppProtection.storeAppChannel(answer: appChannel(["tenant.pin": tenant]), in: defaults)
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        XCTAssertNotNil(keepState)
        AppProtection.eraseSettings(in: defaults, domain: domain)
        XCTAssertNil(keepState)
        XCTAssertNil(defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey))
    }

    /// A3 R2-1: a pin sent only in the managed apps policy clashes with the managed devices
    /// policy's keys; kept through the change's unenrolment, the clash does not vanish.
    func testAPinFromTheAppChannelOnlyKeepsItsClash() throws {
        let device: [String: Any] = ["signIn.tenantId": otherTenant, "signIn.readClientId": readApp]
        AppProtection.storeAppChannel(answer: appChannel(["tenant.pin": tenant]), in: defaults)
        func now() -> ManagedSignIn {
            ManagedConfigStore.managedSignIn(from: ManagedConfiguration.parse(device: device, appPolicies: held))
        }
        XCTAssertEqual(now(), .refused(.clashesWithTenantPin))
        AppProtection.beforeUnenrolment(changeOfRegistrations: true, in: defaults)
        AppProtection.storeAppChannel(answer: nil, in: defaults)
        XCTAssertEqual(now(), .refused(.clashesWithTenantPin))
    }

    // MARK: - what counts as a change

    func testAChangeIsMarkedOrIsTheConfigurationWantedNotInUse() throws {
        let organization = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil, origin: .enteredInApp)
        let theirs = RegistrationSource(organization: organization)
        XCTAssertFalse(AppProtection.isChangeOfRegistrations(marked: false, inUse: .kainor, wanted: .kainor))
        XCTAssertFalse(AppProtection.isChangeOfRegistrations(marked: false, inUse: theirs, wanted: theirs))
        XCTAssertTrue(AppProtection.isChangeOfRegistrations(marked: false, inUse: .kainor, wanted: theirs))
        XCTAssertTrue(AppProtection.isChangeOfRegistrations(marked: false, inUse: theirs, wanted: .kainor))
        XCTAssertTrue(AppProtection.isChangeOfRegistrations(marked: true, inUse: .kainor, wanted: .kainor))
    }

    /// The confirmation screen's change runs marked, so its sign-out keeps the keys, and the
    /// mark goes with it.
    func testTheConfirmationMarksItsChangeWhileItRuns() async throws {
        let organization = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil,
                                                        appProtectionClientId: protectionApp, origin: .enteredInApp)
        let before = AppProtection.shared.registrationChangesUnderWay
        var markedDuring: Int?
        let screen = RegistrationConfirmation(registration: organization) { _ in
            markedDuring = AppProtection.shared.registrationChangesUnderWay
            return .changed
        }
        let done = await screen.confirm()
        XCTAssertTrue(done)
        XCTAssertEqual(markedDuring, before + 1)
        XCTAssertEqual(AppProtection.shared.registrationChangesUnderWay, before)
    }

    // MARK: - entry and confirmation

    func testTypedEntryTakesTheAppProtectionAppAndSaysWhatIsWrongUnderItsField() throws {
        let good = RegistrationEntry(tenant: tenant, readClientId: readApp, writeClientId: "",
                                     appProtectionClientId: " " + protectionApp.uppercased())
        XCTAssertEqual(try good.check().get().appProtectionClientId, protectionApp)
        XCTAssertNil(try RegistrationEntry(tenant: tenant, readClientId: readApp).check().get().appProtectionClientId)

        let cases: [(RegistrationEntry, OrganizationRegistration.Problem)] = [
            (RegistrationEntry(tenant: tenant, readClientId: readApp, appProtectionClientId: "1234"), .appProtectionClientIdNotGUID),
            (RegistrationEntry(tenant: tenant, readClientId: readApp, appProtectionClientId: readApp), .appProtectionClientIdSameAsAnother),
            (RegistrationEntry(tenant: tenant, readClientId: readApp, writeClientId: writeApp, appProtectionClientId: writeApp),
             .appProtectionClientIdSameAsAnother),
        ]
        for (entry, problem) in cases {
            guard case .failure(let found) = entry.check() else { XCTFail("\(entry) passed"); continue }
            XCTAssertEqual(found, problem)
            XCTAssertEqual(RegistrationEntry.field(of: found), .appProtection)
            let sentence = RegistrationEntry.sentence(for: found)
            XCTAssertTrue(sentence.hasPrefix("The app protection app"), sentence)
            XCTAssertFalse(sentence.contains("\u{2014}") || sentence.contains("!"), sentence)
        }
    }

    func testTheConfirmationShowsTheAppProtectionAppInFullOrSaysWhichIsUsed() throws {
        let named = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: writeApp,
                                                 appProtectionClientId: protectionApp, origin: .enteredInApp)
        let screen = RegistrationConfirmation(registration: named) { _ in .changed }
        XCTAssertEqual(screen.rows.map(\.label), ["Tenant", "Read app", "Write app", "App protection app"])
        XCTAssertEqual(screen.rows.last?.value, protectionApp)
        XCTAssertEqual(screen.whatHappensToAppProtection,
                       "Intune app protection, if your organization uses it, enrols again through your organization's app protection app.")

        let unnamed = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil, origin: .enteredInApp)
        let without = RegistrationConfirmation(registration: unnamed) { _ in .changed }
        XCTAssertEqual(without.rows.map(\.label), ["Tenant", "Read app", "Write app"], "no row when none is named")
        XCTAssertEqual(without.whatHappensToAppProtection,
                       "Intune app protection, if your organization uses it, goes on through TenantKeep App Protection.")
        XCTAssertNotEqual(RegistrationScreen.confirm(named).id, RegistrationScreen.confirm(
            try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: writeApp, origin: .enteredInApp)).id)
    }

    // MARK: - the managed key

    func testTheManagedKeyReachesTheSignInSide() throws {
        let config = ManagedConfiguration.parse(["signIn.tenantId": tenant, "signIn.readClientId": readApp,
                                                 "signIn.appProtectionClientId": protectionApp])
        let expected = try OrganizationRegistration(tenant: tenant, readClientId: readApp, writeClientId: nil,
                                                    appProtectionClientId: protectionApp, origin: .managedConfiguration)
        XCTAssertEqual(ManagedConfigStore.managedSignIn(from: config), .configured(expected))
        XCTAssertEqual(RegistrationSource(organization: expected).resolve(.appProtection)?.clientId, protectionApp)

        let alone = ManagedConfiguration.parse(["signIn.appProtectionClientId": protectionApp])
        let managed = ManagedConfigStore.managedSignIn(from: alone)
        XCTAssertTrue(managed.locks, "the key alone locks the setting")
        XCTAssertEqual(managed, .refused(.invalid(.tenantMissing)))
    }
}
