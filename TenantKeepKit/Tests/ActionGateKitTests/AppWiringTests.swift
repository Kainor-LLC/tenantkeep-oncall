import XCTest
import Foundation
@testable import ActionGateKit

/// The app target has no test bundle of its own, so the screens' models cannot be run
/// here. These tests read their source instead and hold a few shapes in place: each one
/// is a defect an outside review found in build 13, small to fix and easy to put back.
final class AppWiringTests: XCTestCase {

    private func appSource(_ name: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepOnCall/" + name), encoding: .utf8)
    }

    /// The text of one function: from its signature to the next declaration at the same depth.
    private func body(of signature: String, in source: String, file: StaticString = #filePath, line: UInt = #line) -> String {
        guard let start = source.range(of: signature) else {
            XCTFail(signature + " not found", file: file, line: line)
            return ""
        }
        let rest = source[start.upperBound...]
        let end = rest.range(of: "\n    }\n")?.upperBound ?? rest.endIndex
        return String(rest[..<end])
    }

    /// The first line of a function that is code, not a comment.
    private func firstStatement(of signature: String, in source: String, file: StaticString = #filePath, line: UInt = #line) -> String {
        // `body` starts after the signature, so its first line is the function's first.
        let lines = body(of: signature, in: source, file: file, line: line).split(separator: "\n")
        return lines.map { $0.trimmingCharacters(in: .whitespaces) }.first { !$0.isEmpty && !$0.hasPrefix("//") } ?? ""
    }

    // MARK: - one organization's data never under another's name

    /// The shell is keyed on the operating tenant and builds every module's model from the
    /// session it finds at that moment. If the tenant changes and the session follows after
    /// a suspension, the new tenant's shell is built on the old tenant's session and keeps
    /// it: customer A's devices under customer B's name.
    func testATenantSwitchChangesTheSessionAndTheTenantTogether() throws {
        let function = body(of: "private func tail(of session: LiveSession, asked: String, rebuildingWhereItIs: Bool) async -> SwitchAnswer {", in: try appSource("TenantKeepOnCallApp.swift"))
        let session = try XCTUnwrap(function.range(of: "liveSession = LiveSession("))
        let tenant = try XCTUnwrap(function.range(of: "operatingTenantId = tenant"))
        let between = session.lowerBound < tenant.lowerBound
            ? function[session.upperBound..<tenant.lowerBound]
            : function[tenant.upperBound..<session.lowerBound]
        XCTAssertFalse(between.contains("await"), "an await between the session and the tenant lets the shell render with one and not the other")
    }

    // MARK: - one confirmation, one send

    /// A sheet's own button stays on screen while the sheet closes, so a second tap reaches
    /// the model after the first has cleared the sheet's state. Each of these has to begin
    /// by checking that state; without it a group change was sent twice, and a retire or a
    /// wipe could be.
    func testAConfirmationSheetCannotSendTwice() throws {
        let device = firstStatement(of: "func destructiveConfirmed(_ kind: DeviceActionKind) async {", in: try appSource("DeviceActionsView.swift"))
        XCTAssertTrue(device.hasPrefix("guard destructive == kind"), device)
        let user = firstStatement(of: "func destructiveConfirmed(_ kind: UserActionKind) async {", in: try appSource("UserActionsView.swift"))
        XCTAssertTrue(user.hasPrefix("guard destructive == kind"), user)
        let groups = try appSource("GroupWritesView.swift")
        let reviewed = firstStatement(of: "func reviewed(_ pending: Pending) {", in: groups)
        XCTAssertTrue(reviewed.hasPrefix("guard reviewing?.id == pending.id"), reviewed)
        let typed = firstStatement(of: "func typedConfirmed(_ pending: Pending) async {", in: groups)
        XCTAssertTrue(typed.hasPrefix("guard typing?.id == pending.id"), typed)
    }

    /// Nothing sends while something is being sent.
    func testEverySendBeginsByCheckingNothingElseIsInFlight() throws {
        let device = try appSource("DeviceActionsView.swift")
        XCTAssertEqual(firstStatement(of: "func run(_ kind: DeviceActionKind, confirmedAt: Date) async {", in: device), "guard working == nil else { return }")
        let user = try appSource("UserActionsView.swift")
        XCTAssertEqual(firstStatement(of: "private func run(_ kind: UserActionKind, confirmedAt: Date) async {", in: user), "guard working == nil else { return }")
        XCTAssertEqual(firstStatement(of: "private func wipe(challenge: ClaimsChallenge?, confirmedAt: Date) async {", in: user), "guard working == nil else { return }")
        let groups = try appSource("GroupWritesView.swift")
        XCTAssertEqual(firstStatement(of: "private func send(_ pending: Pending, confirmedAt: Date) async {", in: groups), "guard working == nil else { return }")
    }

    // MARK: - the organization's switch

    /// Retire and wipe can be switched off by managed configuration. That has to hold on
    /// every screen that offers them: the leaver checklist once listed them by hand.
    func testRetireAndWipeAreOfferedOnlyThroughTheAllowedKinds() throws {
        let device = try appSource("DeviceActionsView.swift")
        XCTAssertTrue(firstStatement(of: "func tapped(_ kind: DeviceActionKind) {", in: device).hasPrefix("guard kinds.contains(kind)"))
        let user = try appSource("UserActionsView.swift")
        XCTAssertFalse(user.contains("ForEach([DeviceActionKind.retire, .wipe])"), "the leaver checklist lists retire and wipe by hand again")
    }

    // MARK: - a strict organization's Temporary Access Pass

    /// A strict policy lifts the pass to the destructive tier, and the service refuses a
    /// pass sent as an ordinary action, so that path has to hand it to the pass's own.
    func testAPassUnderAStrictPolicyTakesItsOwnPath() throws {
        let function = body(of: "func destructiveConfirmed(_ kind: UserActionKind) async {", in: try appSource("UserActionsView.swift"))
        XCTAssertTrue(function.contains("kind == .issueTemporaryAccessPass"))
        XCTAssertTrue(function.contains("issuePass(confirmedByFaceID: true)"))
    }

    // MARK: - a strict organization's approvals

    /// The phone asks for Face ID before a PIM decision under a strict policy. The watch
    /// cannot, so it has to hand the decision back to the phone instead of sending it.
    func testTheWatchHandsAStrictOrganizationsApprovalBackToThePhone() throws {
        // In the one function every watch handler calls, before anything is looked up or sent.
        let source = try appSource("WatchConnector.swift")
        let start = try XCTUnwrap(source.range(of: "static func decide(_ approvals: any ApprovalsProviding"))
        let send = try XCTUnwrap(source.range(of: "await approvals.decide(", range: start.upperBound..<source.endIndex))
        XCTAssertTrue(source[start.upperBound..<send.lowerBound].contains("confirmationLevel == .strict"))
        // And no handler reaches the service any other way.
        XCTAssertEqual(source.components(separatedBy: "approvals.decide(").count - 1, 1)
    }

    // MARK: - the root's stand-ins stay in the tests

    /// What the root does with the session check's answers, at sign-out, with two switches
    /// at once and with Instant alerts at a session's start is run by the app's own tests
    /// (RootModelSeamTests), against a stand-in sign-in manager and coordinator given to its
    /// initializer. Text, not proof: the app's root is given neither, so it makes the sign-in
    /// library's manager and uses the one coordinator.
    func testTheAppsRootUsesItsOwnSignInAndTheOneCoordinator() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        XCTAssertTrue(app.contains("@State private var root = AppRootModel()"))
        XCTAssertTrue(app.contains("self.relay = relay ?? .shared"))
        let prepare = body(of: "func prepare() {", in: app)
        XCTAssertTrue(prepare.contains("guard auth == nil else { return }"))
        XCTAssertTrue(prepare.contains("auth = made"))
        XCTAssertTrue(app.contains("extension MSALAuthManager: AppSignIn {}"))
    }

    // MARK: - Instant alerts stay with the plan

    /// The relay recognizes Kainor's alert service by its own identity, so nothing on a
    /// server checks the plan any more. The phone does: without the plan the daily check-in
    /// stops, and the service drops the phone 30 days later. It must only stop checking in,
    /// never turn anything off, because the plan reads as lapsed for a moment at launch,
    /// before the App Store has answered, and turning off deletes the alert key.
    func testAPhoneWithoutThePlanStopsCheckingInAndNothingElse() throws {
        let relay = try appSource("RelaySettingsView.swift")
        let checkIn = body(of: "private func checkInIfDue() {", in: relay)
        XCTAssertTrue(checkIn.contains("guard planAllows,"), checkIn)

        let changed = body(of: "func planChanged(allows: Bool, answered: Bool = true) {", in: relay)
        XCTAssertFalse(changed.contains("turnOff"), "a plan that reads as lapsed at launch must not delete the alert key")
        XCTAssertTrue(changed.contains("checkInIfDue()"), "a check-in that waited for the plan is made once it is confirmed")

        let apply = body(of: "private func apply(subscription: SubscriptionEntitlement) {", in: try appSource("TenantKeepOnCallApp.swift"))
        XCTAssertTrue(apply.contains("relay.planChanged(allows: merged.isPro, answered: planIsConfirmed)"))

        // The gated check-in is the only registration nobody asked for.
        XCTAssertEqual(relay.components(separatedBy: "interactive: false").count - 1, 1)
    }

    /// iOS gives an app no push address until it may show notifications, and calls neither
    /// registration callback (Apple Developer Forums, thread 799635). Turning Instant
    /// alerts on used to register without asking. On a phone that had never been asked it
    /// timed out with "Apple didn't give this phone a push address", and a phone that was
    /// already registered stayed silent while the screen said On.
    ///
    /// The order, the question before the key and the push address, is run by the app's
    /// InstantAlertsOnTheRootTests through the coordinator's `askToNotify`. Text, not proof:
    /// the app's own question is iOS's.
    func testTurningOnInstantAlertsAsksToNotifyBeforeAnythingElse() throws {
        let relay = try appSource("RelaySettingsView.swift")
        XCTAssertTrue(relay.contains("var askToNotify: @MainActor () async -> Bool = { await AlertsRunner.requestAuthorization() }"))
        // The app's own `push` is Apple's registration (item 6 put it behind a seam for tests).
        XCTAssertTrue(body(of: "static func live() -> RelayDependencies {", in: relay)
            .contains("if on { UIApplication.shared.registerForRemoteNotifications() } else { UIApplication.shared.unregisterForRemoteNotifications() }"))

        // A phone that is registered and silent says so, with the way to fix it.
        XCTAssertTrue(relay.contains("if !relay.notificationsAllowed {"))
        XCTAssertTrue(relay.contains("UIApplication.openNotificationSettingsURLString"))
        XCTAssertTrue(relay.contains(".task { await relay.refreshPermission() }"))
    }

    /// The push address kept with the alert key outlives the app: the Keychain survives a
    /// reinstall, and iOS gives the reinstalled app a new address. The service is only
    /// ever given one that Apple handed over in this launch.
    func testTheAlertServiceIsOnlyGivenAnAddressAppleGaveThisLaunch() throws {
        let relay = try appSource("RelaySettingsView.swift")
        XCTAssertTrue(body(of: "func registered(token: Data) {", in: relay).contains("addressConfirmed = true"))
        XCTAssertEqual(relay.components(separatedBy: "addressConfirmed = true").count - 1, 1, "only Apple's answer confirms it")
        XCTAssertTrue(body(of: "func update() async {", in: relay)
            .contains("guard let setup, addressConfirmed, let code = try? phone.pairingCode() else { return await turnOn() }"))
        XCTAssertTrue(body(of: "private func checkInIfDue() {", in: relay).contains("isRegistered, addressConfirmed,"))
        XCTAssertTrue(body(of: "private func pairingCode() async -> PairingCode? {", in: relay)
            .contains("if addressConfirmed, let code = try? phone.pairingCode() { return code }"))
        // Since Q10 the end of every turn-off is `finishTurningOff`, which `turnOff` returns.
        XCTAssertTrue(body(of: "func turnOff(with token: String? = nil) async -> Bool {", in: relay).contains("return finishTurningOff()"))
        XCTAssertTrue(body(of: "private func finishTurningOff() -> Bool {", in: relay).contains("addressConfirmed = false"))
    }

    /// An address is registered under the push service of the build that was given it.
    /// The service's name kept with the alert key survives a reinstall, so a phone that
    /// had run an Xcode build registered a TestFlight build's address as sandbox, Apple
    /// refused every alert for it, and the phone said it was registered.
    func testAnAddressIsRegisteredUnderTheRunningBuildsPushService() throws {
        let relay = try appSource("RelaySettingsView.swift")
        let registered = body(of: "func registered(token: Data) {", in: relay)
        XCTAssertTrue(registered.contains("phone.setDeviceToken(token, environment: Self.environment)"), registered)
        XCTAssertTrue(registered.contains("if changed { defaults.removeObject(forKey: Self.checkInKey) }"),
                      "a changed address or service is registered again at once")
        XCTAssertTrue(body(of: "static func live() -> RelayDependencies {", in: relay).contains("defaults: .standard,"),
                      "the app's own settings, behind the seam item 6 added for tests")
    }

    /// The Mac menu bar app activates a role through the app the organization approved for
    /// it. It used to sign in to the separate Role Activation app whatever was chosen, so
    /// an organization that had approved only TenantKeep Actions was asked for a second
    /// approval (AUTH-5). The decision itself is `ApprovalProbe.choose`, tested in AuthKit.
    func testTheMacAppReadsTheOrganizationsChoiceBeforeItActivates() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let mac = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepMac/MacModel.swift"), encoding: .utf8)

        let activate = body(of: "func activate(_ access: EligibleAccess, justification: String, duration: String) async -> String {", in: mac)
        let settled = try XCTUnwrap(activate.range(of: "await settleActivationRoute()"))
        let asked = try XCTUnwrap(activate.range(of: "auth?.token(scopes: [access.activateScope], allowInteractive: true)"))
        XCTAssertLessThan(settled.lowerBound, asked.lowerBound, "the route is read before the sign-in is asked for")

        let settle = body(of: "private func settleActivationRoute() async {", in: mac)
        XCTAssertTrue(settle.contains("approvedScopes(for: [.roleActivation, .actions])"))
        XCTAssertTrue(settle.contains("ApprovalProbe.choose(for: .roleActivation, approved: approved)"))
        XCTAssertTrue(settle.contains("guard mode == .live, account?.tenantId == tenant else { return }"),
                      "an answer read for one person is not applied to the next")
        XCTAssertTrue(settle.contains("case .none:           return"), "an unreadable record is read again, not remembered")
        // A new session reads it again.
        XCTAssertEqual(mac.components(separatedBy: "activationRouteSettled = false").count - 1, 3)
    }

    /// An organization can turn the Mac menu bar app off on its Macs, or keep it to its own
    /// tenant, with a managed preference. Only a forced value counts, the check comes
    /// before anyone is let in, and it is made again while the app runs.
    func testTheMacAppObeysItsOrganizationsSwitch() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let mac = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepMac/MacModel.swift"), encoding: .utf8)
        XCTAssertTrue(mac.contains("CFPreferencesAppValueIsForced(key as CFString, app) ? CFPreferencesCopyAppValue(key as CFString, app) : nil"),
                      "a value somebody wrote with defaults is not the organization's")
        XCTAssertTrue(mac.contains("static let disabledKey = \"menuBar.disabled\""))
        XCTAssertTrue(mac.contains("static let tenantPinKey = \"tenant.pin\""))

        let signIn = body(of: "func signIn() async {", in: mac)
        let refused = try XCTUnwrap(signIn.range(of: "guard !policy.disabled else { turnedOffByOrganization = true; return }"))
        let asked = try XCTUnwrap(signIn.range(of: "try await auth.signIn()"))
        XCTAssertLessThan(refused.lowerBound, asked.lowerBound, "a switched-off app does not ask anyone to sign in")
        XCTAssertTrue(signIn.contains("await enter(auth, signed, policy: policy, justSignedIn: true)"), "the tenant pin is checked before going live")
        XCTAssertFalse(signIn.contains("goLive("), "sign-in never goes live around the pin")

        let enter = body(of: "justSignedIn: Bool) async {", in: mac)
        XCTAssertTrue(enter.contains("guard policy.allows(tenant: signed.tenantId) else {"))
        XCTAssertTrue(enter.contains("try? await auth.refuseRestore(account: signed)"), "a refused restore, Q3")
        XCTAssertTrue(enter.contains("try? await auth.refuseSignIn(account: signed)"), "a refused sign-in, fix 7")
        XCTAssertTrue(body(of: "func refreshStatus() async {", in: mac).contains("await applyPolicy()"), "read again while it runs")
        XCTAssertEqual(mac.components(separatedBy: "goLive(auth, ").count - 1, 1, "one way in, and it is through the pin")
    }

    /// Text, not proof: the iPhone refuses an account outside the tenant pin as a sign-in
    /// after a sign-in and as a restore after a restore, as the Mac does (fix 7, Q3). What
    /// each refusal does is `SessionStarts.refuse`, run by SessionStartsTests.
    func testTheIPhoneRefusesARestoreOutsideThePinAsARestore() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        let refuse = body(of: "justSignedIn: Bool) async -> String? {", in: app)
        XCTAssertTrue(refuse.contains("try? await auth.refuseRestore(account: account)"), "a refused restore, Q3")
        XCTAssertTrue(refuse.contains("try? await auth.refuseSignIn(account: account)"), "a refused sign-in, fix 7")
        XCTAssertFalse(refuse.contains("auth.signOut("), "neither is the person's own sign-out")
        XCTAssertEqual(app.components(separatedBy: "refuseIfOutsidePin(account, auth: auth, justSignedIn: false)").count - 1, 1, "the restore's")
        XCTAssertEqual(app.components(separatedBy: "refuseIfOutsidePin(account, auth: auth, justSignedIn: true)").count - 1, 1,
                       "the sign-in's")
    }

    // MARK: - a provider's customers move one at a time

    /// Under an Intune app protection policy, every notification the app or its extension
    /// shows goes through the one rule for how much may be shown, and the watch, which the
    /// policy cannot reach, is sent nothing and answered nothing.
    func testAPolicysLimitsReachNotificationsAndTheWatch() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let ext = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/RelayNotificationService/NotificationService.swift"), encoding: .utf8)
        XCTAssertTrue(ext.contains("let detail = NotificationDetail.current()"))
        XCTAssertFalse(ext.contains("content.title = alert.title"), "the extension shows an alert's words only through the rule")
        XCTAssertFalse(ext.contains("import IntuneMAMSwift"), "the extension does not link Microsoft's SDK")

        XCTAssertTrue(body(of: "static func post(_ alert: PlannedAlert) async {", in: try appSource("AlertsRunner.swift"))
            .contains("guard let shown = NotificationDetail.current().shown(title: alert.title, body: alert.body) else { return }"))
        XCTAssertTrue(try appSource("DigestAlerts.swift").contains("guard NotificationDetail.current() != .none else { return 0 }"))
        let relay = try appSource("RelaySettingsView.swift")
        XCTAssertTrue(body(of: "func turnOn() async {", in: relay).contains("guard NotificationDetail.current() != .none else {"),
                      "a phone that may show nothing is not registered for alerts")
        XCTAssertFalse(relay.contains("content.title = alert.title"))

        let watch = try appSource("WatchConnector.swift")
        XCTAssertTrue(body(of: "private func pushOnce() async {", in: watch).contains("if let withheld = AppProtection.shared.watchWithheld {"))
        XCTAssertTrue(body(of: "    func handle(_ request: WatchRequest) async -> WatchReply {", in: watch)
            .contains("if let withheld = AppProtection.shared.watchWithheld {"))
        XCTAssertFalse(watch.contains("content.body = body"))

        let wrapper = try appSource("AppProtection.swift")
        XCTAssertTrue(wrapper.contains("guard policyInForce, !ManagedConfigStore.shared.config.watchAllowed else { return nil }"))
        for line in ["case .allow:        detail = .full", "case .blockOrgData: detail = .withoutDetails",
                     "case .block:        detail = .none", "@unknown default:   detail = .withoutDetails"] {
            XCTAssertTrue(wrapper.contains(line), line)
        }
        XCTAssertTrue(try appSource("ManagedConfigStore.swift").contains("appPolicies: ManagedConfiguration.storedAppPolicies(UserDefaults.standard.object(forKey: ManagedConfiguration.appChannelDefaultsKey))"))
    }

    /// Intune can order an organization's data off the device. Everything goes, in an order
    /// that works: the alert service is told while a token can still say so, then every
    /// sign-in, then the rest of the Keychain, then files and settings. No Microsoft
    /// sign-out page is shown, because nothing in a wipe may wait on a person.
    func testAnOrganizationsWipeRemovesEverythingAndWaitsOnNobody() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        let erase = body(of: "func eraseForOrganization() async -> Bool {", in: app)
        // The stores and their order are `OrganizationErase.over`'s, shared with the erase
        // that needs no window (third review, S4).
        let over = body(of: "static func over(", in: app)
        let alerts = try XCTUnwrap(over.range(of: "alertKey: { await alerts.turnOff() }"))
        let signIns = try XCTUnwrap(over.range(of: "signIns: signIns,"))
        XCTAssertLessThan(alerts.lowerBound, signIns.lowerBound, "unregistering needs the sign-in that goes next")
        // An erase that left a sign-in restorable, or the sign-in cache's Keychain group
        // not emptied, does not tell Intune it is complete. How the steps fold into
        // complete is run by the app's OrganizationEraseTests (third review, S5); this
        // only reads which store each step is given.
        XCTAssertTrue(erase.contains("OrganizationErase.appsOwn(signIns: { await self.auth?.forgetEveryone() == true }).run()"))
        XCTAssertTrue(erase.contains("endSession()"))
        let appsOwn = body(of: "static func appsOwn(signIns: @escaping @MainActor () async -> Bool) -> OrganizationErase {", in: app)
        for store in ["alerts: RelayCoordinator.shared", "meter: RevealMeters.live", "licence: Entitlements.live",
                      "tenants: TenantStores.live", "preferences: AlertsRunner.preferencesStore",
                      "shiftLog: FileShiftLog.shared", "searches: SavedSearchLibrary.shared",
                      "filesAndSettings: { AppProtection.eraseFilesAndSettings() }"] {
            XCTAssertTrue(appsOwn.contains(store), store)
        }
        XCTAssertFalse(erase.contains("auth.signOut("), "Microsoft's sign-out page waits on a person")
        XCTAssertFalse(erase.contains("signingOut("), "the SDK ends the enrolment itself during a wipe")
        XCTAssertTrue(body(of: "func signOut() async {", in: app).contains("endSession()"), "sign-out and a wipe end the session the same way")
        // Set at launch, before any window, and through a window that still exists, chosen
        // by `SessionAuth.windowToErase`, or with none without one. Which is chosen is run by
        // the app's OrganizationEraseTests (third review, S4).
        let launch = body(of: "willFinishLaunchingWithOptions launchOptions:", in: app)
        let wipeSet = try XCTUnwrap(launch.range(of: "AppProtection.shared.wipe = { objectId in await OrganizationWipe.handle(objectId) }"))
        let started = try XCTUnwrap(launch.range(of: "AppProtection.shared.start()"))
        XCTAssertLessThan(wipeSet.lowerBound, started.lowerBound, "the wipe is set before the SDK starts")
        let handle = body(of: "static func handle(_ objectId: String) async -> Bool {", in: app)
        XCTAssertTrue(handle.contains("window: { await SessionAuth.shared.windowToErase(for: $0) },"))
        XCTAssertTrue(handle.contains("erase: { await $0.eraseForOrganization() },"))
        XCTAssertTrue(handle.contains("withoutWindow: { .appsOwn(signIns: { await SessionAuth.shared.forgetEveryoneWithoutWindow() }) })"))
        let connect = body(of: "private func connectAppProtection() {", in: app)
        XCTAssertFalse(connect.contains("AppProtection.shared.wipe ="), "the wipe is the app's, not a window's")

        // Microsoft's SDK is answered only once the data is gone, and never by blocking the
        // main thread on work the main thread must do.
        let wrapper = try appSource("AppProtection.swift")
        let ordered = body(of: "func wipeData(forAccountId accountId: String) -> Bool {", in: wrapper)
        XCTAssertTrue(ordered.contains("guard !Thread.isMainThread else {"))
        XCTAssertTrue(ordered.contains("finished.wait(timeout: .now() + 60) == .success && complete.value"))
        // Its own settings are not the app's to delete, nor its folders, nor the record iOS
        // keeps in every container. Counting those as failures made a complete wipe report
        // itself incomplete on a phone.
        XCTAssertTrue(wrapper.contains("where !Self.isMicrosofts(key)"))
        XCTAssertTrue(wrapper.contains("for url in doomed where Self.isOurs(url.lastPathComponent) {"))
        XCTAssertTrue(wrapper.contains("!name.hasPrefix(\".IntuneMAM\") && !name.hasPrefix(\".com.apple.\")"))

        // MSAL's removal leaves its record of who was signed in. The group the cache has to
        // itself is emptied after it, and that group is the one MSAL is told to use.
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let msal = try String(contentsOf: root.appendingPathComponent("TenantKeepKit/Sources/AuthKitMSAL/MSALAuthManager.swift"), encoding: .utf8)
        // The order, and the answer, are AccountSweep.erase's, which AuthKitTests run.
        let forget = body(of: "public func forgetEveryone() -> Bool {", in: msal)
        let removed = try XCTUnwrap(forget.range(of: "AccountSweep.erase("))
        let emptied = try XCTUnwrap(forget.range(of: "emptyGroup: { emptyCacheGroup() },"))
        XCTAssertLessThan(removed.lowerBound, emptied.lowerBound)
        XCTAssertTrue(msal.contains("pcaConfig.cacheConfig.keychainSharingGroup = Bundle.main.bundleIdentifier ?? \"com.kainor.tenantkeep.oncall\""))
        // The group emptied is named from the same bundle identifier (`CacheGroupErase`, run
        // by AuthKitTests, takes it and matches the group by that suffix).
        XCTAssertTrue(msal.contains("bundleIdentifier: Bundle.main.bundleIdentifier ?? \"com.kainor.tenantkeep.oncall\","))
    }

    /// Approval is per organization, so the move to the read-only app is too. Finishing
    /// the update hands the sign-in manager the customers saved on the device, which it
    /// records as still on the earlier sign-in, and the screen says none of them stops.
    func testFinishingTheUpdateLeavesEachCustomerWhereItWas() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        let finish = body(of: "func finishReadUpgrade() async -> String? {", in: app)
        XCTAssertTrue(finish.contains("auth.moveReadsToReadRegistration(customers: savedTenants.map(\\.tenantId))"), finish)
        XCTAssertTrue(finish.contains("await refreshUpdateWaiting(from: auth)"))

        let settings = try appSource("RegistrationSettings.swift")
        let told = try XCTUnwrap(settings.range(of: "if registrations.customerCount > 0 {"))
        let button = try XCTUnwrap(settings.range(of: "message = await registrations.finishReadUpgrade()"))
        XCTAssertLessThan(told.lowerBound, button.lowerBound, "a provider is told before the button")
        XCTAssertTrue(settings.contains("none of them stops working when you finish here"))
        XCTAssertFalse(settings.contains("stops working on this device until it does"), "the warning from when the move was all at once")
        XCTAssertTrue(app.contains("customerCount: root.savedTenants.count"))
    }

    /// What is waiting is read again after everything that can change it, and a switch
    /// reads it before it decides where the customer's writes start.
    func testWhatIsWaitingIsReadPerOrganization() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        let switching = body(of: "private func tail(of session: LiveSession, asked: String, rebuildingWhereItIs: Bool) async -> SwitchAnswer {", in: app)
        let read = try XCTUnwrap(switching.range(of: "await refreshUpdateWaiting(from: session.auth)"))
        let writes = try XCTUnwrap(switching.range(of: "WriteRoutes.startingRoute(for: tenant, beforeTheSplit: readsThroughOriginalRegistration)"))
        XCTAssertLessThan(read.lowerBound, writes.lowerBound)
        XCTAssertTrue(body(of: "func restoreSession() async {", in: app).contains("await refreshUpdateWaiting(from: auth)"))

        // The approval link is for the organization Finish updating signs in to: the
        // customer's when the customer is what waits, otherwise the person's own. Neither
        // under the organization's own app registrations (A5c item 2, run by the app's
        // RegistrationChecksLeftoversTests).
        XCTAssertTrue(app.contains("readConsentURL: root.updateWaiting == .thisCustomer ? root.consentURL(for: .read) : root.readApprovalURL,"))
        // A customer removed from the device leaves the list of those still waiting.
        XCTAssertTrue(body(of: "func forgetTenant(_ tenantId: String) {", in: app).contains("await auth.forgetReadRoute(for: tenantId)"))
    }

    // MARK: - the organization's switch for Privileged Access (second review, R2-3)

    /// `modules.disabled: privilegedAccess` hides the module and its Approvals tab on the
    /// phone. The watch listed requests and sent approve, deny and activate anyway, from a
    /// background launch too, and the device screen and Settings still offered activation.
    func testPrivilegedAccessOffReachesTheWatchAndEveryActivationButton() throws {
        let watch = try appSource("WatchConnector.swift")
        XCTAssertTrue(watch.contains("ManagedConfigStore.read().isDisabled(AppModule.privilegedAccess.rawValue)"),
                      "read when asked, as the strict confirmation is")
        // The one function both the foreground and the background handlers decide through.
        let deciding = body(of: "known: [PendingApproval]) async -> WatchReply {", in: watch)
        let refusal = try XCTUnwrap(deciding.range(of: "if privilegedAccessOff {"))
        let sent = try XCTUnwrap(deciding.range(of: "await approvals.decide("))
        XCTAssertLessThan(refusal.lowerBound, sent.lowerBound, "refused before anything is sent")
        XCTAssertTrue(watch.contains("""
            activate: { id, reason, hours in
                            guard !privilegedAccessOff else {
            """), "activation refused first")
        // Each read's failure is kept for the glance's line since W1 (`GlanceFailures`).
        XCTAssertTrue(watch.contains("async let pending: [PendingApproval]? = privilegedOff ? [] : (failed.read(.approvals) { try await approvals.pending() })"))
        XCTAssertTrue(watch.contains("async let roles: [ActiveRole]? = privilegedOff ? nil : (failed.read(.activeRoles) { try await gate.activeRoles() })"))
        XCTAssertTrue(watch.contains("async let eligible = activationEnabled && !privilegedOff ? (failed.read(.eligible) { try await privileged.eligibleAccess() }) : nil"))

        let app = try appSource("TenantKeepOnCallApp.swift")
        XCTAssertEqual(app.components(separatedBy: "privilegedSheet: AppModule.privilegedAccess.isEnabled ? {").count - 1, 3,
                       "the device screen's sheet, Settings' sheet and People's sheet")
        XCTAssertFalse(app.contains("privilegedSheet: {"), "no sheet offered unconditionally")
        XCTAssertTrue(app.contains("requestPrivilegedConsent: AppModule.privilegedAccess.isEnabled"))
    }

    // MARK: - the session check (CAE-PLAN.md, decisions 2 and 3)

    /// The app asks Microsoft whether the session still stands on coming back to the front
    /// and every ten minutes while there, and acts on the answer.
    func testTheSessionCheckRunsInFrontAndActsOnTheAnswer() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        let scene = try XCTUnwrap(app.range(of: "private struct SceneChanges: ViewModifier {"))
        let changes = String(app[scene.lowerBound...])
        XCTAssertTrue(changes.contains("root.cameToFront()"))
        XCTAssertTrue(changes.contains("root.wentToBackground()"))

        let loop = body(of: "func cameToFront() {", in: app)
        XCTAssertTrue(loop.contains("checkSession(unlessWithin: SessionCheck.foregroundGap)"))
        XCTAssertTrue(loop.contains("Task.sleep(for: .seconds(SessionCheck.interval))"))

        // Who is asked, and what is done with each answer, is run by the app's
        // SessionCheckOnTheRootTests. The switch for the measurement is in debug builds only.
        let check = body(of: "private func checkSession(unlessWithin gap: TimeInterval) async {", in: app)
        let skip = try XCTUnwrap(check.range(of: "-TenantKeepNoSessionCheck"))
        let debug = try XCTUnwrap(check.range(of: "#if DEBUG"))
        XCTAssertLessThan(debug.lowerBound, skip.lowerBound)

        let act = body(of: "private func act(on standing: SessionStanding, for account: AdminAccount?) async {", in: app)
        XCTAssertTrue(act.contains("endSession(forgetting: false)"), "a revoke leaves what is on disk")

        // At a launch, the restore asks, and its answer is acted on the same way. The outcome
        // is run by SessionCheckOnTheRootTests, where the stand-in keeps the answer as the
        // manager does, so the end kept is acted on as well: these hold the branch itself.
        let restore = body(of: "func restoreSession() async {", in: app)
        XCTAssertTrue(restore.contains("if let standing = await auth.lastSessionStanding, standing.endsTheSession {"))
        XCTAssertTrue(restore.contains("await act(on: standing, for: nil)"))
        // A session that ends for any reason stops the loop.
        XCTAssertTrue(body(of: "private func endSession(forgetting: Bool = true) {", in: app).contains("sessionCheck?.cancel()"))
    }

    /// Fix 5a. Text, not proof: what acting on a kept end does, in front, in the background,
    /// in several windows and at a sign-in, is run by the app's own tests
    /// (SessionEndedAnywhereTests), and at the launch restore by RootModelSeamTests. These
    /// are the call sites no test reaches, because they need the real sign-in manager or
    /// the app's own state: the window's manager keeps answers where the window reads
    /// them; every window hears every end in the process; a sign-in's live session is
    /// shown from the ledger's count; and "in front" outside the tests is the app's own
    /// state.
    func testAnEndKeptAnywhereIsActedOnAtTheLaunchRestore() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        // The restore acting on a kept end before any session is built, whether or not
        // anyone was found, and going live only on the session its manager has, are run by
        // the app's SessionCheckOnTheRootTests. A sign-in goes live the same way (R4-2),
        // which the app's GoLiveTests run.
        XCTAssertTrue(body(of: "func signIn() async {", in: app).contains("guard goLive(account, now: await auth.currentSession) else {"))
        let prepare = body(of: "func prepare() {", in: app)
        XCTAssertTrue(prepare.contains("observeSessionEnds()"))
        XCTAssertTrue(prepare.contains("MSALAuthManager(config: .vendorDefault, sessionEnds: sessionEnds,"))
        // The person's names for customers, for an end heard in one (L5).
        XCTAssertTrue(prepare.contains("customerName: { TenantStores.name(of: $0) })"))
        XCTAssertTrue(body(of: "private var isInFront: Bool {", in: app)
            .contains("return UIApplication.shared.applicationState != .background"))
        // The background check and the watch's background launch keep the end in the same
        // place the app reads it.
        XCTAssertTrue(try appSource("AlertsRunner.swift").contains("static var sessionEnds = SessionEndRecord.standard"))
    }

    /// Fix 5a, this fix's second review, R2-3. Text, not proof: what the background check
    /// does with a restore that found nobody is run by the app's AlertsRunnerProbeTests
    /// through `run(restore:)`. This is the glue that feeds it and needs the real sign-in
    /// manager: a fresh restore that finds nobody hands on the manager's `restoreProblem`,
    /// read as a probe's answer is; one that finds someone hands on the manager.
    func testTheBackgroundCheckIsToldWhyNobodyWasRestored() throws {
        let runner = try appSource("AlertsRunner.swift")
        XCTAssertTrue(runner.contains("restore: () async -> Restored = { await SessionAuth.shared.restoredForCheck() }"))
        let restoring = body(of: "nonisolated private func restoring() async -> (manager: MSALAuthManager?, problem: AuthError?) {", in: runner)
        XCTAssertTrue(restoring.contains("guard await manager.restoreSession() != nil else { return (nil, await manager.restoreProblem) }"))
        let forCheck = body(of: "nonisolated func restoredForCheck() async -> AlertsRunner.Restored {", in: runner)
        XCTAssertTrue(forCheck.contains("let (manager, problem) = await restoring()"))
        XCTAssertTrue(forCheck.contains("return await Self.restored(manager, problem)"))
        // The mapping itself is run by the app's RegistrationChecksLeftoversTests (A5c item 7).
        let mapping = body(of: "static func restored(_ manager: (any AuthManaging)?, _ problem: AuthError?) -> AlertsRunner.Restored {", in: runner)
        XCTAssertTrue(mapping.contains("if let manager { return .restored(manager) }"))
        XCTAssertTrue(mapping.contains("return .nobody(problem.map { AlertsRunner.probeOutcome(for: $0) })"))
    }

    /// Fix 5a, this fix's third review, R3-1. Text, not proof: which manager is asked is run
    /// by the app's SessionAuthChoiceTests (`SessionAuth.forCheck`, `SessionAuth.signedIn`).
    /// These are the lines that feed it and need real sign-in managers: every window adds
    /// its own, held weakly; the background check chooses among them and the one restored
    /// earlier; Intune's token source asks the window signed in as the person it names, and
    /// holds no window's manager itself.
    func testTheCheckAndIntuneAskAWindowThatIsSignedIn() throws {
        let runner = try appSource("AlertsRunner.swift")
        XCTAssertTrue(runner.contains("weak var manager: MSALAuthManager?"))
        let restoring = body(of: "nonisolated private func restoring() async -> (manager: MSALAuthManager?, problem: AuthError?) {", in: runner)
        XCTAssertTrue(restoring.contains("let (windows, earlier) = await MainActor.run(body: { (self.windowManagers, self.restored) })"))
        XCTAssertTrue(restoring.contains("return await Self.forCheck(windows: windows, earlier: earlier) {"))
        let windowSignedIn = body(of: "nonisolated func windowSignedIn(as objectId: String) async -> (manager: MSALAuthManager, account: AdminAccount)? {", in: runner)
        XCTAssertTrue(windowSignedIn.contains("return await Self.signedIn(among: windows, as: objectId)"))

        let app = try appSource("TenantKeepOnCallApp.swift")
        let prepare = body(of: "func prepare() {", in: app)
        XCTAssertTrue(prepare.contains("SessionAuth.shared.addWindow(made, root: self)"))
        XCTAssertTrue(prepare.contains("connectAppProtection()"))
        let connect = body(of: "private func connectAppProtection() {", in: app)
        XCTAssertTrue(connect.contains("let signedIn = await SessionAuth.shared.windowSignedIn(as: objectId),"))
        XCTAssertTrue(connect.contains("try? await signedIn.manager.silentToken(scopes: scopes, tenantId: signedIn.account.tenantId)"))
        XCTAssertFalse(connect.contains("await auth."), "no window's manager is held by the token source")
    }

    // MARK: - Instant alerts at sign-out (second review, R2-9, R2-17, R2-18)

    func testInstantAlertsEndWithTheSessionThatTurnedThemOn() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        // Leaving the demo touches no real alert key (R2-17), and each session says whose it
        // is, after a restore and after a sign-in: run by the app's SignOutOnTheRootTests and
        // InstantAlertsOnTheRootTests.
        // The setup's person is the session's sign-in manager's (D1 moved it into the setup's
        // builder, which the app's InstantAlertsOwnOrganizationTests run).
        XCTAssertTrue(app.contains("signIn: session.auth,"))
        let relay = try appSource("RelaySettingsView.swift")
        XCTAssertTrue(relay.contains("person: { await signIn.currentAccount?.id },"))

        let signOutOff = body(of: "func turnOffForSignOut() async {", in: relay)
        XCTAssertTrue(signOutOff.contains("guard phone.isOn || status != .off else { return }"), "the key decides, not the status (R2-9)")
        let started = body(of: "func sessionStarted(for person: String, earlierToken: String? = nil) async {", in: relay)
        XCTAssertTrue(started.contains("if began != who { await turnOff(with: earlierToken) }"))
        // Since Q10 `turnOff` tells the service through `tellTheServiceOff` and ends through
        // `finishTurningOff`, which the organization's turn-off shares.
        let turnOff = body(of: "func turnOff(with token: String? = nil) async -> Bool {", in: relay)
        XCTAssertTrue(turnOff.contains("await tellTheServiceOff(with: token)"))
        XCTAssertTrue(turnOff.contains("return finishTurningOff()"))
        XCTAssertTrue(body(of: "private func tellTheServiceOff(with given: String? = nil) async -> Bool {", in: relay)
            .contains("await Self.within(seconds: 8,"), "the token wait has a limit of its own (R2-18)")
        XCTAssertTrue(body(of: "private func finishTurningOff() -> Bool {", in: relay)
            .contains("defaults.removeObject(forKey: Self.personKey)"))
    }

    /// Second review, R2-22: a pass lost on the network may exist, and the log says so.
    func testAPassLostOnTheNetworkIsLogged() throws {
        let view = try appSource("UserActionsView.swift")
        let issue = body(of: "private func issuePass(confirmedByFaceID: Bool = false) async {", in: view)
        let lastCatch = try XCTUnwrap(issue.range(of: "} catch {", options: .backwards))
        let tail = issue[lastCatch.upperBound...]
        XCTAssertTrue(tail.contains("await provider.logOffGate(.issueTemporaryAccessPass, on: target, outcome: .failed(.transport(status: 0)))"))
        XCTAssertTrue(tail.contains("errorMessage = Self.passNotKnown"))
        XCTAssertTrue(issue.contains("outcome: Self.passOutcome(for: error)") || issue.contains("let outcome = Self.passOutcome(for: error)"))
    }

    // MARK: - countdowns and lookups (second review, R2-24, R2-28)

    func testEveryCountdownIsCancelledFromTheRootOnTheWayToTheBackground() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        let scene = try XCTUnwrap(app.range(of: "private struct SceneChanges: ViewModifier {"))
        let changes = String(app[scene.lowerBound...])
        let background = try XCTUnwrap(changes.range(of: "if phase == .background {"))
        let cancel = try XCTUnwrap(changes.range(of: "Task { await PendingActions.shared.cancelAll() }"))
        XCTAssertLessThan(background.lowerBound, cancel.lowerBound)
    }

    func testALookupThatFailedOrWasCutOffIsNotTakenAsAnAnswer() throws {
        let people = try appSource("PeopleView.swift")
        XCTAssertTrue(people.contains("do { found = try await provider.searchUsers(prefix: query) } catch { found = nil; failure = error }"))
        XCTAssertFalse(people.contains("(try? await provider.searchUsers(prefix: query)) ?? []"), "a failure is not nobody")
        // Drawn from the model's `searchNote` since fix 3's first review (R1-1), which the app
        // tests run (`PeopleRowsProblemTests`).
        XCTAssertTrue(people.contains("case .lookupFailed(let problem):"))
        for (name, source) in [("PeopleView.swift", people), ("DeviceListView.swift", try appSource("DeviceListView.swift"))] {
            let refilter = body(of: "private func refilter() {", in: source)
            let reset = try XCTUnwrap(refilter.range(of: "if isLookingUp { lookedUpQuery = nil }"), name)
            let cancel = try XCTUnwrap(refilter.range(of: "lookupTask?.cancel()"), name)
            XCTAssertLessThan(reset.lowerBound, cancel.lowerBound, name)
        }
    }

    // MARK: - the plan and the check-in (second review, R2-8, R2-7)

    func testNothingIsSwitchedOffBeforeTheAppStoreHasAnswered() throws {
        let app = try appSource("TenantKeepOnCallApp.swift")
        // Since 2026-12-04 a lapse switches nothing off at all: the plan is an input to what
        // Instant alerts quiet and to whether the background check runs (the app's
        // `AlertsRunnerPlanTests` and `InstantAlertsQuietKindsTests` run both). The guard is
        // the same: the plan is confirmed only signed in and once the App Store has answered.
        let confirmed = body(of: "private var planIsConfirmed: Bool {", in: app)
        XCTAssertTrue(confirmed.contains("if case .live = mode { return subscriptions.hasAnswered }"), confirmed)
        XCTAssertTrue(confirmed.contains("return false"), confirmed)
        XCTAssertFalse(app.contains("notificationsEndWithThePlan"), "nothing in the root switches notifications off with the plan")
        XCTAssertFalse(try appSource("AlertsRunner.swift").contains("func disableAll"), "nor in the background check")
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let store = try String(contentsOf: root.appendingPathComponent("Sources/SubscriptionKit/SubscriptionStore.swift"), encoding: .utf8)
        let refresh = body(of: "public func refreshEntitlement() async {", in: store)
        let answered = try XCTUnwrap(refresh.range(of: "hasAnswered = true"))
        let told = try XCTUnwrap(refresh.range(of: "if first, fresh == entitlement { onEntitlementChange?(fresh) }"))
        XCTAssertLessThan(answered.lowerBound, told.lowerBound, "the app is told after the store says it has answered")
    }

    func testEveryCheckInMovesTheReminderOn() throws {
        let relay = try appSource("RelaySettingsView.swift")
        XCTAssertTrue(relay.contains("static let reminderAfter: TimeInterval = 25 * 86_400"))
        // Since item 6 the reminder is reached through a seam a test can stand in for: the
        // app's own sets it at a check-in and only removes it when Instant alerts go off.
        XCTAssertTrue(body(of: "private func finishTurningOff() -> Bool {", in: relay).contains("dependencies.reminder(false)"))
        XCTAssertTrue(body(of: "static func live() -> RelayDependencies {", in: relay)
            .contains("reminder: { set in RelayCoordinator.remindBeforeTheServiceForgets(set) })"))
        let remind = body(of: "static func remindBeforeTheServiceForgets(_ set: Bool) {", in: relay)
        let removed = try XCTUnwrap(remind.range(of: "center.removePendingNotificationRequests(withIdentifiers: [Self.reminderId])"))
        let onlyRemoved = try XCTUnwrap(remind.range(of: "guard set, NotificationDetail.current() != .none else { return }"))
        XCTAssertLessThan(removed.lowerBound, onlyRemoved.lowerBound, "turning off removes it and sets none")
        let registered = try XCTUnwrap(relay.range(of: "defaults.set(Date(), forKey: Self.checkInKey)"))
        let reminded = try XCTUnwrap(relay.range(of: "dependencies.reminder(true)", range: registered.upperBound..<relay.endIndex))
        XCTAssertLessThan(registered.lowerBound, reminded.lowerBound)
    }

    /// The Mac reads the iPhone app's `modules.disabled` too: with Privileged Access off it
    /// shows no Roles view and activates nothing (R2-3's class, found on the way).
    func testTheMacMenuBarAppObeysPrivilegedAccessOff() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let mac = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepMac/MacModel.swift"), encoding: .utf8)
        XCTAssertTrue(mac.contains("static let modulesDisabledKey = \"modules.disabled\""))
        let activate = body(of: "func activate(_ access: EligibleAccess, justification: String, duration: String) async -> String {", in: mac)
        let refused = try XCTUnwrap(activate.range(of: "guard !Policy.current().privilegedAccessOff else { return Policy.privilegedAccessOffMessage }"))
        let token = try XCTUnwrap(activate.range(of: "auth?.token(scopes: [access.activateScope]"))
        XCTAssertLessThan(refused.lowerBound, token.lowerBound, "refused before any sign-in or request")
        XCTAssertTrue(body(of: "func loadRoles() async {", in: mac).contains("guard !Policy.current().privilegedAccessOff else {"))
        let view = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepMac/MacMenuView.swift"), encoding: .utf8)
        XCTAssertTrue(view.contains("let shown = Tab.allCases.filter { $0 != .roles || !model.privilegedAccessOff }"))
    }

    /// The Mac offers no Sign in until its launch restore has finished, as the iPhone shows
    /// no sign-in screen then. A sign-in begun while the restore was asking Microsoft was
    /// removed again when the restore found the session ended (fix 4's third review, R3-1).
    /// This reads the text only: no test runs the Mac app's model.
    func testTheMacOffersNoSignInWhileItRestores() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let mac = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepMac/MacModel.swift"), encoding: .utf8)
        let initializer = body(of: "init(demo: Bool = false) {", in: mac)
        let marked = try XCTUnwrap(initializer.range(of: "restoring = true"))
        let started = try XCTUnwrap(initializer.range(of: "Task { await start() }"))
        XCTAssertLessThan(marked.lowerBound, started.lowerBound, "no moment before the restore starts offers Sign in")
        XCTAssertTrue(firstStatement(of: "private func start() async {", in: mac).contains("defer { restoring = false }"))
        XCTAssertTrue(firstStatement(of: "func signIn() async {", in: mac).contains("guard !restoring else { return }"))
        let view = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepMac/MacMenuView.swift"), encoding: .utf8)
        let restoringShown = try XCTUnwrap(view.range(of: "if model.restoring {"))
        let offered = try XCTUnwrap(view.range(of: "Button(model.busy ? \"Signing in…\" : \"Sign in\")"))
        XCTAssertLessThan(restoringShown.lowerBound, offered.lowerBound)
        XCTAssertEqual(view.components(separatedBy: "await model.signIn()").count - 1, 1, "one Sign in, and it is behind the restore")
        // Set at launch and cleared when the restore returns, nowhere else (R4-1).
        XCTAssertEqual(mac.components(separatedBy: "restoring = true").count - 1, 1)
        XCTAssertEqual(mac.components(separatedBy: "restoring = false").count - 1, 1)
        // And the restore is given a time limit (fix 6; R4-2).
        XCTAssertTrue(body(of: "private func start() async {", in: mac).contains("await MenuBarCheck.cancelling(after: MenuBarCheck.restoreLimit) {"))
    }

    /// The Mac's wiring to its session check (fix 6). What the check does is run by
    /// `MenuBarSessionTests` and `MenuBarActivationTests`; the Mac app has no test bundle, so
    /// this reads the text only, and proves nothing about it running.
    func testTheMacWiresItsSessionCheck() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let mac = try String(contentsOf: root.appendingPathComponent("App/TenantKeepOnCall/TenantKeepMac/MacModel.swift"), encoding: .utf8)
        XCTAssertTrue(body(of: "func menuOpened() {", in: mac).contains("await session.menuOpened()"))
        let activate = body(of: "func activate(_ access: EligibleAccess, justification: String, duration: String) async -> String {", in: mac)
        XCTAssertTrue(activate.contains("return await MenuBarActivation.activate("))
        XCTAssertTrue(activate.contains("check: { await session.beforeWrite() })"))
        XCTAssertFalse(activate.contains("await activate("), "never sends itself again")
        XCTAssertTrue(body(of: "private func start() async {", in: mac).contains("await session.restored(heard: await auth.lastSessionStanding)"))
        // What the sign-out does with a session let go of meanwhile is run by
        // TenantKeepMacTests (MacModelWiringTests, L3's review, R1-4); this reads the rest.
        let signOut = body(of: "func signOut() async {", in: mac)
        XCTAssertEqual(firstStatement(of: "func signOut() async {", in: mac), "let started = generation")
        XCTAssertTrue(signOut.contains("if mode == .live, let account { await signOutThroughManager(account) }"),
                      "Leave demo does not sign out through the manager (R4-4)")
        XCTAssertTrue(body(of: "private func signOutThroughManager(_ account: AdminAccount) async {", in: mac)
            .contains("try? await auth?.signOut(account: account)"))
        let forget = body(of: "private func forgetSession() {", in: mac)
        XCTAssertTrue(forget.contains("signInOffers = [:]") && forget.contains("signInNotes = [:]"), "a new session starts every offer afresh (R4-3)")
        XCTAssertTrue(body(of: "private func endForMicrosoft() async {", in: mac).contains("forgetSession()"))
        let erase = body(of: "private func erase() async {", in: mac)
        XCTAssertTrue(erase.contains("_ = await auth?.forgetEveryone()"))
        XCTAssertTrue(erase.contains("!SessionEndRecord.outlastsAnErase(key)"))
        XCTAssertTrue(erase.contains("forgetSession()"))
        XCTAssertFalse(mac.contains("Timer"), "no timer for the session check")
    }

    /// The scripted reveal for screenshots opens a credential, so it runs on demo data only.
    func testTheScriptedRevealRunsOnDemoDataOnly() throws {
        let detail = try appSource("DeviceDetailView.swift")
        XCTAssertTrue(detail.contains("if ScreenshotRoute.requestedInDemo == \"reveal\" { await model.reveal() }"))
        XCTAssertFalse(detail.contains("ScreenshotRoute.requested == \"reveal\""))
    }

    /// The organization's switches reach Instant alerts: Notifications off keeps them off, and
    /// the break-glass accounts it names go to the service as the background check watches them.
    func testTheOrganizationsSettingsReachInstantAlerts() throws {
        let relay = try appSource("RelaySettingsView.swift")
        // What the coordinator does with the switch is run by the app tests
        // (InstantAlertsOrganizationOffTests). What they cannot reach: the app's reads the
        // managed configuration, a launch watches it, Settings shows the switch's words, the
        // app's writes the extension's detail, and so does an Intune policy's refresh
        // (AppProtection.swift links Microsoft's SDK, which no test here can run).
        XCTAssertTrue(relay.contains("var turnedOffByOrganization: @MainActor () -> Bool = { ManagedConfigStore.read().isDisabled(\"notifications\") }"))
        XCTAssertTrue(relay.contains("let detail = NotificationDetail.forExtension(policy: AppProtection.shared.notificationDetail, organizationOff: withhold)"))
        XCTAssertTrue(try appSource("AppProtection.swift")
            .contains("let forExtension = NotificationDetail.forExtension(policy: detail, organizationOff: ManagedConfigStore.read().isDisabled(\"notifications\"))"))
        XCTAssertTrue(relay.contains("} else if ManagedConfigStore.shared.config.isDisabled(\"notifications\") {"))
        let app = try appSource("TenantKeepOnCallApp.swift")
        XCTAssertTrue(app.contains("RelayCoordinator.shared.watchOrganizationSettings()"))
        XCTAssertTrue(app.contains("return TenantAlertPreferences.watchedUPNs("))
        let runner = try appSource("AlertsRunner.swift")
        XCTAssertTrue(runner.contains("own.breakGlassUPNs = TenantAlertPreferences.watchedUPNs("))
    }

    // MARK: - code names

    /// The old app's code names, renamed to TenantKeep in 2.1: a debug launch argument
    /// `-LAPSlock<Name>`, the app's type `LAPSlockApp`, and the reveal meter's notification
    /// name. LAPSlock stays where it names the credentials module, the licence service's wire
    /// identifiers, a repository or history, and none of those has this shape.
    private static let oldCodeNames = ["-LAPSlock", "LAPSlockApp", "lapslock.revealMeterDidChange"]

    /// Every place in `text` where an old code name appears. `-LAPSlock` counts only before a
    /// capital letter, so a file name such as `AppIcon-LAPSlock-1024.png` is not one.
    private static func codeNameHits(in text: String) -> [String] {
        var hits: [String] = []
        for name in oldCodeNames {
            var from = text.startIndex
            while let found = text.range(of: name, range: from..<text.endIndex) {
                from = found.upperBound
                if name == "-LAPSlock" {
                    guard found.upperBound < text.endIndex, text[found.upperBound].isUppercase else { continue }
                }
                let lineEnd = text[found.lowerBound...].firstIndex(of: "\n") ?? text.endIndex
                hits.append(String(text[found.lowerBound..<lineEnd]))
            }
        }
        return hits
    }

    /// The text files under `folder`: sources, scripts, schemes, the project and plists.
    private static func codeNameFindings(under folder: URL) throws -> [String] {
        let kinds: Set<String> = ["swift", "sh", "py", "xcscheme", "pbxproj", "plist", "entitlements", "storekit", "json"]
        guard let walk = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil) else { return [] }
        var findings: [String] = []
        for case let file as URL in walk {
            if file.lastPathComponent == "build" || file.lastPathComponent == ".build" || file.lastPathComponent == "xcuserdata" {
                walk.skipDescendants()
                continue
            }
            guard kinds.contains(file.pathExtension),
                  let text = try? String(contentsOf: file, encoding: .utf8) else { continue }
            findings += codeNameHits(in: text).map { file.lastPathComponent + ": " + $0 }
        }
        return findings
    }

    /// No old code name comes back in the iPhone, watch, Mac, extension and app test sources,
    /// the project and its schemes, or the scripts that launch the app.
    func testNoOldCodeNameReturnsInTheAppsOrTheScripts() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let folders = ["App/TenantKeepOnCall", "scripts"]
        var findings: [String] = []
        for folder in folders {
            let url = root.appendingPathComponent(folder)
            XCTAssertTrue(FileManager.default.fileExists(atPath: url.path), folder + " not found")
            findings += try Self.codeNameFindings(under: url)
        }
        XCTAssertEqual(findings, [])
        // The renamed names are where the old ones were.
        XCTAssertTrue(try appSource("TenantKeepOnCallApp.swift").contains("struct TenantKeepOnCallApp: App {"))
        XCTAssertTrue(try appSource("Modules.swift").contains("Notification.Name(\"tenantkeep.revealMeterDidChange\")"))
    }

    /// The scan finds each old name in a file of each kind it reads, and passes over the
    /// LAPSlock lines that stay.
    func testTheCodeNameScanFindsAnOldNameAndKeepsTheModuleName() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("codenames-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let kept = [
            "case .credentials:       return \"LAPSlock\"",
            "\"filename\" : \"AppIcon-LAPSlock-1024.png\"",
            "let issuer = \"https://kainor.com/lapslock\"",
            "repo = \"Kainor-LLC/LAPSlock-internal\"",
        ].joined(separator: "\n")
        try kept.write(to: folder.appendingPathComponent("Kept.swift"), atomically: true, encoding: .utf8)
        XCTAssertEqual(try Self.codeNameFindings(under: folder), [])

        try "xcrun simctl launch \"$UDID\" \"$BUNDLE\" -LAPSlockDemo".write(
            to: folder.appendingPathComponent("shots.sh"), atomically: true, encoding: .utf8)
        let nested = folder.appendingPathComponent("Nested")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        try "struct LAPSlockApp: App {".write(
            to: nested.appendingPathComponent("App.swift"), atomically: true, encoding: .utf8)
        try "argument = \"-LAPSlockShot\"".write(
            to: nested.appendingPathComponent("Shots.xcscheme"), atomically: true, encoding: .utf8)
        try "static let x = Notification.Name(\"lapslock.revealMeterDidChange\")".write(
            to: nested.appendingPathComponent("Names.swift"), atomically: true, encoding: .utf8)
        XCTAssertEqual(try Self.codeNameFindings(under: folder).sorted(), [
            "App.swift: LAPSlockApp: App {",
            "Names.swift: lapslock.revealMeterDidChange\")",
            "Shots.xcscheme: -LAPSlockShot\"",
            "shots.sh: -LAPSlockDemo",
        ])
    }
}
