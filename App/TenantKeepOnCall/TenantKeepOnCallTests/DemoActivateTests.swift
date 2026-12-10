import XCTest
import SwiftUI
import AuthKit
import ApprovalsKit
import ManagedConfigKit
import PrivilegedAccessKit
import InventoryKit
import CredentialKit
import SignInTriageKit
import WatchBridgeKit
import DeviceActionsKit
import UserActionsKit
import ActionGateKit
@testable import TenantKeepOnCall

// Privileged Access, Activate, in demo data (V2.1-PLAN.md, item 14). Until 2.1 the demo
// column said "Needs a signed-in account", so the listing and App Review could not see role
// activation. These run the demo screen's own closures through the form a signed-in person
// uses, draw the words it shows where the live flow would ask Microsoft to sign in, and run
// the watch's demo handlers against the same provider.

@MainActor
final class DemoActivateTests: XCTestCase {
    private var windows: [UIWindow] = []

    override func setUp() async throws { await resetManagedConfiguration() }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        await resetManagedConfiguration()
    }

    private func reads(_ view: PrivilegedAccessView) -> ActivateFormReads {
        ActivateFormReads(eligible: view.loadEligible, policy: view.policy, recheck: view.recheck)
    }

    // MARK: - the form, with the demo closures

    /// The demo column holds nothing that signs in: no consent to request, no sign-in after
    /// an end, and it is marked demo.
    func testTheDemoColumnOffersNoSignIn() {
        let view = PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero))
        XCTAssertTrue(view.isDemo)
        XCTAssertTrue(view.isEmbedded)
        XCTAssertNil(view.requestConsent)
        XCTAssertNil(view.signInAfterEnd)
    }

    /// The form a signed-in person uses lists the demo access, reads its policy, activates it
    /// for the duration chosen and ends active; the demo provider then shows it as active.
    func testADemoActivationEndsActiveForTheDurationChosen() async throws {
        let provider = DemoPrivilegedAccessProvider(latency: .zero)
        let view = PrivilegedAccessView.demo(provider)
        let state = ActivateFormState()
        await state.load(reads(view), defaultJustification: "On-call work")

        XCTAssertEqual(state.phase, .ready)
        XCTAssertNil(state.failure)
        XCTAssertEqual(state.eligible.map(\.label),
                       ["Cloud Device Administrator", "Global Administrator", "Intune Administrator", "Ops On-Call (PIM)"])

        let cda = try XCTUnwrap(state.eligible.first { $0.label == "Cloud Device Administrator" })
        state.selected = cda
        await state.loadPolicy(for: cda, using: view.policy)
        XCTAssertEqual(state.activePolicy.offeredDurations.map(\.iso), ["PT1H", "PT2H", "PT4H", "PT8H"])
        XCTAssertTrue(state.canActivate)
        state.duration = "PT4H"

        let before = Date()
        await state.activate(using: view.activate)
        XCTAssertEqual(state.phase, .finished)
        guard case .activated(let until?) = state.outcome else { return XCTFail("not active: \(String(describing: state.outcome))") }
        XCTAssertEqual(until.timeIntervalSince(before), 4 * 3600, accuracy: 5)

        let active = await provider.activeAccess()
        XCTAssertTrue(active.contains { $0.name == "Cloud Device Administrator" }, "\(active)")
    }

    /// A ticket the policy requires keeps Activate off until one is typed, as for a real
    /// account; access already active says so.
    func testTheTicketRuleAndAlreadyActiveBranches() async throws {
        let view = PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero))
        let state = ActivateFormState()
        await state.load(reads(view), defaultJustification: "On-call work")
        let intune = try XCTUnwrap(state.eligible.first { $0.label == "Intune Administrator" })
        state.selected = intune
        await state.loadPolicy(for: intune, using: view.policy)
        XCTAssertFalse(state.canActivate)
        state.ticket = "CHG-1042"
        XCTAssertTrue(state.canActivate)
        await state.activate(using: view.activate)
        XCTAssertEqual(state.failure?.isAlreadyActive, true)
        XCTAssertEqual(state.phase, .ready)
    }

    /// The second sample customer has one role, preselected, as a list of one is.
    func testTheSecondCustomersOneRoleIsPreselected() async {
        let view = PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero, quiet: true))
        let state = ActivateFormState()
        await state.load(reads(view), defaultJustification: "On-call work")
        XCTAssertEqual(state.selected?.label, "Helpdesk Administrator")
        XCTAssertEqual(state.activePolicy.maximumDuration, "PT2H")
    }

    // MARK: - the words drawn

    private func withAccessibility(_ body: () async throws -> Void) async throws {
        let library = try XCTUnwrap(dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW), "libAccessibility")
        typealias Enabled = @convention(c) () -> Bool
        typealias SetEnabled = @convention(c) (Bool) -> Void
        let enabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilityEnabled")), to: Enabled.self)
        let setEnabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilitySetEnabled")), to: SetEnabled.self)
        let wasEnabled = enabled()
        setEnabled(true)
        defer { setEnabled(wasEnabled) }
        try await body()
    }

    private func drawn(_ content: some View) throws -> [String] {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 400, height: 1800)
        window.traitOverrides.horizontalSizeClass = .compact
        window.rootViewController = UIHostingController(rootView: NavigationStack { content })
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        return labels(try XCTUnwrap(window.rootViewController?.view))
    }

    private func labels(_ object: NSObject) -> [String] {
        var all: [String] = []
        if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
        if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
        return all
    }

    /// Global Administrator chosen, its policy read: an authentication context the live flow
    /// signs in for.
    private func readyWithStepUp(_ view: PrivilegedAccessView) async throws -> ActivateFormState {
        let demo = PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero))
        let state = ActivateFormState()
        await state.load(reads(demo), defaultJustification: "On-call work")
        let global = try XCTUnwrap(state.eligible.first { $0.label == "Global Administrator" })
        state.selected = global
        await state.loadPolicy(for: global, using: demo.policy)
        XCTAssertNotNil(state.activePolicy.authenticationContextClaim)
        return state
    }

    /// Where the live flow would ask Microsoft to sign in again, demo says it is demo and
    /// that no sign-in comes; the live words are unchanged for a real account.
    func testDemoSaysItIsDemoWhereTheLiveFlowWouldSignIn() async throws {
        try await withAccessibility {
            let demo = PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero))
            let demoRead = try drawn(demo.holding(try await readyWithStepUp(demo)))
            XCTAssertTrue(demoRead.contains(PrivilegedAccessView.demoActivateFooter), "\(demoRead)")
            XCTAssertFalse(demoRead.contains(PrivilegedAccessView.activateFooter), "\(demoRead)")
            XCTAssertTrue(demoRead.contains { $0.contains("This is demo data, so there is no sign-in prompt.") }, "\(demoRead)")
            // The Reason footer, drawn, is the demo's (C11 item 1).
            let policy = DemoPrivilegedAccessProvider.samplePolicy(
                for: try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Global Administrator" }))
            XCTAssertTrue(demoRead.contains(PrivilegedAccessView.reasonFooter(policy, isDemo: true)), "\(demoRead)")
            XCTAssertFalse(demoRead.contains { $0.contains("Your organization") || $0.hasPrefix("The reason is recorded") }, "\(demoRead)")
            XCTAssertFalse(demoRead.contains { $0.contains("expect a sign-in prompt") }, "\(demoRead)")

            var live = demo
            live.isDemo = false
            let liveRead = try drawn(live.holding(try await readyWithStepUp(live)))
            XCTAssertTrue(liveRead.contains(PrivilegedAccessView.activateFooter), "\(liveRead)")
            XCTAssertFalse(liveRead.contains(PrivilegedAccessView.demoActivateFooter), "\(liveRead)")
            XCTAssertTrue(liveRead.contains { $0.contains("expect a sign-in prompt") }, "\(liveRead)")
            XCTAssertTrue(liveRead.contains(PrivilegedAccessView.reasonFooter(policy, isDemo: false)), "\(liveRead)")
            XCTAssertFalse(liveRead.contains { $0.hasPrefix("Demo mode:") }, "\(liveRead)")
        }
    }

    // MARK: - demo words (C11 item 1)

    /// Every sample policy's Reason footer in demo says it is demo and names no organization;
    /// for a real account the words are the live ones, unchanged.
    func testTheReasonFooterUsesDemoWordsInDemo() throws {
        for access in DemoPrivilegedAccessProvider.samples() + DemoPrivilegedAccessProvider.samples(quiet: true) {
            let policy = DemoPrivilegedAccessProvider.samplePolicy(for: access)
            let demo = PrivilegedAccessView.reasonFooter(policy, isDemo: true)
            XCTAssertTrue(demo.hasPrefix("Demo mode: nothing is sent, so the reason is not recorded anywhere."), demo)
            XCTAssertFalse(demo.contains("Your organization"), demo)
            XCTAssertFalse(demo.contains("expect a sign-in prompt"), demo)
            XCTAssertNotEqual(demo, PrivilegedAccessView.reasonFooter(policy, isDemo: false))
        }
        let intune = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Intune Administrator" })
        let policy = DemoPrivilegedAccessProvider.samplePolicy(for: intune)
        XCTAssertEqual(PrivilegedAccessView.reasonFooter(policy, isDemo: true),
                       "Demo mode: nothing is sent, so the reason is not recorded anywhere. With a real account it goes in your organization's own audit log alongside the activation. The demo policy requires one. The demo policy also requires a ticket number. The longest the demo policy permits is " + ActivationPolicy.label(hours: 4) + ".")
        XCTAssertEqual(PrivilegedAccessView.reasonFooter(policy, isDemo: false),
                       "The reason is recorded in your organization's own audit log alongside the activation. Your organization requires one. Your organization also requires a ticket number. The longest it permits is " + ActivationPolicy.label(hours: 4) + ".")
    }

    /// Activate on demo access that is already active: the drawn explanation is the demo's,
    /// whichever way the sheet was opened; with a real account, each way in keeps its words.
    func testAlreadyActiveUsesDemoWordsInDemo() async throws {
        try await withAccessibility {
            let provider = DemoPrivilegedAccessProvider(latency: .zero)
            let demo = PrivilegedAccessView.demo(provider)
            for entry in ActivationEntry.allCases {
                let state = ActivateFormState()
                await state.load(reads(demo), defaultJustification: "On-call work")
                let intune = try XCTUnwrap(state.eligible.first { $0.label == "Intune Administrator" })
                state.selected = intune
                await state.loadPolicy(for: intune, using: demo.policy)
                state.ticket = "CHG-1042"
                await state.activate(using: demo.activate)
                XCTAssertEqual(state.failure?.isAlreadyActive, true)

                let read = try drawn(demo.opened(from: entry).holding(state))
                XCTAssertTrue(read.contains(PrivilegedAccessView.demoAlreadyActiveExplanation), "\(entry): \(read)")
                XCTAssertFalse(read.contains(entry.alreadyActiveExplanation), "\(entry): \(read)")

                var live = demo
                live.isDemo = false
                let liveRead = try drawn(live.opened(from: entry).holding(state))
                XCTAssertTrue(liveRead.contains(entry.alreadyActiveExplanation), "\(entry): \(liveRead)")
                XCTAssertFalse(liveRead.contains(PrivilegedAccessView.demoAlreadyActiveExplanation), "\(entry): \(liveRead)")
            }
        }
    }

    // MARK: - Activate from a demo device or person (C11 item 2)

    private func demoDeviceScreen(_ device: ManagedDeviceSummary) -> DeviceDetailView {
        DeviceDetailView(model: DeviceDetailModel(
            device: device, provider: DemoLapsProvider(platform: device.platform, latency: .zero),
            bitLocker: DemoBitLockerService(), isDemo: true))
    }

    private func demoPeople() -> PeopleColumns {
        PeopleColumns(makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider()) },
                      makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider()) })
    }

    private func demoCredentials() -> CredentialsColumns {
        CredentialsColumns(makeListModel: { DeviceListModel(inventory: DemoInventoryProvider(latency: .zero)) },
                           detailBuilder: { self.demoDeviceScreen($0) })
    }

    /// The demo shell gives a demo device and a person the demo column's own screen as a
    /// sheet: demo, no sign-in, the device named in the reason, and an activation that lands
    /// in the same in-memory list the module column and the watch read.
    func testTheDemoShellGivesADeviceAndAPersonTheDemoSheet() async throws {
        let provider = DemoPrivilegedAccessProvider(latency: .zero)
        let (credentials, people) = ModuleShell.withDemoActivation(
            demoCredentials(), demoPeople(), isDemo: true, column: { PrivilegedAccessView.demo(provider) })
        let device = DemoInventoryProvider.fleet[0]

        let deviceSheet = try XCTUnwrap(credentials.detailBuilder(device).privilegedSheet, "the device screen has a sheet")()
        let personSheet = try XCTUnwrap(people.privilegedSheet, "a person's actions have a sheet")()
        for sheet in [deviceSheet, personSheet] {
            XCTAssertTrue(sheet.isDemo)
            XCTAssertFalse(sheet.isEmbedded, "a sheet, with its own Done")
            XCTAssertNil(sheet.requestConsent)
            XCTAssertNil(sheet.signInAfterEnd)
            XCTAssertNil(sheet.state, "a sheet keeps its own form, not the column's")
        }
        XCTAssertEqual(deviceSheet.deviceName, device.deviceName)
        XCTAssertNil(personSheet.deviceName)

        let cda = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Cloud Device Administrator" })
        guard case .success(.activated) = await deviceSheet.activate(cda, "Device will not enroll", nil, "PT1H", .unknown) else {
            return XCTFail("the device's demo sheet did not activate")
        }
        let ops = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Ops On-Call (PIM)" })
        guard case .success(.activated) = await personSheet.activate(ops, "Covering the rota", nil, "PT1H", .unknown) else {
            return XCTFail("the person's demo sheet did not activate")
        }
        let active = await provider.activeAccess().map { $0.name }
        XCTAssertTrue(active.contains("Cloud Device Administrator"), "\(active)")
        XCTAssertTrue(active.contains("Ops On-Call (PIM)"), "\(active)")
    }

    /// Outside demo the shell changes nothing: the root's sheets, or none, as given.
    func testOutsideDemoTheShellAddsNoSheet() throws {
        let (credentials, people) = ModuleShell.withDemoActivation(
            demoCredentials(), demoPeople(), isDemo: false,
            column: { PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero)) })
        XCTAssertNil(credentials.detailBuilder(DemoInventoryProvider.fleet[0]).privilegedSheet)
        XCTAssertNil(people.privilegedSheet)
        let settings = ModuleShell.withDemoActivation(
            settings: demoSettings, isDemo: false,
            column: { PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero)) })
        XCTAssertNil(settings().privilegedSheet)
    }

    private func demoSettings() -> SettingsView {
        SettingsView(settings: AppSettings.shared, requestDeviceActionsConsent: { nil }, isDemo: true, tenantId: nil)
    }

    /// The second sample customer has only Helpdesk Administrator, which no action needs, so
    /// nothing is refused there: the live gate also lets Microsoft decide when nothing it
    /// needs is eligible.
    func testTheQuietDemoCustomerRefusesNothing() async {
        let roles = DemoPrivilegedAccessProvider(latency: .zero, quiet: true)
        let device = DemoDeviceActionsProvider(latency: .zero).checkingRoles(in: roles)
        let users = DemoUserActionsProvider(latency: .zero).checkingRoles(in: roles)
        let target = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                        ownerType: "company", hasEntraIdentity: true)
        let person = UserActionTarget(userId: "u1", userPrincipalName: "jane@contoso.example", displayName: "Jane")
        for kind in DeviceActionKind.allCases {
            let check = await device.checkRoles(kind, on: target)
            XCTAssertNil(check, "\(kind)")
        }
        for kind in UserActionKind.allCases {
            let check = await users.checkRoles(kind, on: person)
            XCTAssertNil(check, "\(kind)")
        }
    }

    /// The demo as it ships (decided by Connor 2026-12-09, C11-c): in the first sample
    /// customer every device and person action passes the role check through the real demo
    /// wrappers, at launch and hours later, and goes through; Global Administrator is still
    /// offered by Activate.
    func testEveryDemoActionPassesTheRoleCheckAtLaunchAndHoursLater() async throws {
        let clock = DemoNow()
        let roles = DemoPrivilegedAccessProvider(latency: .zero, now: { clock.now })
        let device = DemoDeviceActionsProvider(latency: .zero).checkingRoles(in: roles)
        let users = DemoUserActionsProvider(latency: .zero).checkingRoles(in: roles)
        let target = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                        ownerType: "company", hasEntraIdentity: true)
        let person = UserActionTarget(userId: "u1", userPrincipalName: "jane@contoso.example", displayName: "Jane")
        for hours in [0.0, 3, 10, 30] {
            clock.set(hours * 3600)
            for kind in DeviceActionKind.allCases {
                let check = await device.checkRoles(kind, on: target)
                XCTAssertNil(check, "\(kind) at \(hours) hours")
                if case .needsActivation = await device.run(kind, on: target) { XCTFail("\(kind) refused at \(hours) hours") }
            }
            for kind in UserActionKind.allCases {
                let check = await users.checkRoles(kind, on: person)
                XCTAssertNil(check, "\(kind) at \(hours) hours")
            }
            guard case .requested = await users.run(.revokeSessions, on: person) else {
                return XCTFail("revoke did not go through at \(hours) hours")
            }
            let wipe = await users.authenticationWipe(person, satisfying: nil, confirmedAt: Date())
            guard case .requested? = wipe.outcome else { return XCTFail("the wipe at \(hours) hours: \(wipe)") }
        }
        let offered = try await roles.eligibleAccess().map(\.label)
        XCTAssertTrue(offered.contains("Global Administrator"), "\(offered)")
        // The roles held for the session show as active beside Intune Administrator (C11-d
        // item 1); Global Administrator does not.
        let active = await roles.activeAccess().map(\.name)
        XCTAssertEqual(active, ["Intune Administrator", "Privileged Authentication Administrator", "Security Administrator"])
    }

    /// The demo wrappers' resume runs the role check too (C11-b's review R3-2): with no role
    /// held for the session, a resume after Intune Administrator has ended is refused before
    /// the demo send and logs nothing, and a person action's resume is refused for Global
    /// Administrator.
    func testTheDemoWrappersCheckTheRoleOnResume() async throws {
        let clock = DemoNow()
        let roles = DemoPrivilegedAccessProvider(latency: .zero, sessionRoles: false, now: { clock.now })
        let demoDevices = DemoDeviceActionsProvider(latency: .zero)
        let demoUsers = DemoUserActionsProvider(latency: .zero)
        let device = demoDevices.checkingRoles(in: roles)
        let users = demoUsers.checkingRoles(in: roles)
        let target = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                        ownerType: "company", hasEntraIdentity: true)
        let person = UserActionTarget(userId: "u1", userPrincipalName: "jane@contoso.example", displayName: "Jane")
        let challenge = try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))

        guard case .requested = await device.resume(.sync, on: target, satisfying: challenge, confirmedAt: Date()) else {
            return XCTFail("Intune Administrator is active at the start")
        }
        let first = await demoDevices.lastLogEntry(managedDeviceId: target.managedDeviceId)
        clock.set(3 * 3600)
        guard case .needsActivation(let eligible) = await device.resume(.sync, on: target, satisfying: challenge, confirmedAt: Date()) else {
            return XCTFail("a resume after the role ended goes through")
        }
        XCTAssertEqual(Set(eligible.map(\.label)), ["Intune Administrator", "Global Administrator"])
        let after = await demoDevices.lastLogEntry(managedDeviceId: target.managedDeviceId)
        XCTAssertEqual(after?.at, first?.at, "a refused resume logs nothing")

        guard case .needsActivation(let personEligible) = await users.resume(.revokeSessions, on: person, satisfying: challenge, confirmedAt: Date()) else {
            return XCTFail("a person resume with no active role goes through")
        }
        XCTAssertEqual(personEligible.map(\.label), ["Global Administrator"])
        let logged = await demoUsers.lastLogEntry(userId: person.userId)
        XCTAssertNil(logged, "a refused resume logs nothing")
    }

    /// The organization's switch holds in demo as it does live: Privileged Access off, no
    /// sheet on a device or a person, and no role activation switch in Settings.
    func testTheDemoShellObeysPrivilegedAccessOff() async throws {
        UserDefaults.standard.set(["modules.disabled": ["privilegedAccess"]], forKey: ManagedConfiguration.userDefaultsKey)
        await waitFor(within: .seconds(4)) { !AppModule.privilegedAccess.isEnabled }
        XCTAssertFalse(AppModule.privilegedAccess.isEnabled)
        let (credentials, people) = ModuleShell.withDemoActivation(
            demoCredentials(), demoPeople(), isDemo: true,
            column: { PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero)) })
        XCTAssertNil(credentials.detailBuilder(DemoInventoryProvider.fleet[0]).privilegedSheet)
        XCTAssertNil(people.privilegedSheet)
        let settings = ModuleShell.withDemoActivation(
            settings: demoSettings, isDemo: true,
            column: { PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero)) })
        XCTAssertNil(settings().privilegedSheet)
        let page = SettingsActionsPage(settings: AppSettings.shared, isDemo: true, requestDeviceActionsConsent: { nil })
        XCTAssertFalse(page.offersRoleActivation)
    }

    /// Settings in demo shows the role activation switch, which turns on without asking
    /// Microsoft for anything and says so, as the other actions' switches do there. With an
    /// account the switch is shown only when the root gives the permission request.
    func testTheDemoSwitchIsShownAndAsksForNothing() async throws {
        let was = (AppSettings.shared.privilegedActivationEnabled, AppSettings.shared.demoPrivilegedActivationEnabled)
        defer {
            AppSettings.shared.privilegedActivationEnabled = was.0
            AppSettings.shared.demoPrivilegedActivationEnabled = was.1
        }
        AppSettings.shared.privilegedActivationEnabled = false
        AppSettings.shared.demoPrivilegedActivationEnabled = false

        let demoPage = SettingsActionsPage(settings: AppSettings.shared, isDemo: true, requestDeviceActionsConsent: { nil })
        XCTAssertTrue(demoPage.offersRoleActivation)
        let livePage = SettingsActionsPage(settings: AppSettings.shared, isDemo: false, requestDeviceActionsConsent: { nil })
        XCTAssertFalse(livePage.offersRoleActivation)

        let line = await SettingsActionsPage.enablePrivilegedActivation(
            settings: AppSettings.shared, isDemo: true, request: { XCTFail("demo asks for nothing"); return nil })
        XCTAssertEqual(line, "Demo mode: no permission was actually requested.")
        XCTAssertTrue(AppSettings.shared.demoPrivilegedActivationEnabled)
        XCTAssertFalse(AppSettings.shared.privilegedActivationEnabled, "the demo's switch is its own (C11-c)")

        let refused = await SettingsActionsPage.enablePrivilegedActivation(
            settings: AppSettings.shared, isDemo: false, request: { "Refused." })
        XCTAssertEqual(refused, "Refused.")
        XCTAssertFalse(AppSettings.shared.privilegedActivationEnabled)
    }

    /// After a demo activation, the outcome says nothing was sent.
    func testTheDemoOutcomeSaysNothingWasSent() async throws {
        try await withAccessibility {
            let demo = PrivilegedAccessView.demo(DemoPrivilegedAccessProvider(latency: .zero))
            let state = ActivateFormState()
            state.eligible = DemoPrivilegedAccessProvider.samples()
            state.selected = state.eligible.first
            state.outcome = .activated(until: Date().addingTimeInterval(3600))
            state.phase = .finished
            state.hasLoaded = true
            let read = try drawn(demo.opened(from: .moduleList).holding(state))
            XCTAssertTrue(read.contains("Access activated"), "\(read)")
            XCTAssertTrue(read.contains(PrivilegedAccessView.demoActivatedFooter), "\(read)")
            XCTAssertFalse(read.contains(ActivationEntry.moduleList.activatedFooter), "\(read)")
        }
    }

    // MARK: - the watch, on the same provider

    func testTheWatchShowsADemoActivationMadeOnThePhone() async throws {
        let provider = DemoPrivilegedAccessProvider(latency: .zero)
        let handlers = WatchHandlers.demo(approvals: DemoApprovalsProvider(latency: .zero), privileged: provider)

        let first = await handlers.glance()
        // The roles held for the demo session show on the wrist too (C11-d item 1).
        XCTAssertEqual(first.activeRoles.map(\.name),
                       ["Intune Administrator", "Privileged Authentication Administrator", "Security Administrator"])
        XCTAssertEqual(first.eligible.map(\.name),
                       ["Cloud Device Administrator", "Global Administrator", "Intune Administrator", "Ops On-Call (PIM)"])
        XCTAssertEqual(first.eligible.map(\.isGroup), [false, false, false, true])

        // The phone's demo column activates through the same provider.
        let view = PrivilegedAccessView.demo(provider)
        let cda = try XCTUnwrap(first.eligible.first { $0.name == "Cloud Device Administrator" })
        let access = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.id == cda.id })
        _ = await view.activate(access, "On-call work", nil, "PT2H", .unknown)

        let after = await handlers.glance()
        XCTAssertEqual(Set(after.activeRoles.map(\.name)), ["Intune Administrator", "Privileged Authentication Administrator",
                                                             "Security Administrator", "Cloud Device Administrator"])
    }

    func testTheWatchActivatesInDemoAndSaysNothingWasSent() async throws {
        let provider = DemoPrivilegedAccessProvider(latency: .zero)
        let handlers = WatchHandlers.demo(approvals: DemoApprovalsProvider(latency: .zero), privileged: provider)
        let group = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Ops On-Call (PIM)" })

        let reply = await handlers.activate(group.id, "Covering the rota", 2)
        XCTAssertEqual(reply.outcome, .done)
        XCTAssertEqual(reply.message, "Ops On-Call (PIM) is active. " + DemoPrivilegedAccessProvider.nothingSentLine)
        let active = await provider.activeAccess()
        XCTAssertTrue(active.contains { $0.name == "Ops On-Call (PIM)" })

        let again = await handlers.activate(group.id, "Covering the rota", 2)
        XCTAssertEqual(again.outcome, .failed)
        XCTAssertTrue(again.message.hasPrefix("Ops On-Call (PIM) is already active."), again.message)
    }

    /// The organization's switch holds in demo as it does live: nothing of it on the wrist.
    func testTheWatchDemoObeysPrivilegedAccessOff() async throws {
        UserDefaults.standard.set(["modules.disabled": ["privilegedAccess"]], forKey: ManagedConfiguration.userDefaultsKey)
        XCTAssertTrue(WatchHandlers.privilegedAccessOff)
        let provider = DemoPrivilegedAccessProvider(latency: .zero)
        let handlers = WatchHandlers.demo(approvals: DemoApprovalsProvider(latency: .zero), privileged: provider)
        let glance = await handlers.glance()
        XCTAssertEqual(glance.activeRoles, [])
        XCTAssertEqual(glance.eligible, [])
        let group = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == "Ops On-Call (PIM)" })
        let reply = await handlers.activate(group.id, "Covering the rota", 2)
        XCTAssertEqual(reply.message, WatchHandlers.privilegedAccessOffMessage)
    }
}

/// A clock a test sets, for the demo provider's sense of now.
private final class DemoNow: @unchecked Sendable {
    private let lock = NSLock()
    private let start = Date()
    private var offset: TimeInterval = 0
    var now: Date { lock.withLock { start.addingTimeInterval(offset) } }
    func set(_ seconds: TimeInterval) { lock.withLock { offset = seconds } }
}
