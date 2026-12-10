import XCTest
import SwiftUI
import AuthKit
import InventoryKit
import CredentialKit
import ActionGateKit
import DeviceActionsKit
import UserActionsKit
import PlatformSecurity
import PrivilegedAccessKit
import SecurityKit
import SignInTriageKit
import GroupWritesKit
import ConditionalAccessKit
import ThreatDigestKit
import TenantPulseKit
import ApprovalsKit
@testable import TenantKeepOnCall

// What Activate says after an activation, by the way it was opened (Connor's iPhone,
// 2026-12-01). Opened from the module list it told him to "go back and try the reveal
// again", with no reveal behind it. A refused reveal still sends the person back to the
// reveal, a refused action back to the action, and the module list and Settings send nobody
// anywhere. The screen is hosted in a window, finished, and read through the elements
// VoiceOver is given, so the words checked are the ones drawn. The column also carries the
// module's name inline, as the other modules do: as a large "Activate Access" under the tab
// picker, iOS 27 on iPhone drew no title.

@MainActor
final class ActivationEntryTests: XCTestCase {
    private var windows: [UIWindow] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    private let role = EligibleAccess(
        id: "e1", kind: .directoryRole(roleDefinitionId: "r1", directoryScopeId: "/"),
        displayName: "Global Administrator", eligibilityEndsAt: nil)

    /// SwiftUI builds the elements VoiceOver reads only while accessibility is on, so it is
    /// turned on for the test, as ListNotesTests does, and back as it was after.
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

    /// The screen as a caller builds it: nothing it reads or sends is reached, the form is
    /// already finished with `outcome`.
    private func screen(embedded: Bool, outcome: ActivationOutcome) -> (PrivilegedAccessView, ActivateFormState) {
        let state = ActivateFormState()
        state.eligible = [role]
        state.selected = role
        state.outcome = outcome
        state.phase = .finished
        state.hasLoaded = true
        let view = PrivilegedAccessView(
            deviceName: nil,
            loadEligible: { XCTFail("no read"); return .success([]) },
            activate: { _, _, _, _, _ in XCTFail("no activation"); return .failure(.noEligibleAccess) },
            requestConsent: nil,
            policy: { _ in .unknown },
            isEmbedded: embedded)
        return (view, state)
    }

    /// Hosts the screen as its caller shows it: the column inside the shell's stack, a sheet
    /// with its own.
    private func host(_ content: some View, embedded: Bool) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 400, height: 1400)
        window.traitOverrides.horizontalSizeClass = .compact
        if embedded {
            window.rootViewController = UIHostingController(rootView: NavigationStack { content })
        } else {
            window.rootViewController = UIHostingController(rootView: content)
        }
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        return window
    }

    private func labels(_ object: NSObject) -> [String] {
        var all: [String] = []
        if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
        if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
        return all
    }

    private func navigationBars(_ view: UIView) -> [UINavigationBar] {
        ((view as? UINavigationBar).map { [$0] } ?? []) + view.subviews.flatMap(navigationBars)
    }

    /// Every way into the screen, how a caller opens it, and the words it must then say.
    private struct Way {
        let entry: ActivationEntry
        let embedded: Bool
        let activated: String
        let provisioningEnd: String
    }

    private let ways: [Way] = [
        Way(entry: .moduleList, embedded: true,
            activated: "Your access is active. Microsoft can take a few seconds to apply a new role, so if something it allows is still refused, wait a moment and try again.",
            provisioningEnd: "Check again to see whether it is active."),
        Way(entry: .settings, embedded: false,
            activated: "Your access is active. Microsoft can take a few seconds to apply a new role, so if something it allows is still refused, wait a moment and try again.",
            provisioningEnd: "Check again to see whether it is active."),
        Way(entry: .refusedReveal, embedded: false,
            activated: "Go back and try the reveal again. Microsoft can take a few seconds to apply a new role, so if it still refuses, wait a moment and retry.",
            provisioningEnd: "Check again, or go back and try the reveal."),
        Way(entry: .deviceAction, embedded: false,
            activated: "Go back and try the action again. Microsoft can take a few seconds to apply a new role, so if it still refuses, wait a moment and retry.",
            provisioningEnd: "Check again, or go back and try the action."),
        Way(entry: .userAction, embedded: false,
            activated: "Go back and try the action again. Microsoft can take a few seconds to apply a new role, so if it still refuses, wait a moment and retry.",
            provisioningEnd: "Check again, or go back and try the action."),
    ]

    func testEveryWayInIsNamed() {
        XCTAssertEqual(Set(ways.map(\.entry)), Set(ActivationEntry.allCases))
    }

    /// "Access activated", drawn, says what fits the way in, and only a refused reveal
    /// mentions a reveal.
    func testTheWordsAfterAnActivationFitTheWayIn() async throws {
        try await withAccessibility {
            for way in ways {
                let (view, state) = screen(embedded: way.embedded, outcome: .activated(until: nil))
                let window = try host(view.opened(from: way.entry).holding(state), embedded: way.embedded)
                defer { windows.removeLast().isHidden = true }
                let read = labels(try XCTUnwrap(window.rootViewController?.view))
                XCTAssertTrue(read.contains("Access activated"), "\(way.entry): \(read)")
                XCTAssertTrue(read.contains(way.activated), "\(way.entry): \(read)")
                XCTAssertEqual(read.contains { $0.contains("reveal") }, way.entry == .refusedReveal, "\(way.entry): \(read)")
                XCTAssertEqual(read.contains { $0.contains("Go back") }, way.entry.returnsTo != .none, "\(way.entry): \(read)")
            }
        }
    }

    /// Accepted with nobody to approve, and waiting for an approver: the same rule.
    func testTheWordsWhileItIsAppliedOrWaitingFitTheWayIn() async throws {
        try await withAccessibility {
            for way in ways {
                for outcome in [ActivationOutcome.provisioning(requestId: nil, until: nil), .pendingApproval(requestId: nil)] {
                    let (view, state) = screen(embedded: way.embedded, outcome: outcome)
                    let window = try host(view.opened(from: way.entry).holding(state), embedded: way.embedded)
                    defer { windows.removeLast().isHidden = true }
                    let read = labels(try XCTUnwrap(window.rootViewController?.view))
                    if case .provisioning = outcome {
                        XCTAssertTrue(read.contains { $0.hasSuffix(way.provisioningEnd) }, "\(way.entry): \(read)")
                        XCTAssertEqual(read.contains { $0.contains("reveal") }, way.entry == .refusedReveal, "\(way.entry) \(outcome): \(read)")
                    } else {
                        // The reveal's words here are about the password it reads.
                        XCTAssertTrue(read.contains("Waiting for approval"), "\(way.entry): \(read)")
                        XCTAssertEqual(read.contains { $0.contains("read the password") }, way.entry == .refusedReveal, "\(way.entry): \(read)")
                        XCTAssertEqual(read.contains { $0.contains("run the action") }, way.entry.returnsTo == .action, "\(way.entry): \(read)")
                    }
                }
            }
        }
    }

    /// Activate tapped on access that is already active: only a refused reveal is told about
    /// a reveal, a refused action about the action, and the rest that the access is active
    /// (review R1-3).
    func testAlreadyActiveFitsTheWayIn() async throws {
        let expected: [ActivationEntry: String] = [
            .moduleList: "That access is already active, so there is nothing to do.",
            .settings: "That access is already active, so there is nothing to do.",
            .refusedReveal: "That access is already active, so there is nothing to do. If the reveal is still refused, the role may not be one that can read local administrator passwords. Cloud Device Administrator is the least-privileged role that can.",
            .deviceAction: "That access is already active, so there is nothing to do. If the action is still refused, the role may not be one that allows it.",
            .userAction: "That access is already active, so there is nothing to do. If the action is still refused, the role may not be one that allows it.",
        ]
        try await withAccessibility {
            for way in ways {
                let (view, state) = screen(embedded: way.embedded, outcome: .activated(until: nil))
                state.phase = .ready
                state.outcome = nil
                state.failure = PrivilegedFailure(.alreadyActive)
                let window = try host(view.opened(from: way.entry).holding(state), embedded: way.embedded)
                defer { windows.removeLast().isHidden = true }
                let read = labels(try XCTUnwrap(window.rootViewController?.view))
                XCTAssertTrue(read.contains("Already active"), "\(way.entry): \(read)")
                XCTAssertTrue(read.contains(try XCTUnwrap(expected[way.entry])), "\(way.entry): \(read)")
                XCTAssertEqual(read.contains { $0.contains("reveal") }, way.entry == .refusedReveal, "\(way.entry): \(read)")
            }
        }
    }

    // MARK: - From the caller's own button (review R1-2)

    /// The sheet a caller presents, already finished with an activation, so what it says is
    /// the words for the way in the caller gave it.
    private func finishedSheet() -> PrivilegedAccessView {
        let (view, state) = screen(embedded: false, outcome: .activated(until: nil))
        return view.holding(state)
    }

    private func elements(_ object: NSObject, labelled label: String) -> [NSObject] {
        var all: [NSObject] = []
        if object.accessibilityLabel == label { all.append(object) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += elements(element, labelled: label) }
        if let view = object as? UIView { for subview in view.subviews { all += elements(subview, labelled: label) } }
        return all
    }

    /// Waits, a little at a time, until `done` holds, and fails at the line that waited when
    /// five seconds pass first.
    private func settle(_ done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(100), file: file, line: line, done)
    }

    /// The caller's buttons labelled `label`, top to bottom, one per place on screen.
    private func buttons(_ label: String, in window: UIWindow) throws -> [NSObject] {
        var seen = Set<Int>()
        return elements(try XCTUnwrap(window.rootViewController?.view), labelled: label)
            .sorted { $0.accessibilityFrame.minY < $1.accessibilityFrame.minY }
            .filter { seen.insert(Int($0.accessibilityFrame.minY.rounded())).inserted }
    }

    /// Activates `button` as VoiceOver would, reads the sheet it presents, and closes it.
    private func sheetWords(after button: NSObject, in window: UIWindow,
                            showing: String = "Access activated") async throws -> [String] {
        let root = try XCTUnwrap(window.rootViewController)
        XCTAssertTrue(button.accessibilityActivate(), "the button takes the tap")
        // Left alone while the sheet comes up, as a person would. Polled from the tap, this
        // test passed with review R1-1's stale first sheet in place; the reason was not
        // pinned down, so the waits stay.
        try? await Task.sleep(for: .milliseconds(1500))
        await settle { root.presentedViewController.map { labels($0.view).contains(showing) } ?? false }
        let presented = try XCTUnwrap(root.presentedViewController, "the sheet is up")
        let read = labels(try XCTUnwrap(presented.view))
        await withCheckedContinuation { done in presented.dismiss(animated: false) { done.resume() } }
        await settle { root.presentedViewController == nil }
        try? await Task.sleep(for: .milliseconds(300))
        return read
    }

    private func hostCaller(_ content: some View) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 400, height: 4000)
        window.traitOverrides.horizontalSizeClass = .compact
        window.rootViewController = UIHostingController(rootView: NavigationStack { content })
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return window
    }

    private func withActivationOn(_ body: () async throws -> Void) async throws {
        let was = AppSettings.shared.privilegedActivationEnabled
        AppSettings.shared.privilegedActivationEnabled = true
        defer { AppSettings.shared.privilegedActivationEnabled = was }
        try await body()
    }

    /// The demo's own role activation switch set to `demo` and the signed-in one to `live`,
    /// both put back after: a demo screen reads the demo's (C11-d item 2).
    private func withSwitches(demo: Bool, live: Bool, _ body: () async throws -> Void) async throws {
        let was = (AppSettings.shared.demoPrivilegedActivationEnabled, AppSettings.shared.privilegedActivationEnabled)
        AppSettings.shared.demoPrivilegedActivationEnabled = demo
        AppSettings.shared.privilegedActivationEnabled = live
        defer {
            AppSettings.shared.demoPrivilegedActivationEnabled = was.0
            AppSettings.shared.privilegedActivationEnabled = was.1
        }
        try await body()
    }

    /// A device screen with both "Activate your role" buttons showing: under a reveal refused
    /// for a missing role, and in the actions after an action refused for one.
    private func deviceScreen() async throws -> UIWindow {
        let target = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                        ownerType: "company", hasEntraIdentity: true)
        let actions = DeviceActionsModel(target: target, provider: DeviceActionNeedsRole(role: role), authenticate: { _ in .authenticated })
        await actions.run(.sync, confirmedAt: Date())
        XCTAssertFalse(actions.eligibleForActivation.isEmpty, "the action was refused for a role")
        // Not demo data, so the signed-in switch is the one read (C11-d item 2).
        let model = DeviceDetailModel(device: DemoInventoryProvider.fleet[0],
                                      provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                      bitLocker: DemoBitLockerService(), isDemo: false)
        model.errorMessage = "Refused."
        model.lastFailureWasMissingRole = true
        let sheet = finishedSheet()
        let window = try hostCaller(DeviceDetailView(model: model, privilegedSheet: { sheet }, makeActionsModel: { actions }))
        try? await Task.sleep(for: .seconds(1))
        await settle { (try? buttons("Activate your role", in: window).count) == 2 }
        return window
    }

    /// The device actions' button, tapped first on a fresh screen, then the reveal's, then
    /// the actions' again. The first sheet was the reveal's before the fix (review R1-1).
    func testTheDeviceActionsButtonSendsBackToTheAction() async throws {
        try await withActivationOn {
            try await withAccessibility {
                let window = try await deviceScreen()
                let both = try buttons("Activate your role", in: window)
                let root = try XCTUnwrap(window.rootViewController?.view)
                XCTAssertEqual(both.count, 2, "both buttons: \(labels(root))")
                guard both.count == 2 else { return }
                let action = both[1], reveal = both[0]
                let first = try await sheetWords(after: action, in: window)
                XCTAssertTrue(first.contains(ActivationEntry.deviceAction.activatedFooter), "actions first: \(first)")
                XCTAssertFalse(first.contains { $0.contains("reveal") }, "actions first: \(first)")
                let second = try await sheetWords(after: reveal, in: window)
                XCTAssertTrue(second.contains(ActivationEntry.refusedReveal.activatedFooter), "then the reveal: \(second)")
                let third = try await sheetWords(after: action, in: window)
                XCTAssertTrue(third.contains(ActivationEntry.deviceAction.activatedFooter), "then actions: \(third)")
            }
        }
    }

    /// The refused reveal's button, tapped first on a fresh screen, keeps the reveal's words.
    func testTheRefusedRevealButtonSendsBackToTheReveal() async throws {
        try await withActivationOn {
            try await withAccessibility {
                let window = try await deviceScreen()
                let both = try buttons("Activate your role", in: window)
                XCTAssertEqual(both.count, 2)
                guard both.count == 2 else { return }
                let first = try await sheetWords(after: both[0], in: window)
                XCTAssertTrue(first.contains(ActivationEntry.refusedReveal.activatedFooter), "the reveal first: \(first)")
                let second = try await sheetWords(after: both[1], in: window)
                XCTAssertTrue(second.contains(ActivationEntry.deviceAction.activatedFooter), "then actions: \(second)")
            }
        }
    }

    /// A person's actions, refused for a role: their "Activate your role" sends back to the
    /// action and never mentions a reveal.
    func testAPersonsActionsSendBackToTheAction() async throws {
        try await withActivationOn {
            try await withAccessibility {
                let person = UserActionTarget(userId: "u1", userPrincipalName: "jane@contoso.example", displayName: "Jane")
                let model = UserActionsModel(target: person, provider: UserActionNeedsRole(role: role),
                                             tapIssuer: DemoTemporaryAccessPassService(), authenticate: { _ in .authenticated })
                model.tapped(.revokeSessions)
                await settle { !model.eligibleForActivation.isEmpty }
                XCTAssertFalse(model.eligibleForActivation.isEmpty, "the action was refused for a role")
                let sheet = finishedSheet()
                let window = try hostCaller(PersonActionsPage(make: { model }, mode: .actions, makeDeviceActions: nil,
                                                              privilegedSheet: { sheet }))
                await settle { (try? buttons("Activate your role", in: window).count) == 1 }
                let button = try XCTUnwrap(try buttons("Activate your role", in: window).first)
                let read = try await sheetWords(after: button, in: window)
                XCTAssertTrue(read.contains(ActivationEntry.userAction.activatedFooter), "\(read)")
                XCTAssertFalse(read.contains { $0.contains("reveal") }, "\(read)")
            }
        }
    }

    /// Settings, "Activate a role now": the access is active, nobody is sent back.
    func testSettingsSendsNobodyBack() async throws {
        try await withActivationOn {
            try await withAccessibility {
                let sheet = finishedSheet()
                let window = try hostCaller(SettingsActionsPage(
                    settings: AppSettings.shared, isDemo: false,
                    requestDeviceActionsConsent: { XCTFail("no consent"); return nil },
                    requestPrivilegedConsent: { XCTFail("no consent"); return nil },
                    privilegedSheet: { sheet }))
                await settle { (try? buttons("Activate a role now", in: window).count) == 1 }
                let button = try XCTUnwrap(try buttons("Activate a role now", in: window).first)
                let read = try await sheetWords(after: button, in: window)
                XCTAssertTrue(read.contains(ActivationEntry.settings.activatedFooter), "\(read)")
                XCTAssertFalse(read.contains { $0.contains("Go back") || $0.contains("reveal") }, "\(read)")
            }
        }
    }

    // MARK: - demo data (C11 item 2)

    /// A clock a test moves, for the demo provider's sense of now.
    private final class DemoClock: @unchecked Sendable {
        private let lock = NSLock()
        private var value = Date()
        var now: Date { lock.withLock { value } }
        func advance(_ seconds: TimeInterval) { lock.withLock { value += seconds } }
    }

    private let demoTarget = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                                ownerType: "company", hasEntraIdentity: true)
    private let demoPerson = UserActionTarget(userId: "u1", userPrincipalName: "jane@contoso.example", displayName: "Jane")

    /// The demo shell's device screen and person sheet, as `ModuleShell` builds them, over
    /// the demo column for `provider`, with a device whose actions are `actions`.
    private func demoShell(_ provider: DemoPrivilegedAccessProvider, actions: DeviceActionsModel?)
        -> (device: (ManagedDeviceSummary) -> DeviceDetailView, person: (() -> PrivilegedAccessView)?) {
        let makeActions: (() -> DeviceActionsModel)? = actions.map { model in { model } }
        let (credentials, people) = ModuleShell.withDemoActivation(
            CredentialsColumns(
                makeListModel: { DeviceListModel(inventory: DemoInventoryProvider(latency: .zero)) },
                detailBuilder: { device in
                    DeviceDetailView(model: DeviceDetailModel(device: device,
                                                              provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                                              bitLocker: DemoBitLockerService(), isDemo: true),
                                     makeActionsModel: makeActions)
                }),
            PeopleColumns(makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider()) },
                          makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider()) }),
            isDemo: true,
            column: { PrivilegedAccessView.demo(provider) })
        return (credentials.detailBuilder, people.privilegedSheet)
    }

    /// Activates the demo access called `label` through `sheet`'s own closures, with what its
    /// demo policy asks for.
    private func activate(_ label: String, through sheet: PrivilegedAccessView) async throws {
        let access = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.label == label })
        let policy = await sheet.policy(access)
        guard case .success(.activated) = await sheet.activate(access, "On-call work", "CHG-1042", "PT1H", policy) else {
            return XCTFail("\(label) did not activate in the demo")
        }
    }

    /// A demo device, with the demo providers the shell is given, in a demo customer without
    /// the roles the shipped demo holds for the whole session (C11-c): while Intune
    /// Administrator is active the action goes through, as it would live. Once that has
    /// ended, the action is refused for a role, nothing is logged, and "Activate your role"
    /// opens the demo screen; activating Intune Administrator there lets the action through.
    func testADemoDeviceOffersActivateOnceItsRoleHasEnded() async throws {
        // The demo's own switch on and the signed-in one off, App Review's state on a fresh
        // install: the demo device offers the button by the demo's switch (C11-d item 2).
        try await withSwitches(demo: true, live: false) {
            try await withAccessibility {
                let clock = DemoClock()
                let roles = DemoPrivilegedAccessProvider(latency: .zero, sessionRoles: false, now: { clock.now })
                let demoActions = DemoDeviceActionsProvider(latency: .zero)
                let provider = demoActions.checkingRoles(in: roles)
                let actions = DeviceActionsModel(target: demoTarget, provider: provider, authenticate: { _ in .authenticated })

                await actions.run(.sync, confirmedAt: Date())
                XCTAssertTrue(actions.eligibleForActivation.isEmpty, "Intune Administrator is active at the start")
                let first = await demoActions.lastLogEntry(managedDeviceId: demoTarget.managedDeviceId)
                XCTAssertNotNil(first, "the demo action went through")

                clock.advance(3 * 3600)
                await actions.run(.sync, confirmedAt: Date())
                XCTAssertEqual(Set(actions.eligibleForActivation.map(\.label)), ["Intune Administrator", "Global Administrator"])
                let refused = await demoActions.lastLogEntry(managedDeviceId: demoTarget.managedDeviceId)
                XCTAssertEqual(refused?.at, first?.at, "a refused action logs nothing")

                let screen = demoShell(roles, actions: actions).device(DemoInventoryProvider.fleet[0])
                let window = try hostCaller(screen)
                await settle { (try? buttons("Activate your role", in: window).count) == 1 }
                let button = try XCTUnwrap(try buttons("Activate your role", in: window).first)
                let read = try await sheetWords(after: button, in: window, showing: PrivilegedAccessView.demoActivateFooter)
                XCTAssertTrue(read.contains { $0.hasPrefix("Intune Administrator, ") }, "\(read)")
                XCTAssertTrue(read.contains(PrivilegedAccessView.demoActivateFooter), "\(read)")
                XCTAssertFalse(read.contains(PrivilegedAccessView.activateFooter), "\(read)")

                try await activate("Intune Administrator", through: try XCTUnwrap(screen.privilegedSheet)())
                await actions.run(.sync, confirmedAt: Date())
                XCTAssertTrue(actions.eligibleForActivation.isEmpty, "the activated role lets it through")
                let after = await demoActions.lastLogEntry(managedDeviceId: demoTarget.managedDeviceId)
                XCTAssertNotEqual(after?.at, first?.at, "the action went through once activated")
            }
        }
    }

    /// A demo person, with the demo providers the shell is given, in a demo customer without
    /// the roles the shipped demo holds for the whole session (C11-c): the demo's Global
    /// Administrator is eligible and not active, so an action is refused for it and the page
    /// offers "Activate your role", which opens the demo screen; once Global Administrator
    /// is activated there the action goes through. The sign-in method wipe is held the same
    /// way, and nothing held is logged.
    func testADemoPersonOffersActivateUntilTheRoleIsActive() async throws {
        try await withSwitches(demo: true, live: false) {
            try await withAccessibility {
                let roles = DemoPrivilegedAccessProvider(latency: .zero, sessionRoles: false)
                let demoUsers = DemoUserActionsProvider(latency: .zero)
                let provider = demoUsers.checkingRoles(in: roles)
                let model = UserActionsModel(target: demoPerson, provider: provider,
                                             tapIssuer: DemoTemporaryAccessPassService(), authenticate: { _ in .authenticated })
                model.tapped(.revokeSessions)
                await settle { !model.eligibleForActivation.isEmpty }
                XCTAssertEqual(model.eligibleForActivation.map(\.label), ["Global Administrator"])
                guard case .needsActivation = await provider.run(.revokeSessions, on: demoPerson) else {
                    return XCTFail("the demo send is held too")
                }
                let wipe = await provider.authenticationWipe(demoPerson, satisfying: nil, confirmedAt: Date())
                guard case .needsActivation? = wipe.outcome else { return XCTFail("the wipe is held: \(wipe)") }
                XCTAssertTrue(wipe.removed.isEmpty)
                let held = await demoUsers.lastLogEntry(userId: demoPerson.userId)
                XCTAssertNil(held, "nothing held is logged")

                let sheet = try XCTUnwrap(demoShell(roles, actions: nil).person, "the demo person has a sheet")
                let window = try hostCaller(PersonActionsPage(make: { model }, mode: .actions, makeDeviceActions: nil,
                                                              privilegedSheet: sheet, isDemo: true))
                await settle { (try? buttons("Activate your role", in: window).count) == 1 }
                let button = try XCTUnwrap(try buttons("Activate your role", in: window).first)
                let read = try await sheetWords(after: button, in: window, showing: PrivilegedAccessView.demoActivateFooter)
                XCTAssertTrue(read.contains { $0.hasPrefix("Global Administrator, ") }, "\(read)")
                XCTAssertFalse(read.contains(PrivilegedAccessView.activateFooter), "\(read)")

                try await activate("Global Administrator", through: sheet())
                let check = await provider.checkRoles(.revokeSessions, on: demoPerson)
                XCTAssertNil(check, "the activated role lets it through")
                guard case .requested = await provider.run(.revokeSessions, on: demoPerson) else {
                    return XCTFail("the demo action did not go through once activated")
                }
                let logged = await demoUsers.lastLogEntry(userId: demoPerson.userId)
                XCTAssertNotNil(logged)
            }
        }
    }

    /// The demo's own switch off and the signed-in one on: a demo device and a demo person,
    /// refused for a role, offer no "Activate your role", where until C11-d they read the
    /// signed-in switch and offered it (C11-c's review, R1-1).
    func testADemoDeviceAndPersonFollowTheDemosSwitchNotTheSignedInOne() async throws {
        try await withSwitches(demo: false, live: true) {
            try await withAccessibility {
                let clock = DemoClock()
                let roles = DemoPrivilegedAccessProvider(latency: .zero, sessionRoles: false, now: { clock.now })
                clock.advance(3 * 3600)
                let actions = DeviceActionsModel(target: demoTarget, provider: DemoDeviceActionsProvider(latency: .zero).checkingRoles(in: roles),
                                                 authenticate: { _ in .authenticated })
                await actions.run(.sync, confirmedAt: Date())
                XCTAssertFalse(actions.eligibleForActivation.isEmpty, "refused for a role")
                // A demo device whose reveal was refused for a role too, so both places would
                // offer the button, given the demo sheet as the shell gives it.
                let model = DeviceDetailModel(device: DemoInventoryProvider.fleet[0],
                                              provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                              bitLocker: DemoBitLockerService(), isDemo: true)
                model.errorMessage = "Refused for a role."
                model.lastFailureWasMissingRole = true
                let (credentials, _) = ModuleShell.withDemoActivation(
                    CredentialsColumns(
                        makeListModel: { DeviceListModel(inventory: DemoInventoryProvider(latency: .zero)) },
                        detailBuilder: { _ in DeviceDetailView(model: model, makeActionsModel: { actions }) }),
                    PeopleColumns(makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider()) },
                                  makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider()) }),
                    isDemo: true,
                    column: { PrivilegedAccessView.demo(roles) })
                let screen = credentials.detailBuilder(DemoInventoryProvider.fleet[0])
                XCTAssertNotNil(screen.privilegedSheet, "the demo device has the sheet")
                let device = try hostCaller(screen)
                let deviceRoot = try XCTUnwrap(device.rootViewController?.view)
                await settle { labels(deviceRoot).contains("Refused for a role.") }
                try? await Task.sleep(for: .seconds(1))
                XCTAssertEqual(try buttons("Activate your role", in: device).count, 0, "\(labels(deviceRoot))")

                let users = UserActionsModel(target: demoPerson, provider: DemoUserActionsProvider(latency: .zero).checkingRoles(in: roles),
                                             tapIssuer: DemoTemporaryAccessPassService(), authenticate: { _ in .authenticated })
                users.tapped(.revokeSessions)
                await settle { !users.eligibleForActivation.isEmpty }
                XCTAssertFalse(users.eligibleForActivation.isEmpty, "refused for a role")
                let sheet = try XCTUnwrap(demoShell(roles, actions: nil).person)
                let person = try hostCaller(PersonActionsPage(make: { users }, mode: .actions, makeDeviceActions: nil,
                                                              privilegedSheet: sheet, isDemo: true))
                try? await Task.sleep(for: .seconds(1))
                let personRoot = try XCTUnwrap(person.rootViewController?.view)
                XCTAssertEqual(try buttons("Activate your role", in: person).count, 0, "\(labels(personRoot))")
            }
        }
    }

    /// The demo's Privileged Access lists what is active now with when it ends: Intune
    /// Administrator and the two roles held for the session, so App Review sees why the
    /// demo's actions pass, and Global Administrator stays offered to activate (C11-d item 1).
    func testTheDemoColumnShowsTheRolesActiveForTheSession() async throws {
        try await withAccessibility {
            let roles = DemoPrivilegedAccessProvider(latency: .zero)
            let window = try host(PrivilegedAccessView.demo(roles), embedded: true)
            defer { windows.removeLast().isHidden = true }
            let root = try XCTUnwrap(window.rootViewController?.view)
            await settle { labels(root).contains(PrivilegedAccessView.demoActiveFooter) }
            let read = labels(root)
            XCTAssertTrue(read.contains(PrivilegedAccessView.demoActiveFooter), "\(read)")
            for name in ["Intune Administrator", "Privileged Authentication Administrator", "Security Administrator"] {
                XCTAssertTrue(read.contains { $0.hasPrefix(name) && $0.contains("Ends") }, name + ": \(read)")
            }
            XCTAssertFalse(read.contains { $0.hasPrefix("Global Administrator") && $0.contains("Ends") }, "\(read)")
            XCTAssertTrue(read.contains { $0.hasPrefix("Global Administrator, ") }, "still offered: \(read)")
        }
    }

    /// The footer under Active Now stays true of the list after an activation in the demo:
    /// Global Administrator activated in the first sample customer, and Helpdesk Administrator
    /// in the second, which starts with nothing active. Each is then listed with its end, and
    /// the footer names no role, so it cannot call one active or not active that the list
    /// shows otherwise (Q1 review R1-1).
    func testTheActiveFooterStaysTrueAfterADemoActivation() async throws {
        try await withAccessibility {
            for (quiet, name, ticket, duration) in [(false, "Global Administrator", "DEMO-1", "PT1H"),
                                                    (true, "Helpdesk Administrator", nil, "PT2H")] {
                let roles = DemoPrivilegedAccessProvider(latency: .zero, quiet: quiet)
                let access = try XCTUnwrap(DemoPrivilegedAccessProvider.samples(quiet: quiet).first { $0.label == name })
                _ = try await roles.activate(access, justification: "Demo", ticketNumber: ticket,
                                             duration: duration, policy: nil)
                let window = try host(PrivilegedAccessView.demo(roles), embedded: true)
                let root = try XCTUnwrap(window.rootViewController?.view)
                await settle { labels(root).contains(PrivilegedAccessView.demoActiveFooter) }
                let read = labels(root)
                windows.removeLast().isHidden = true
                XCTAssertTrue(read.contains(PrivilegedAccessView.demoActiveFooter), "\(name): \(read)")
                XCTAssertTrue(read.contains { $0.hasPrefix(name) && $0.contains("Ends") }, "\(name) listed active: \(read)")
                let shown = await roles.activeAccess().map(\.name)
                    + DemoPrivilegedAccessProvider.samples(quiet: quiet).map(\.label)
                for role in shown {
                    XCTAssertFalse(PrivilegedAccessView.demoActiveFooter.contains(role), "the footer names \(role)")
                }
            }
        }
    }

    /// The live column is given no read of what is active, so it draws no such section.
    func testTheLiveColumnShowsNoActiveSection() async throws {
        try await withAccessibility {
            let view = PrivilegedAccessView(
                deviceName: nil,
                loadEligible: { .success([self.role]) },
                activate: { _, _, _, _, _ in .failure(.noEligibleAccess) },
                requestConsent: nil,
                policy: { _ in .unknown },
                isEmbedded: true)
            let window = try host(view, embedded: true)
            defer { windows.removeLast().isHidden = true }
            let root = try XCTUnwrap(window.rootViewController?.view)
            await settle { labels(root).contains { $0.hasPrefix("Global Administrator") } }
            XCTAssertFalse(labels(root).contains(PrivilegedAccessView.demoActiveFooter))
        }
    }

    /// Demo Settings with the demo's own "Allow role activation" on and the signed-in one
    /// off: the Settings the shell gives carries the demo sheet, and "Activate a role now"
    /// opens the demo screen (review R1-2; C11-c, R3-4).
    func testDemoSettingsOffersActivateARoleNow() async throws {
        let was = (AppSettings.shared.demoPrivilegedActivationEnabled, AppSettings.shared.privilegedActivationEnabled)
        AppSettings.shared.demoPrivilegedActivationEnabled = true
        AppSettings.shared.privilegedActivationEnabled = false
        defer {
            AppSettings.shared.demoPrivilegedActivationEnabled = was.0
            AppSettings.shared.privilegedActivationEnabled = was.1
        }
        do {
            try await withAccessibility {
                let roles = DemoPrivilegedAccessProvider(latency: .zero)
                let settings = ModuleShell.withDemoActivation(
                    settings: { SettingsView(settings: AppSettings.shared, requestDeviceActionsConsent: { nil }, isDemo: true, tenantId: nil) },
                    isDemo: true, column: { PrivilegedAccessView.demo(roles) })()
                let sheet = try XCTUnwrap(settings.privilegedSheet, "demo Settings has the demo sheet")
                let window = try hostCaller(SettingsActionsPage(
                    settings: AppSettings.shared, isDemo: true,
                    requestDeviceActionsConsent: { XCTFail("no consent"); return nil },
                    privilegedSheet: sheet))
                await settle { (try? buttons("Activate a role now", in: window).count) == 1 }
                let button = try XCTUnwrap(try buttons("Activate a role now", in: window).first)
                let read = try await sheetWords(after: button, in: window, showing: PrivilegedAccessView.demoActivateFooter)
                XCTAssertTrue(read.contains { $0.hasPrefix("Global Administrator, ") }, "\(read)")
                XCTAssertFalse(read.contains(PrivilegedAccessView.activateFooter), "\(read)")
            }
        }
    }

    /// Unnamed, the screen sends nobody back: the module list's words.
    func testAWayInNobodyNamedSendsNobodyBack() {
        let (view, _) = screen(embedded: false, outcome: .activated(until: nil))
        XCTAssertEqual(view.entry, .moduleList)
    }

    /// The column's title is the module's name, inline, as Tenant Pulse, Security and
    /// Conditional Access show theirs. The sheet keeps "Activate Access".
    func testTheColumnCarriesTheModuleNameInline() async throws {
        for embedded in [true, false] {
            let (view, state) = screen(embedded: embedded, outcome: .activated(until: nil))
            let window = try host(view.opened(from: embedded ? .moduleList : .refusedReveal).holding(state), embedded: embedded)
            defer { windows.removeLast().isHidden = true }
            let bar = try XCTUnwrap(navigationBars(try XCTUnwrap(window.rootViewController?.view)).first, "embedded \(embedded)")
            let item = try XCTUnwrap(bar.topItem, "embedded \(embedded)")
            if embedded {
                XCTAssertEqual(item.title, "Privileged Access")
                XCTAssertEqual(item.largeTitleDisplayMode, .never)
            } else {
                XCTAssertEqual(item.title, "Activate Access")
            }
        }
    }
}

/// A device action refused because a role is not active.
private final class DeviceActionNeedsRole: DeviceActionsProviding, @unchecked Sendable {
    let role: EligibleAccess
    init(role: EligibleAccess) { self.role = role }
    func record(managedDeviceId: String) async throws -> DeviceRecord { throw DeviceActionsError.cancelled }
    func run(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome { .needsActivation(eligible: [role]) }
    func resume(_ kind: DeviceActionKind, on target: DeviceActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome { .needsActivation(eligible: [role]) }
    func lastLogEntry(managedDeviceId: String) async -> ShiftLogEntry? { nil }
}

/// A person's action whose role check finds the role not active. Nothing is ever sent:
/// every write fails the test.
private final class UserActionNeedsRole: UserActionsProviding, @unchecked Sendable {
    let role: EligibleAccess
    let demo = DemoUserActionsProvider(latency: .milliseconds(1))
    init(role: EligibleAccess) { self.role = role }
    func run(_ kind: UserActionKind, on target: UserActionTarget) async -> ActionOutcome {
        XCTFail("no write"); return .needsActivation(eligible: [role])
    }
    func resume(_ kind: UserActionKind, on target: UserActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        XCTFail("no write"); return .needsActivation(eligible: [role])
    }
    func methods(of target: UserActionTarget) async throws -> [AuthenticationMethodRef] { [] }
    func authenticationWipe(_ target: UserActionTarget, satisfying challenge: ClaimsChallenge?, confirmedAt: Date) async -> AuthenticationWipeResult {
        XCTFail("no write"); return await demo.authenticationWipe(target, satisfying: challenge, confirmedAt: confirmedAt)
    }
    func checkRoles(_ kind: UserActionKind, on target: UserActionTarget) async -> ActionOutcome? { .needsActivation(eligible: [role]) }
    func logOffGate(_ kind: UserActionKind, on target: UserActionTarget, outcome: ActionOutcome) async {}
    func lastLogEntry(userId: String) async -> ShiftLogEntry? { nil }
    func devices(of target: UserActionTarget) async throws -> [UserDevice] { [] }
    func snapshot(of target: UserActionTarget) async -> PersonSnapshot { PersonSnapshot() }
}

// MARK: - The column's title, drawn in the shell (review R1-6)

/// Privileged Access opened from the module list, in the real shell on an iPhone width, with
/// the tab picker above the column: its title is drawn in the bar, on screen, as the other
/// modules' are. Not only set: before this the bar's item had a title iOS 27 did not draw.
@MainActor
final class ActivateColumnTitleTests: XCTestCase {
    private var windows: [UIWindow] = []
    private var keptModule: AppModule?

    override func setUp() async throws {
        await resetManagedConfiguration()
        keptModule = AppModule.lastUsed
        AppModule.lastUsed = .privilegedAccess
    }

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
        AppModule.lastUsed = keptModule
    }

    private let role = EligibleAccess(
        id: "e1", kind: .directoryRole(roleDefinitionId: "r1", directoryScopeId: "/"),
        displayName: "Global Administrator", eligibilityEndsAt: nil)

    private func shell() -> ModuleShell {
        let role = self.role
        return ModuleShell(
            isDemo: false, isPro: true,
            credentials: CredentialsColumns(makeListModel: { DeviceListModel(inventory: DemoInventoryProvider(latency: .zero)) },
                                            detailBuilder: { _ in fatalError("opened") }),
            conditionalAccess: ConditionalAccessColumns(
                makeListModel: { ConditionalAccessListModel(provider: DemoConditionalAccessProvider()) },
                makeDetailModel: { ConditionalAccessDetailModel(policy: $0, provider: DemoConditionalAccessProvider()) }),
            signInTriage: PeopleColumns(makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider()) },
                                        makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider()) }),
            groups: GroupsColumns(
                makeDirectory: { GroupDirectoryModel(provider: DemoGroupWritesProvider()) },
                makePage: { id, _ in GroupPageModel(groupId: id, provider: DemoGroupWritesProvider(), policy: GroupWritePolicy(mode: .all), writesAllowed: false) }),
            tenantPulse: TenantPulseColumns(makeModel: { TenantPulseModel(provider: DemoTenantPulseProvider(latency: .zero)) }),
            security: SecurityColumns(
                makeModel: { SecurityListModel(provider: DemoSecurityProvider()) },
                makeDigestModel: { ThreatDigestModel(provider: DemoThreatDigestProvider()) }),
            settingsBuilder: { fatalError("opened") },
            privilegedColumn: {
                PrivilegedAccessView(
                    deviceName: nil,
                    loadEligible: { .success([role]) },
                    activate: { _, _, _, _, _ in XCTFail("no activation"); return .failure(.noEligibleAccess) },
                    requestConsent: nil,
                    policy: { _ in .unknown },
                    isEmbedded: true)
            },
            makeApprovals: { ApprovalsModel(provider: DemoApprovalsProvider(latency: .zero)) },
            // An iPhone starts on the module list. A tapped alert opens a module directly,
            // as a row in that list does.
            openRoute: .constant(AlertRoute(["module": AppModule.privilegedAccess.rawValue])),
            savedSearches: nil)
    }

    private func views<T: UIView>(_ view: UIView, as type: T.Type) -> [T] {
        ((view as? T).map { [$0] } ?? []) + view.subviews.flatMap { views($0, as: type) }
    }

    /// Drawn: in the window, on screen, with room, and nothing above it hidden or clear.
    private func isDrawn(_ label: UILabel, in window: UIWindow) -> Bool {
        var view: UIView? = label
        while let v = view {
            if v.isHidden || v.alpha < 0.01 { return false }
            view = v.superview
        }
        let frame = label.convert(label.bounds, to: window)
        return frame.width > 1 && frame.height > 1 && window.bounds.intersects(frame)
    }

    func testTheModuleNameIsDrawnAboveTheColumn() async throws {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 402, height: 874)
        window.traitOverrides.horizontalSizeClass = .compact
        window.rootViewController = UIHostingController(rootView: shell())
        window.isHidden = false
        windows.append(window)
        var drawn: [String] = []
        await waitFor(within: .seconds(4), every: .milliseconds(100)) {
            drawn = views(window, as: UINavigationBar.self)
                .flatMap { views($0, as: UILabel.self) }
                .filter { isDrawn($0, in: window) }
                .compactMap(\.text)
            return drawn.contains(AppModule.privilegedAccess.title)
        }
        let shown = views(window, as: UILabel.self).filter { isDrawn($0, in: window) }.compactMap(\.text)
        XCTAssertTrue(shown.contains("Activate"), "the Activate tab is showing: \(shown)")
        XCTAssertTrue(drawn.contains(AppModule.privilegedAccess.title), "drawn in the bar: \(drawn)")
    }
}
