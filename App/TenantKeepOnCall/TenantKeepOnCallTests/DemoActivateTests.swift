import XCTest
import SwiftUI
import AuthKit
import ApprovalsKit
import ManagedConfigKit
import PrivilegedAccessKit
import WatchBridgeKit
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
            XCTAssertFalse(demoRead.contains { $0.contains("expect a sign-in prompt") }, "\(demoRead)")

            var live = demo
            live.isDemo = false
            let liveRead = try drawn(live.holding(try await readyWithStepUp(live)))
            XCTAssertTrue(liveRead.contains(PrivilegedAccessView.activateFooter), "\(liveRead)")
            XCTAssertFalse(liveRead.contains(PrivilegedAccessView.demoActivateFooter), "\(liveRead)")
            XCTAssertTrue(liveRead.contains { $0.contains("expect a sign-in prompt") }, "\(liveRead)")
        }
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
        XCTAssertEqual(first.activeRoles.map(\.name), ["Intune Administrator"])
        XCTAssertEqual(first.eligible.map(\.name),
                       ["Cloud Device Administrator", "Global Administrator", "Intune Administrator", "Ops On-Call (PIM)"])
        XCTAssertEqual(first.eligible.map(\.isGroup), [false, false, false, true])

        // The phone's demo column activates through the same provider.
        let view = PrivilegedAccessView.demo(provider)
        let cda = try XCTUnwrap(first.eligible.first { $0.name == "Cloud Device Administrator" })
        let access = try XCTUnwrap(DemoPrivilegedAccessProvider.samples().first { $0.id == cda.id })
        _ = await view.activate(access, "On-call work", nil, "PT2H", .unknown)

        let after = await handlers.glance()
        XCTAssertEqual(Set(after.activeRoles.map(\.name)), ["Intune Administrator", "Cloud Device Administrator"])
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
