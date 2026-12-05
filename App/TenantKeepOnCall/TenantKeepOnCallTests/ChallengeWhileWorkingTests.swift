import XCTest
import AuthKit
import ActionGateKit
import DeviceActionsKit
import GroupWritesKit
import PlatformSecurity
@testable import TenantKeepOnCall

// Group changes and device actions around a sign-in step met while the change is still
// being sent (Q23 items (5) and (16), from Q15b's review). A group change handles its
// outcome only once its shift log read is done, as a person's actions do since Q15b, so
// Continue sign-in is never offered while the change is still finishing, and a resume
// never runs beside it. A resume that is sent clears the sign-in step's sentence. Leaving
// the app while a change is out drops the sign-in step it comes back with, as leaving
// drops one already waiting.

@MainActor
private func settle(until done: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(3)
    while !done(), ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(5))
    }
}

private let claims = ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#)!

/// The demo's groups. Every change meets a sign-in step, and its resume is accepted. The
/// shift log read is held while `held`, the moment a change has answered and the model is
/// still finishing it.
private final class HeldGroups: GroupWritesProviding, @unchecked Sendable {
    let demo = DemoGroupWritesProvider(latency: .milliseconds(1))
    private let lock = NSLock()
    private var held = false
    private var reads = 0
    private var runs = 0
    private var resumes = 0
    var logReads: Int { lock.withLock { reads } }
    var sent: (runs: Int, resumes: Int) { lock.withLock { (runs, resumes) } }
    func hold() { lock.withLock { held = true } }
    func release() { lock.withLock { held = false } }

    func groups(of member: GroupMember) async throws -> [DirectoryGroup] { try await demo.groups(of: member) }
    func search(_ text: String) async throws -> [DirectoryGroup] { try await demo.search(text) }
    func context(administrativeUnit: String) async -> GroupWriteContext { await demo.context(administrativeUnit: administrativeUnit) }
    func facts(for group: DirectoryGroup, in context: GroupWriteContext) async -> GroupFacts { await demo.facts(for: group, in: context) }
    func run(_ action: WriteAction) async -> ActionOutcome {
        lock.withLock { runs += 1 }
        return .challenged(claims)
    }
    func resume(_ action: WriteAction, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        lock.withLock { resumes += 1 }
        return .requested(requestId: "r")
    }
    func lastLogEntry(userId: String) async -> ShiftLogEntry? {
        lock.withLock { reads += 1 }
        while lock.withLock({ held }) { try? await Task.sleep(for: .milliseconds(2)) }
        return nil
    }
    func checkRoles(_ action: WriteAction) async -> ActionOutcome? { nil }
}

/// A device action held in flight until released, then answered with a sign-in step.
private final class HeldDeviceRun: DeviceActionsProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var held = true
    private var started = 0
    var runs: Int { lock.withLock { started } }
    func release() { lock.withLock { held = false } }
    func record(managedDeviceId: String) async throws -> DeviceRecord { throw DeviceActionsError.cancelled }
    func run(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome {
        lock.withLock { started += 1 }
        while lock.withLock({ held }) { try? await Task.sleep(for: .milliseconds(2)) }
        return .challenged(claims)
    }
    func resume(_ kind: DeviceActionKind, on target: DeviceActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        .requested(requestId: "r")
    }
    func lastLogEntry(managedDeviceId: String) async -> ShiftLogEntry? { nil }
    func checkRoles(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome? { nil }
}

/// A device action answered with a sign-in step at once, whose shift log read is held
/// until released: the moment the action has answered and the model is still finishing it.
private final class HeldDeviceLogRead: DeviceActionsProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var held = true
    private var reads = 0
    private var resumed = 0
    var logReads: Int { lock.withLock { reads } }
    var resumes: Int { lock.withLock { resumed } }
    func release() { lock.withLock { held = false } }
    func record(managedDeviceId: String) async throws -> DeviceRecord { throw DeviceActionsError.cancelled }
    func run(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome { .challenged(claims) }
    func resume(_ kind: DeviceActionKind, on target: DeviceActionTarget, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        lock.withLock { resumed += 1 }
        return .requested(requestId: "r")
    }
    func lastLogEntry(managedDeviceId: String) async -> ShiftLogEntry? {
        lock.withLock { reads += 1 }
        while lock.withLock({ held }) { try? await Task.sleep(for: .milliseconds(2)) }
        return nil
    }
    func checkRoles(_ kind: DeviceActionKind, on target: DeviceActionTarget) async -> ActionOutcome? { nil }
}

@MainActor
final class ChallengeWhileWorkingTests: XCTestCase {

    private var provider: HeldGroups!

    /// A person's groups page with a change to a group the confirm tier covers, reviewed
    /// and sent. Returns once the change has been handed to the provider.
    private func sentGroupChange() async throws -> PersonGroupsModel {
        provider = HeldGroups()
        let model = PersonGroupsModel(member: GroupMember(userId: "u-jane", label: "Jane Okafor"),
                                      provider: provider, policy: GroupWritePolicy(mode: .all))
        await model.load()
        var chosen: PersonGroupsModel.Pending?
        for group in model.groups {
            model.wantFacts(group)
            await settle { model.decision(group, adding: false) != nil }
            guard model.decision(group, adding: false)?.isAllowed == true else { continue }
            model.tapped(.remove, group)
            if let pending = model.reviewing, model.tier(pending) != .destructive { chosen = pending; break }
            model.reviewing = nil
        }
        let pending = try XCTUnwrap(chosen, "a group the confirm tier covers")
        provider.hold()
        let readsBefore = provider.logReads
        model.reviewed(pending)
        await settle { self.provider.logReads > readsBefore }
        XCTAssertEqual(provider.sent.runs, 1)
        return model
    }

    // MARK: - (16) the outcome after the log read

    /// The change has answered with a sign-in step and its log read is held. Continue
    /// sign-in is not offered until the change is done, and a tap then sends nothing beside it.
    func testAGroupChangeOffersContinueSignInOnlyOnceTheChangeHasFinished() async throws {
        let model = try await sentGroupChange()
        XCTAssertNotNil(model.working, "the change is still finishing")
        XCTAssertNil(model.pendingChallenge, "no Continue sign-in while the change is under way")
        await model.continueSignIn()
        XCTAssertEqual(provider.sent.resumes, 0, "nothing resumed beside the change")

        provider.release()
        await settle { model.pendingChallenge != nil }
        XCTAssertNil(model.working, "offered only once the change has finished")
    }

    /// Leaving the app while the change is out drops the sign-in step it comes back with.
    func testLeavingTheAppWhileAGroupChangeIsOutDropsItsSignInStep() async throws {
        let model = try await sentGroupChange()
        model.abandonChallenge()
        provider.release()
        await settle { model.working == nil }
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.errorMessage, PersonGroupsModel.notSentLine)
        await model.continueSignIn()
        XCTAssertEqual(provider.sent.resumes, 0)
    }

    // MARK: - (5) a resumed change clears the sign-in step's sentence

    func testAResumedGroupChangeShowsItsNoteAndNotTheSignInSentence() async throws {
        let model = try await sentGroupChange()
        provider.release()
        await settle { model.pendingChallenge != nil }
        XCTAssertEqual(model.errorMessage, "Microsoft wants a fresh sign-in step before changing this group.")

        await model.continueSignIn()
        XCTAssertEqual(provider.sent.resumes, 1)
        XCTAssertNotNil(model.note, "the change's own note")
        XCTAssertNil(model.errorMessage, "the sign-in step's sentence is gone once the resume is sent")
    }

    // MARK: - (16) a device action out when the app leaves

    func testLeavingTheAppWhileADeviceActionIsOutDropsItsSignInStep() async {
        let device = HeldDeviceRun()
        let target = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                        ownerType: "company", hasEntraIdentity: true)
        let model = DeviceActionsModel(target: target, provider: device, authenticate: { _ in .authenticated })
        model.confirmed(.restart)
        await settle { device.runs > 0 }
        XCTAssertEqual(model.working, .restart)

        model.abandonChallenge()
        device.release()
        await settle { model.working == nil }
        XCTAssertNil(model.pendingChallenge, "dropped as one already waiting would have been")
        XCTAssertEqual(model.errorMessage, DeviceActionsModel.notSentLine)
    }

    // MARK: - a device action's Continue sign-in, only when a tap can act

    private func challengedDeviceActionInItsLogRead() async -> (DeviceActionsModel, HeldDeviceLogRead) {
        let device = HeldDeviceLogRead()
        let target = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                        ownerType: "company", hasEntraIdentity: true)
        let model = DeviceActionsModel(target: target, provider: device, authenticate: { _ in .authenticated })
        model.confirmed(.restart)
        await settle { device.logReads > 0 }
        return (model, device)
    }

    /// The action has answered with a sign-in step and its log read is held. Continue
    /// sign-in is not offered while a tap on it would be refused; once offered, the first
    /// tap sends the resume.
    func testADeviceActionOffersContinueSignInOnlyWhenATapActs() async {
        let (model, device) = await challengedDeviceActionInItsLogRead()
        XCTAssertEqual(model.working, .restart, "the action is still finishing")
        XCTAssertNil(model.pendingChallenge, "no Continue sign-in while a tap would do nothing")

        device.release()
        await settle { model.pendingChallenge != nil }
        XCTAssertNil(model.working, "offered only once the action has finished")
        XCTAssertEqual(model.errorMessage, "Your organization requires another sign-in step for this action.")

        await model.continueSignIn()
        XCTAssertEqual(device.resumes, 1, "the first tap on Continue sign-in sends")
        XCTAssertNil(model.pendingChallenge)
        XCTAssertNil(model.errorMessage)
    }

    /// Leaving the app during the log read still drops the sign-in step.
    func testLeavingTheAppDuringADeviceActionsLogReadDropsItsSignInStep() async {
        let (model, device) = await challengedDeviceActionInItsLogRead()
        model.abandonChallenge()
        device.release()
        await settle { model.working == nil }
        XCTAssertNil(model.pendingChallenge)
        XCTAssertEqual(model.errorMessage, DeviceActionsModel.notSentLine)
        await model.continueSignIn()
        XCTAssertEqual(device.resumes, 0)
    }
}
