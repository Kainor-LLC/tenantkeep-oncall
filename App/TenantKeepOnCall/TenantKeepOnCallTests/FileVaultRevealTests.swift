import XCTest
import SwiftUI
import AuthKit
import CredentialKit
import InventoryKit
import LicensingKit
import PlatformSecurity
@testable import TenantKeepOnCall

// A Mac's FileVault recovery key on its device screen, 2.1 item 9a, loop 2
// (V2.1-ITEM9-PLANS.md in the private repo). These run the screen's model with stand-ins for
// the key service and for Face ID, and check the decided order: capture check, the switch,
// the meter BEFORE Face ID, Face ID BEFORE the Graph call, and the charge only AFTER a key
// comes back. What the view draws from `offersFileVaultKey` is not run here.

/// The key service: answers with a key or an error, and counts every call, which stands for
/// the Graph request.
private final class StandInFileVault: FileVaultKeyProviding, @unchecked Sendable {
    let revealScopes = [LapsCredentialScopes.fileVaultKey]
    private let lock = NSLock()
    private var answer: Result<String, Error>
    private var calls: [DeviceCredentialTarget] = []
    private var handedOut: [SensitiveValue] = []

    init(answer: Result<String, Error> = .success("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ")) {
        self.answer = answer
    }

    var reveals: Int { lock.withLock { calls.count } }
    var targets: [DeviceCredentialTarget] { lock.withLock { calls } }
    var lastKey: SensitiveValue? { lock.withLock { handedOut.last } }

    func reveal(for target: DeviceCredentialTarget) async throws -> SensitiveValue {
        let answer = lock.withLock { calls.append(target); return self.answer }
        let key = try answer.get()
        let value = SensitiveValue(bytes: Array(key.utf8), encoding: .utf8)
        lock.withLock { handedOut.append(value) }
        return value
    }
}

/// Face ID: answers as told and keeps what each prompt was for.
private final class StandInGate: @unchecked Sendable {
    private let lock = NSLock()
    private var answer: BiometricGateOutcome
    private var asked: [BiometricPurpose] = []
    let availability: BiometricAvailability

    init(answer: BiometricGateOutcome = .authenticated, availability: BiometricAvailability = .biometricsAvailable(kind: .faceID)) {
        self.answer = answer
        self.availability = availability
    }

    var prompts: [BiometricPurpose] { lock.withLock { asked } }

    func authenticate(_ purpose: BiometricPurpose) -> BiometricGateOutcome {
        lock.withLock { asked.append(purpose); return answer }
    }
}

/// The Switch, as the Settings closure reads it.
private final class StandInSwitch: @unchecked Sendable {
    private let lock = NSLock()
    private var on: Bool
    init(_ on: Bool) { self.on = on }
    var isOn: Bool { lock.withLock { on } }
    func set(_ value: Bool) { lock.withLock { on = value } }
}

@MainActor
final class FileVaultRevealTests: XCTestCase {
    private var mac: ManagedDeviceSummary {
        DemoInventoryProvider.fleet.first { $0.platform == .macOS }!
    }
    private var windows: ManagedDeviceSummary {
        DemoInventoryProvider.fleet.first { $0.platform == .windows }!
    }

    private func meter(free: Int) -> RevealMeter {
        RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: free), store: InMemoryRevealLedgerStore())
    }

    private func screen(device: ManagedDeviceSummary? = nil,
                        keys: StandInFileVault?,
                        gate: StandInGate,
                        switchOn: StandInSwitch = StandInSwitch(true),
                        meter: RevealMeter? = nil) -> DeviceDetailModel {
        let device = device ?? mac
        return DeviceDetailModel(
            device: device,
            provider: DemoLapsProvider(platform: device.platform, latency: .milliseconds(1), macOSRevealEnabled: switchOn.isOn),
            bitLocker: DemoBitLockerService(latency: .milliseconds(1)),
            isDemo: false,
            meter: meter ?? self.meter(free: 5),
            fileVault: keys,
            fileVaultRevealEnabled: { switchOn.isOn },
            gateAvailability: { gate.availability },
            authenticate: { gate.authenticate($0) })
    }

    // MARK: - the order

    /// Out of free reveals: no Face ID, no Graph call, and the meter's words in the section.
    func testAnExhaustedMeterAsksForNoFaceIDAndMakesNoGraphCall() async {
        let keys = StandInFileVault()
        let gate = StandInGate()
        let screen = screen(keys: keys, gate: gate, meter: meter(free: 0))
        await screen.revealFileVaultKey()
        XCTAssertTrue(gate.prompts.isEmpty, "the meter is checked before Face ID")
        XCTAssertEqual(keys.reveals, 0)
        XCTAssertTrue(screen.fileVaultError?.hasPrefix("You've used all your free reveals") ?? false, screen.fileVaultError ?? "nil")
        XCTAssertNil(screen.revealedFileVaultSecret)
    }

    /// Face ID cancelled: no Graph call, no charge, and nothing said.
    func testACancelledFaceIDMakesNoGraphCallAndChargesNothing() async {
        let keys = StandInFileVault()
        let gate = StandInGate(answer: .cancelledByUser)
        let meter = meter(free: 5)
        let screen = screen(keys: keys, gate: gate, meter: meter)
        await screen.revealFileVaultKey()
        XCTAssertEqual(gate.prompts, [.revealFileVaultKey(device: mac.deviceName)])
        XCTAssertEqual(keys.reveals, 0, "Face ID comes before the Graph call")
        XCTAssertEqual(meter.remaining(isPro: false), 5)
        XCTAssertEqual(screen.remainingReveals, 5)
        XCTAssertNil(screen.fileVaultError)
        XCTAssertNil(screen.errorMessage)
        XCTAssertEqual(screen.confirming, .none)
    }

    /// Face ID that did not match: no Graph call, no charge.
    func testAFailedFaceIDMakesNoGraphCall() async {
        let keys = StandInFileVault()
        let meter = meter(free: 5)
        let screen = screen(keys: keys, gate: StandInGate(answer: .failed), meter: meter)
        await screen.revealFileVaultKey()
        XCTAssertEqual(keys.reveals, 0)
        XCTAssertEqual(meter.remaining(isPro: false), 5)
        XCTAssertEqual(screen.fileVaultError, "That didn't match. Try again.")
    }

    /// A device with no passcode: no prompt and no call.
    func testNoOwnerAuthenticationMeansNoPromptAndNoCall() async {
        let keys = StandInFileVault()
        let gate = StandInGate(availability: .noneConfigured)
        let screen = screen(keys: keys, gate: gate)
        await screen.revealFileVaultKey()
        XCTAssertTrue(gate.prompts.isEmpty)
        XCTAssertEqual(keys.reveals, 0)
        XCTAssertEqual(screen.fileVaultError, BiometricPolicy.noAuthConfiguredMessage)
    }

    /// A key that comes back is shown, for this Mac, and charged once.
    func testAKeyThatComesBackIsShownAndChargedOnce() async {
        let keys = StandInFileVault()
        let gate = StandInGate()
        let meter = meter(free: 5)
        let screen = screen(keys: keys, gate: gate, meter: meter)
        await screen.revealFileVaultKey()
        XCTAssertEqual(gate.prompts, [.revealFileVaultKey(device: mac.deviceName)])
        XCTAssertEqual(keys.reveals, 1)
        XCTAssertEqual(keys.targets.first?.platform, .macOS)
        XCTAssertEqual(keys.targets.first?.managedDeviceId, mac.id)
        XCTAssertEqual(meter.remaining(isPro: false), 4, "charged once")
        XCTAssertEqual(screen.remainingReveals, 4)
        XCTAssertEqual(screen.revealedItem, .fileVaultKey)
        XCTAssertEqual(screen.revealedFileVaultSecret?.withValue { $0 }, "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ")
        XCTAssertNil(screen.revealedSecret, "the password stays hidden")
        XCTAssertNil(screen.revealedBitLockerSecret)
        XCTAssertNil(screen.fileVaultError)
    }

    /// The screen is being recorded: nothing asked, nothing called.
    func testWhileTheScreenIsRecordedNothingIsAskedOrCalled() async {
        let keys = StandInFileVault()
        let gate = StandInGate()
        let screen = screen(keys: keys, gate: gate)
        screen.isCaptured = true
        await screen.revealFileVaultKey()
        XCTAssertTrue(gate.prompts.isEmpty)
        XCTAssertEqual(keys.reveals, 0)
        XCTAssertEqual(screen.fileVaultError, RevealRevocation.screenRecording.message)
    }

    /// The switch turned off after the screen opened: nothing asked, nothing called, nothing
    /// charged.
    func testWithTheSwitchOffNothingIsAskedOrCalled() async {
        let keys = StandInFileVault()
        let gate = StandInGate()
        let switchOn = StandInSwitch(true)
        let meter = meter(free: 5)
        let screen = screen(keys: keys, gate: gate, switchOn: switchOn, meter: meter)
        switchOn.set(false)
        await screen.revealFileVaultKey()
        XCTAssertTrue(gate.prompts.isEmpty)
        XCTAssertEqual(keys.reveals, 0)
        XCTAssertEqual(meter.remaining(isPro: false), 5)
        XCTAssertEqual(screen.fileVaultError, DeviceDetailModel.fileVaultSwitchOff)
    }

    // MARK: - the words

    /// A 404 arrives as `notLapsEnabled`: FileVault words, not a password's, and no charge.
    func testA404SaysIntuneHoldsNoFileVaultKeyAndChargesNothing() async {
        let keys = StandInFileVault(answer: .failure(CredentialError.notLapsEnabled))
        let meter = meter(free: 5)
        let screen = screen(keys: keys, gate: StandInGate(), meter: meter)
        await screen.revealFileVaultKey()
        XCTAssertEqual(keys.reveals, 1)
        XCTAssertEqual(screen.fileVaultError, "Intune holds no FileVault key for this Mac. It escrows one when an Intune FileVault policy turned encryption on.")
        XCTAssertEqual(meter.remaining(isPro: false), 5)
        XCTAssertNil(screen.revealedFileVaultSecret)
        XCTAssertNil(screen.errorMessage, "the password section says nothing about it")
    }

    /// An empty answer says the same.
    func testAnEmptyAnswerSaysTheSame() async {
        let keys = StandInFileVault(answer: .failure(CredentialError.emptyCredentialSet))
        let meter = meter(free: 5)
        let screen = screen(keys: keys, gate: StandInGate(), meter: meter)
        await screen.revealFileVaultKey()
        XCTAssertEqual(screen.fileVaultError, DeviceDetailModel.fileVaultNoKey)
        XCTAssertEqual(meter.remaining(isPro: false), 5)
    }

    /// A 403: the account's Intune role cannot view recovery keys. No charge, and no words
    /// about a password.
    func testA403SaysTheIntuneRoleCannotViewKeysAndChargesNothing() async {
        let keys = StandInFileVault(answer: .failure(CredentialError.notAuthorized))
        let meter = meter(free: 5)
        let screen = screen(keys: keys, gate: StandInGate(), meter: meter)
        await screen.revealFileVaultKey()
        XCTAssertEqual(screen.fileVaultError, "You're signed in, but your Intune role can't view FileVault recovery keys. An Intune administrator can give you a role that can.")
        XCTAssertEqual(meter.remaining(isPro: false), 5)
        XCTAssertFalse(screen.fileVaultError?.localizedCaseInsensitiveContains("password") ?? true)
    }

    /// Every failure's line speaks of a FileVault key, never a password.
    func testNoFailureLineSpeaksOfAPassword() {
        let errors: [Error] = [
            CredentialError.notAuthorized, CredentialError.notLapsEnabled, CredentialError.emptyCredentialSet,
            CredentialError.decodeFailure, CredentialError.serviceUnavailable(status: 503), CredentialError.throttled(retryAfter: nil),
            CredentialError.transport(status: 500), AuthError.userCancelled, AuthError.consentRequired,
            URLError(.notConnectedToInternet),
        ]
        for error in errors {
            let line = DeviceDetailModel.describeFileVaultReveal(error)
            XCTAssertFalse(line.localizedCaseInsensitiveContains("password"), "\(error): \(line)")
        }
    }

    // MARK: - where it is offered

    /// Offered on a Mac with the switch on, and nowhere else.
    func testOfferedOnAMacWithTheSwitchOnOnly() {
        XCTAssertTrue(screen(keys: StandInFileVault(), gate: StandInGate()).offersFileVaultKey)
        XCTAssertFalse(screen(keys: StandInFileVault(), gate: StandInGate(), switchOn: StandInSwitch(false)).offersFileVaultKey)
        XCTAssertFalse(screen(keys: nil, gate: StandInGate()).offersFileVaultKey)
    }

    /// A Windows device is never offered a FileVault key, even handed a service (the demo
    /// service does not check the platform), and a tap that reached it would call nothing.
    func testAWindowsDeviceIsNotOfferedOneAndCallsNothing() async {
        let keys = StandInFileVault()
        let gate = StandInGate()
        let screen = screen(device: windows, keys: keys, gate: gate)
        XCTAssertFalse(screen.offersFileVaultKey)
        await screen.revealFileVaultKey()
        XCTAssertTrue(gate.prompts.isEmpty)
        XCTAssertEqual(keys.reveals, 0)
    }

    // MARK: - the wipe

    /// Hide wipes the key with the other held secrets.
    func testHideWipesTheKey() async throws {
        let keys = StandInFileVault()
        let screen = screen(keys: keys, gate: StandInGate())
        await screen.revealFileVaultKey()
        let key = try XCTUnwrap(keys.lastKey)
        XCTAssertNotNil(screen.revealedFileVaultSecret)
        screen.hideNow()
        XCTAssertTrue(key.isWiped)
        XCTAssertNil(screen.revealedFileVaultSecret)
        XCTAssertEqual(screen.revealedItem, .none)
    }

    /// A screenshot wipes it, as it does a password or a BitLocker key.
    func testAScreenshotWipesTheKey() async throws {
        let keys = StandInFileVault()
        let screen = screen(keys: keys, gate: StandInGate())
        await screen.revealFileVaultKey()
        let key = try XCTUnwrap(keys.lastKey)
        screen.revoke(.screenshotTaken)
        XCTAssertTrue(key.isWiped)
        XCTAssertNil(screen.revealedFileVaultSecret)
    }

    /// Leaving the screen wipes it.
    func testLeavingTheScreenWipesTheKey() async throws {
        let keys = StandInFileVault()
        let screen = screen(keys: keys, gate: StandInGate())
        await screen.revealFileVaultKey()
        let key = try XCTUnwrap(keys.lastKey)
        screen.leaveScreen()
        XCTAssertTrue(key.isWiped)
    }

    /// A key fetched while Face ID still had the scene inactive, then the app sent to the
    /// background before it was shown, is wiped unseen.
    func testAKeyNeverShownIsWipedWhenTheAppLeaves() async throws {
        let keys = StandInFileVault()
        let screen = screen(keys: keys, gate: StandInGate())
        screen.sceneChanged(to: .inactive)
        await screen.revealFileVaultKey()
        let key = try XCTUnwrap(keys.lastKey)
        XCTAssertNil(screen.revealedFileVaultSecret, "not shown while inactive")
        screen.sceneChanged(to: .background)
        XCTAssertTrue(key.isWiped)
    }

    // MARK: - why the key was hidden, in its own section (review R1-1)

    /// A screenshot of a revealed FileVault key: the warning shows in the FileVault section,
    /// speaks of a FileVault recovery key and never of a password, and the password section,
    /// which showed nothing, says nothing.
    func testAScreenshotOfTheKeyIsSaidInTheFileVaultSectionInItsWords() async throws {
        let screen = screen(keys: StandInFileVault(), gate: StandInGate())
        await screen.revealFileVaultKey()
        XCTAssertNotNil(screen.revealedFileVaultSecret)
        screen.revoke(.screenshotTaken)

        let line = try XCTUnwrap(screen.endedLine(for: .fileVaultKey), "the FileVault section says why")
        XCTAssertTrue(line.text.contains("FileVault recovery key"), line.text)
        XCTAssertFalse(line.text.localizedCaseInsensitiveContains("password"), line.text)
        XCTAssertTrue(line.isWarning)
        XCTAssertNil(screen.endedLine(for: .lapsPassword), "nothing is offered to the password section")
        XCTAssertNil(screen.endedLine(for: .bitLockerKey(id: "any")))
    }

    /// Sent to the background while the key was up: the line is in the FileVault section.
    func testHiddenInTheBackgroundIsSaidInTheFileVaultSection() async throws {
        let screen = screen(keys: StandInFileVault(), gate: StandInGate())
        await screen.revealFileVaultKey()
        screen.revoke(.appBackgrounded)

        let line = try XCTUnwrap(screen.endedLine(for: .fileVaultKey))
        XCTAssertEqual(line.text, RevealRevocation.appBackgrounded.message)
        XCTAssertFalse(line.isWarning)
        XCTAssertNil(screen.endedLine(for: .lapsPassword))
    }

    /// The window running out on the key: "Hidden after 60 seconds" in the FileVault section,
    /// not under the password. The shortest window the session allows is five seconds.
    func testExpiryIsSaidInTheFileVaultSection() async throws {
        let screen = DeviceDetailModel(
            device: mac,
            provider: DemoLapsProvider(platform: .macOS, latency: .milliseconds(1), macOSRevealEnabled: true),
            bitLocker: DemoBitLockerService(latency: .milliseconds(1)),
            isDemo: false,
            visibleDuration: 5,
            meter: meter(free: 5),
            fileVault: StandInFileVault(),
            fileVaultRevealEnabled: { true },
            gateAvailability: { .biometricsAvailable(kind: .faceID) },
            authenticate: { _ in .authenticated })
        await screen.revealFileVaultKey()
        XCTAssertNotNil(screen.revealedFileVaultSecret)
        try await Task.sleep(for: .milliseconds(5_300))
        screen.tick()

        XCTAssertNil(screen.revealedFileVaultSecret)
        let line = try XCTUnwrap(screen.endedLine(for: .fileVaultKey))
        XCTAssertTrue(line.isExpiry)
        XCTAssertNil(screen.endedLine(for: .lapsPassword))
    }

    /// A new reveal clears the line: once a window opens again nothing says the last one ended.
    func testANewRevealClearsTheLine() async throws {
        let screen = screen(keys: StandInFileVault(), gate: StandInGate())
        await screen.revealFileVaultKey()
        screen.revoke(.screenshotTaken)
        XCTAssertNotNil(screen.endedLine(for: .fileVaultKey))
        await screen.revealFileVaultKey()
        XCTAssertNil(screen.endedLine(for: .fileVaultKey))
    }

    /// The password's own line is unchanged and stays in the password section. The password
    /// reveal uses the real Face ID gate, which a test cannot pass, so this sets the state a
    /// password window leaves (the item it held, then the wipe, then the revocation) directly.
    func testAPasswordScreenshotStaysInThePasswordSectionInItsWords() throws {
        let screen = screen(keys: StandInFileVault(), gate: StandInGate())
        screen.revealedItem = .lapsPassword
        screen.revealedItem = .none
        screen.revealState = .revokedForSafety(reason: .screenshotTaken)

        let line = try XCTUnwrap(screen.endedLine(for: .lapsPassword))
        XCTAssertEqual(line.text, RevealRevocation.screenshotTaken.message)
        XCTAssertNil(screen.endedLine(for: .fileVaultKey))
    }

    /// A BitLocker key's line shows in that key's row, in BitLocker words, and nowhere else.
    /// Set directly, as above: the BitLocker reveal uses the real Face ID gate too.
    func testABitLockerScreenshotIsSaidInThatKeysRowInItsWords() throws {
        let screen = screen(device: windows, keys: nil, gate: StandInGate())
        screen.revealedItem = .bitLockerKey(id: "k1")
        screen.revealedItem = .none
        screen.revealState = .revokedForSafety(reason: .screenshotTaken)

        let line = try XCTUnwrap(screen.endedLine(for: .bitLockerKey(id: "k1")))
        XCTAssertTrue(line.text.contains("BitLocker recovery key"), line.text)
        XCTAssertFalse(line.text.localizedCaseInsensitiveContains("password"), line.text)
        XCTAssertNil(screen.endedLine(for: .bitLockerKey(id: "k2")), "only the key that was shown")
        XCTAssertNil(screen.endedLine(for: .lapsPassword))
    }

    // MARK: - a password reveal clears the FileVault line (review R1-2)

    /// A failed FileVault reveal leaves its line; a password reveal that follows clears it.
    /// The screen is recorded for the password tap so the reveal stops at its capture check,
    /// before the real gate: the line must go whichever way the password reveal ends.
    func testAPasswordRevealClearsTheFileVaultLine() async {
        let screen = screen(keys: StandInFileVault(), gate: StandInGate(answer: .failed))
        await screen.revealFileVaultKey()
        XCTAssertNotNil(screen.fileVaultError)
        screen.isCaptured = true
        await screen.reveal()
        XCTAssertNil(screen.fileVaultError)
        XCTAssertEqual(screen.errorMessage, RevealRevocation.screenRecording.message)
    }
}
