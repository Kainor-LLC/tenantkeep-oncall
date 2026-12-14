import SwiftUI
import UIKit
import AuthKit
import CredentialKit
import InventoryKit
import PlatformSecurity
import DiagnosticsKit
import LicensingKit
import DeviceActionsKit
import ActionGateKit
import ManagedConfigKit

// Build Spec §6, device detail and the credential reveal.
//
// This screen is where every piece of the foundation converges, in a strict order:
//
//   1. capabilities decide what is even offered (no dead buttons)
//   2. biometric gate must pass BEFORE any network call for a password
//   3. the password arrives as a SensitiveValue and is rendered, never stored as String
//   4. a bounded visible window auto-hides and wipes
//   5. backgrounding, screen recording, or a screenshot revokes immediately
//   6. copying is local-only and expires
//
// The ordering in (2) is deliberate: gate first, then fetch. Fetching first and gating
// the display would mean a Graph read (and an audit event in the customer's tenant)
// for a reveal the admin never completed.

@MainActor
@Observable
final class DeviceDetailModel {
    nonisolated deinit {} // DeinitPathTests
    // Displayed state
    var metadata: CredentialMetadata?
    var isLoadingMetadata = false
    var revealState: RevealState = .masked
    var secondsRemaining = 0
    var progress: Double = 0
    var errorMessage: String?
    /// Which reveal `errorMessage` is about, so the screen shows it, and the rows that go with
    /// it, under that reveal's section: the password's under Local Administrator Password, a
    /// BitLocker key's under BitLocker Recovery Keys (I1c item 1). Set when a reveal starts,
    /// which also clears the last failure, so one failure is on screen at a time. A FileVault
    /// reveal's failure is `fileVaultError`, in its own section.
    private(set) var errorPlace: RevealErrorPlace = .password

    /// Where a reveal's failure is shown.
    enum RevealErrorPlace: Equatable {
        /// The Local Administrator Password section: a password reveal, Windows or Mac.
        case password
        /// The BitLocker Recovery Keys section: the reveal of the key with this ID.
        case bitLockerKey(id: String)
    }

    /// The failure the Local Administrator Password section shows: a password reveal's only.
    var passwordErrorMessage: String? { errorPlace == .password ? errorMessage : nil }

    /// The failure the BitLocker Recovery Keys section shows at its top: a key reveal's only.
    var bitLockerRevealErrorMessage: String? {
        if case .bitLockerKey = errorPlace { return errorMessage }
        return nil
    }

    /// True when the last failure was specifically "your account holds no role that can
    /// read this", which is the one error a user can fix from inside the app.
    ///
    /// Kept separate from `errorMessage` deliberately. Matching on the prose to decide
    /// whether to offer activation would break the first time somebody reworded the copy,
    /// and it would break silently, the button would just stop appearing.
    var lastFailureWasMissingRole = false
    var statusNote: String?
    /// Sign in again, for the password reveal and the rotation details, whose errors show in
    /// the credential section, when Microsoft refused one with a claims challenge. A reveal
    /// made again after signing in starts from the meter, then the gate.
    let credentialSignIn = SignInAgain()
    /// Sign in again, for the BitLocker key reveals, shown at the top of BitLocker Recovery
    /// Keys with the key reveal's failure line (I1d item 1). Until I1d the key reveals shared
    /// `credentialSignIn`, so their line showed under the password.
    let keyRevealSignIn = SignInAgain()
    /// The read `credentialSignIn` last heard about: the rotation details or the password
    /// reveal. A key reveal's start takes the password reveal's line away and leaves the
    /// rotation details' (I1d item 2).
    @ObservationIgnored private var credentialSignInRead: String?
    /// Sign in again, for the BitLocker key list.
    let keysSignIn = SignInAgain()
    /// What the credential section says while its last read has met a claims challenge, with
    /// Sign in again under it. Apart from `errorMessage`, so the line goes when that read is
    /// answered, and the button is never drawn under a line about something else.
    var credentialSignInLine: String? { credentialSignIn.offer.line }
    /// What BitLocker Recovery Keys says at its top while the last key reveal has met a
    /// claims challenge, with Sign in again under it.
    var keyRevealSignInLine: String? { keyRevealSignIn.offer.line }
    /// The credential section's reads, as `credentialSignIn` names them.
    static let metadataRead = "metadata"
    static let passwordRead = "password"
    static let keyRead = "key"
    /// The reveal waiting on the gate and the fetch, so only its own control says so.
    var confirming: RevealedItem = .none
    /// Every reveal stays disabled while one is in flight.
    var isWorking: Bool { confirming != .none }
    var isCaptured = false
    /// Account name for the CURRENT reveal only. Cleared on hide, expiry, and
    /// revocation, alongside the password.
    var revealedAccountName: String?

    /// Which single secret is currently on screen. Only ever one: two credentials
    /// visible at once doubles exposure for no workflow benefit (at the machine you use
    /// one or the other), needs two countdowns, and complicates the wipe path.
    enum RevealedItem: Equatable {
        case none
        case lapsPassword
        case bitLockerKey(id: String)
        case fileVaultKey
    }
    var revealedItem: RevealedItem = .none {
        didSet { if revealedItem != .none { lastWindowItem = revealedItem } }
    }
    /// The kind of secret the last reveal window held. `wipeHeldSecrets` puts
    /// `revealedItem` back to `.none` as the window ends, so this keeps what it was, and
    /// the line saying why it was hidden shows in that item's section, in its words.
    private(set) var lastWindowItem: RevealedItem = .none

    /// Why the last window ended, for the section that showed it.
    struct RevealEndedLine: Equatable {
        let text: String
        /// Hidden because the 60 seconds ran out, not for safety.
        let isExpiry: Bool
        /// A screenshot: the picture may already hold the secret.
        let isWarning: Bool
    }

    /// The line saying why the window ended, only for the item it held. Nil for every
    /// other section, so a FileVault key hidden after a screenshot is never reported under
    /// the password, in password words.
    func endedLine(for item: RevealedItem) -> RevealEndedLine? {
        guard item != .none, lastWindowItem == item else { return nil }
        switch revealState {
        case .expired:
            return RevealEndedLine(text: "Hidden after 60 seconds", isExpiry: true, isWarning: false)
        case .revokedForSafety(let reason):
            return RevealEndedLine(text: Self.revocationMessage(reason, for: item),
                                   isExpiry: false, isWarning: reason == .screenshotTaken)
        case .masked, .revealed:
            return nil
        }
    }

    /// A revocation's sentence in the words of the secret that was hidden. Only the
    /// screenshot line names the secret; the others say "it" for any of them.
    static func revocationMessage(_ reason: RevealRevocation, for item: RevealedItem) -> String {
        guard reason == .screenshotTaken else { return reason.message }
        switch item {
        case .fileVaultKey:
            return "A screenshot was taken. That image now contains a FileVault recovery key. Delete it, and consider rotating the key."
        case .bitLockerKey:
            return "A screenshot was taken. That image now contains a BitLocker recovery key. Delete it, and consider rotating the key."
        case .lapsPassword, .none:
            return reason.message
        }
    }

    // BitLocker
    var bitLockerKeys: [BitLockerKeyInfo] = []
    var isLoadingKeys = false
    /// Set once the key list has been read, found or not. Until then the section says it is
    /// loading: before the read began it said no keys were backed up.
    private(set) var keysRead = false
    var bitLockerListError: String?
    /// True when the list could not load because TenantKeep has not been allowed to read key
    /// details in this organization: the silent token needed consent. The section then says
    /// so and offers to ask. Sign-in never asks for this permission (`SignInScopes`).
    private(set) var bitLockerListNeedsPermission = false
    /// True while that ask is with Microsoft.
    private(set) var isAskingForBitLockerPermission = false
    /// Why the last ask did not end in permission, for the section to show.
    private(set) var bitLockerPermissionNote: String?
    /// The link an administrator approves the two BitLocker permissions from, once an ask
    /// ended where one may have to.
    private(set) var bitLockerApprovalURL: URL?
    /// Builds that link when it is needed, for the organization and registration of the
    /// moment. Nil in demo, which never needs one.
    @ObservationIgnored private let bitLockerApprovalLink: (@MainActor () async -> URL?)?
    /// Under the organization's own app registrations, which have no approval link: where an
    /// administrator may have to approve, the section says where the organization's
    /// administrator grants consent instead (A5c item 2).
    @ObservationIgnored private let bitLockerApprovalInEntra: Bool
    /// True once an ask ended where an administrator may have to approve, under the
    /// organization's own app registrations: the section shows
    /// `SignInView.organizationApprovalLine` in place of the link.
    private(set) var bitLockerApprovalInEntraShown = false
    /// True when the list could not load because Microsoft refused the refresh: the session
    /// ended. The section then offers what the session check gives, the sign-in
    /// (`signInAfterSessionEnded()`), where it showed the ended sentence with no control
    /// (fix 3's last review; fix 5b).
    private(set) var bitLockerListSessionEnded = false
    /// The window's sign-in, as its sign-in screen offers it: says why first when nothing
    /// has yet, then signs in, asking for credentials after an ended session. Nil in demo.
    @ObservationIgnored private let signInAfterEnd: (@MainActor () async -> Void)?
    var revealedKeyInfo: BitLockerKeyInfo?

    // The approval link at a refused reveal (I1b)
    /// The approval link for the permissions of the reveal whose sign-in just failed where an
    /// administrator may have to approve (`anAdministratorMayHaveToApprove`): the two Windows
    /// LAPS permissions after a password reveal, the two BitLocker permissions after a
    /// recovery key reveal. Shown under that reveal's line, and gone when another reveal starts.
    private(set) var revealApprovalURL: URL?
    /// Which permissions `revealApprovalURL`, or the Entra words in its place, are for.
    private(set) var revealApprovalArea: RevealApprovalArea?
    /// True when that reveal ended where an administrator may have to approve, under the
    /// organization's own app registrations: its line is followed by
    /// `SignInView.organizationApprovalLine` in place of the link, as the key list's is.
    private(set) var revealApprovalInEntraShown = false
    /// Builds the password's approval link when it is needed, as `bitLockerApprovalLink` does
    /// for BitLocker's. Nil in demo, which never needs one.
    @ObservationIgnored private let passwordApprovalLink: (@MainActor () async -> URL?)?

    /// The permissions a refused reveal's approval link asks for.
    enum RevealApprovalArea: Equatable {
        /// `DeviceLocalCredential.ReadBasic.All` and `DeviceLocalCredential.Read.All`.
        case windowsLapsPassword
        /// `BitLockerKey.ReadBasic.All` and `BitLockerKey.Read.All`.
        case bitLockerKeys
    }

    // FileVault (2.1 item 9a)
    /// Why the last FileVault key reveal did not show a key, in that section and in FileVault
    /// words. Apart from `errorMessage`, which the password section shows.
    var fileVaultError: String?
    /// Sign in again, for the FileVault key reveal, shown in its own section.
    let fileVaultSignIn = SignInAgain()
    static let fileVaultRead = "fileVaultKey"
    /// The FileVault key service, given only for a Mac. Nil everywhere else.
    private let fileVault: (any FileVaultKeyProviding)?
    /// The Settings switch the Mac password reveal reads, read each time it is needed.
    @ObservationIgnored private let fileVaultRevealEnabled: @Sendable () -> Bool
    /// Currently revealed FileVault key, if any.
    private var fileVaultSecret: SensitiveValue?
    /// The biometric gate for every reveal (the password, a BitLocker key, the FileVault key):
    /// the real one, or a stand-in in the app's tests only, as the device actions' is.
    @ObservationIgnored private let gateAvailability: @Sendable () -> BiometricAvailability
    @ObservationIgnored private let authenticate: @Sendable (BiometricPurpose) async -> BiometricGateOutcome

    let device: ManagedDeviceSummary
    let capabilities: CredentialCapabilities
    private let provider: any LocalAdminCredentialProviding
    private let session: RevealSession
    let isDemo: Bool
    /// Mirrors the Settings toggle for device actions. When false, the actions section
    /// says how to turn them on and nothing in this screen can write.
    var actionsEnabled: Bool

    /// Every version of the LAPS password from the current reveal, newest first.
    ///
    /// Index 0 is the current password. The rest are history, which Graph returned in the
    /// SAME response, so they cost no extra request, no extra audit event and no extra
    /// metered reveal. They are all live bytes and are all wiped together.
    private var lapsVersions: [CredentialVersion] = []

    /// Which version is on screen. **The one-at-a-time rule holds across versions too**:
    /// showing four passwords at once would quadruple exposure to earn nothing, since at a
    /// machine you type one of them.
    private(set) var visibleLapsVersion = 0

    /// The version list for the UI. Dates and account names only, **no secrets**, so the
    /// list can be rendered without any view holding a credential.
    private(set) var lapsVersionSummaries: [LapsVersionSummary] = []

    /// One row in the version list.
    struct LapsVersionSummary: Identifiable, Equatable {
        /// Index into `lapsVersions`.
        let id: Int
        let backupDateTime: Date?
        let accountName: String?
        var isCurrent: Bool { id == 0 }
    }
    /// Kept solely so the clipboard can be cleared if it still holds this value.
    @ObservationIgnored private var lastCopiedValue: String?
    /// Currently revealed BitLocker key, if any.
    private var bitLockerSecret: SensitiveValue?
    private let bitLocker: any BitLockerKeyProviding

    /// Free-tier reveal meter. Counts events only, LicensingKit cannot hold a credential,
    /// and `scripts/isolation-check.sh` fails the build if it ever imports CredentialKit.
    private let meter: RevealMeter
    /// Pro removes metering entirely. Wired to the entitlement check once that exists.
    let isPro: Bool
    /// Reveals left in the current window, for display BEFORE the user taps anything.
    var remainingReveals: Int = 0

    init(
        device: ManagedDeviceSummary,
        provider: any LocalAdminCredentialProviding,
        bitLocker: any BitLockerKeyProviding,
        isDemo: Bool,
        actionsEnabled: Bool = false,
        visibleDuration: TimeInterval = 60,
        // Defaulted to nil rather than to a constructed meter: a default argument
        // expression is evaluated in a nonisolated context, and RevealMeter.init is
        // @MainActor. Building it in the body works because this class is @MainActor,
        // so the initializer is too. Previews and tests that pass nothing get a private
        // in-memory meter and never touch the Keychain.
        meter: RevealMeter? = nil,
        isPro: Bool = false,
        bitLockerApprovalLink: (@MainActor () async -> URL?)? = nil,
        bitLockerApprovalInEntra: Bool = false,
        passwordApprovalLink: (@MainActor () async -> URL?)? = nil,
        signInAfterEnd: (@MainActor () async -> Void)? = nil,
        fileVault: (any FileVaultKeyProviding)? = nil,
        fileVaultRevealEnabled: @escaping @Sendable () -> Bool = { false },
        gateAvailability: (@Sendable () -> BiometricAvailability)? = nil,
        authenticate: (@Sendable (BiometricPurpose) async -> BiometricGateOutcome)? = nil
    ) {
        self.device = device
        self.fileVault = fileVault
        self.fileVaultRevealEnabled = fileVaultRevealEnabled
        self.provider = provider
        self.bitLocker = bitLocker
        self.bitLockerApprovalLink = bitLockerApprovalLink
        self.bitLockerApprovalInEntra = bitLockerApprovalInEntra
        self.passwordApprovalLink = passwordApprovalLink
        self.signInAfterEnd = signInAfterEnd
        self.capabilities = provider.capabilities
        self.isDemo = isDemo
        self.actionsEnabled = actionsEnabled
        let gate = BiometricGate()
        self.gateAvailability = gateAvailability ?? { gate.availability() }
        self.authenticate = authenticate ?? { await gate.authenticate(for: $0) }
        self.session = RevealSession(visibleDuration: visibleDuration)
        let resolvedMeter = meter ?? RevealMeter(store: InMemoryRevealLedgerStore())
        self.meter = resolvedMeter
        self.isPro = isPro
        self.remainingReveals = resolvedMeter.remaining(isPro: isPro)

        // The single wiring that matters most: when the window ends for ANY reason,
        // the bytes are overwritten and the clipboard is cleared.
        self.session.onWipe = { [weak self] in self?.wipeHeldSecrets() }
    }

    /// Overwrites the held bytes and clears everything shown alongside them.
    ///
    /// Wired to `session.onWipe`, and called DIRECTLY when a reveal is abandoned before it
    /// was ever published, that path has no visible window running, so `onWipe` would
    /// never fire and nothing else would clean up after it.
    private func wipeHeldSecrets() {
        // EVERY version, not just the visible one. History arrives with the current
        // password and is held for the same window, so it must die with it, a version
        // left un-wiped because it was never on screen is the worst kind of leak, the
        // invisible kind.
        for version in lapsVersions { version.secret.wipe() }
        lapsVersions = []
        lapsVersionSummaries = []
        visibleLapsVersion = 0
        // The account name hides with the password. It is not secret in the way a
        // password is, but it IS reconnaissance: knowing the LAPS account name tells
        // an onlooker exactly which account to attack. It is also half the
        // credential, so leaving it on screen after Hide undercuts the point of
        // hiding. Both disappear together.
        revealedAccountName = nil
        bitLockerSecret?.wipe()
        bitLockerSecret = nil
        revealedKeyInfo = nil
        fileVaultSecret?.wipe()
        fileVaultSecret = nil
        revealedItem = .none
        if let copied = lastCopiedValue {
            SecureClipboard.clearIfHolding(copied)
            lastCopiedValue = nil
        }
    }

    /// `isCountingDown` comes first so a view asking for the secret observes the window
    /// opening and closing; the session itself is not observable. Without it a BitLocker
    /// row, which redraws only for what it read, missed the window that opens after Face
    /// ID and never showed the key. `session.isVisible` stays the authority.
    var revealedSecret: SensitiveValue? {
        guard isCountingDown, session.isVisible, revealedItem == .lapsPassword,
              lapsVersions.indices.contains(visibleLapsVersion)
        else { return nil }
        return lapsVersions[visibleLapsVersion].secret
    }

    /// Switches which stored version is on screen.
    ///
    /// Not a new reveal: the gate has already passed for this window and every version is
    /// already in memory, so this asks for no biometrics, makes no Graph call and spends no
    /// credit, the same reasoning that lets Copy work without re-gating.
    ///
    /// The window is deliberately NOT extended. Sixty seconds is the exposure budget for
    /// one reveal, and letting a tap on a history row top it up would make the budget
    /// unbounded for anyone who keeps tapping.
    func showLapsVersion(_ index: Int) {
        guard session.isVisible, revealedItem == .lapsPassword,
              lapsVersions.indices.contains(index), index != visibleLapsVersion
        else { return }

        // Clear the clipboard if it still holds the version being swapped away. Otherwise
        // the screen and the clipboard disagree, and pasting the wrong password into a
        // console is a failed login or a lockout, whereas an empty paste is obvious
        // immediately and costs one more tap.
        if let copied = lastCopiedValue {
            SecureClipboard.clearIfHolding(copied)
            lastCopiedValue = nil
        }
        visibleLapsVersion = index
        revealedAccountName = lapsVersions[index].accountName
        statusNote = nil
    }

    /// Observes the window first, as `revealedSecret` does.
    var revealedBitLockerSecret: SensitiveValue? {
        guard isCountingDown, session.isVisible, case .bitLockerKey = revealedItem else { return nil }
        return bitLockerSecret
    }

    /// Observes the window first, as `revealedSecret` does.
    var revealedFileVaultSecret: SensitiveValue? {
        guard isCountingDown, session.isVisible, revealedItem == .fileVaultKey else { return nil }
        return fileVaultSecret
    }

    /// Clears any currently visible secret before a new reveal begins, so the
    /// one-at-a-time rule holds even if the user taps a second Reveal immediately.
    private func clearForNewReveal() {
        if session.isVisible { session.mask() }
        syncSessionState()
    }

    // MARK: - publishing a reveal only once the screen can actually show it

    /// Whether the scene is `.active`, pushed in by the view.
    @ObservationIgnored private var isSceneActive = true

    /// True when a credential has been fetched but the scene is not `.active` yet.
    @ObservationIgnored private var revealAwaitingActiveScene = false

    /// Starts the visible window, or holds it until the scene is active.
    ///
    /// **WHY THE WINDOW MUST NOT START AT FETCH TIME.** Face ID takes the scene to
    /// `.inactive`, and it stays there for a beat after the Graph call returns. Starting
    /// the window there did two bad things at once:
    ///
    ///  1. The privacy cover was *correct* to hide a credential published while inactive,
    ///     so a reveal showed the "item is hidden" screen for about two seconds. An admin
    ///     at a machine reads that as failure and taps again, and every extra tap is
    ///     another audit event in the customer's tenant.
    ///  2. The 60-second window began ticking while nothing was readable, so the user lost
    ///     part of the time they were given.
    ///
    /// Deferring the START fixes both here, in the model, which is where the design note
    /// above `PrivacyCoverModifier` says the fix belongs. **Two attempts inside
    /// `ScreenPrivacy` failed on device in the dangerous direction** (the credential
    /// appeared in the app-switcher card); do not try a third. With this, `isProtected` is
    /// simply false during the inactive tail and the cover's condition needs no
    /// qualification at all.
    ///
    /// The render-timing hazard that defeated those attempts does not apply here. Those
    /// needed to be correct at the instant iOS photographs the screen; this only delays
    /// publication, so a late `.onChange` shows the credential a render later and is never
    /// unsafe.
    private func beginVisibleWindow() {
        guard isSceneActive else {
            revealAwaitingActiveScene = true
            return
        }
        session.reveal()
        syncSessionState()
    }

    /// Scene phase, pushed in from the view.
    func sceneChanged(to phase: ScenePhase) {
        isSceneActive = (phase == .active)
        switch phase {
        case .active:
            // The scene is active now, so `beginVisibleWindow` will start the window
            // rather than defer it again. One place starts the countdown, whichever
            // route got here.
            guard revealAwaitingActiveScene else { return }
            revealAwaitingActiveScene = false
            beginVisibleWindow()
        case .background:
            abandonPendingReveal()
        case .inactive:
            // Face ID lives here, and so does a notification banner. Keep waiting: the
            // credential has not been shown, so there is nothing exposed to protect.
            break
        @unknown default:
            abandonPendingReveal()
        }
    }

    /// Drops a fetched credential that was never shown.
    ///
    /// The user left before it appeared, so the safe answer is to destroy the bytes rather
    /// than hold them with no window running to expire them. It costs the user nothing:
    /// re-revealing the same device within an hour does not spend another credit.
    private func abandonPendingReveal() {
        guard revealAwaitingActiveScene else { return }
        revealAwaitingActiveScene = false
        wipeHeldSecrets()
    }

    // MARK: - metadata

    func loadMetadata() async {
        guard capabilities.supportsMetadata, device.revealBlockedReason == nil else { return }
        isLoadingMetadata = true
        defer { isLoadingMetadata = false }
        do {
            metadata = try await provider.metadata(for: device.credentialTarget)
            credentialSignIn.readAnswered(read: Self.metadataRead)
            credentialSignInRead = Self.metadataRead
        } catch {
            // Metadata failing is not worth an alarming error: the reveal path can still
            // work. Note it quietly. Except a claims challenge: the reveal would meet one
            // too, so the section says the sign-in needs renewing and offers it
            // (`credentialSignInLine`).
            let challenged = credentialSignIn.readFailed(error, read: Self.metadataRead) { [weak self] in
                await self?.loadMetadata()
                await self?.readWaitingAgain(except: .credential)
            } != nil
            credentialSignInRead = Self.metadataRead
            if !challenged {
                statusNote = Self.metadataNote(for: error, platform: device.platform)
            }
        }
    }

    /// The screen's sections that offer Sign in again. `keyReveal` is the key reveals' line
    /// at the top of BitLocker Recovery Keys: none of the three reads below is its own.
    private enum SignInSection { case credential, keys, keyReveal, record, fileVault }

    /// The Management section's model, once the device actions have built it. Weak: the
    /// actions container owns it.
    @ObservationIgnored private weak var actions: DeviceActionsModel?

    /// The Management section's model, linked to this screen, so a sign-in made from any of
    /// the three sections reads the others' waiting reads again. The view builds the actions
    /// through this.
    func linked(_ actions: DeviceActionsModel) -> DeviceActionsModel {
        self.actions = actions
        actions.afterSignIn = { [weak self] in await self?.readWaitingAgain(except: .record) }
        return actions
    }

    /// After Sign in again in one section, the other sections' reads that wait on a sign-in
    /// are read again: one sign-in renews every read made through the registration, so their
    /// own buttons would only send Microsoft's prompt a second time. Only the three reads the
    /// screen makes when it opens: the rotation details, the key list and the management
    /// record. A reveal is never made again without its own tap, and an action never.
    private func readWaitingAgain(except section: SignInSection) async {
        if section != .credential, credentialSignIn.offer.isWaiting(on: Self.metadataRead) { await loadMetadata() }
        if section != .keys, keysSignIn.offer.isOffered { await loadBitLockerKeys() }
        if section != .record, let actions { await actions.readAgainIfWaiting() }
    }

    // MARK: - reveal

    func reveal() async {
        errorMessage = nil
        errorPlace = .password
        fileVaultError = nil
        // A key reveal's Sign in again goes with its failure line: one at a time (I1d item 2),
        // and on a Mac the FileVault reveal's the same way (I1e).
        withdraw(keyRevealSignIn)
        withdraw(fileVaultSignIn)
        lastFailureWasMissingRole = false
        statusNote = nil
        clearRevealApproval()

        // Structural blocks first, no gate, no network, just an explanation.
        if let blocked = device.revealBlockedReason {
            errorMessage = blocked
            return
        }
        guard capabilities.supportsReveal else {
            errorMessage = capabilities.unavailabilityReason
                ?? "Revealing passwords isn't available for this device."
            return
        }
        // Refuse while the screen is being recorded or mirrored.
        if isCaptured {
            errorMessage = RevealRevocation.screenRecording.message
            return
        }

        // STEP 1: the free-tier meter, BEFORE the gate.
        //
        // The ordering is the whole point. Checking after the gate would make somebody
        // complete Face ID and only then learn they are out of reveals, which is exactly
        // the surprise-at-the-machine failure the free tier is designed to avoid. A
        // blocked reveal costs no authentication and no network call.
        if case .exhausted(let nextAvailable) = meter.check(deviceIdentifier: device.id, isPro: isPro) {
            errorMessage = Self.meterExhaustedMessage(nextAvailable: nextAvailable)
            return
        }

        // STEP 2: the gate. Before any network call.
        let availability = gateAvailability()
        guard availability.canAuthenticate else {
            errorMessage = BiometricPolicy.noAuthConfiguredMessage
            return
        }

        clearForNewReveal()
        confirming = .lapsPassword
        let started = Date()
        defer { confirming = .none }

        switch await authenticate(.revealPassword(device: device.deviceName)) {
        case .authenticated:
            break
        case .cancelledByUser, .fallbackDismissed:
            await Self.record(.biometricGate, .userCancelled, since: started, demo: isDemo)
            return                          // silent: the user chose not to proceed
        case .failed:
            errorMessage = "That didn't match. Try again."
            return
        case .unavailable(let reason):
            errorMessage = reason
            return
        }

        // STEP 2: fetch, only now that identity is confirmed.
        // Time the NETWORK call, not the human. Measuring from before the Face ID prompt
        // folded think-time into the duration and made Graph look slow.
        let fetchStarted = Date()
        // Microsoft's code for this reveal's own token requests, and no other's
        // (`revealSignInDetail`).
        let note = TokenRequestNote()
        do {
            let credential = try await TokenRequestNote.$current.withValue(note) {
                try await provider.reveal(for: device.credentialTarget)
            }
            // Current first, then history. One response, so one credit covers all of them.
            lapsVersions = [CredentialVersion(
                accountName: credential.accountName,
                backupDateTime: credential.backupDateTime,
                secret: credential.secret)] + credential.previousVersions
            visibleLapsVersion = 0
            lapsVersionSummaries = lapsVersions.enumerated().map { index, version in
                LapsVersionSummary(
                    id: index,
                    backupDateTime: version.backupDateTime,
                    accountName: version.accountName)
            }
            revealedAccountName = credential.accountName
            if metadata == nil {
                // Note: accountName is deliberately NOT stored in metadata, which
                // persists past the reveal window. It lives only in revealedAccountName.
                metadata = CredentialMetadata(
                    accountName: nil,
                    lastBackupDateTime: credential.backupDateTime,
                    lastRotationDateTime: credential.backupDateTime
                )
            }
            revealedItem = .lapsPassword
            beginVisibleWindow()
            credentialSignIn.readAnswered(read: Self.passwordRead)
            credentialSignInRead = Self.passwordRead
            // Charge only now. A cancelled prompt, a permission error or a network
            // failure must never cost a credit, the user pays for reveals that actually
            // produced a password, and nothing else.
            remainingReveals = meter.recordReveal(deviceIdentifier: device.id, isPro: isPro)
            NotificationCenter.default.post(name: .revealMeterDidChange, object: nil)
            await Self.record(.credentialReveal, .success,
                              endpoint: revealEndpoint,
                              platform: device.platform, since: fetchStarted, demo: isDemo)
        } catch {
            // No charge: a claims challenge is a refusal like any other. Sign in again makes
            // the whole reveal again, meter and gate first. Its line is `credentialSignInLine`.
            let challenged = credentialSignIn.readFailed(error, read: Self.passwordRead) { [weak self] in
                await self?.reveal()
                await self?.readWaitingAgain(except: .credential)
            } != nil
            credentialSignInRead = Self.passwordRead
            // A Mac's password asks for its permission at the Settings switch, not here, so
            // the code and the approval link are the Windows password's (I1b).
            let windows = device.platform == .windows
            let signIn = windows ? Self.revealSignInDetail(error, noted: note) : nil
            if !challenged {
                errorMessage = Self.withMicrosoftCode(Self.describe(error, platform: device.platform),
                                                      for: error, detail: signIn)
                if windows { await offerRevealApproval(.windowsLapsPassword, after: error, detail: signIn) }
            }
            lastFailureWasMissingRole = (error as? CredentialError).map { if case .notAuthorized = $0 { return true } else { return false } } ?? false
            await Self.record(.credentialReveal, Self.outcome(for: error),
                              urlErrorCode: DiagnosticEvent.urlErrorCode(of: error) ?? signIn?.urlErrorCode,
                              signIn: signIn,
                              endpoint: revealEndpoint,
                              platform: device.platform, since: fetchStarted, demo: isDemo)
        }
    }

    /// The reveal's endpoint template, for diagnostics.
    private var revealEndpoint: String {
        device.platform == .macOS ? DiagnosticEndpoint.macLocalAdminPassword : DiagnosticEndpoint.deviceLocalCredentials
    }

    // MARK: - BitLocker

    /// Loads key METADATA only, no key values, low-privilege scope. Safe before any gate.
    ///
    /// Silent, always: this runs when the screen opens, and opening a screen never shows a
    /// Microsoft prompt. Where the organization has not granted the list permission, the
    /// section says so and offers `askForBitLockerListPermission()`.
    func loadBitLockerKeys() async {
        guard let entraDeviceId = device.entraDeviceId else { return }
        guard device.platform == .windows else { return }
        isLoadingKeys = true
        bitLockerListError = nil
        defer {
            isLoadingKeys = false
            keysRead = true
        }
        do {
            bitLockerKeys = try await bitLocker.keys(forEntraDeviceId: entraDeviceId)
            bitLockerListNeedsPermission = false
            bitLockerListSessionEnded = false
            keysSignIn.readAnswered()
        } catch {
            bitLockerListNeedsPermission = Self.bitLockerListNeedsPermission(error)
            bitLockerListSessionEnded = (error as? AuthError)?.sessionEndHeard != nil
            bitLockerListError = keysSignIn.readFailed(error) { [weak self] in
                await self?.loadBitLockerKeys()
                await self?.readWaitingAgain(except: .keys)
            } ?? Self.describeBitLockerList(error)
        }
    }

    /// The BitLocker section's button, after the list needed permission: asks Microsoft for
    /// `BitLockerKey.ReadBasic.All` alone, with its prompt, then loads the list. Only ever
    /// from a tap. Where the ask ends with an administrator possibly having to approve, the
    /// section is given the approval link for the two BitLocker permissions.
    func askForBitLockerListPermission() async {
        guard bitLockerListNeedsPermission, !isAskingForBitLockerPermission else { return }
        isAskingForBitLockerPermission = true
        bitLockerPermissionNote = nil
        bitLockerApprovalURL = nil
        bitLockerApprovalInEntraShown = false
        // Microsoft's code for this ask's own token request, so a dropped connection is told
        // from a refusal, as a reveal's is (`revealSignInDetail`).
        let note = TokenRequestNote()
        do {
            try await TokenRequestNote.$current.withValue(note) {
                try await bitLocker.requestListPermission()
            }
        } catch {
            bitLockerPermissionNote = Self.describeBitLockerPermission(error)
            // The reveal's rule (I1d item 4): no link where Microsoft's page could not be
            // shown, or where the ask dropped on the connection, since no approval mends either.
            if Self.revealMayNeedApproval(error, detail: Self.revealSignInDetail(error, noted: note)) {
                if bitLockerApprovalInEntra {
                    bitLockerApprovalInEntraShown = true
                } else {
                    bitLockerApprovalURL = await bitLockerApprovalLink?()
                }
            }
            isAskingForBitLockerPermission = false
            return
        }
        isAskingForBitLockerPermission = false
        await loadBitLockerKeys()
    }

    /// The key list's control after Microsoft ended the session: what the session check
    /// gives, the window's `signInAfterSessionEnded()`. While the window is live it acts on
    /// the recorded end, so the window's session ends and the sign-in screen says why, and
    /// never starts a sign-in over a live session; signed out, it is the sign-in screen's
    /// sign-in, with credentials after the end (fix 5b; fix 8). Nothing in demo.
    func signInAfterSessionEnded() async {
        guard bitLockerListSessionEnded, let signInAfterEnd else { return }
        await signInAfterEnd()
    }

    /// Whether this screen was given the window's sign-in: not in demo.
    var offersSignInAfterEnd: Bool { signInAfterEnd != nil }

    /// The approval link for reading BitLocker keys: the two BitLocker permissions and
    /// nothing else, for `tenant`, through the registration `route` sends this
    /// organization's reads through (the read-only one, or the original one while the
    /// organization has not moved), as `source` names it: Kainor's, or the organization's
    /// own read app in its own tenant.
    static func bitLockerApprovalLink(route: RegistrationRoute, tenant: String?, source: RegistrationSource) -> URL? {
        AdminConsentLink.url(registration: route.client(for: .read), tenant: tenant,
                             scopes: [LapsCredentialScopes.bitLockerKeysBasic, LapsCredentialScopes.bitLockerKeys],
                             source: source)
    }

    /// The approval link for reading Windows LAPS passwords: the two Windows LAPS permissions
    /// and nothing else, built as `bitLockerApprovalLink(route:tenant:source:)` builds the
    /// BitLocker one, through the registration the organization's reads go through.
    static func passwordApprovalLink(route: RegistrationRoute, tenant: String?, source: RegistrationSource) -> URL? {
        AdminConsentLink.url(registration: route.client(for: .read), tenant: tenant,
                             scopes: [LapsCredentialScopes.metadataBasic, LapsCredentialScopes.reveal],
                             source: source)
    }

    // MARK: - a refused reveal's next step (I1b)

    /// Takes a reveal's Sign in again line off screen when another reveal starts. An empty
    /// outcome withdraws the offer and keeps which reads have had their sign-in, so a reveal
    /// that is still refused after one says so again rather than offering it a second time.
    /// A sign-in already with Microsoft is left to finish.
    private func withdraw(_ signIn: SignInAgain) {
        _ = signIn.readsEnded([])
        if signIn === credentialSignIn { credentialSignInRead = nil }
    }

    private func clearRevealApproval() {
        revealApprovalURL = nil
        revealApprovalArea = nil
        revealApprovalInEntraShown = false
    }

    /// After a reveal whose sign-in failed where an administrator may have to approve, by the
    /// key list's rule (`anAdministratorMayHaveToApprove`): the approval link for `area`'s two
    /// permissions, or under the organization's own app registrations the words saying where
    /// its administrator grants consent. Reveal again is the way to try again.
    ///
    /// Not where the sign-in noted the URL system's code for this reveal's request
    /// (`detail.urlErrorCode`): that refusal was the connection, which no approval mends, as
    /// a renewal with an expired token and no network ends (I1b's first review, R1-2).
    private func offerRevealApproval(_ area: RevealApprovalArea, after error: Error, detail: AuthFailureDetail?) async {
        guard Self.revealMayNeedApproval(error, detail: detail) else { return }
        revealApprovalArea = area
        if bitLockerApprovalInEntra {
            revealApprovalInEntraShown = true
            return
        }
        switch area {
        case .windowsLapsPassword: revealApprovalURL = await passwordApprovalLink?()
        case .bitLockerKeys: revealApprovalURL = await bitLockerApprovalLink?()
        }
    }

    /// Whether a refused reveal gets the approval link: the key list's rule
    /// (`anAdministratorMayHaveToApprove`), unless this reveal's own request failed on the
    /// connection (`offerRevealApproval`).
    static func revealMayNeedApproval(_ error: Error, detail: AuthFailureDetail?) -> Bool {
        // Nor where Microsoft's sign-in page could not be shown: Microsoft was never asked,
        // so nothing says an administrator has to approve anything (I1c item 2).
        guard (error as? AuthError) != AuthError.signInPageNotShown else { return false }
        return anAdministratorMayHaveToApprove(error) && detail?.urlErrorCode == nil
    }

    /// The sign-in layer's allowlisted detail for a reveal that failed there, as the sign-in
    /// manager noted it for this reveal's own token requests: the reveal binds a fresh
    /// `TokenRequestNote` around its one call to the reader, and the manager notes into the
    /// note bound to the task whose request failed (`MSALAuthManager.recording`). So a code
    /// can come only from a request this reveal made, never from the manager's last failure
    /// (`lastAuthFailure`), which can be an earlier request's. Nor from an earlier request of
    /// this same reveal: a prompt forgets what the reveal's silent request noted when it
    /// begins (`KeptAuthFailure.begin`, `TokenRequestNote.forget`), so a prompt that failed
    /// before MSAL was asked (no window to present it on) or that answered and was then
    /// refused here (another account, another organization) has no code, and a prompt that
    /// Microsoft refused has its own. Nil for a failure that is not the sign-in's (Graph's
    /// answer, the connection), and when the last token request of this reveal did not fail.
    static func revealSignInDetail(_ error: Error, noted note: TokenRequestNote) -> AuthFailureDetail? {
        guard error is AuthError else { return nil }
        return note.detail
    }

    /// A reveal's line with Microsoft's code at the end, when the sign-in layer kept one for
    /// this reveal (`revealSignInDetail`) and the line is one of the three that need it:
    /// consent required, interaction required and a failure the sign-in layer does not name.
    /// Only the allowlisted code (`AuthFailureDetail.aadErrorCode`), never Microsoft's text.
    static func withMicrosoftCode(_ line: String, for error: Error, detail: AuthFailureDetail?) -> String {
        guard let auth = error as? AuthError, let code = detail?.aadErrorCode else { return line }
        switch auth {
        case .consentRequired, .interactionRequired, .underlying:
            return line + " Microsoft's code: \(code)."
        default:
            return line
        }
    }

    /// Reveals one recovery key. Same order as the password path: gate, then fetch.
    func revealBitLockerKey(_ info: BitLockerKeyInfo) async {
        errorMessage = nil
        errorPlace = .bitLockerKey(id: info.id)
        fileVaultError = nil
        // The password reveal's Sign in again goes with its failure line; the rotation
        // details' stays, as it is not a reveal's (I1d item 2).
        if credentialSignInRead == Self.passwordRead { withdraw(credentialSignIn) }
        lastFailureWasMissingRole = false
        statusNote = nil
        clearRevealApproval()

        if isCaptured {
            errorMessage = RevealRevocation.screenRecording.message
            return
        }

        // Meter before the gate, same as the password path. LAPS passwords and BitLocker
        // keys draw on one shared allowance: both are a credential leaving the tenant, and
        // splitting them into two counters would be arbitrary from the admin's side.
        if case .exhausted(let nextAvailable) = meter.check(deviceIdentifier: device.id, isPro: isPro) {
            errorMessage = Self.meterExhaustedMessage(nextAvailable: nextAvailable)
            return
        }

        let availability = gateAvailability()
        guard availability.canAuthenticate else {
            errorMessage = BiometricPolicy.noAuthConfiguredMessage
            return
        }

        clearForNewReveal()
        confirming = .bitLockerKey(id: info.id)
        defer { confirming = .none }

        switch await authenticate(.revealRecoveryKey(device: device.deviceName)) {
        case .authenticated: break
        case .cancelledByUser, .fallbackDismissed: return
        case .failed:
            errorMessage = "That didn't match. Try again."
            return
        case .unavailable(let reason):
            errorMessage = reason
            return
        }

        let started = Date()
        let note = TokenRequestNote()
        do {
            let revealed = try await TokenRequestNote.$current.withValue(note) {
                try await bitLocker.reveal(keyId: info.id, info: info)
            }
            bitLockerSecret = revealed.secret
            revealedKeyInfo = info
            revealedItem = .bitLockerKey(id: info.id)
            beginVisibleWindow()
            keyRevealSignIn.readAnswered(read: Self.keyRead)
            remainingReveals = meter.recordReveal(deviceIdentifier: device.id, isPro: isPro)
            NotificationCenter.default.post(name: .revealMeterDidChange, object: nil)
            await Self.record(.credentialReveal, .success,
                              endpoint: "/v1.0/informationProtection/bitlocker/recoveryKeys/{id}",
                              platform: device.platform, since: started, demo: isDemo)
        } catch {
            let challenged = keyRevealSignIn.readFailed(error, read: Self.keyRead) { [weak self] in
                await self?.revealBitLockerKey(info)
                await self?.readWaitingAgain(except: .keyReveal)
            } != nil
            let signIn = Self.revealSignInDetail(error, noted: note)
            if !challenged {
                errorMessage = Self.withMicrosoftCode(Self.describeBitLockerReveal(error), for: error, detail: signIn)
                await offerRevealApproval(.bitLockerKeys, after: error, detail: signIn)
            }
            lastFailureWasMissingRole = (error as? CredentialError).map { if case .notAuthorized = $0 { return true } else { return false } } ?? false
            await Self.record(.credentialReveal, Self.outcome(for: error),
                              urlErrorCode: DiagnosticEvent.urlErrorCode(of: error) ?? signIn?.urlErrorCode,
                              signIn: signIn,
                              endpoint: "/v1.0/informationProtection/bitlocker/recoveryKeys/{id}",
                              platform: device.platform, since: started, demo: isDemo)
        }
    }

    // BitLocker key rotation moved to the Actions section, through the write gate.

    func copyBitLockerKey() {
        guard let bitLockerSecret, session.isVisible else { return }
        bitLockerSecret.withValue { value in
            SecureClipboard.copyCredential(value)
            lastCopiedValue = value
        }
        statusNote = SecureClipboard.copyConfirmation()
    }

    // MARK: - FileVault

    /// Whether this screen offers the FileVault recovery key: a Mac, with the key service
    /// given and the Mac reveal switch on. Shown on every such Mac (V2.1-ITEM9-PLANS.md, 9a):
    /// nothing is read to decide, and a Mac with no key says so when asked. The demo service
    /// does not check the platform, so this does.
    var offersFileVaultKey: Bool {
        device.platform == .macOS && fileVault != nil && fileVaultRevealEnabled()
    }

    /// Reveals the Mac's FileVault recovery key, in the order every reveal keeps: capture
    /// check, the switch, the meter BEFORE Face ID, Face ID BEFORE the Graph call, and the
    /// charge only AFTER a key comes back. The same allowance as passwords and BitLocker.
    func revealFileVaultKey() async {
        errorMessage = nil
        errorPlace = .password
        fileVaultError = nil
        // The password reveal's Sign in again goes with its failure line, as a key reveal
        // takes it; the rotation details' stays (I1e).
        if credentialSignInRead == Self.passwordRead { withdraw(credentialSignIn) }
        lastFailureWasMissingRole = false
        statusNote = nil
        clearRevealApproval()

        guard device.platform == .macOS, let fileVault else { return }

        if isCaptured {
            fileVaultError = RevealRevocation.screenRecording.message
            return
        }
        guard fileVaultRevealEnabled() else {
            fileVaultError = Self.fileVaultSwitchOff
            return
        }

        // Meter before the gate, as for passwords and BitLocker keys, on the one allowance.
        if case .exhausted(let nextAvailable) = meter.check(deviceIdentifier: device.id, isPro: isPro) {
            fileVaultError = Self.meterExhaustedMessage(nextAvailable: nextAvailable)
            return
        }

        guard gateAvailability().canAuthenticate else {
            fileVaultError = BiometricPolicy.noAuthConfiguredMessage
            return
        }

        clearForNewReveal()
        confirming = .fileVaultKey
        defer { confirming = .none }

        switch await authenticate(.revealFileVaultKey(device: device.deviceName)) {
        case .authenticated: break
        case .cancelledByUser, .fallbackDismissed: return
        case .failed:
            fileVaultError = "That didn't match. Try again."
            return
        case .unavailable(let reason):
            fileVaultError = reason
            return
        }

        let started = Date()
        do {
            let key = try await fileVault.reveal(for: device.credentialTarget)
            fileVaultSecret = key
            revealedItem = .fileVaultKey
            beginVisibleWindow()
            fileVaultSignIn.readAnswered(read: Self.fileVaultRead)
            remainingReveals = meter.recordReveal(deviceIdentifier: device.id, isPro: isPro)
            NotificationCenter.default.post(name: .revealMeterDidChange, object: nil)
            await Self.record(.credentialReveal, .success,
                              endpoint: DiagnosticEndpoint.macFileVaultKey,
                              platform: device.platform, since: started, demo: isDemo)
        } catch {
            // No charge for any failure. Sign in again makes the whole reveal again, meter
            // and gate first.
            let challenged = fileVaultSignIn.readFailed(error, read: Self.fileVaultRead) { [weak self] in
                await self?.revealFileVaultKey()
                await self?.readWaitingAgain(except: .fileVault)
            } != nil
            if !challenged { fileVaultError = Self.describeFileVaultReveal(error) }
            await Self.record(.credentialReveal, Self.outcome(for: error),
                              urlErrorCode: DiagnosticEvent.urlErrorCode(of: error),
                              endpoint: DiagnosticEndpoint.macFileVaultKey,
                              platform: device.platform, since: started, demo: isDemo)
        }
    }

    func copyFileVaultKey() {
        guard let fileVaultSecret, session.isVisible, revealedItem == .fileVaultKey else { return }
        fileVaultSecret.withValue { value in
            SecureClipboard.copyCredential(value)
            lastCopiedValue = value
        }
        statusNote = SecureClipboard.copyConfirmation()
    }

    static let fileVaultSwitchOff = "Revealing FileVault recovery keys is off. Turn it on in Settings, under Actions and Permissions."

    /// A 404 or an empty answer: Intune holds no key for this Mac.
    static let fileVaultNoKey = "Intune holds no FileVault key for this Mac. It escrows one when an Intune FileVault policy turned encryption on."

    /// A 401 or 403 without a claims challenge. Microsoft names no Intune role for this
    /// function, so the words name none.
    static let fileVaultNotAuthorized = "You're signed in, but your Intune role can't view FileVault recovery keys. An Intune administrator can give you a role that can."

    /// A failed FileVault key reveal's line, about a FileVault key, never a password.
    static func describeFileVaultReveal(_ error: Error) -> String {
        if let auth = error as? AuthError { return describeRevealSignIn(auth, .recoveryKey) }
        if let cut = describeCutOffOrDropped(error, revealing: "the FileVault recovery key") { return cut }
        guard let e = error as? CredentialError else {
            return "Something went wrong retrieving the FileVault key. Try again."
        }
        switch e {
        case .consentRequired:
            return graphRefusedTheSignIn
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .notAuthorized:
            return fileVaultNotAuthorized
        case .notLapsEnabled, .emptyCredentialSet:
            return fileVaultNoKey
        case .throttled(let retryAfter):
            if let retryAfter {
                return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds."
            }
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft isn't responding right now. This is on their side. Try again shortly."
        case .transport(let status):
            return "The request failed (HTTP \(status)). Check your connection and try again."
        case .decodeFailure:
            return "Microsoft returned the FileVault key in a shape TenantKeep couldn't read. The API is in beta; please report this."
        case .missingIdentifier(let detail):
            return detail
        case .unsupportedOnPlatform(_, let reason):
            return reason
        }
    }

    /// Error copy for the key LIST, which is a softer failure than a failed reveal, 
    /// the rest of the screen still works.
    static func describeBitLockerList(_ error: Error) -> String? {
        if let auth = error as? AuthError { return describeBitLockerSignIn(auth) }
        guard let e = error as? CredentialError else { return "Couldn't load BitLocker recovery keys." }
        switch e {
        case .notAuthorized:
            return bitLockerNotAuthorized
        case .missingIdentifier(let detail):
            return detail
        case .consentRequired:
            return graphRefusedTheSignIn
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .throttled:
            return "Microsoft Graph is rate limiting this tenant. Try again shortly."
        case .serviceUnavailable:
            return "Microsoft isn't responding right now. Try again shortly."
        default:
            return "Couldn't load BitLocker recovery keys."
        }
    }

    /// The token for the list is asked for silently, so these come from the sign-in layer
    /// before any request reaches Graph. Each says what happened and nothing more: none of
    /// them means the session expired, and the session check says so on its own when one has.
    private static func describeBitLockerSignIn(_ error: AuthError) -> String {
        switch error {
        case .interactionRequired, .consentRequired:
            return bitLockerNotAllowed
        case .userCancelled:
            return "The Microsoft prompt was closed, so the recovery keys weren't loaded."
        case .sessionEnded(let heard):
            // Microsoft refused the refresh: the one case where a line here says the
            // session ended (fix 3), and where it was heard (L5).
            return SessionStanding.endedSentence(heard: heard)
        case .noAccount:
            return "You're signed out, so the recovery keys can't load. Sign in again to see them."
        case .tenantMismatch:
            return "Microsoft answered for a different organization than this one, so TenantKeep didn't use the answer."
        case .differentAccount:
            return "Microsoft answered for a different account than yours, so TenantKeep didn't use the answer."
        case .underlying:
            return "Couldn't load BitLocker recovery keys."
        }
    }

    /// The list's silent token needed consent: TenantKeep has not been allowed to list keys
    /// here, and the section offers to ask. Consent arrives as interaction required through
    /// `SessionPinnedAuth`, so both mean the same here.
    static func bitLockerListNeedsPermission(_ error: Error) -> Bool {
        switch error as? AuthError {
        case .interactionRequired?, .consentRequired?: return true
        default: return false
        }
    }

    static let bitLockerNotAllowed = "TenantKeep has not been allowed to read BitLocker recovery key details in this organization."

    /// A Graph 401: Microsoft refused the token sent with the request. Not "your session
    /// expired", which is the session check's to say.
    static let graphRefusedTheSignIn = "Microsoft didn't accept the sign-in sent with this request. Try again."

    /// What the ask for the list permission came back with, when it did not end in permission.
    static func describeBitLockerPermission(_ error: Error) -> String {
        guard let auth = error as? AuthError else {
            return "Couldn't ask for permission. Check your connection and try again."
        }
        if ConsentDiagnostics.state(from: auth) == .organizationApprovalRequired {
            return "An administrator needs to approve this permission for your organization."
        }
        switch auth {
        case .userCancelled:
            return "Permission wasn't granted."
        case .differentAccount:
            return "Microsoft signed in a different account, so TenantKeep did not use it and removed it from this device. If that account approved the permission for your organization, ask again to continue as yourself."
        case .noAccount:
            return "You're signed out. Sign in again, then ask for permission."
        case .tenantMismatch:
            return "Microsoft answered for a different organization than this one, so TenantKeep didn't use the answer."
        case .underlying where auth == AuthError.signInPageNotShown:
            // Microsoft's page was never shown, so nothing was asked and the connection is
            // not the cause: I1c's words for the reveals, for the list (I1e).
            return bitLockerPermissionPageNotShown
        case .underlying:
            return "Permission wasn't granted. Check your connection and try again."
        default:
            return "Couldn't ask for permission. Check your connection and try again."
        }
    }

    /// The key list's ask, when Microsoft's sign-in page could not be shown.
    static let bitLockerPermissionPageNotShown = "TenantKeep couldn't open Microsoft's sign-in page, so permission wasn't asked for. Bring TenantKeep to the front and try again."

    /// Whether the approval link is offered after an ask. Consent named outright gets it.
    /// So do a closed prompt and a failure the sign-in layer does not name, because
    /// Microsoft's "approval required" page ends as one of those two (which one is not yet
    /// seen on a device). Not a sign-out, another account or another organization, where
    /// the link is not the next step.
    static func anAdministratorMayHaveToApprove(_ error: Error) -> Bool {
        switch error as? AuthError {
        case .consentRequired?, .userCancelled?, .underlying?: return true
        default: return false
        }
    }

    /// A failed key reveal's line, about a recovery key. Until fix 3 every line but a Graph
    /// 401's came from the password's copy and spoke of a password, its sign-in failures
    /// included (CAE-PLAN.md, section 6). The reveal itself is unchanged: meter, gate, Graph,
    /// charge, and no charge for any failure here.
    static func describeBitLockerReveal(_ error: Error) -> String {
        if let auth = error as? AuthError { return describeRevealSignIn(auth, .recoveryKey) }
        if let cut = describeCutOffOrDropped(error, revealing: "the BitLocker recovery key") { return cut }
        guard let e = error as? CredentialError else {
            return "Something went wrong retrieving the recovery key. Try again."
        }
        switch e {
        case .consentRequired:
            return graphRefusedTheSignIn
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .notAuthorized:
            // A 401 or 403 without a claims challenge: the list's words.
            return bitLockerNotAuthorized
        case .notLapsEnabled:
            return "Microsoft has no recovery key by that ID for this device any more. Open the device again to read its keys."
        case .throttled(let retryAfter):
            if let retryAfter {
                return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds."
            }
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft isn't responding right now. This is on their side. Try again shortly."
        case .transport(let status):
            return "The request failed (HTTP \(status)). Check your connection and try again."
        case .emptyCredentialSet:
            return "Microsoft returned this recovery key without the key itself. Try again, and report it if it keeps happening."
        case .decodeFailure:
            return "Microsoft Graph returned a recovery key in a format TenantKeep couldn't read. Please report this."
        case .missingIdentifier(let detail):
            return detail
        case .unsupportedOnPlatform(_, let reason):
            return reason
        }
    }

    /// What a reveal's sign-in lines name: the thing not shown, the same in short, and what
    /// the permission reads.
    struct RevealSubject {
        let named: String
        let short: String
        let readable: String
        /// A BitLocker or FileVault recovery key: the key reveals' words as they always were.
        static let recoveryKey = RevealSubject(named: "the recovery key", short: "the key", readable: "recovery keys")
        /// The local administrator password, Windows or Mac (loop task 38, part B).
        static let password = RevealSubject(named: "the password", short: "the password",
                                            readable: "local administrator passwords")
    }

    /// Every reveal asks for its token with a prompt allowed, the first time for its
    /// permission, so these come from the sign-in before any request reaches Graph. Each says
    /// what happened to what was being revealed: nothing was shown and nothing was charged.
    private static func describeRevealSignIn(_ error: AuthError, _ subject: RevealSubject) -> String {
        switch error {
        case .userCancelled:
            return "The Microsoft prompt was closed, so \(subject.named) wasn't shown."
        case .consentRequired:
            return "Microsoft didn't grant TenantKeep permission to read \(subject.readable) in this organization, so \(subject.short) wasn't shown. An administrator may need to approve it."
        case .interactionRequired:
            return "TenantKeep couldn't show Microsoft's sign-in for \(subject.named), so \(subject.short) wasn't shown. Try again."
        case .sessionEnded(let heard):
            return SessionStanding.endedSentence(heard: heard)
        case .noAccount:
            return "You're signed out, so \(subject.named) can't be shown."
        case .tenantMismatch:
            return "Microsoft answered for a different organization than this one, so TenantKeep didn't use the answer."
        case .differentAccount:
            let sentence = subject.named.prefix(1).uppercased() + subject.named.dropFirst()
            return "Microsoft signed in a different account, so TenantKeep did not use it and removed it from this device. \(sentence) wasn't shown."
        case .underlying where error == AuthError.signInPageNotShown:
            // No window to present Microsoft's page on, or the sign-in library could not
            // present it: Microsoft was never asked, so it did not stop anything (I1c item 2).
            return "TenantKeep couldn't open Microsoft's sign-in page for \(subject.named), so \(subject.short) wasn't shown. Bring TenantKeep to the front and try again."
        case .underlying where error == AuthError.noWriteApp:
            // The organization's own app registrations name no write app, so there is no app
            // to ask the Mac reveals' permission through: Microsoft was never asked (A5d
            // item 4). The Mac menu bar app's words for the same configuration.
            return "Your organization's app registrations for TenantKeep have no write app, so \(subject.named) wasn't shown. Your organization can add one."
        case .underlying where RegistrationChecksPassed.refusalLine(for: error) != nil:
            // The Mac password and FileVault key reveals ask for their permission through
            // the organization's write app, which TenantKeep refused itself because the app
            // was not found set up: Microsoft was never asked (A5c item 5, R1-1).
            let sentence = subject.named.prefix(1).uppercased() + subject.named.dropFirst()
            return (RegistrationChecksPassed.refusalLine(for: error) ?? "") + " \(sentence) wasn't shown."
        case .underlying:
            return "Microsoft stopped the sign-in for \(subject.named) with an error, so \(subject.short) wasn't shown. A diagnostics report from Settings carries Microsoft's error details."
        }
    }

    /// The account cannot read BitLocker recovery keys: a 401 or 403 without a claims
    /// challenge, on the list or a reveal.
    static let bitLockerNotAuthorized = "Your account can't read BitLocker recovery keys. Cloud Device Administrator, Helpdesk Administrator, Security Reader, or Global Reader can."

    // MARK: - session lifecycle

    func tick() {
        session.tick()
        syncSessionState()
    }

    /// A password or key is on screen and its window is running, which is the only time
    /// the countdown has anything to do.
    var isCountingDown: Bool {
        if case .revealed = revealState { return true }
        return false
    }

    func hideNow() {
        session.mask()
        syncSessionState()
    }

    func revoke(_ reason: RevealRevocation) {
        session.revoke(reason)
        syncSessionState()
    }

    func leaveScreen() {
        // Order matters: abandon first, because session.reset() only wipes when the window
        // is VISIBLE, and a reveal still waiting for the scene never became visible.
        abandonPendingReveal()
        session.reset()
        syncSessionState()
    }

    private func syncSessionState() {
        revealState = session.state
        secondsRemaining = session.secondsRemaining
        progress = session.progress
    }

    // MARK: - copy

    /// The username is not secret, so it copies without the expiring-clipboard
    /// treatment the password gets, an admin often needs it on the clipboard for
    /// longer than 90 seconds while working through a logon prompt.
    func copyUsername(_ name: String) {
        UIPasteboard.general.string = name
        statusNote = "Username copied."
    }

    // Copy is not gated, by design.
    //
    // Gating it behind Pro was tried and reverted. The
    // reason is a security argument, not a generosity one: **a free user who cannot copy a
    // 48-digit BitLocker recovery key will get it out of the app another way.** They will
    // photograph the screen with a second phone, or transcribe it into Notes, or read it
    // aloud on a call. Every one of those is worse handling than the clipboard this app
    // already hardened, the clipboard entry expires, is cleared when the reveal window
    // ends, and is excluded from Universal Clipboard. A hand-copied key has none of that
    // and never expires.
    //
    // So gating copy would push users toward exactly the behaviour the reveal window,
    // screenshot revocation and clipboard expiry exist to prevent. In a credential tool that
    // is a bad trade for marginal conversion pressure.
    //
    // The metered reveal count is the free-tier limit, and it is enough: five reveals per 30
    // days is genuinely binding for a working administrator, which is where Pro earns its
    // money. The limit is the bigger catch.
    //
    // Pro therefore means unmetered reveals. Future conveniences may be gated (favourites,
    // app lock) as long as they do not make credential HANDLING worse.

    func copyPassword() {
        guard let secret = revealedSecret else { return }
        secret.withValue { value in
            SecureClipboard.copyCredential(value)
            lastCopiedValue = value
        }
        statusNote = SecureClipboard.copyConfirmation()
    }

    // MARK: - rotate

    var portalURL: URL? { provider.portalURL(for: device.credentialTarget) }

    // MARK: - diagnostics

    /// Records an operation outcome. Typed fields only; the event type cannot carry a
    /// credential, a device name, or a response body. `urlErrorCode` is the URL system's code
    /// for a reveal whose request failed without an answer, a number the event allowlists.
    ///
    /// TODO before launch: capture Graph's `request-id` header. It is the most useful
    /// field for a Microsoft support case and the services don't surface it on their
    /// typed errors yet.
    static func record(
        _ op: DiagnosticOperation,
        _ outcome: DiagnosticOutcome,
        urlErrorCode: Int? = nil,
        signIn detail: AuthFailureDetail? = nil,
        endpoint: String? = nil,
        platform: DevicePlatform? = nil,
        since started: Date,
        demo: Bool
    ) async {
        // `detail`, a reveal's own sign-in failure (`revealSignInDetail`), adds its MSAL code,
        // Microsoft's code, the OAuth error, the correlation ID and the broker flag, each
        // allowlisted by `DiagnosticEvent` too. Not its HTTP status, which on this line is
        // Graph's.
        await DiagnosticsRecorder.shared.record(DiagnosticEvent(
            operation: op,
            outcome: outcome,
            endpointTemplate: endpoint,
            devicePlatform: platform?.rawValue,
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            msalErrorCode: detail?.msalErrorCode,
            aadErrorCode: detail?.aadErrorCode,
            oauthError: detail?.oauthError,
            correlationId: detail?.correlationId,
            brokerInvolved: detail?.brokerInvolved,
            urlErrorCode: urlErrorCode,
            demo: demo
        ))
    }

    /// A reveal or a key read whose request the URL system failed, or whose task was
    /// cancelled, by what the device list and its fill take it to mean
    /// (`InventoryFill.failure(from:)`): the readers let these out as they came, and they were
    /// recorded as unknown (loop task 32's first review, R1-3). The sign-in's own refusals, which
    /// a reveal meets before its request is sent, by what they were, as the device list records
    /// them (`AppRootModel.outcome(for:)`): they were recorded as unknown (loop task 34).
    static func outcome(for error: Error) -> DiagnosticOutcome {
        if let auth = error as? AuthError { return AppRootModel.outcome(for: auth) }
        if error is URLError || error is CancellationError {
            return InventoryFill.failure(from: error) == .cancelled ? .userCancelled : .transportError
        }
        guard let e = error as? CredentialError else { return .unknown }
        switch e {
        case .consentRequired:        return .consentRequired
        case .signInRenewal:          return .claimsChallenge
        case .notAuthorized:          return .notAuthorized
        case .notLapsEnabled:         return .notFound
        case .throttled:              return .throttled
        case .serviceUnavailable:     return .serviceUnavailable
        case .transport:              return .transportError
        case .emptyCredentialSet:     return .notFound
        case .decodeFailure:          return .decodeFailure
        case .missingIdentifier:      return .missingIdentifier
        case .unsupportedOnPlatform:  return .unsupportedOnPlatform
        }
    }

    // MARK: - error copy (§8)

    /// A reveal cut off before Microsoft answered (the URL system's own cancel, or a cancelled
    /// task), as at the Intune App SDK's restart or on leaving the screen.
    static let revealInterrupted = "The reveal was interrupted. Try again."

    /// A reveal whose request was cut off, or whose connection failed, in the words of what was
    /// being revealed: the readers let the URL system's error, and a cancelled task, out as
    /// they came, and every one said something went wrong (loop task 34). Cut off is told
    /// apart as the device list tells it (`InventoryFill.failure(from:)`). Nil for any other
    /// failure, whose line is the reveal's own.
    static func describeCutOffOrDropped(_ error: Error, revealing what: String) -> String? {
        guard error is URLError || error is CancellationError else { return nil }
        if InventoryFill.failure(from: error) == .cancelled { return revealInterrupted }
        return "The connection failed, so \(what) wasn't revealed. Check your connection and try again."
    }

    /// `platform` changes the three answers that differ on a Mac: which role, and where the
    /// password comes from. BitLocker passes nothing and gets the Windows copy.
    /// The sign-in's own refusals come first, as the key reveals' do: the reveal asks for its
    /// token with a prompt allowed, and closing Microsoft's prompt was "Something went wrong".
    static func describe(_ error: Error, platform: DevicePlatform = .windows) -> String {
        if let auth = error as? AuthError { return describeRevealSignIn(auth, .password) }
        if let cut = describeCutOffOrDropped(error, revealing: "the password") { return cut }
        guard let e = error as? CredentialError else {
            return "Something went wrong retrieving the password. Try again."
        }
        if platform == .macOS, let mac = describeMac(e) { return mac }
        switch e {
        case .consentRequired:
            // A Graph 401 without a claims challenge, until fix 3 made a read's 401
            // `notAuthorized`. Not "your session expired", which is the session check's to
            // say (CAE-PLAN.md, section 6).
            return graphRefusedTheSignIn
        case .signInRenewal:
            return SignInRenewal.needsRenewingLine
        case .notAuthorized:
            // A 401 or 403 without a claims challenge.
            return "You're signed in, but your account doesn't hold a role that can read local administrator passwords. Cloud Device Administrator is the least-privileged role that can, and it can be activated just-in-time through Privileged Identity Management."
        case .notLapsEnabled:
            return "No LAPS password is stored for this device. Check that a Windows LAPS policy targets it and that the device has checked in since the policy applied."
        case .throttled(let retryAfter):
            if let retryAfter {
                return "Microsoft Graph is rate limiting this tenant. Try again in about \(Int(retryAfter)) seconds."
            }
            return "Microsoft Graph is rate limiting this tenant. Wait a moment and try again."
        case .serviceUnavailable:
            return "Microsoft isn't responding right now. This is on their side. Try again shortly."
        case .transport(let status):
            return "The request failed (HTTP \(status)). Check your connection and try again."
        case .emptyCredentialSet:
            return "This device has a LAPS record but no stored password yet. It'll appear after the device backs one up."
        case .decodeFailure:
            return "Microsoft Graph returned a password in a format TenantKeep couldn't read. Please report this."
        case .missingIdentifier(let detail):
            return detail
        case .unsupportedOnPlatform(_, let reason):
            return reason
        }
    }

    /// A Mac's answers, where they differ from Windows. Nil means the shared copy applies.
    ///
    /// The role is the one the admin center requires: a custom Intune role, because no
    /// built-in role has the permission. (verify) on a real Mac that Graph asks for the same.
    static func describeMac(_ error: CredentialError) -> String? {
        switch error {
        case .notAuthorized:
            return "You're signed in, but your account can't view Mac admin passwords. In Intune, a custom role with Enrollment programs, View macOS admin password, is needed; no built-in role includes it."
        case .notLapsEnabled, .emptyCredentialSet:
            return "Intune has no admin password for this Mac. It creates one only when a Mac enrolls through Automated Device Enrollment with a local admin account in its enrollment profile."
        case .decodeFailure:
            return "Microsoft returned the Mac's password in a shape TenantKeep couldn't read. The API is in beta; please report this."
        default:
            return nil
        }
    }

    // MARK: - free tier copy

    /// Shown once, when the allowance runs out. Not a nag: this audience is unusually
    /// allergic to being sold to, so it appears at the moment of the block and nowhere
    /// else.
    ///
    /// TODO when StoreKit products exist: append the upgrade action and let StoreKit
    /// supply the localized price. Never hardcode a price string, App Store pricing is
    /// per-storefront and a baked-in number will be wrong somewhere.
    static func meterExhaustedMessage(nextAvailable: Date) -> String {
        let when = RelativeDates.full(nextAvailable)
        return "You've used all your free reveals for now. The next one frees up \(when). "
            + "Pro removes the limit."
    }

    /// The count shown BEFORE the user taps, so nobody discovers the wall while standing
    /// at a broken machine. Nil for Pro, and nil at zero because the block message says
    /// it better at that point.
    var remainingRevealsNote: String? {
        guard !isPro, remainingReveals > 0 else { return nil }
        return remainingReveals == 1
            ? "1 free reveal left this month."
            : "\(remainingReveals) free reveals left this month."
    }

    /// A Mac's 404 is not "yet": Intune holds a Mac password only when the Mac enrolled
    /// through ADE with a local admin account, so the note says that instead.
    static func metadataNote(for error: Error, platform: DevicePlatform = .windows) -> String? {
        guard let e = error as? CredentialError else { return nil }
        switch e {
        case .serviceUnavailable:
            return "Microsoft isn't returning rotation details for this device right now."
        case .notLapsEnabled where platform == .macOS:
            return "Intune has no admin password for this Mac. It creates one only for Macs enrolled through Automated Device Enrollment."
        case .notLapsEnabled:
            return "No LAPS record for this device yet."
        default:
            return nil
        }
    }
}

// MARK: - view

struct DeviceDetailView: View {
    @StateModel var model: DeviceDetailModel
    @StateObject private var privacy = ScreenPrivacyMonitor()
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.confirmMethod) private var confirm
    @Environment(\.dynamicTypeSize) private var typeSize

    /// Opens the PIM activation sheet. Nil wherever PIM does not apply. In demo data the
    /// shell gives the demo column's screen (`ModuleShell.withDemoActivation`).
    var privilegedSheet: (() -> PrivilegedAccessView)? = nil
    /// The device actions, built by the root when the Settings toggle is on. Nil means the
    /// section explains how to turn them on.
    /// Builds the device actions model, once. A factory and not a model: a model passed in
    /// was rebuilt every time the view above redrew, and the Face ID prompt makes the app
    /// inactive for a moment, which redraws it. The countdown lived on the discarded model,
    /// kept running out of sight, and sent a wipe with no Undo on screen.
    var makeActionsModel: (() -> DeviceActionsModel)? = nil
    var settings: AppSettings = .shared
    /// The activation sheet, up while set, and which button opened it: the refused reveal's
    /// or the device actions', so the screen says which one to go back and try again. One
    /// value, so the first sheet cannot be built from a second value set in the same tap
    /// (review R1-1: a Bool and a separate entry gave the reveal's words to the actions'
    /// button the first time).
    @State private var privilegedSheetEntry: ActivationEntry?

    var body: some View {
        let _ = PerfProbe.body("DeviceDetailView")
        List {
            credentialSection
            fileVaultSection
            bitLockerSection
            detailsSection
            if let makeActionsModel {
                DeviceActionsContainer(
                    make: { [model] in model.linked(makeActionsModel()) },
                    // In demo data the demo's own switch, not the signed-in one (C11-d item 2).
                    activate: privilegedSheet != nil && settings.roleActivationOn(demo: model.isDemo)
                        ? { privilegedSheetEntry = .deviceAction } : nil)
            } else {
                DeviceActionsDisabledSection()
            }
            if let note = model.statusNote {
                Section { Text(note).font(.footnote).foregroundStyle(.secondary) }
            }
        }
        .navigationTitle(model.device.deviceName)
        .navigationBarTitleDisplayMode(.inline)
        // Without this the nav bar is transparent and scrolled content reads through it,
        // which looked like overlapping text at the top of the screen.
        .toolbarBackground(.visible, for: .navigationBar)
        // Hide the whole screen from the app-switcher snapshot while a password is up.
        // Attached here rather than to the Section. A Section re-renders on every form
        // state change, which dismissed a sheet the instant it opened once before.
        .sheet(item: $privilegedSheetEntry) { entry in
            if let privilegedSheet { privilegedSheet().opened(from: entry) }
        }
        .onDisappear {
            // A countdown on this device stops when its screen goes: an action is sent
            // only while its Undo is on screen.
            let id = model.device.id
            Task { await PendingActions.shared.cancel(id) }
        }
        .privacyCover(isProtected: model.revealedSecret != nil || model.revealedBitLockerSecret != nil
                       || model.revealedFileVaultSecret != nil)
        // Drives the countdown, at a half-second cadence so the label never appears to
        // stall, and only while something is visible (OPTIMIZATION-PLAN.md, step H). The
        // window's end is fixed when it opens; this only notices it has passed. A task
        // keyed by visibility outlives the parent's redraws, which re-created the old
        // timer each time, and stops with the window.
        .task(id: model.isCountingDown) {
            guard model.isCountingDown else { return }
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(500))
                model.tick()
            }
        }
        .onChange(of: scenePhase) { _, phase in
            // Revoke on anything other than active. The snapshot is taken during the
            // transition, so waiting for .background is too late.
            if phase != .active { model.revoke(.appBackgrounded) }
            // Then let the model know, so a credential fetched while Face ID had the
            // scene inactive is published once the screen can actually show it. Second,
            // so a revocation of something already visible still wins.
            model.sceneChanged(to: phase)
        }
        .task {
            privacy.onUnsafeCondition = { reason in model.revoke(reason) }
            privacy.start()
            model.isCaptured = privacy.isCaptured
            // Together: neither read needs the other, and the keys used to wait out the
            // management record first.
            async let metadata: Void = model.loadMetadata()
            async let keys: Void = model.loadBitLockerKeys()
            _ = await (metadata, keys)
            #if DEBUG
            // For the scripted screenshot of a reveal: what a tap on Reveal does, so Face
            // ID is still asked for. Demo data only: read through `requested`, a live
            // session started a reveal by itself too (second review, can wait for 2.1).
            if ScreenshotRoute.requestedInDemo == "reveal" { await model.reveal() }
            if ScreenshotRoute.requestedInDemo == "filevault" { await model.revealFileVaultKey() }
            #endif
        }
        .onChange(of: privacy.isCaptured) { _, captured in
            model.isCaptured = captured
        }
        .onDisappear {
            privacy.stop()
            model.leaveScreen()
        }
        .safeAreaInset(edge: .top) {
            if model.isDemo { DemoBanner() }
        }
    }

    // MARK: - password history

    /// Switches between the password versions the tenant keeps.
    ///
    /// **Why this is here at all.** A device that has not checked in since its last
    /// rotation is still using an older password, and a device that stopped checking in is
    /// exactly the one an admin ends up standing at. Without history the app confidently
    /// shows the one password that will not work.
    ///
    /// Absent entirely unless the tenant's LAPS policy keeps history, which is not the
    /// default. Only the SELECTED version is ever rendered; these rows carry dates, never
    /// secrets.
    /// What a version row is called.
    ///
    /// **Not every extra entry is an older password.** Graph's `credentials` collection can
    /// carry entries for DIFFERENT managed accounts, LAPS policy can change
    /// `AdministratorAccountName`, and each account's backups appear in the same collection.
    /// Calling another account's current password "Previous password" would be wrong in a way
    /// that matters: an admin would skip the entry that actually works. So when the account
    /// differs from the newest entry's, the row is named by its ACCOUNT instead of its age.
    private func versionLabel(_ version: DeviceDetailModel.LapsVersionSummary) -> String {
        let currentAccount = model.lapsVersionSummaries.first?.accountName
        if let account = version.accountName, account != currentAccount, !account.isEmpty {
            return account
        }
        return version.isCurrent ? "Current password" : "Previous password"
    }

    @ViewBuilder
    private var versionPicker: some View {
        if model.lapsVersionSummaries.count > 1 {
            ForEach(model.lapsVersionSummaries) { version in
                Button {
                    model.showLapsVersion(version.id)
                } label: {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Image(systemName: version.id == model.visibleLapsVersion
                              ? "largecircle.fill.circle" : "circle")
                            .foregroundStyle(version.id == model.visibleLapsVersion
                                             ? Brand.accent : .secondary)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(versionLabel(version))
                                .font(.subheadline)
                            if let backed = version.backupDateTime {
                                Text("Backed up " + (relative(backed) ?? ""))
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Spacer(minLength: 0)
                    }
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - credential

    @ViewBuilder
    private var credentialSection: some View {
        Section {
            if let secret = model.revealedSecret {
                RevealedCredentialCard(
                    secret: secret,
                    accountName: model.revealedAccountName,
                    // A Mac's account is named in the enrollment profile; Microsoft's
                    // function returns only the password.
                    missingAccountNote: model.device.platform == .macOS
                        ? "The admin account in your enrollment profile"
                        : "Not provided by Microsoft",
                    secondsRemaining: model.secondsRemaining,
                    progress: model.progress,
                    onCopyPassword: { model.copyPassword() },
                    onCopyUsername: { model.copyUsername($0) },
                    onHide: { model.hideNow() }
                )
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
                versionPicker
            } else {
                maskedCard
            }

            // The sign-in line and its button, apart from every other error, so the button is
            // only ever under the line that says why it is there.
            if let line = model.credentialSignInLine {
                Text(line)
                    .font(.footnote)
                    .foregroundStyle(.red)
                SignInAgainButton(signIn: model.credentialSignIn)
            }

            // A password reveal's failure only: a key reveal's shows under BitLocker Recovery
            // Keys (I1c item 1).
            if let error = model.passwordErrorMessage {
                revealFailureRows(error)
            }
        } header: {
            Text("Local Administrator Password")
        } footer: {
            credentialFooter
        }
    }

    /// A failed reveal's line and what goes with it, in the section of the reveal that failed
    /// (`DeviceDetailModel.errorPlace`).
    @ViewBuilder
    private func revealFailureRows(_ error: String) -> some View {
        Text(error)
            .font(.footnote)
            .foregroundStyle(.red)

        // Where an administrator may have to approve the refused reveal's permissions:
        // the link for those two, as the key list hands over its own (I1b). The Reveal
        // control in the same section is the way to try again.
        revealApprovalRows

        // The whole point of the PIM work. The copy above already tells the user
        // Cloud Device Administrator can be activated just-in-time; this turns that
        // sentence into something they can act on without leaving the bench.
        //
        // Shown only when the failure was a missing role AND the user has opted in,
        // because offering an action whose permission was never granted just
        // produces a second failure they cannot act on either.
        if model.lastFailureWasMissingRole,
           privilegedSheet != nil,
           settings.roleActivationOn(demo: model.isDemo) {
            Button {
                privilegedSheetEntry = .refusedReveal
            } label: {
                Label("Activate your role", systemImage: "person.badge.key")
                    .font(.footnote.weight(.medium))
            }
        }
    }

    @ViewBuilder
    private var maskedCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Explain the state that follows a hidden password, so it doesn't look lost.
            // Only when the window held the password: a key's line shows in its own section.
            if let line = model.endedLine(for: .lapsPassword) {
                revealEndedLabel(line)
            }

            if let blocked = model.device.revealBlockedReason {
                explanation(blocked, icon: "info.circle")
            } else if !model.capabilities.supportsReveal {
                explanation(
                    model.capabilities.unavailabilityReason ?? "Not available for this device.",
                    icon: "info.circle"
                )
            } else if model.isCaptured {
                explanation(RevealRevocation.screenRecording.message, icon: "record.circle")
            } else {
                revealButton
            }
        }
        .padding(.vertical, 4)
    }

    private var revealButton: some View {
        Button {
            Task { await model.reveal() }
        } label: {
            HStack {
                Image(systemName: confirm.symbol)
                Text(model.confirming == .lapsPassword ? "Confirming…" : "Reveal password")
                    .fontWeight(.semibold)
                Spacer()
            }
            .padding(.vertical, 4)
        }
        .disabled(model.isWorking)
        .tint(Brand.accent)
    }

    private func explanation(_ text: String, icon: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon).foregroundStyle(.secondary)
            Text(text).font(.footnote).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var credentialFooter: some View {
        VStack(alignment: .leading, spacing: 6) {
            if model.capabilities.supportsReveal && model.device.revealBlockedReason == nil {
                Text("\(confirm.title) confirms it's you before the password is retrieved. It hides again after 60 seconds.")
                if model.capabilities.usesBetaAPI {
                    // Said where the reveal is, not only in Settings: whoever reads this
                    // screen may not be the one who turned the switch on.
                    Text("Mac passwords come from a Microsoft beta API, which can change.")
                }
                // Stated up front, never as a surprise. An admin who discovers the limit
                // while standing at a broken workstation taps reveal again, and every
                // extra tap is another audit event in the customer's tenant.
                if let note = model.remainingRevealsNote {
                    Text(note)
                }
            }
            if let portal = model.portalURL, !model.capabilities.supportsReveal {
                Link("Open this device in Intune", destination: portal)
                    .font(.footnote.weight(.semibold))
            }
        }
    }

    /// Why a window ended, drawn in the section of the item it held.
    @ViewBuilder
    private func revealEndedLabel(_ line: DeviceDetailModel.RevealEndedLine) -> some View {
        if line.isExpiry {
            Label(line.text, systemImage: "clock.badge.checkmark")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        } else {
            Label(line.text, systemImage: "eye.slash.fill")
                .font(.footnote)
                .foregroundStyle(line.isWarning ? .orange : .secondary)
        }
    }

    // MARK: - FileVault

    /// A Mac's FileVault recovery key, while the Mac reveal switch is on. One row, and the
    /// same card as a BitLocker key once revealed.
    @ViewBuilder
    private var fileVaultSection: some View {
        if model.offersFileVaultKey {
            Section {
                if let secret = model.revealedFileVaultSecret {
                    RevealedRecoveryKeyCard(
                        secret: secret,
                        caption: "FileVault personal recovery key",
                        spokenLabel: "FileVault recovery key",
                        secondsRemaining: model.secondsRemaining,
                        progress: model.progress,
                        onCopy: { model.copyFileVaultKey() },
                        onHide: { model.hideNow() }
                    )
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                } else if model.isCaptured, model.endedLine(for: .fileVaultKey)?.text != RevealRevocation.screenRecording.message {
                    explanation(RevealRevocation.screenRecording.message, icon: "record.circle")
                } else if model.isCaptured {
                    EmptyView()
                } else {
                    Button {
                        Task { await model.revealFileVaultKey() }
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "lock.laptopcomputer")
                                .foregroundStyle(.secondary)
                                .frame(width: 24)
                            Text(model.confirming == .fileVaultKey ? "Confirming…" : "Reveal FileVault key")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(Brand.accent)
                            Spacer(minLength: 0)
                            if model.confirming == .fileVaultKey {
                                ProgressView()
                                    .accessibilityLabel("Confirming")
                            } else {
                                Image(systemName: confirm.symbol).foregroundStyle(Brand.accent)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .disabled(model.isWorking)
                    .accessibilityLabel("Reveal the FileVault recovery key")
                    .accessibilityHint("\(confirm.title) confirms it's you first.")
                }

                if let ended = model.endedLine(for: .fileVaultKey) {
                    revealEndedLabel(ended)
                }
                if let line = model.fileVaultSignIn.offer.line {
                    Text(line)
                        .font(.footnote)
                        .foregroundStyle(.red)
                    SignInAgainButton(signIn: model.fileVaultSignIn)
                }
                if let error = model.fileVaultError {
                    Text(error)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            } header: {
                Text("FileVault Recovery Key")
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text("\(confirm.title) confirms it's you before the key is retrieved. It hides again after 60 seconds.")
                    Text("This reads the key Intune escrowed for this Mac through a Microsoft beta API, which can change.")
                    if let note = model.remainingRevealsNote {
                        Text(note)
                    }
                }
            }
        }
    }

    // MARK: - BitLocker

    @ViewBuilder
    private var bitLockerSection: some View {
        // Only Windows devices have BitLocker. Showing an empty section on a Mac would
        // just raise a question with no answer.
        if model.device.platform == .windows {
            Section {
                // A key reveal's failure, at the top of the section, whatever the list below
                // shows (I1c item 1). The list's own failure and its Ask for permission rows
                // are below, as they were. A key reveal's Sign in again shows here too, not
                // under the password (I1d item 1).
                if let line = model.keyRevealSignInLine {
                    Text(line)
                        .font(.footnote)
                        .foregroundStyle(.red)
                    SignInAgainButton(signIn: model.keyRevealSignIn)
                }
                if let error = model.bitLockerRevealErrorMessage {
                    revealFailureRows(error)
                }
                if !model.device.hasEntraDeviceIdentity {
                    explanation(
                        "This device isn't joined to Microsoft Entra ID, so no recovery keys are backed up to it.",
                        icon: "info.circle"
                    )
                } else if model.isLoadingKeys || !model.keysRead {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Loading recovery keys…").font(.footnote).foregroundStyle(.secondary)
                    }
                } else if model.bitLockerListNeedsPermission {
                    bitLockerPermissionRows
                } else if let error = model.bitLockerListError {
                    explanation(error, icon: "exclamationmark.triangle")
                    if model.bitLockerListSessionEnded, model.offersSignInAfterEnd {
                        // Microsoft ended the session: the sign-in, as the session check
                        // gives it, not a dead end (fix 5b).
                        Button("Sign in") { Task { await model.signInAfterSessionEnded() } }
                            .accessibilityHint("Goes to the sign-in screen, which says why, then opens Microsoft's sign-in.")
                    }
                    SignInAgainButton(signIn: model.keysSignIn)
                } else if model.bitLockerKeys.isEmpty {
                    explanation(
                        "No BitLocker recovery keys are backed up for this device. If the disk is encrypted, check that your policy escrows keys to Microsoft Entra ID.",
                        icon: "info.circle"
                    )
                } else {
                    ForEach(model.bitLockerKeys) { key in
                        bitLockerRow(key)
                    }
                    // A tappable link belongs in the section body, not the footer, where
                    // it looked orphaned between two sections.
                    if let portal = model.portalURL {
                        Link(destination: portal) {
                            Label("Open this device in Intune", systemImage: "arrow.up.right.square")
                        }
                    }
                }
            } header: {
                Text("BitLocker Recovery Keys")
            } footer: {
                bitLockerFooter
            }
        }
    }

    /// The organization has not granted the list permission. Says so, and asks for it only
    /// when the button is tapped; where an administrator may have to approve, hands over the
    /// link for the two BitLocker permissions, as the organization switcher hands over its own.
    @ViewBuilder
    private var bitLockerPermissionRows: some View {
        explanation(DeviceDetailModel.bitLockerNotAllowed, icon: "lock.shield")
        Button {
            Task { await model.askForBitLockerListPermission() }
        } label: {
            HStack(spacing: 10) {
                Label("Ask for permission", systemImage: "key")
                Spacer(minLength: 0)
                if model.isAskingForBitLockerPermission {
                    ProgressView()
                        .accessibilityLabel("Asking")
                }
            }
        }
        .disabled(model.isAskingForBitLockerPermission)
        .accessibilityLabel("Ask for permission to read BitLocker recovery key details")
        .accessibilityHint("Opens Microsoft's permission screen for this one permission.")
        if let note = model.bitLockerPermissionNote {
            explanation(note, icon: "exclamationmark.triangle")
        }
        if model.bitLockerApprovalInEntraShown {
            Text(SignInView.organizationApprovalLine)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        if let url = model.bitLockerApprovalURL {
            Text("An administrator can approve it for everyone in your organization from this link. It asks for the two BitLocker permissions and nothing else.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            ShareLink(item: url, message: Text("Please approve TenantKeep On-Call reading BitLocker recovery keys in our organization. This link asks for those two permissions only.")) {
                Label("Send the approval link to an administrator", systemImage: "square.and.arrow.up")
            }
            .accessibilityLabel("Send the approval link to an administrator")
            Link(destination: url) {
                Label("Open the approval page", systemImage: "safari")
            }
            .accessibilityLabel("Open the approval page")
        }
    }

    /// Under a refused reveal's line: where an administrator may have to approve, the approval
    /// link for that reveal's two permissions and nothing more, or under the organization's
    /// own app registrations where its administrator grants consent.
    @ViewBuilder
    private var revealApprovalRows: some View {
        if let area = model.revealApprovalArea {
            if model.revealApprovalInEntraShown {
                Text(SignInView.organizationApprovalLine)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let url = model.revealApprovalURL {
                let words = Self.revealApprovalWords(area)
                Text("An administrator can approve it for everyone in your organization from this link. It asks for the two \(words.permissions) permissions and nothing else.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                ShareLink(item: url, message: Text("Please approve TenantKeep On-Call reading \(words.reading) in our organization. This link asks for those two permissions only.")) {
                    Label("Send the approval link to an administrator", systemImage: "square.and.arrow.up")
                }
                .accessibilityLabel("Send the approval link for \(words.reading) to an administrator")
                Link(destination: url) {
                    Label("Open the approval page", systemImage: "safari")
                }
                .accessibilityLabel("Open the approval page for \(words.reading)")
            }
        }
    }

    /// What a reveal's approval rows call its permissions, and what they read.
    static func revealApprovalWords(_ area: DeviceDetailModel.RevealApprovalArea) -> (permissions: String, reading: String) {
        switch area {
        case .windowsLapsPassword: return ("Windows LAPS", "Windows LAPS passwords")
        case .bitLockerKeys: return ("BitLocker", "BitLocker recovery keys")
        }
    }

    @ViewBuilder
    private func bitLockerRow(_ key: BitLockerKeyInfo) -> some View {
        if case .bitLockerKey(let revealedId) = model.revealedItem,
           revealedId == key.id,
           let secret = model.revealedBitLockerSecret {
            RevealedRecoveryKeyCard(
                secret: secret,
                info: key,
                secondsRemaining: model.secondsRemaining,
                progress: model.progress,
                onCopy: { model.copyBitLockerKey() },
                onHide: { model.hideNow() }
            )
            .listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
        } else {
            Button {
                Task { await model.revealBitLockerKey(key) }
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: key.volumeType == .operatingSystemVolume
                          ? "internaldrive.fill" : "externaldrive.fill")
                        .foregroundStyle(.secondary)
                        .frame(width: 24)
                    VStack(alignment: .leading, spacing: 2) {
                        // Accent, deliberately: a tinted title is how iOS signals an
                        // action row. The metadata beneath stays secondary so the row
                        // doesn't become a single block of orange.
                        Text(key.volumeType.displayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Brand.accent)
                        HStack(spacing: 6) {
                            // The prefix matches the key identifier BitLocker shows on
                            // the recovery screen, which is how you tell several keys apart.
                            Text("ID \(key.shortIdentifier)")
                                .font(Brand.data(11))
                            if let created = key.createdDateTime {
                                Text("· backed up \(relative(created) ?? "")")
                                    .font(.caption2)
                            }
                        }
                        .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                    if model.confirming == .bitLockerKey(id: key.id) {
                        ProgressView()
                            .accessibilityLabel("Confirming")
                    } else {
                        Image(systemName: confirm.symbol).foregroundStyle(Brand.accent)
                    }
                }
            }
            .buttonStyle(.plain)   // stops the tint bleeding onto the metadata line
            .disabled(model.isWorking || model.isCaptured)
            if let ended = model.endedLine(for: .bitLockerKey(id: key.id)) {
                revealEndedLabel(ended)
            }
        }
    }

    /// The upfront disclosure about what TenantKeep deliberately cannot do.
    @ViewBuilder
    private var bitLockerFooter: some View {
        VStack(alignment: .leading, spacing: 8) {
            if model.device.platform == .windows && model.device.hasEntraDeviceIdentity {
                Text("\(confirm.title) confirms it's you before a key is retrieved. Each retrieval is recorded in your tenant's audit log.")
            }
            // Stated plainly and always, not buried. TenantKeep asking for LESS than it
            // could is a feature worth naming, and an admin should learn the tradeoff
            // here rather than discovering it at a broken machine.
            Label {
                if model.actionsEnabled {
                    Text("Key rotation is under Actions below. It is queued and applies at the device's next Intune check-in.")
                } else if ManagedConfigStore.shared.config.isDisabled("deviceActions") {
                    Text("Reading keys needs no write permission. Your organization has turned off device actions here, so rotate keys from the Intune admin center.")
                } else {
                    Text("Reading keys needs no write permission. Rotating them does: turn on **Allow device actions** in Settings, under Actions and Permissions, or rotate from the Intune admin center.")
                }
            } icon: {
                Image(systemName: model.actionsEnabled ? "lock.open" : "lock.shield")
            }
            .font(.footnote)
        }
    }

    // MARK: - details

    private var detailsSection: some View {
        Section("Device") {
            DataRow(label: "Name", value: model.device.deviceName)
            DataRow(label: "Platform", value: platformText, monospaced: false)
            osVersionRow
            // `primaryUserLabel`, the same field the device row shows, so a name that
            // appears in the list does not turn back into an address one tap later. This
            // row read `userPrincipalName` directly and so ignored display names entirely
            // Found on device.
            //
            // The UPN then follows on its own line whenever a name is displayed above it.
            // It is the sign-in identifier an admin pastes into a ticket, so showing the
            // friendlier label must not cost them the address; when there is no display
            // name the label IS the UPN and the second row omits itself.
            DataRow(
                label: "Primary user",
                value: model.device.primaryUserLabel,
                monospaced: model.device.userDisplayName == nil)
            if model.device.userDisplayName != nil {
                DataRow(label: "Sign-in name", value: model.device.userPrincipalName)
            }
            DataRow(label: "Model", value: model.device.model, monospaced: false)
            DataRow(label: "Serial", value: model.device.serialNumber)
            DataRow(label: "Compliance", value: model.device.complianceState?.capitalized, monospaced: false)
            DataRow(label: "Last check-in", value: relative(model.device.lastSyncDateTime), monospaced: false)
            DataRow(label: "Last rotated", value: relative(model.metadata?.lastRotationDateTime), monospaced: false)
            DataRow(label: "Intune ID", value: model.device.id)
            DataRow(label: "Entra device ID", value: model.device.entraDeviceId ?? "None")
        }
    }

    /// Leads with the release name admins actually use, and keeps the build below it,
    /// because the build is what you need to verify a patch level. When the build is
    /// unknown to the table, this shows the raw version alone rather than guessing.
    @ViewBuilder
    private var osVersionRow: some View {
        if model.device.platform == .windows,
           let friendly = WindowsRelease.friendlyName(osVersion: model.device.osVersion) {
            // Label above value at the accessibility sizes, as DataRow does.
            if typeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 2) {
                    osVersionLabel
                    osVersionValue(friendly)
                }
            } else {
                HStack(alignment: .firstTextBaseline) {
                    osVersionLabel.frame(width: 116, alignment: .leading)
                    osVersionValue(friendly)
                    Spacer(minLength: 0)
                }
            }
        } else {
            DataRow(label: "OS version", value: model.device.osVersion)
        }
    }

    private var osVersionLabel: some View {
        Text("OS version")
            .textCase(.uppercase)
            .font(Brand.fieldLabel)
            .foregroundStyle(.secondary)
    }

    private func osVersionValue(_ friendly: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(friendly)
                .font(.subheadline)
            if let raw = model.device.osVersion {
                Text(raw)
                    .font(Brand.data(12))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
    }

    private var platformText: String {
        switch model.device.platform {
        case .windows: return "Windows"
        case .macOS: return "macOS"
        case .other: return model.device.operatingSystemRaw ?? "Other"
        }
    }

    private func relative(_ date: Date?) -> String? {
        guard let date else { return nil }
        return RelativeDates.full(date)
    }
}

// MARK: - the revealed card (the signature moment)

/// The one place boldness is spent. Everything else on this screen is quiet.
///
/// The password is rendered INSIDE `withValue`, so the plaintext never becomes a stored
/// property. Text selection is deliberately off: selection would allow a copy that
/// bypasses the expiring, local-only clipboard path.
struct RevealedCredentialCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let secret: SensitiveValue
    let accountName: String?
    /// Shown in place of a name Microsoft did not return.
    var missingAccountNote = "Not provided by Microsoft"
    let secondsRemaining: Int
    let progress: Double
    let onCopyPassword: () -> Void
    let onCopyUsername: (String) -> Void
    let onHide: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            RevealCardHeader { usernameField } countdown: { countdown }

            passwordField

            RevealButtons(onCopy: onCopyPassword, onHide: onHide)
        }
        .padding(18)
        .background(Brand.field)
        .clipShape(RoundedRectangle(cornerRadius: 14))
        .padding(.vertical, 6)
    }

    /// The account name is half the credential, you cannot sign in with a password
    /// alone, and LAPS account names vary by policy (Administrator, LapsAdmin, a custom
    /// name). It gets its own labelled, copyable field rather than a caption.
    ///
    /// When Graph doesn't return one, say so. Guessing "Administrator" would be a
    /// plausible-looking wrong answer, which is worse than an honest gap.
    @ViewBuilder
    private var usernameField: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("USERNAME")
                .font(Brand.fieldLabel)
                .foregroundStyle(Brand.mist)
            if let accountName, !accountName.isEmpty {
                HStack(spacing: 8) {
                    Text(accountName)
                        .font(Brand.data(17, weight: .medium))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                    Button {
                        onCopyUsername(accountName)
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.footnote)
                            .foregroundStyle(Brand.mist)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Copy username")
                }
            } else {
                Text(missingAccountNote)
                    .font(.footnote)
                    .foregroundStyle(Brand.mist)
            }
        }
    }

    /// The password. Rendered INSIDE `withValue`, so the plaintext never becomes a
    /// stored property. Selection is off: it would allow a copy that bypasses the
    /// expiring, local-only clipboard path.
    private var passwordField: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("PASSWORD")
                .font(Brand.fieldLabel)
                .foregroundStyle(Brand.mist)
            // A card SwiftUI still holds after Hide can be drawn again by an environment change
            // (text size, appearance). The value is gone by then; reading it would trap.
            if !secret.isWiped {
                secret.withValue { value in
                    Text(value)
                        .font(Brand.data(23, weight: .semibold))
                        .foregroundStyle(.white)
                        .textSelection(.disabled)
                        .minimumScaleFactor(0.6)
                        .lineLimit(2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityLabel("Local administrator password")
                }
            }
        }
    }

    /// The signature element: a pit-timer countdown. Functional first, an admin needs
    /// to know how long they have before it disappears mid-transcription.
    private var countdown: some View {
        CountdownRing(secondsRemaining: secondsRemaining, progress: progress)
    }
}

// MARK: - revealed recovery key card

/// A BitLocker recovery key is 48 digits in eight hyphenated groups, far too long to
/// read as one line on a phone. It is chunked into two rows of four groups, which is how
/// people actually read them off a screen while typing into a recovery prompt.
///
/// Same guarantees as the password card: rendered inside `withValue` so the plaintext is
/// never a stored property, and selection disabled so a copy can't bypass the expiring,
/// local-only clipboard.
struct RevealedRecoveryKeyCard: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var typeSize
    let secret: SensitiveValue
    /// The line under RECOVERY KEY: a BitLocker key's volume and ID, or what a FileVault key is.
    let caption: String
    /// What VoiceOver calls the key.
    let spokenLabel: String
    let secondsRemaining: Int
    let progress: Double
    let onCopy: () -> Void
    let onHide: () -> Void

    /// A BitLocker key.
    init(secret: SensitiveValue, info: BitLockerKeyInfo, secondsRemaining: Int, progress: Double,
         onCopy: @escaping () -> Void, onHide: @escaping () -> Void) {
        self.init(secret: secret,
                  caption: "\(info.volumeType.displayName) · ID \(info.shortIdentifier)",
                  spokenLabel: "BitLocker recovery key",
                  secondsRemaining: secondsRemaining, progress: progress, onCopy: onCopy, onHide: onHide)
    }

    /// Any other recovery key, a Mac's FileVault key.
    init(secret: SensitiveValue, caption: String, spokenLabel: String, secondsRemaining: Int, progress: Double,
         onCopy: @escaping () -> Void, onHide: @escaping () -> Void) {
        self.secret = secret
        self.caption = caption
        self.spokenLabel = spokenLabel
        self.secondsRemaining = secondsRemaining
        self.progress = progress
        self.onCopy = onCopy
        self.onHide = onHide
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            RevealCardHeader {
                VStack(alignment: .leading, spacing: 2) {
                    Text("RECOVERY KEY")
                        .font(Brand.fieldLabel)
                        .foregroundStyle(Brand.mist)
                    Text(caption)
                        .font(.caption)
                        .foregroundStyle(Brand.mist)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } countdown: {
                CountdownRing(secondsRemaining: secondsRemaining, progress: progress)
            }

            // Same as the password card: a held card redrawn after Hide draws nothing.
            if !secret.isWiped {
                secret.withValue { value in
                    VStack(alignment: .leading, spacing: 6) {
                        // Two groups to a line at the accessibility sizes: four did not fit even
                        // scaled down, and a key cut to an ellipsis cannot be typed in.
                        // Keyed by position: two lines of a key can read the same, and the key
                        // does not change while it is shown.
                        let rows = Self.rows(from: value, groupsPerRow: typeSize.isAccessibilitySize ? 2 : 4)
                        ForEach(rows.indices, id: \.self) { index in
                            Text(rows[index])
                                .font(Brand.data(17, weight: .semibold))
                                .foregroundStyle(.white)
                                .textSelection(.disabled)
                                .minimumScaleFactor(typeSize.isAccessibilitySize ? 0.5 : 0.7)
                                .lineLimit(1)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityLabel(spokenLabel)
                }
            }

            RevealButtons(onCopy: onCopy, onHide: onHide)
        }
        .padding(18)
        .background(Brand.field)
        .clipShape(RoundedRectangle(cornerRadius: 14))
        .overlay {
            RoundedRectangle(cornerRadius: 14)
                .strokeBorder(Brand.cardBorder(for: colorScheme), lineWidth: 1)
        }
        .padding(.vertical, 6)
    }

    /// Splits a hyphenated key into rows of four groups. Falls back to one row for any
    /// format that doesn't match, rather than mangling it.
    static func rows(from key: String, groupsPerRow: Int = 4) -> [String] {
        let groups = key.split(separator: "-").map(String.init)
        guard groups.count > groupsPerRow else { return [key] }
        return stride(from: 0, to: groups.count, by: groupsPerRow).map { start in
            groups[start..<min(start + groupsPerRow, groups.count)].joined(separator: "-")
        }
    }
}

// MARK: - shared countdown

/// The signature element, shared by both credential cards: a pit-timer countdown.
///
/// Functional before decorative, an admin mid-transcription needs to know how long is
/// left before the value disappears.
struct CountdownRing: View {
    let secondsRemaining: Int
    let progress: Double
    /// Grows with Dynamic Type, so the number inside is never cut to an ellipsis.
    @ScaledMetric(relativeTo: .subheadline) private var size: CGFloat = 44

    var body: some View {
        ZStack {
            Circle().stroke(Brand.mist.opacity(0.25), lineWidth: 3)
            Circle()
                .trim(from: 0, to: max(0.001, 1 - progress))
                .stroke(Brand.accentOnField, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                .rotationEffect(.degrees(-90))
            Text("\(secondsRemaining)")
                .font(Brand.data(15, weight: .semibold))
                .foregroundStyle(.white)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.6)
        }
        .frame(width: size, height: size)
        .animation(.linear(duration: 0.5), value: progress)
        .accessibilityLabel("\(secondsRemaining) seconds until this hides")
    }
}

/// Copy and Hide under a revealed credential. Side by side, or stacked at the accessibility
/// text sizes, where side by side cut both labels to an ellipsis.
struct RevealButtons: View {
    let onCopy: () -> Void
    let onHide: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 10))
        layout {
            Button(action: onCopy) {
                // The icon's color by name: in a list row it takes the tint, which is the
                // button's own fill.
                Label { Text("Copy") } icon: { Image(systemName: "doc.on.doc").foregroundStyle(.white) }
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .tint(Brand.accentOnField)

            Button(action: onHide) {
                Label("Hide", systemImage: "eye.slash")
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
            }
            .buttonStyle(.bordered)
            .tint(Brand.mist)
        }
    }
}

/// A revealed card's top line: what it is on the left and the countdown on the right, or the
/// countdown above it at the accessibility text sizes, where side by side squeezed the left
/// side to an ellipsis.
struct RevealCardHeader<Title: View, Countdown: View>: View {
    let title: Title
    let countdown: Countdown
    @Environment(\.dynamicTypeSize) private var typeSize

    init(@ViewBuilder title: () -> Title, @ViewBuilder countdown: () -> Countdown) {
        self.title = title()
        self.countdown = countdown()
    }

    var body: some View {
        if typeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 12) {
                countdown
                title
            }
        } else {
            HStack(alignment: .top) {
                title
                Spacer(minLength: 12)
                countdown
            }
        }
    }
}
