import AppKit
import AuthKit
import AuthKitMSAL
import DiagnosticsKit
import FeedbackKit
import InventoryKit
import PrivilegedAccessKit
import TenantPulseKit

/// The Mac menu's state. One signed-in session, or the demo, or nothing.
@MainActor
@Observable
final class MacModel {
    nonisolated deinit {} // app-test-check.sh
    enum Mode: Equatable { case signedOut, demo, live }

    private(set) var mode: Mode = .signedOut
    private(set) var account: AdminAccount?
    private(set) var sessionCheckedAt: Date?
    private(set) var sessionProblem: String?
    private(set) var busy = false
    /// True from launch until `start()` has finished restoring the last session. No Sign in
    /// is offered meanwhile, as on the iPhone: a sign-in begun while the restore is still
    /// asking Microsoft was removed again when the restore found that session ended, and
    /// one that finished first was removed by it (fix 4's third review, R3-1). The restore
    /// is given a time limit (`MenuBarCheck.restoreLimit`), so this ends (fix 6).
    private(set) var restoring: Bool = false
    /// Any change of the line takes the approval link with it, so the link is shown only
    /// beside the sign-in line it was given with.
    var message: String? { didSet { approvalLink = nil } }
    /// Microsoft's approval page for the organization, beside a sign-in line about the
    /// organization's approval (`MenuBarSignInFailure`), as the iPhone's banner offers it.
    private(set) var approvalLink: URL?
    /// The organization turned this app off on its Macs. Nothing is signed in or read.
    private(set) var turnedOffByOrganization = false

    /// What an organization set for this app on a Mac it manages: a managed preference for
    /// `com.kainor.tenantkeep.menubar`, delivered by a configuration profile (in Intune, a
    /// preference file for that domain). Only a value the organization forced counts, so a
    /// value somebody wrote with `defaults` changes nothing. Like the iPhone app's policy,
    /// it can only take away: turn the app off, or keep it to one organization.
    struct Policy: Equatable {
        /// `menuBar.disabled`: this app is not to be used on the organization's Macs.
        var disabled = false
        /// `tenant.pin`: the one organization this app may be signed in to.
        var tenantPin: String?
        /// `modules.disabled`: the modules the organization turned off, the iPhone app's own
        /// key. The menu bar app has one of them, `privilegedAccess`, its Roles view. Before
        /// the second review's follow-up (2026-11-24) the Mac activated roles that the
        /// organization had turned off on the phone, as the watch did (R2-3).
        var modulesDisabled: Set<String> = []
        /// `signIn.tenantId`, `signIn.readClientId` and `signIn.writeClientId`: the
        /// organization's own app registrations, the iPhone app's keys, with the same clash
        /// rule against this Mac's `tenant.pin` (A3). Absent unless one of them is forced.
        var signIn: ManagedSignIn = .absent
        /// `feedback.disabled`, the iPhone app's own key: Send Feedback offers email only, as
        /// the iPhone's does (F6b). On the Mac it is email only anyway (`MacFeedback`), so the
        /// key changes which reason the window gives.
        var feedbackDisabled = false

        static let disabledKey = "menuBar.disabled"
        static let feedbackDisabledKey = "feedback.disabled"
        static let tenantPinKey = "tenant.pin"
        static let modulesDisabledKey = "modules.disabled"
        static let signInKeys = (tenantId: "signIn.tenantId", read: "signIn.readClientId", write: "signIn.writeClientId")

        var privilegedAccessOff: Bool { modulesDisabled.contains("privilegedaccess") }

        /// `value` returns a key's value only when the organization forced it.
        init(forced value: (String) -> Any?) {
            disabled = Self.flag(value(Self.disabledKey))
            feedbackDisabled = Self.flag(value(Self.feedbackDisabledKey))
            if let pin = (value(Self.tenantPinKey) as? String)?.trimmingCharacters(in: .whitespaces).lowercased(),
               UUID(uuidString: pin) != nil {
                tenantPin = pin
            }
            // An array of names, or one string with commas, as the iPhone app takes it.
            let names: [String]
            switch value(Self.modulesDisabledKey) {
            case let list as [String]: names = list
            case let text as String:   names = text.split(separator: ",").map(String.init)
            default:                   names = []
            }
            modulesDisabled = Set(names.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty })
            // A value of another type than text arrives as its description, which never
            // passes as a tenant or a client ID, so it is refused rather than ignored.
            func text(_ key: String) -> String? {
                value(key).map { ($0 as? String) ?? String(describing: $0) }
            }
            signIn = .reading(tenantId: text(Self.signInKeys.tenantId), readClientId: text(Self.signInKeys.read),
                              writeClientId: text(Self.signInKeys.write), tenantPin: tenantPin)
        }

        /// A forced true or false: a Bool, a number, or the text true, yes or 1. Anything else
        /// is false, so a key that cannot be read takes nothing away.
        static func flag(_ raw: Any?) -> Bool {
            switch raw {
            case let flag as Bool:     return flag
            case let text as String:   return ["true", "yes", "1"].contains(text.trimmingCharacters(in: .whitespaces).lowercased())
            case let number as NSNumber: return number.boolValue
            default:                   return false
            }
        }

        static let privilegedAccessOffMessage = "Your organization has turned off Privileged Access in TenantKeep."

        static func current() -> Policy {
            let app = (Bundle.main.bundleIdentifier ?? "com.kainor.tenantkeep.menubar") as CFString
            return Policy { key in
                CFPreferencesAppValueIsForced(key as CFString, app) ? CFPreferencesCopyAppValue(key as CFString, app) : nil
            }
        }

        /// Whether an account from `tenant` may stay signed in.
        func allows(tenant: String) -> Bool {
            tenantPin.map { $0 == tenant.lowercased() } ?? true
        }
    }

    // Devices
    /// What is typed. The results follow it once typing pauses.
    var query = "" {
        didSet { if query != oldValue { scheduleResults() } }
    }
    /// Every device loaded, in name order.
    private(set) var devices: [ManagedDeviceSummary] = []
    /// The first dozen matches, kept rather than worked out on every redraw of the menu.
    private(set) var results: [ManagedDeviceSummary] = []
    private(set) var devicesLoading = false
    private(set) var devicesError: String?
    /// The read stopped on a failure with devices still to read (`MenuBarDeviceList`).
    private(set) var devicesUnfinished = false

    // Roles
    /// What the Roles view lists and says, kept as the iPhone keeps it (C3b).
    private(set) var roles = MenuBarRoles()
    var eligible: [EligibleAccess] { roles.eligible }
    private(set) var rolesLoading = false
    var rolesError: String? { roles.line }

    // Pulse
    private(set) var degraded: [String] = []
    private(set) var expiringSoon: Int?
    private(set) var secureScorePercent: Int?
    private(set) var pulseError: String?

    /// The three reads that can be refused with a claims challenge, each with its own offer
    /// of Sign in again (fix 2, CAE-PLAN.md, section 6; `SignInRenewalOffer` in AuthKit).
    enum RenewableRead: Hashable, CaseIterable { case devices, roles, pulse }
    private(set) var signInOffers: [RenewableRead: SignInRenewalOffer] = [:]
    /// Why the last Sign in again for a read did not finish.
    private(set) var signInNotes: [RenewableRead: String] = [:]

    @ObservationIgnored private var auth: MSALAuthManager?
    /// The session check, and what is done with its answer (fix 6, `MenuBarSession` in
    /// AuthKit). Made with the sign-in manager.
    @ObservationIgnored private var session: MenuBarSession?
    /// The session shown, by the process ledger's count: Microsoft's end of it, heard by any
    /// request, is told apart from a sign-out.
    @ObservationIgnored private var showingSession = 0
    @ObservationIgnored private var sessionEndObserver: NSObjectProtocol?
    /// Counts the sessions this model has let go of. A read still out when one ends puts
    /// nothing of it back on screen.
    @ObservationIgnored private var generation = 0
    /// The signed-in session's one connection, which its device inventory, Graph client and
    /// Privileged Access service send through (`MenuBarLiveConnection`). One let go of is
    /// ended, by `forgetSession()` or by a new session in its place, as the iPhone ends
    /// `LiveSession`'s (L4). Nil in demo and signed out.
    @ObservationIgnored private var live: MenuBarLiveConnection? {
        didSet { if let old = oldValue, old !== live { old.end() } }
    }
    /// The session's device list, and where Try again carries on from (Q17).
    @ObservationIgnored private var deviceList: MenuBarDeviceList?
    @ObservationIgnored private var pulse: (any TenantPulseProviding)?
    @ObservationIgnored private var privileged: PrivilegedAccessService?
    /// Demo data's eligible access, in place of `privileged`, never beside it: it holds no
    /// sign-in and sends nothing. A `DemoPrivilegedAccessProvider`, or a test's stand-in
    /// (`init(demoInventory:privileged:)`).
    @ObservationIgnored private var demoPrivileged: (any PrivilegedAccessProviding)?
    /// The one device read running, and what a second request for one does meanwhile
    /// (`MenuBarDeviceReads`): it waits rather than paging the tenant again beside it, a
    /// Refresh after a carry-on reads from the top once that ends, and a read of a session
    /// let go of is not waited for (Q23).
    @ObservationIgnored private let deviceReads = MenuBarDeviceReads()
    /// Set once the Devices tab has been opened. Until then a menu bar app that runs for
    /// days holds no copy of the tenant's devices.
    @ObservationIgnored private var devicesWanted = false
    @ObservationIgnored private var resultsTask: Task<Void, Never>?
    /// Reads the session line and service health every fifteen minutes, so the icon is not
    /// left showing the state at launch for days. The system's scheduler, which waits out
    /// sleep. Not the session check, which asks only when the menu opens and before an
    /// activation (fix 6).
    @ObservationIgnored private var statusRefresher: NSBackgroundActivityScheduler?
    @ObservationIgnored private var statusCheckedAt: Date?
    /// Whether this session has read which app the organization approved for role activation.
    @ObservationIgnored private var activationRouteSettled = false

    /// The same app registrations as the iPhone and iPad app, with this app's own
    /// redirect, which the read and role activation registrations list for this bundle id.
    static let authConfiguration = AuthConfiguration(
        redirectUri: "msauth." + (Bundle.main.bundleIdentifier ?? "com.kainor.tenantkeep.menubar") + "://auth")

    /// What the organization forces on this Mac now (`Policy.current()`). A test stands in
    /// for it.
    @ObservationIgnored var policyNow: () -> Policy = { Policy.current() }
    /// The source every sign-in and token request uses (`RegistrationsInUse`, in this app's
    /// own defaults). It changes only once nobody is signed in and every sign-in cache is
    /// empty: at launch, at a sign-in, or when the person confirms a change (A7). A test
    /// gives its own.
    @ObservationIgnored var registrationsInUse: RegistrationsInUse = .standard
    /// Where a configuration entered on this Mac is kept: this app's own UserDefaults, as the
    /// iPhone keeps one (A1), never a Keychain item. A test gives its own.
    @ObservationIgnored var registrationStore: any OrganizationRegistrationStoring = OrganizationRegistrationStore.standard
    /// The token requests the process has with Microsoft, which a change waits for, and how
    /// long it waits (A3's rule, as on the iPhone). A test gives its own.
    @ObservationIgnored var tokenRequests: TokenRequestsInFlight = .process
    @ObservationIgnored var tokenRequestsLimit: Duration = .seconds(20)

    /// Whose app registrations this Mac signs in through now, for its sign-in manager, its
    /// approval link and its approval lookup: the source in use.
    var registrations: RegistrationSource { registrationsInUse.source }

    /// Whose app registrations the configuration asks for: the organization's own when its
    /// managed preferences force any `signIn.` key (Kainor's when those cannot be used), and
    /// otherwise the configuration entered on this Mac, otherwise Kainor's (A3, A7). It
    /// becomes `registrations` once nobody is signed in and every cache is emptied.
    var wantedRegistrations: RegistrationSource {
        .choosing(managed: policyNow().signIn, entered: registrationStore.load())
    }

    /// True from the start of a change of app registrations to its end. No sign-in is
    /// started meanwhile.
    private(set) var changingRegistrations = false
    /// Counts the changes made here, so what the menu shows of `registrations` is drawn again
    /// after one (`registrationsShown`).
    private(set) var registrationChanges = 0
    /// What the menu shows about whose app registrations are in use, the lock and its reason.
    var registrationsSetting: MacRegistrationsSetting {
        MacRegistrationsSetting(inUse: registrationsShown, managed: policyNow().signIn, wanted: wantedRegistrations)
    }

    /// `registrations`, read so that the menu is drawn again after a change here.
    var registrationsShown: RegistrationSource {
        _ = registrationChanges
        return registrations
    }

    /// The source a policy asks for when nothing is entered on this Mac: its `signIn.` keys,
    /// or Kainor's.
    static func source(for policy: Policy) -> RegistrationSource {
        .choosing(managed: policy.signIn, entered: nil)
    }

    /// At launch, before the restore, and at a sign-in, before it asks Microsoft: when the
    /// source wanted is not the one the caches were last filled under (`inUse`, kept in this
    /// app's defaults), every cache is emptied first, so an account signed in through the app
    /// the organization has left is neither restored nor left where no sign-out reaches it.
    /// Put in use only once the caches are empty; otherwise the next launch or sign-in tries
    /// again, and requests keep the source in use.
    static func settleRegistrations(_ wanted: RegistrationSource, inUse: RegistrationsInUse,
                                    forget: () async -> Bool) async {
        guard inUse.source != wanted else { return }
        if await forget() { inUse.adopt(wanted) }
    }

    /// What an activation says under the organization's own app registrations with no write
    /// app.
    static let noWriteAppLine = "Your organization's app registrations for TenantKeep have no write app, so roles can't be activated here. Your organization can add one."

    /// What the menu says beside a sign-in line about the organization's approval, under the
    /// organization's own app registrations, where no approval link is offered: the iPhone's
    /// `SignInView.organizationApprovalLine` (A5b, A7b R1-2). Kept in PrivilegedAccessKit, where
    /// a role activation's sign-in under the organization's write app says it too (A7d).
    static let organizationApprovalLine = MenuBarActivation.organizationApprovalLine

    /// How many sign-ins have begun here, so a line about a change of app registrations is
    /// shown only until the next sign-in (`MacRegistrationFlow.finished`, A7b R1-6).
    private(set) var signInsBegun = 0

    /// What the menu says when the launch's restore did not finish within its time limit.
    static let restoreCutShortLine = "Microsoft didn't answer in time to restore your sign-in, so this Mac starts signed out. Sign in to carry on."

    var attention: Bool { !degraded.isEmpty || sessionProblem != nil }

    private func scheduleResults() {
        resultsTask?.cancel()
        resultsTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled else { return }
            self?.updateResults()
        }
    }

    private func updateResults() {
        results = Array(DeviceSearch.filter(devices, query: query).prefix(12))
    }

    /// `demo` is for previews; the app itself starts signed out or restores a session.
    init(demo: Bool = false) {
        if demo {
            enterDemo()
        } else if Self.hostsTests {
            // Hosting TenantKeepMacTests: nothing is restored, so a test run never reads this
            // Mac's own sign-in or sends anything to Microsoft. The tests make their own models.
        } else {
            restoring = true
            Task { await start() }
        }
    }

    /// True when this process is the host of an XCTest run. Debug builds only: a Release
    /// build always restores.
    static var hostsTests: Bool {
        #if DEBUG
        let environment = ProcessInfo.processInfo.environment
        return environment["XCTestConfigurationFilePath"] != nil || environment["XCTestSessionIdentifier"] != nil
        #else
        return false
        #endif
    }

    #if DEBUG
    /// TenantKeepMacTests only: demo mode, reading devices from `inventory` and eligible
    /// access from `privileged`, and service health from `pulse` when one is given. Nothing is
    /// read until a test asks and no status timer runs, so each test decides every read.
    init(demoInventory inventory: any DeviceInventoryProviding, privileged: any PrivilegedAccessProviding,
         pulse demoPulse: (any TenantPulseProviding)? = nil) {
        mode = .demo
        account = AdminAccount(id: "demo", tenantId: "demo", username: "demo@demo.example", objectId: "demo")
        deviceList = MenuBarDeviceList(inventory: inventory)
        demoPrivileged = privileged
        pulse = demoPulse
        keepRegistrationsInMemory()
        diagnostics = DiagnosticsRecorder()
    }

    /// Nothing of a test's app registrations reaches this Mac's defaults, and nothing kept
    /// there reaches a test: Kainor's in use and nothing entered, until a test says otherwise.
    private func keepRegistrationsInMemory() {
        registrationsInUse = RegistrationsInUse(defaults: nil)
        registrationStore = OrganizationRegistrationStore.none
        checksPassed = RegistrationChecksPassed(defaults: nil)
    }

    /// TenantKeepMacTests only: a live session whose readers `useSession` makes on
    /// `connection` with `auth`, as `goLive` does, with no sign-in manager, so a sign-out
    /// removes nobody's sign-in. Nothing is read until a test asks.
    init(liveConnection connection: MenuBarLiveConnection, auth readers: any AuthManaging, account signed: AdminAccount) {
        mode = .live
        account = signed
        useSession(connection, auth: readers)
        keepRegistrationsInMemory()
        diagnostics = DiagnosticsRecorder()
    }

    /// TenantKeepMacTests only: the read of which app serves role activation, as an
    /// activation makes it, without the session check an activation needs first.
    func settleActivationRouteForTests() async {
        await settleActivationRoute()
    }

    /// TenantKeepMacTests only: what `signIn()` asks in place of the sign-in manager, and what
    /// the session line's token request asks (`sessionTokenSource()`, so a test runs
    /// `checkSession()`, the status read and Refresh themselves), and whose kept failure the
    /// report reads (`lastAuthFailureForReport()`).
    @ObservationIgnored var signInStandIn: (any MacSignInSource)?

    /// TenantKeepMacTests only: where the registration checks' reads are sent, in place of a
    /// session of their own.
    @ObservationIgnored var checksSession: URLSession?

    /// TenantKeepMacTests only: what a live session's sign-out runs in place of the sign-in
    /// manager's sign-out.
    @ObservationIgnored var signOutStandIn: (@MainActor (AdminAccount) async -> Void)?

    /// TenantKeepMacTests only: Microsoft's end of the session, as the session check acts on
    /// it.
    func endForMicrosoftForTests() async {
        await endForMicrosoft()
    }

    /// TenantKeepMacTests only: the erase of a disabled or deleted account, as the session
    /// check runs it, emptying the settings in the suite `eraseSettingsForTests` names in
    /// place of this Mac's own, which a test must never touch.
    func eraseForTests() async {
        precondition(eraseSettingsForTests != nil, "a test's erase empties its own settings, never this Mac's")
        await erase()
    }

    /// TenantKeepMacTests only: the settings an erase empties in place of this app's own.
    @ObservationIgnored var eraseSettingsForTests: String?

    /// TenantKeepMacTests only: what the launch's restore asks in place of the sign-in manager.
    @ObservationIgnored var restoreStandIn: (any MacRestoreSource)?

    /// TenantKeepMacTests only: the launch's restore, as `init` starts it outside a test run.
    /// `restoring` is set by `init` alone (AppWiringTests reads that), so not here.
    func startForTests() async {
        await start()
    }

    /// TenantKeepMacTests only: the sign-in manager `prepare()` makes, so a test can see the
    /// record it was handed (A7c, A7b R1-1).
    func preparedForTests() -> MSALAuthManager? {
        prepare()
    }
    #endif

    /// Which configuration of the organization's own app registrations passed the A5 checks
    /// at the last sign-in here, and whether its write app was found set up: AuthKit's
    /// `RegistrationChecksPassed`, as the iPhone keeps it, in this app's own defaults, never a
    /// Keychain item. The sign-in manager is handed it (`prepare()`), and reads it before it
    /// restores a session or asks for a token through the write app (A5b R1-1). A test gives
    /// its own.
    @ObservationIgnored var checksPassed = RegistrationChecksPassed.standard

    /// Where this Mac's diagnostic events are kept: DiagnosticsKit's rings in this process's
    /// memory, never on disk, gone when the app quits (C10b, `MacDiagnostics`). A test gives
    /// its own.
    @ObservationIgnored var diagnostics = DiagnosticsRecorder.shared

    /// The Mac's feedback Keychain item, `com.kainor.tenantkeep.menubar.feedback`, which an
    /// erase removes (F6b, `MacFeedback`). A test gives its own.
    @ObservationIgnored var feedbackItem: any MacFeedbackItem = KeychainFeedbackStore.menuBar

    /// What the menu says when the launch's restore is held back because the organization's
    /// app registrations had not passed the checks at the last sign-in.
    static let restoreNotCheckedLine = "Your sign-in wasn't restored, because your organization's app registrations hadn't passed TenantKeep's checks when you last signed in. Sign in again to check them."

    private func start() async {
        defer { restoring = false }
        #if DEBUG
        if CommandLine.arguments.contains("-TenantKeepDemo") { enterDemo(); return }
        #endif
        guard let auth = restoreSource() else {
            sessionProblem = "The sign-in library could not start."
            return
        }
        let policy = policyNow()
        await Self.settleRegistrations(wantedRegistrations, inUse: registrationsInUse, forget: { await auth.forgetEveryone() })
        registrationChanges += 1
        // Within a time limit: the restore asks Microsoft twice, and nothing else bounded
        // it but the sign-in library's 300-second request timeout (R4-2). A restore cut
        // short starts signed out and keeps what is cached, for the next sign-in.
        let (restored, cutShort) = await MenuBarCheck.cancelling(after: MenuBarCheck.restoreLimit) {
            await auth.restoreSession()
        }
        if policy.disabled {
            // Turned off since somebody last signed in here: that session ends too.
            if let restored { try? await auth.signOut(account: restored) }
            turnedOffByOrganization = true
            return
        }
        guard let restored else {
            // Microsoft said at the restore that the session has ended, or that the account
            // is disabled or gone: acted on, with the reason shown, as on the phone. Or a
            // request heard it before and nobody acted on it (fix 6).
            if let session, await session.restored(heard: await auth.lastSessionStanding) { return }
            if cutShort { message = Self.restoreCutShortLine; return }
            await emptyHeldBackRestore(auth)
            return
        }
        // An end kept from before, found with the person still cached: the session ends
        // before anything is read, and a disabled or deleted account is erased.
        if let session, await session.actOnRecordedEnd() { return }
        await enter(auth, restored, policy: policy, justSignedIn: false)
    }

    /// Under the organization's own app registrations the sign-in manager restores nobody
    /// until the configuration in use passed the checks at a sign-in (`checksPassed`, A5b):
    /// one kept by the sign-in library while its checks were still running when the app
    /// quit, or whose refusal did not take, is held back before anything is read. When that
    /// is why nobody was restored and someone is still kept, every cache is emptied and the
    /// menu says why, so the next sign-in is checked.
    private func emptyHeldBackRestore(_ auth: any MacRestoreSource) async {
        guard registrations.organization != nil, !checksPassed.allowsRestore(under: registrations),
              await auth.keepsAnyone else { return }
        _ = await auth.forgetEveryone()
        message = Self.restoreNotCheckedLine
    }

    /// What the launch's restore goes through: the sign-in manager, or in TenantKeepMacTests
    /// the test's stand-in.
    private func restoreSource() -> (any MacRestoreSource)? {
        #if DEBUG
        if let restoreStandIn { return restoreStandIn }
        #endif
        return prepare()
    }

    /// The sign-in manager and the session check, made once.
    private func prepare() -> MSALAuthManager? {
        if let auth { return auth }
        // Read for every request, so a change confirmed here reaches the next sign-in, and a
        // session keeps the source it signed in through until it is signed out (A7). Held to
        // the record of which configuration passed the checks, as the iPhone's managers are
        // (A5b R1-1).
        let inUse = registrationsInUse
        guard let made = try? MSALAuthManager(config: Self.authConfiguration, registrations: { inUse.source },
                                              checksPassed: checksPassed) else { return nil }
        auth = made
        session = MenuBarSession(
            record: .standard, ledger: .process,
            steps: MenuBarSession.Steps(
                // What it hears is recorded for the diagnostic report (C10b).
                check: MacDiagnostics.recordingSessionCheck({ await made.checkSession() }, into: diagnostics),
                endSession: { [weak self] in await self?.endForMicrosoft() },
                erase: { [weak self] in await self?.erase() },
                say: { [weak self] in self?.message = $0 }))
        observeSessionEnds()
        return made
    }

    /// Goes live, unless the organization keeps this app to another organization than the
    /// one that signed in. Then the account is signed straight back out, as on the iPhone:
    /// one that has just signed in is refused as a sign-in, and one restored at launch as a
    /// restore, which leaves what Microsoft's end keeps and the customers waiting to move as
    /// they were before it (fix 7, and Q3).
    private func enter(_ auth: MSALAuthManager, _ signed: AdminAccount, policy: Policy,
                       justSignedIn: Bool) async {
        guard policy.allows(tenant: signed.tenantId) else {
            if justSignedIn {
                try? await auth.refuseSignIn(account: signed)
            } else {
                try? await auth.refuseRestore(account: signed)
            }
            message = "This Mac's organization allows TenantKeep for its own tenant only. That account belongs to another."
            return
        }
        await goLive(auth, signed)
    }

    /// The policy again, while running: a menu bar app stays open for days.
    private func applyPolicy() async {
        let policy = policyNow()
        if policy.disabled {
            if mode == .live { await signOut() }
            turnedOffByOrganization = true
        } else {
            turnedOffByOrganization = false
            if mode == .live, let account, !policy.allows(tenant: account.tenantId) {
                await signOut()
                message = "This Mac's organization allows TenantKeep for its own tenant only. That account belongs to another."
            }
        }
    }

    func signIn() async {
        // Not while the launch restore is asking Microsoft (`restoring`), nor while a change
        // of app registrations is emptying the sign-in caches.
        guard !restoring else { return }
        guard !changingRegistrations else { return }
        let policy = policyNow()
        guard !policy.disabled else { turnedOffByOrganization = true; return }
        guard let auth = signInSource() else { return }
        // Microsoft's end of a session, kept by a request and not acted on yet: acted on
        // first, so the menu says why and a disabled or deleted account is erased before
        // anyone signs in, as on the phone. The next click signs in.
        if let session, await session.actOnRecordedEnd() { return }
        // Checked again with no suspension before `busy`, which a change of app registrations
        // waits on: one that began during the wait above runs to its end first.
        guard !changingRegistrations else { return }
        message = nil
        busy = true
        defer { busy = false }
        // A sign-in has begun: what the registrations section said after the last change is
        // no longer news (A7b R1-6).
        signInsBegun += 1
        // Nobody is signed in here: a configuration the organization's managed preferences
        // changed since launch is put in use first, as a confirmed change is: once no token
        // request is still with Microsoft and every cache is emptied. Until then nobody is
        // signed in, and the menu says why.
        if let refusal = await settleForSignIn(auth) {
            message = refusal.sentence
            return
        }
        // Read now, before Microsoft's page opens: the source this sign-in goes through, which
        // the sign-in manager reads as the request begins. An erase while the page is open
        // puts TenantKeep's back in use, and must not let this sign-in skip the checks
        // (A7b R1-3).
        let source = registrations
        // No sign-in counts as checked until its checks pass, so one kept by the sign-in
        // library while they run is not restored at the next launch. Under the organization's
        // own app registrations the record is cleared before Microsoft's page opens, so there
        // is no moment, after the sign-in library keeps the new person and before this goes
        // on, when an earlier pass still stands for them (A7d, A7c R1-2 and R2-1). The earlier
        // pass of the configuration in use is held here, and put back when the sign-in fails
        // or is cancelled, so a kept sign-in from before is still restored (A7 R2-1). Only
        // when the sign-in library keeps nobody it did not keep before: a sign-in that fails
        // after Microsoft returned someone new leaves no pass standing for them (A5d item 7).
        let earlierPass = source.organization.flatMap { organization in
            checksPassed.passed(organization)
                ? (organization: organization, writeAppSetUp: checksPassed.writeAppChecked(organization)) : nil
        }
        if source.organization != nil { checksPassed.clear() }
        let keptBefore: Set<String>? = earlierPass == nil ? nil : await auth.keptPeople
        do {
            let signed = try await auth.signIn()
            // Under TenantKeep's app registrations, cleared only once Microsoft has returned
            // an account, as before: no pass is read under TenantKeep's, so a sign-in that does
            // not finish leaves a record of another configuration as it was.
            checksPassed.clear()
            // Under the organization's own app registrations, the checks, before anything is
            // read (A5): refused, the person is signed out, every cache is emptied and the
            // menu says why.
            // Passed, the configuration is recorded with whether its write app was found set
            // up, so a later launch may restore the session and the write app is used only
            // once found set up (A5b).
            if let organization = source.organization {
                switch await registrationCheck(organization, tenantPin: policy.tenantPin, signed: signed, through: auth) {
                case .refused(let refusal):
                    try? await auth.refuseSignIn(account: signed)
                    _ = await auth.forgetEveryone()
                    message = refusal.line
                    // By kind only, as on the iPhone: no ID, domain or permission (C10b).
                    await diagnostics.record(SignInDiagnostics.registrationRefusedEvent(refusal))
                    return
                case .passed(let notSetUp):
                    checksPassed.record(organization, writeAppSetUp: organization.writeClientId != nil && !notSetUp)
                }
            }
            await enter(auth, signed, policy: policy, justSignedIn: true)
        } catch {
            // The earlier pass is put back, unless the configuration in use changed while
            // Microsoft's page was open, as an erase changes it: the erase removed the record,
            // and it stays removed. Nor when the sign-in library now keeps someone it did not
            // before the sign-in began, or either read could not tell: the earlier pass is not
            // theirs. The caches are read first and the configuration compared after, with no
            // suspension between the comparison and the record, so an erase that finishes
            // during the read is seen (A5d-b R1-1).
            if let earlierPass, let keptBefore {
                let keptNow = await auth.keptPeople
                if registrations == source, let keptNow, keptNow.isSubset(of: keptBefore) {
                    checksPassed.record(earlierPass.organization, writeAppSetUp: earlierPass.writeAppSetUp)
                }
            }
            // The iPhone's words for each failure, worded for the Mac, never the error's own
            // description; nothing for a cancel, as on the iPhone. A decline on Microsoft's
            // approval page is read from the detail the sign-in kept, as on the iPhone (C9).
            // With the approval link when the line is about the organization's approval, as
            // the iPhone's banner offers it (C12). Not under the organization's own app
            // registrations: Microsoft's approval page returns to Kainor's web address, which
            // the organization's apps do not list (A4 R1-5), so their administrator grants
            // consent in the Entra admin center, and the menu says so (A7b R1-2), as the
            // iPhone's sign-in screen does.
            let kept = await auth.lastAuthFailure
            let failure = MenuBarSignInFailure.after(error, kept: kept, source: source)
            if let failure, failure.approvalLink != nil, source.organization != nil {
                message = failure.line + " " + Self.organizationApprovalLine
            } else {
                message = failure?.line
            }
            approvalLink = source.organization == nil ? failure?.approvalLink : nil
            // Recorded as the iPhone records its sign-in's failure, a cancel included
            // (`SignInDiagnostics.signInFailureEvent`, C10b).
            await diagnostics.record(SignInDiagnostics.signInFailureEvent(error, kept: kept))
        }
    }

    /// Puts the source wanted in use before a sign-in, when it is not already, by the rule of
    /// a confirmed change (`changeOrganizationRegistration`): waits for every token request
    /// still with Microsoft, empties every cache, and adopts only with none out, so an old
    /// request answering late cannot save tokens where no sign-out under the new source
    /// reaches them. Nil once the source wanted is in use; otherwise why not, and nothing is
    /// adopted.
    private func settleForSignIn(_ auth: any MacSignInSource) async -> MacRegistrationChangeRefusal? {
        guard registrations != wantedRegistrations else { return nil }
        guard await tokenRequests.waitUntilNone(within: tokenRequestsLimit) else { return .requestsStillOut }
        guard await auth.forgetEveryone() else { return .cachesNotEmptied }
        // Checked again with no suspension between here and the commit.
        guard tokenRequests.isEmpty else { return .requestsStillOut }
        registrationsInUse.adopt(wantedRegistrations)
        registrationChanges += 1
        return nil
    }

    /// The A5 checks of the organization's own app registrations after a sign-in through its
    /// read app: the read app's token's tenant and permissions against the allow-list, and
    /// who owns each app. The reads go through the read app's token on a connection of their
    /// own, ended when they are done. Every failure to read refuses (`RegistrationChecks`).
    private func registrationCheck(_ organization: OrganizationRegistration, tenantPin: String?,
                                   signed: AdminAccount, through auth: any MacSignInSource) async -> RegistrationCheckResult {
        var session: URLSession?
        #if DEBUG
        session = checksSession
        #endif
        return await MacRegistrationChecks.run(organization, tenantPin: tenantPin, account: signed,
                                               auth: auth, session: session)
    }

    /// What `signIn()` signs in through: the sign-in manager, or in TenantKeepMacTests the
    /// test's stand-in, so the tests run `signIn()` itself.
    private func signInSource() -> (any MacSignInSource)? {
        #if DEBUG
        if let signInStandIn { return signInStandIn }
        #endif
        return prepare()
    }

    /// `enter` for what `signIn()` signed in through. Always the sign-in manager outside
    /// TenantKeepMacTests; a test's stand-in signs nobody in, so nothing goes live from it.
    private func enter(_ source: any MacSignInSource, _ signed: AdminAccount, policy: Policy,
                       justSignedIn: Bool) async {
        guard let auth = source as? MSALAuthManager else { return }
        await enter(auth, signed, policy: policy, justSignedIn: justSignedIn)
    }

    func signOut() async {
        // Through the sign-in manager only from a live session, as on the iPhone (R2-17).
        // Leave demo used to sign out here too, and the manager's sign-out removes every
        // account, so a real sign-in left cached by a restore that found no network was lost
        // (fix 4's last review, R4-4).
        let started = generation
        if mode == .live, let account { await signOutThroughManager(account) }
        // The session was let go of while the sign-in manager signed it out: Microsoft's end
        // of it, heard meanwhile, another sign-out or the erase already forgot it, and what
        // began since (a sign-in, the demo) is not this sign-out's to forget. As the iPhone
        // leaves a session that began during its sign-out (L3's review, R1-4).
        guard generation == started else { return }
        forgetSession()
    }

    /// The sign-in manager's sign-out of `account`, or in TenantKeepMacTests the test's
    /// stand-in.
    private func signOutThroughManager(_ account: AdminAccount) async {
        #if DEBUG
        if let signOutStandIn { await signOutStandIn(account); return }
        #endif
        try? await auth?.signOut(account: account)
    }

    /// Puts `registration`, entered on this Mac, in place of the configuration kept here, or
    /// clears it with nil to go back to TenantKeep's, so the next sign-in goes through it
    /// (A7, as the iPhone's `changeOrganizationRegistration`). Only on the person's confirm.
    ///
    /// Signs out first when signed in, waits for every token request still with Microsoft,
    /// empties every registration's cache and the sign-in cache's Keychain group
    /// (`forgetEveryone`, A2's rule), and only then keeps the configuration and puts it in
    /// use. Refused, with nothing kept, in demo data, while the organization's managed
    /// preferences force the `signIn.` keys, for a managed configuration (never kept), while a
    /// restore, a sign-in or another change is under way, when a token request is still out
    /// or the caches could not all be emptied.
    func changeOrganizationRegistration(_ registration: OrganizationRegistration?) async -> MacRegistrationChangeAnswer {
        if mode == .demo { return .refused(.demo, signedOut: false) }
        guard registration?.origin != .managedConfiguration, !policyNow().signIn.locks else {
            return .refused(.managed, signedOut: false)
        }
        if registrationStore.load() == registration, registrations == wantedRegistrations { return .changed }
        guard !restoring, !busy, !changingRegistrations else { return .refused(.underWay, signedOut: false) }
        guard let auth = signInSource() else { return .refused(.unavailable, signedOut: false) }
        changingRegistrations = true
        defer { changingRegistrations = false }
        var signedOut = false
        if mode == .live {
            signedOut = true
            await signOut()
        }
        guard await tokenRequests.waitUntilNone(within: tokenRequestsLimit) else {
            return .refused(.requestsStillOut, signedOut: signedOut)
        }
        guard await auth.forgetEveryone() else { return .refused(.cachesNotEmptied, signedOut: signedOut) }
        // Checked again with no suspension between here and the commit, so nothing that reads
        // the configuration begins in between.
        guard tokenRequests.isEmpty else { return .refused(.requestsStillOut, signedOut: signedOut) }
        guard mode == .signedOut else { return .refused(.underWay, signedOut: signedOut) }
        // Managed preferences that arrived during the change lock the setting.
        guard !policyNow().signIn.locks else { return .refused(.managed, signedOut: signedOut) }
        if let registration {
            guard registrationStore.save(registration) else { return .refused(.notSaved, signedOut: signedOut) }
        } else {
            registrationStore.clear()
        }
        registrationsInUse.adopt(wantedRegistrations)
        registrationChanges += 1
        message = nil
        return .changed
    }

    /// Everything shown or held in memory for the session: at a sign-out, when Microsoft
    /// ends the session, and at the erase. Every offer of Sign in again goes with it, so a
    /// new session starts each one afresh (fix 2's last review, R4-3).
    private func forgetSession() {
        generation += 1
        statusRefresher?.invalidate()
        statusRefresher = nil
        mode = .signedOut
        account = nil
        activationRouteSettled = false
        // The session's connection ends, after its inventory is closed, so nothing of the
        // session is sent from here on (L4). Then the device cache goes with the session, as
        // on the iPhone (DeviceInventoryProviding, spec section 7): the list let go of here
        // empties its inventory (C1).
        live = nil
        if let ending = deviceList { Task { await ending.endSession() } }
        deviceList = nil
        pulse = nil
        privileged = nil
        demoPrivileged = nil
        devicesWanted = false
        devices = []
        results = []
        query = ""
        devicesError = nil
        devicesUnfinished = false
        // A read still out for this session leaves the indicator alone (`readDevices`).
        devicesLoading = false
        roles = MenuBarRoles()
        degraded = []
        expiringSoon = nil
        secureScorePercent = nil
        pulseError = nil
        sessionCheckedAt = nil
        sessionProblem = nil
        // An offer of Sign in again belongs to the person it was made for.
        signInOffers = [:]
        signInNotes = [:]
        // An open Send Feedback window goes with the session, its text and report with it, as
        // the iPhone's does (A6d item 10, F6b R1-5). The erase comes here too.
        MacFeedbackWindow.close(openedFrom: self)
    }

    /// Microsoft ended the session (fix 6): as on the phone, the person's sign-in is removed
    /// from every registration and the menu goes back to signed out. The sign-in manager
    /// removed it where the answer was heard; this removes nothing more. What the person set
    /// up stays: the customers waiting to move.
    private func endForMicrosoft() async {
        await auth?.dropSession()
        forgetSession()
    }

    /// The account is disabled or gone (fix 6): everything this Mac holds for the person,
    /// as the phone's erase does. Every sign-in on every registration and the sign-in
    /// cache's Keychain group (`forgetEveryone`); every setting this app keeps but the
    /// record that Microsoft ended a session, which names nobody and which the next sign-in
    /// reads (`SessionEndRecord`); the feedback item, as the phone's erase removes its own
    /// (F6b); and what is in memory.
    private func erase() async {
        _ = await auth?.forgetEveryone()
        // Nothing on the Mac writes it today, since Send Feedback here is email only
        // (`MacFeedback`), so this removes an item a later build may have kept. Nothing to
        // wait for: no call to the feedback service is ever out from the Mac.
        _ = feedbackItem.erase()
        let (defaults, domain) = settingsToErase()
        for key in (defaults.persistentDomain(forName: domain) ?? [:]).keys where !SessionEndRecord.outlastsAnErase(key) {
            defaults.removeObject(forKey: key)
        }
        // The record of which app registrations are in use went with the settings: this run
        // reads it again, so it goes on as the next launch will (A3 R1-2, as on the iPhone).
        registrationsInUse.readAgain()
        URLCache.shared.removeAllCachedResponses()
        forgetSession()
    }

    /// The settings an erase empties: this app's own, or in TenantKeepMacTests the suite the
    /// test names (`eraseSettingsForTests`). The test seams are in Debug builds only, and a
    /// test's erase never falls through to this Mac's own settings: a suite that cannot be
    /// opened, or none named while the process hosts the tests, stops the run there (A6d
    /// item 9, F6b R1-3).
    private func settingsToErase() -> (UserDefaults, String) {
        #if DEBUG
        if let suite = eraseSettingsForTests {
            guard let own = UserDefaults(suiteName: suite) else {
                preconditionFailure("the suite a test named for its erase could not be opened")
            }
            return (own, suite)
        }
        precondition(!Self.hostsTests, "a test's erase empties its own settings, never this Mac's")
        #endif
        return (.standard, Bundle.main.bundleIdentifier ?? "com.kainor.tenantkeep.menubar")
    }

    /// Hears every session that ends in the process: the session check's, any read's whose
    /// refresh Microsoft refused, a check cut short whose answer came late, a sign-out.
    private func observeSessionEnds() {
        guard sessionEndObserver == nil else { return }
        sessionEndObserver = NotificationCenter.default.addObserver(
            forName: SharedSessionLedger.endedNotification, object: SharedSessionLedger.process, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in await self?.sessionEndedInProcess() }
        }
    }

    /// The sign-in manager acts as nobody now. Microsoft's end of the session shown is acted
    /// on, with the reason; a sign-out ends what is shown with nothing said.
    private func sessionEndedInProcess() async {
        guard mode == .live, let auth, await auth.currentAccount == nil else { return }
        if let session, await session.sessionEnded(showing: showingSession) { return }
        if mode == .live { forgetSession() }
    }

    func enterDemo() {
        // Only from signed out: the menu offers Try the demo there alone (MacMenuView), so a
        // live session's device cache was already emptied and `generation` already moved on
        // by `forgetSession()`. Over a live session (only TenantKeepMacTests do that) this
        // ends the session's connection through `live = nil` and does neither (L4's review,
        // R2-3).
        // Not while a sign-in is under way: its checks can take a while, and a pass would then
        // go live over the demo (A7 R2-4).
        guard !busy else { return }
        // A failed sign-in's line and its approval link are not left showing in demo (C12
        // review, R1-1).
        message = nil
        live = nil
        mode = .demo
        account = AdminAccount(id: "demo", tenantId: "demo", username: "demo@demo.example", objectId: "demo")
        deviceList = MenuBarDeviceList(inventory: DemoInventoryProvider(latency: .milliseconds(200), pageSize: 200))
        pulse = DemoTenantPulseProvider()
        privileged = nil
        demoPrivileged = DemoPrivilegedAccessProvider(latency: .milliseconds(200))
        sessionCheckedAt = Date()
        startStatusRefresh()
        Task { await refreshAll() }
    }

    private func goLive(_ auth: MSALAuthManager, _ signed: AdminAccount) async {
        // Only on the session the manager has, while it acts as that person: one Microsoft
        // ended meanwhile is not shown, and its end is acted on.
        guard let now = await auth.currentSession, now.account.id == signed.id else {
            if let session { await session.actOnRecordedEnd() }
            return
        }
        showingSession = now.session
        // Signed in or restored just now, which asked Microsoft: the next check is two
        // minutes away.
        session?.sessionBegan()
        mode = .live
        account = signed
        activationRouteSettled = false
        signInOffers = [:]
        signInNotes = [:]
        // A thousand a page: a 20,000-device tenant in 20 requests.
        useSession(MenuBarLiveConnection(auth: auth, pageSize: 1000), auth: auth)
        startStatusRefresh()
        Task { await refreshAll() }
    }

    /// The signed-in session's readers, every one on `connection`: the device list, Tenant
    /// Pulse and the approval read through its Graph client, and Privileged Access, so the
    /// session's end stops them all (L4). The one place they are made, for `goLive` and for
    /// TenantKeepMacTests, so a test runs the wiring the app runs (L4 review, R1-1).
    private func useSession(_ connection: MenuBarLiveConnection, auth readers: any AuthManaging) {
        live = connection
        deviceList = MenuBarDeviceList(inventory: connection.inventory)
        pulse = TenantPulseService(graph: connection.graph)
        privileged = PrivilegedAccessService(auth: readers, connection: connection.connection)
        demoPrivileged = nil
    }

    private func startStatusRefresh() {
        statusRefresher?.invalidate()
        let scheduler = NSBackgroundActivityScheduler(identifier: "com.kainor.tenantkeep.menubar.status")
        scheduler.repeats = true
        scheduler.interval = 15 * 60
        scheduler.tolerance = 5 * 60
        scheduler.qualityOfService = .utility
        scheduler.schedule { [weak self] completion in
            Task { @MainActor in
                await self?.refreshStatus()
                completion(.finished)
            }
        }
        statusRefresher = scheduler
    }

    /// The session line and service health: what the menu bar icon shows. Never the devices.
    /// Service health is not read while Tenant Pulse's Sign in again is open, which reads it
    /// itself once the sign-in ends (`MenuBarStatusRead`, L2 R1-2).
    ///
    /// One diagnostic line for each status read when both fail for one reason (C10d, C10c-b's
    /// review R3-1): when the session line's token request failed and was recorded, service
    /// health's failure in the same read is not recorded beside it if it is itself a token or
    /// transport failure (`MacDiagnostics.sharesTheSessionLinesCause`, A6d item 5). Offline,
    /// both fail for the one reason, and a pair at every read would never fold, so an awake,
    /// offline Mac would push its older failures out of the report. A failure of service
    /// health's own (Microsoft refusing or failing the read) is still recorded beside it.
    /// Service health's answer is still shown in the menu, and its success is still recorded.
    func refreshStatus() async {
        statusCheckedAt = Date()
        await applyPolicy()
        guard mode != .signedOut else { return }
        var sessionFailureRecorded = false
        await MenuBarStatusRead.run(
            checkSession: { sessionFailureRecorded = await checkSession() },
            pulseSignInOpen: { offer(.pulse).isSigningIn },
            readPulse: { await loadPulse(afterSessionFailure: sessionFailureRecorded) })
    }

    /// The menu opened. Signed in, Microsoft is asked whether the session still stands, at
    /// most once every two minutes (fix 6), and a status older than five minutes is read
    /// again after it.
    func menuOpened() {
        // Signed out, the timer is not running: the organization's switch is read here, so
        // turning the app off or back on shows without a relaunch. An end some request heard
        // after the Mac was signed out, as a restore cut short hears one late, is acted on.
        guard mode != .signedOut else {
            turnedOffByOrganization = policyNow().disabled
            if !restoring, let session { Task { await session.actOnRecordedEnd() } }
            return
        }
        let statusDue = statusCheckedAt.map { Date().timeIntervalSince($0) >= 5 * 60 } ?? true
        Task {
            if mode == .live, let session, await session.menuOpened() == .current, mode == .live {
                sessionCheckedAt = Date()
                sessionProblem = nil
            }
            if statusDue { await refreshStatus() }
        }
    }

    /// Refresh, and the read after a sign-in or restore. The session line and service health
    /// record one line between them when both fail for one reason, as the status read does
    /// (`refreshStatus`, A6d item 6). The devices and the roles record their own.
    func refreshAll() async {
        statusCheckedAt = Date()
        let sessionFailureRecorded = await checkSession()
        async let a: Void = devicesWanted ? loadDevices() : ()
        async let b: Void = loadRoles()
        async let c: Void = loadPulse(afterSessionFailure: sessionFailureRecorded)
        _ = await (a, b, c)
    }

    /// The Devices tab is on screen: load them the first time.
    func devicesTabOpened() async {
        guard !devicesWanted else { return }
        devicesWanted = true
        await loadDevices()
    }

    /// The session line: a silent token for the base scope, from the cache when it holds
    /// one, so no request to Microsoft each time. Not the session check (`MenuBarSession`),
    /// which skips the cache. Conditional Access sign-in frequency is the usual reason it
    /// fails. A refused refresh heard here ends the session in the sign-in manager, and the
    /// menu acts on it as on the check's (`sessionEndedInProcess`).
    ///
    /// True when its request failed and the failure was recorded, which the status read and
    /// Refresh use to leave out service health's failure when it has the same cause
    /// (`refreshStatus`, `refreshAll`, C10d, A6d items 5 and 6).
    @discardableResult
    func checkSession() async -> Bool {
        guard mode == .live, let source = sessionTokenSource() else { return false }
        let failed = await MacDiagnostics.sessionTokenFailure {
            _ = try await source.token(scopes: DeviceInventoryService.requiredScopes, allowInteractive: false)
        }
        // Gone meanwhile, by a sign-out or the session's end: nothing is put back.
        guard mode == .live else { return false }
        let problem = failed.map { Self.sessionLine(for: $0.error) }
        if problem == nil { sessionCheckedAt = Date() }
        sessionProblem = problem
        // A failure is recorded for the diagnostic report, as the sign-in's refusals and the
        // connection's errors are recorded everywhere (C10b), with what the sign-in manager
        // noted for this request alone (`MacDiagnostics.sessionTokenFailure`, C10c). A success
        // is not: this runs at every status read and every Refresh, and its lines would push
        // the other successes out of the report, so a read whose token answers (from the
        // cache, or from Microsoft) records nothing here, and that read's line is service
        // health's. A Mac left awake and offline records this failure at every status read,
        // and service health's failure, a transport failure too, is left out beside it
        // (`refreshStatus`), so the run is one kind of failure in a row: the report lists it
        // as one line with its count and first and last time, and once the failures ring is
        // full the ring folds it the same way before it lets an older, different failure go
        // (C10c, C10d, A6d).
        guard let failed else { return false }
        await diagnostics.record(MacDiagnostics.sessionTokenEvent(for: failed.error, noted: failed.noted))
        return true
    }

    /// What the session line's token request asks: the sign-in manager, or in
    /// TenantKeepMacTests the test's sign-in stand-in when one is set, so a test runs
    /// `checkSession()` and the status read themselves.
    private func sessionTokenSource() -> (any AuthManaging)? {
        #if DEBUG
        if let signInStandIn { return signInStandIn }
        #endif
        return auth
    }

    /// The session line for the silent token request `checkSession()` makes, when it failed
    /// with `error`.
    static func sessionLine(for error: Error) -> String {
        switch error as? AuthError {
        case .sessionEnded(let heard)?:
            return SessionStanding.endedSentence(heard: heard)
        case .noAccount?:
            // The sign-in manager ended the session when Microsoft refused a refresh, at this
            // request or an earlier one (fix 5a), and acts as nobody now. The same words.
            return SessionStanding.endedSentence
        case .interactionRequired?:
            return "Microsoft needs you to sign in again before this Mac can read anything."
        default:
            // Not the session: no network, or Microsoft not answering. It said the session
            // needed a sign-in again for these too.
            return "TenantKeep couldn't check your sign-in with Microsoft. Check your connection."
        }
    }

    /// Reads the devices. From the first page by default, as Refresh and the first opening
    /// of Devices do; `fromTheStart: false` is Try again and Load the rest, which carry on
    /// from where a failed read stopped (Q17, `MenuBarDeviceList`).
    func loadDevices(fromTheStart: Bool = true) async {
        guard deviceList != nil else { return }
        let started = generation
        await deviceReads.run(fromTheStart ? .refresh : .carryOn, session: started) { [weak self] in
            await self?.readDevices(fromTheStart: fromTheStart, started: started)
        }
    }

    /// One read of the devices, for the session counted `started`.
    private func readDevices(fromTheStart: Bool, started: Int) async {
        // The session it was asked for has gone, or this list with it.
        guard generation == started, let deviceList else { return }
        devicesLoading = true
        // A read of a session let go of leaves the indicator to the session reading now.
        defer { if generation == started { devicesLoading = false } }
        // One line for the read, from the top or carrying on, as the iPhone's list records
        // its first page and the next (C10b). A read of a session let go of records nothing.
        let operation: DiagnosticOperation = fromTheStart ? .deviceListFirstPage : .deviceListNextPage
        // Demo data's read is marked as demo (C10c).
        let demo = mode == .demo
        let began = Date()
        do {
            // Each page is merged into the sorted list, not the whole list sorted again. A
            // session let go of meanwhile stops the read, and nothing of it is shown.
            let shown: ([ManagedDeviceSummary]) -> Bool = { [weak self] loaded in
                guard let self, self.generation == started else { return false }
                self.devices = loaded
                self.updateResults()
                return true
            }
            if fromTheStart {
                try await deviceList.refresh(onPage: shown)
            } else {
                try await deviceList.carryOn(onPage: shown)
            }
            guard generation == started else { return }
            devicesUnfinished = deviceList.unfinished
            devicesError = nil
            readAnswered(.devices)
            await diagnostics.record(operation, .success, endpointTemplate: DiagnosticEndpoint.managedDevicesList,
                                     durationMs: Self.milliseconds(since: began), demo: demo)
        } catch {
            guard generation == started else { return }
            devicesUnfinished = deviceList.unfinished
            devicesError = readFailed(.devices, error) ?? MenuBarDeviceLine.describe(error)
            await diagnostics.record(operation, DeviceListDiagnostics.outcome(for: error),
                                     endpointTemplate: DiagnosticEndpoint.managedDevicesList,
                                     durationMs: Self.milliseconds(since: began),
                                     urlErrorCode: DiagnosticEvent.urlErrorCode(of: error), demo: demo)
        }
    }

    /// Try again beneath a failed read, and Load the rest: carries on from where the read
    /// stopped, or from the first page when that is what failed or Graph refused the link.
    func carryOnLoadingDevices() async {
        await loadDevices(fromTheStart: false)
    }

    /// Try again, Load the rest and the reading line beneath the device list
    /// (`MenuBarDeviceList.controls`): neither read again is offered once the read met a
    /// claims challenge, as on the iPhone.
    var deviceControls: MenuBarDeviceList.Controls {
        MenuBarDeviceList.controls(
            failed: devicesError != nil, query: query, unfinished: devicesUnfinished,
            loading: devicesLoading, hasDevices: !devices.isEmpty,
            metChallenge: offer(.devices).metChallenge, signingIn: offer(.devices).isSigningIn,
            // Refresh reads the roles and service health too, and an activation signs in to
            // Privileged Access.
            otherSignInOpen: MenuBarDeviceList.otherSignInOpen(
                roles: offer(.roles).isSigningIn, pulse: offer(.pulse).isSigningIn, activating: busy))
    }

    /// Whether the organization turned Privileged Access off, read when asked.
    var privilegedAccessOff: Bool { Policy.current().privilegedAccessOff }

    func loadRoles() async {
        guard !Policy.current().privilegedAccessOff else { roles.notRead(line: Policy.privilegedAccessOffMessage); readNotMade(.roles); return }
        let reader: (any PrivilegedAccessProviding)? = mode == .demo ? demoPrivileged : privileged
        guard let reader else { roles.notRead(line: nil); readNotMade(.roles); return }
        let started = generation
        rolesLoading = true
        defer { rolesLoading = false }
        let demo = mode == .demo
        let began = Date()
        do {
            let read = try await reader.eligibleAccess()
            guard generation == started else { return }
            roles.answered(read)
            readAnswered(.roles)
            await recordEligibleRead(.success, began: began, demo: demo)
        } catch {
            guard generation == started else { return }
            // A read cut off leaves what the view said, and its Sign in again offer, as the
            // iPhone does; a first one says it was interrupted (C3b, `MenuBarRoles`).
            roles.failed(error) { readFailed(.roles, error) }
            await recordEligibleRead(ActivationDiagnostics.eligibleReadOutcome(for: error), began: began,
                                     urlErrorCode: DiagnosticEvent.urlErrorCode(of: error), demo: demo)
        }
    }

    /// Which app serves role activation in this organization. An organization approves
    /// actions one of two ways: an app for each kind, or one app, TenantKeep Actions, for all
    /// of them. This app used to sign in to TenantKeep Role Activation whatever was chosen,
    /// so an organization that had approved only the one app was asked to approve a second.
    /// Now the organization's own record of what it approved is read, as the iPhone app
    /// does on Automatic: the separate app when that is approved, because its token is the
    /// narrower, and the combined one only when that alone is. A record that cannot be
    /// read changes nothing and is read again at the next activation.
    private func settleActivationRoute() async {
        // Read through the session's own Graph client, so the session's end stops it (L4).
        guard !activationRouteSettled, mode == .live, let tenant = account?.tenantId,
              let graph = live?.graph else { return }
        let approved = await ApprovalProbe(graph: graph, source: registrations).approvedScopes(for: [.roleActivation, .actions])
        // The answer is for the person and the organization it was read for.
        guard mode == .live, account?.tenantId == tenant else { return }
        guard let auth else { return }
        switch ApprovalProbe.choose(for: .roleActivation, approved: approved) {
        case .some(.actions): await auth.setCombinedWrites([.roleActivation], inTenant: tenant)
        case .some:           await auth.setCombinedWrites([], inTenant: tenant)
        case .none:           return
        }
        activationRouteSettled = true
    }

    /// A role activation, the one write this app can start. The session check runs
    /// immediately before it is sent, and an end it hears stops it (fix 6). It is sent
    /// once: a claims challenge is answered inside `PrivilegedAccessService.activate`, with
    /// one interactive request and one more send, and what survives that is shown. Until
    /// fix 6 this answered it again and called itself, with no limit (`MenuBarActivation`).
    func activate(_ access: EligibleAccess, justification: String, duration: String) async -> String {
        // The organization's switch, at the moment of acting, as on the watch.
        guard !Policy.current().privilegedAccessOff else { return Policy.privilegedAccessOffMessage }
        if mode == .demo, let demoPrivileged {
            // Demo data: no sign-in and no session check, since nothing is sent anywhere.
            // The same words as a real activation, and that it was demo.
            busy = true
            defer { busy = false }
            let line = await MenuBarActivation.activate(
                access, justification: justification, duration: duration,
                through: MacActivationRecording(inner: demoPrivileged, recorder: diagnostics, detail: { nil }, demo: true),
                signIn: {}, check: { .go })
            return line + " " + DemoPrivilegedAccessProvider.nothingSentLine
        }
        // Under the organization's own app registrations with no write app there is nothing
        // to sign in to for an activation, and TenantKeep's own write app is not used in its
        // place (`RegistrationSource.resolve`). Said before anything is sent.
        if mode == .live, let organization = registrations.organization, organization.writeClientId == nil {
            return Self.noWriteAppLine
        }
        // Its write app had no service principal in the organization when the checks ran at
        // this sign-in, so the sign-in manager asks no token through it (A5b): said before
        // anything is sent, in the iPhone's words.
        if mode == .live, let organization = registrations.organization, !checksPassed.writeAppChecked(organization) {
            return RegistrationCheckResult.writeAppNotSetUpLine
        }
        guard mode == .live, let privileged, let session else { return "Sign in to activate." }
        busy = true
        defer { busy = false }
        // Activation goes through an app registration other than the one this app reads
        // with: the organization's choice of the two. Its first use on this Mac is one
        // sign-in; after that this is silent.
        await settleActivationRoute()
        // A failed activation, or the sign-in it needed, is recorded as the iPhone records
        // one: never the role, the justification or the duration (C10b).
        let kept = auth
        let detail: @Sendable () async -> AuthFailureDetail? = { await kept?.lastAuthFailure }
        return await MenuBarActivation.activate(
            access, justification: justification, duration: duration,
            through: MacActivationRecording(inner: privileged, recorder: diagnostics, detail: detail),
            // Through the organization's own write app, its sign-in failing points to the Entra
            // admin center, not tenantkeep.app/consent (A7d).
            organizationApps: registrations.organization != nil,
            signIn: {
                do {
                    _ = try await self.auth?.token(scopes: [access.activateScope], allowInteractive: true)
                } catch {
                    var thrown = error
                    if let signIn = error as? AuthError { thrown = PrivilegedAccessError.signInDidNotFinish(signIn) }
                    await self.diagnostics.record(ActivationDiagnostics.event(
                        forThrown: thrown, activationPath: access.activationPath, detail: await detail(), capturedCode: nil))
                    throw error
                }
            },
            check: { await session.beforeWrite() })
    }

    /// Reads service health. `afterSessionFailure` is true for the status read and Refresh
    /// when the session line's failure was already recorded in the same read: a failure here
    /// that is itself a token or transport failure is then not recorded beside it
    /// (`MacDiagnostics.sharesTheSessionLinesCause`, A6d item 5). Any other is.
    func loadPulse(afterSessionFailure: Bool = false) async {
        guard let pulse else { return }
        let started = generation
        let demo = mode == .demo
        let began = Date()
        do {
            let report = try await pulse.health()
            guard generation == started else { return }
            degraded = report.degraded.map(\.service)
            pulseError = nil
            readAnswered(.pulse)
            await recordPulseRead(.success, began: began, demo: demo)
        } catch {
            guard generation == started else { return }
            // Microsoft ended the session: said as the device list here says it, not as a
            // permission to grant (M4), and so is a read that finds nobody signed in after
            // another read here heard the end (W1).
            pulseError = readFailed(.pulse, error)
                ?? MenuBarPulseLine.describe(error, endHeard: session.flatMap { $0.record.endHeard(since: $0.ledger) })
            let outcome = TenantPulseDiagnostics.outcome(for: error)
            if !(afterSessionFailure && MacDiagnostics.sharesTheSessionLinesCause(outcome)) {
                await recordPulseRead(outcome, began: began,
                                      urlErrorCode: DiagnosticEvent.urlErrorCode(of: error), demo: demo)
            }
        }
        let horizon = Date().addingTimeInterval(30 * 86_400)
        let expiring = (try? await pulse.expiringItems())?.filter { $0.expiresAt <= horizon }.count
        let latest = (try? await pulse.secureScore(snapshots: 1))?.latest
        guard generation == started else { return }
        expiringSoon = expiring
        if let latest, let current = latest.currentScore, let max = latest.maxScore, max > 0 {
            secureScorePercent = Int((current / max * 100).rounded())
        }
    }
}

extension MacModel {
    /// What `read` keeps about the claims challenges it met.
    func offer(_ read: RenewableRead) -> SignInRenewalOffer {
        signInOffers[read] ?? SignInRenewalOffer()
    }

    /// The line to show when `error` was a claims challenge, nil when it was not.
    fileprivate func readFailed(_ read: RenewableRead, _ error: Error) -> String? {
        var offer = offer(read)
        let line = offer.readFailed(error)
        signInOffers[read] = offer
        if !offer.isSigningIn { signInNotes[read] = nil }
        return line
    }

    fileprivate func readAnswered(_ read: RenewableRead) {
        var offer = offer(read)
        offer.readAnswered()
        signInOffers[read] = offer
        if !offer.isSigningIn { signInNotes[read] = nil }
    }

    /// `read` was not made: the organization turned it off, or there is nothing to read it
    /// from. Nothing it met before is offered, so no Sign in again sits under that message.
    fileprivate func readNotMade(_ read: RenewableRead) {
        signInOffers[read] = nil
        signInNotes[read] = nil
    }

    /// Sign in again: one interactive request carrying the claims of the read's challenge,
    /// through the auth that read used, then the read once more. A second challenge on it is
    /// shown, not offered. The other reads offering Sign in again are read once more too: one
    /// sign-in renews every read made through the registration, so their buttons would only
    /// send Microsoft's prompt a second time. One still refused keeps its own offer.
    func signInAgain(_ read: RenewableRead) async {
        var offer = offer(read)
        guard let renewal = offer.beginSigningIn() else { return }
        signInOffers[read] = offer
        signInNotes[read] = nil
        let waiting = RenewableRead.allCases.filter { $0 != read && self.offer($0).isOffered }
        var failure: Error?
        do {
            try await renewal.signInAgain()
        } catch {
            failure = error
        }
        var after = self.offer(read)
        signInNotes[read] = after.finishedSigningIn(failure: failure, shownIn: .menuBar)
        signInOffers[read] = after
        guard failure == nil else { return }
        for each in [read] + waiting {
            switch each {
            // Carries on from where the refused read stopped, as Try again does.
            case .devices: await loadDevices(fromTheStart: false)
            case .roles:   await loadRoles()
            case .pulse:   await loadPulse()
            }
        }
    }
}

// MARK: - diagnostics (C10b)

extension MacModel {
    static func milliseconds(since began: Date) -> Int {
        Int(Date().timeIntervalSince(began) * 1000)
    }

    /// The read of what can be activated, by the endpoint template only. `demo` marks demo
    /// data's read (C10c).
    fileprivate func recordEligibleRead(_ outcome: DiagnosticOutcome, began: Date, urlErrorCode: Int? = nil,
                                        demo: Bool) async {
        await diagnostics.record(.graphRead, outcome, endpointTemplate: PrivilegedAccessGraph.roleEligibilityPath,
                                 durationMs: Self.milliseconds(since: began), urlErrorCode: urlErrorCode, demo: demo)
    }

    /// Service health's read, under the iPhone's Tenant Pulse template. `demo` marks demo
    /// data's read (C10c).
    fileprivate func recordPulseRead(_ outcome: DiagnosticOutcome, began: Date, urlErrorCode: Int? = nil,
                                     demo: Bool) async {
        await diagnostics.record(GraphDiagnostics.screenEvent(
            outcome, endpointTemplate: "/v1.0/admin/serviceAnnouncement",
            durationMs: Self.milliseconds(since: began), urlErrorCode: urlErrorCode).markedDemo(demo))
    }

    /// Whose app registrations are in use, by kind only, for the report.
    var diagnosticRegistrations: DiagnosticRegistrations {
        DiagnosticRegistrations(inUse: registrations, managed: policyNow().signIn, wanted: wantedRegistrations)
    }

    /// What the sign-in manager kept for its last failure: the manager made already, or in
    /// TenantKeepMacTests the test's stand-in. Never makes a manager to ask.
    private func lastAuthFailureForReport() async -> AuthFailureDetail? {
        #if DEBUG
        if let signInStandIn { return await signInStandIn.lastAuthFailure }
        #endif
        return await auth?.lastAuthFailure
    }

    /// The report Copy Diagnostic Report copies and Email to Support sends.
    func diagnosticReport() async -> String {
        await MacDiagnostics.report(
            from: diagnostics, environment: MacDiagnostics.environment(registrations: diagnosticRegistrations),
            lastAuthFailure: await lastAuthFailureForReport())
    }

    /// Copy Diagnostic Report: the full report on `pasteboard`. What the menu says after it.
    func copyDiagnosticReport(to pasteboard: NSPasteboard = .general) async -> String {
        let report = await diagnosticReport()
        pasteboard.clearContents()
        pasteboard.setString(report, forType: .string)
        return MacDiagnostics.copiedLine
    }

    /// Email to Support: the mail app with the report trimmed for a link, addressed to
    /// support. When no mail app takes it, the full report is copied and the menu says so.
    /// Nil when the mail app opened.
    func emailDiagnosticReport(open: (URL) -> Bool = { NSWorkspace.shared.open($0) },
                               pasteboard: NSPasteboard = .general) async -> String? {
        let report = await diagnosticReport()
        if let url = MacDiagnostics.emailURL(report: report, appVersion: MacDiagnostics.appVersion), open(url) {
            return nil
        }
        pasteboard.clearContents()
        pasteboard.setString(report, forType: .string)
        return MacDiagnostics.noMailLine
    }
}

/// What `MacModel.signIn()` and a change of app registrations ask of the sign-in manager: the
/// sign-in, the detail it kept when the sign-in failed, the read app's token for the
/// registration checks, whose claims they read, and their reads (`AuthManaging`), the refusal of a
/// sign-in those checks refuse, and the emptying of every sign-in cache. `MSALAuthManager` in
/// the app; a stand-in in TenantKeepMacTests. Not on the main actor, which this target gives
/// everything by default: both are actors.
nonisolated protocol MacSignInSource: AuthManaging {
    func signIn() async throws -> AdminAccount
    var lastAuthFailure: AuthFailureDetail? { get async }
    func refuseSignIn(account: AdminAccount) async throws
    func forgetEveryone() async -> Bool
    /// Everyone the sign-in caches hold, by the sign-in library's account identifier: read
    /// before a sign-in and after one that fails, so an earlier pass is put back only when
    /// the failed sign-in kept nobody new (A5d item 7). Nil when the caches could not tell,
    /// and then no pass is put back.
    var keptPeople: Set<String>? { get async }
}

/// What the launch's restore (`MacModel.start()`) asks of the sign-in manager besides: the
/// restore, its refusal, what Microsoft said of the session, and whether anyone is still kept. `MSALAuthManager` in the app;
/// a stand-in in TenantKeepMacTests.
nonisolated protocol MacRestoreSource: MacSignInSource {
    func restoreSession() async -> AdminAccount?
    func refuseRestore(account: AdminAccount) async throws
    var lastSessionStanding: SessionStanding? { get async }
    /// Whether any registration's cache still holds someone.
    var keepsAnyone: Bool { get async }
}

extension MSALAuthManager: MacRestoreSource {}
