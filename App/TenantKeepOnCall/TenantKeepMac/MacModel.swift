import Foundation
import AuthKit
import AuthKitMSAL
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

        static let disabledKey = "menuBar.disabled"
        static let tenantPinKey = "tenant.pin"
        static let modulesDisabledKey = "modules.disabled"
        static let signInKeys = (tenantId: "signIn.tenantId", read: "signIn.readClientId", write: "signIn.writeClientId")

        var privilegedAccessOff: Bool { modulesDisabled.contains("privilegedaccess") }

        /// `value` returns a key's value only when the organization forced it.
        init(forced value: (String) -> Any?) {
            switch value(Self.disabledKey) {
            case let flag as Bool:     disabled = flag
            case let text as String:   disabled = ["true", "yes", "1"].contains(text.trimmingCharacters(in: .whitespaces).lowercased())
            case let number as NSNumber: disabled = number.boolValue
            default:                   disabled = false
            }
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

    /// Whose app registrations this Mac signs in through, for its sign-in manager, its
    /// approval link and its approval lookup: the organization's own when its managed
    /// preferences force the `signIn.` keys and they can be used, otherwise Kainor's (A3).
    /// Never the configuration the iPhone app keeps in UserDefaults, which on a Mac anyone can
    /// write with `defaults write` (A2, R1-3): only a value the organization forced counts.
    ///
    /// Read once, the first time it is needed, and kept for the whole run, so a session never
    /// moves to another app's client under it; a change of the managed keys applies at the
    /// next launch, which empties every cache first (`settleRegistrations`). The rest of A7
    /// (entering one on the Mac, its checks) is not here.
    static let registrations: RegistrationSource = source(for: Policy.current())

    /// The source a policy asks for: its `signIn.` keys, or Kainor's.
    static func source(for policy: Policy) -> RegistrationSource {
        .choosing(managed: policy.signIn, entered: nil)
    }

    /// At launch, before the restore: when the source this run uses is not the one the
    /// caches were last filled under (`inUse`, kept in this app's defaults), every cache is
    /// emptied first, so an account signed in through the app the organization has left is
    /// neither restored nor left where no sign-out reaches it. Recorded only once the caches
    /// are empty; otherwise the next launch tries again.
    static func settleRegistrations(_ wanted: RegistrationSource, inUse: RegistrationsInUse,
                                    forget: () async -> Bool) async {
        guard inUse.source != wanted else { return }
        if await forget() { inUse.adopt(wanted) }
    }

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
    /// access from `privileged`. Nothing is read until a test asks and no status timer runs,
    /// so each test decides every read.
    init(demoInventory inventory: any DeviceInventoryProviding, privileged: any PrivilegedAccessProviding) {
        mode = .demo
        account = AdminAccount(id: "demo", tenantId: "demo", username: "demo@demo.example", objectId: "demo")
        deviceList = MenuBarDeviceList(inventory: inventory)
        demoPrivileged = privileged
    }

    /// TenantKeepMacTests only: a live session whose readers `useSession` makes on
    /// `connection` with `auth`, as `goLive` does, with no sign-in manager, so a sign-out
    /// removes nobody's sign-in. Nothing is read until a test asks.
    init(liveConnection connection: MenuBarLiveConnection, auth readers: any AuthManaging, account signed: AdminAccount) {
        mode = .live
        account = signed
        useSession(connection, auth: readers)
    }

    /// TenantKeepMacTests only: the read of which app serves role activation, as an
    /// activation makes it, without the session check an activation needs first.
    func settleActivationRouteForTests() async {
        await settleActivationRoute()
    }

    /// TenantKeepMacTests only: what `signIn()` asks in place of the sign-in manager.
    @ObservationIgnored var signInStandIn: (any MacSignInSource)?
    #endif

    private func start() async {
        defer { restoring = false }
        #if DEBUG
        if CommandLine.arguments.contains("-TenantKeepDemo") { enterDemo(); return }
        #endif
        guard let auth = prepare() else {
            sessionProblem = "The sign-in library could not start."
            return
        }
        let policy = Policy.current()
        await Self.settleRegistrations(Self.registrations, inUse: .standard, forget: { await auth.forgetEveryone() })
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
            if cutShort { message = Self.restoreCutShortLine }
            return
        }
        // An end kept from before, found with the person still cached: the session ends
        // before anything is read, and a disabled or deleted account is erased.
        if let session, await session.actOnRecordedEnd() { return }
        await enter(auth, restored, policy: policy, justSignedIn: false)
    }

    /// The sign-in manager and the session check, made once.
    private func prepare() -> MSALAuthManager? {
        if let auth { return auth }
        let source = Self.registrations
        guard let made = try? MSALAuthManager(config: Self.authConfiguration, registrations: { source }) else { return nil }
        auth = made
        session = MenuBarSession(
            record: .standard, ledger: .process,
            steps: MenuBarSession.Steps(
                check: { await made.checkSession() },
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
        let policy = Policy.current()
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
        // Not while the launch restore is asking Microsoft (`restoring`).
        guard !restoring else { return }
        let policy = Policy.current()
        guard !policy.disabled else { turnedOffByOrganization = true; return }
        guard let auth = signInSource() else { return }
        // Microsoft's end of a session, kept by a request and not acted on yet: acted on
        // first, so the menu says why and a disabled or deleted account is erased before
        // anyone signs in, as on the phone. The next click signs in.
        if let session, await session.actOnRecordedEnd() { return }
        message = nil
        busy = true
        defer { busy = false }
        do {
            let signed = try await auth.signIn()
            await enter(auth, signed, policy: policy, justSignedIn: true)
        } catch {
            // The iPhone's words for each failure, worded for the Mac, never the error's own
            // description; nothing for a cancel, as on the iPhone. A decline on Microsoft's
            // approval page is read from the detail the sign-in kept, as on the iPhone (C9).
            // With the approval link when the line is about the organization's approval, as
            // the iPhone's banner offers it (C12).
            let failure = MenuBarSignInFailure.after(error, kept: await auth.lastAuthFailure, source: Self.registrations)
            message = failure?.line
            approvalLink = failure?.approvalLink
        }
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
        if mode == .live, let auth, let account { try? await auth.signOut(account: account) }
        forgetSession()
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
    /// reads (`SessionEndRecord`); and what is in memory.
    private func erase() async {
        _ = await auth?.forgetEveryone()
        let defaults = UserDefaults.standard
        let domain = Bundle.main.bundleIdentifier ?? "com.kainor.tenantkeep.menubar"
        for key in (defaults.persistentDomain(forName: domain) ?? [:]).keys where !SessionEndRecord.outlastsAnErase(key) {
            defaults.removeObject(forKey: key)
        }
        URLCache.shared.removeAllCachedResponses()
        forgetSession()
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
    func refreshStatus() async {
        statusCheckedAt = Date()
        await applyPolicy()
        guard mode != .signedOut else { return }
        await MenuBarStatusRead.run(
            checkSession: { await checkSession() },
            pulseSignInOpen: { offer(.pulse).isSigningIn },
            readPulse: { await loadPulse() })
    }

    /// The menu opened. Signed in, Microsoft is asked whether the session still stands, at
    /// most once every two minutes (fix 6), and a status older than five minutes is read
    /// again after it.
    func menuOpened() {
        // Signed out, the timer is not running: the organization's switch is read here, so
        // turning the app off or back on shows without a relaunch. An end some request heard
        // after the Mac was signed out, as a restore cut short hears one late, is acted on.
        guard mode != .signedOut else {
            turnedOffByOrganization = Policy.current().disabled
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

    func refreshAll() async {
        statusCheckedAt = Date()
        await checkSession()
        async let a: Void = devicesWanted ? loadDevices() : ()
        async let b: Void = loadRoles()
        async let c: Void = loadPulse()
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
    func checkSession() async {
        guard mode == .live, let auth else { return }
        let problem: String?
        do {
            _ = try await auth.token(scopes: DeviceInventoryService.requiredScopes, allowInteractive: false)
            problem = nil
        } catch AuthError.sessionEnded(let heard) {
            problem = SessionStanding.endedSentence(heard: heard)
        } catch AuthError.noAccount {
            // The sign-in manager ended the session when Microsoft refused a refresh, at this
            // request or an earlier one (fix 5a), and acts as nobody now. The same words.
            problem = SessionStanding.endedSentence
        } catch AuthError.interactionRequired {
            problem = "Microsoft needs you to sign in again before this Mac can read anything."
        } catch {
            // Not the session: no network, or Microsoft not answering. It said the session
            // needed a sign-in again for these too.
            problem = "TenantKeep couldn't check your sign-in with Microsoft. Check your connection."
        }
        // Gone meanwhile, by a sign-out or the session's end: nothing is put back.
        guard mode == .live else { return }
        if problem == nil { sessionCheckedAt = Date() }
        sessionProblem = problem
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
        } catch {
            guard generation == started else { return }
            devicesUnfinished = deviceList.unfinished
            devicesError = readFailed(.devices, error) ?? MenuBarDeviceLine.describe(error)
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
        do {
            let read = try await reader.eligibleAccess()
            guard generation == started else { return }
            roles.answered(read)
            readAnswered(.roles)
        } catch {
            guard generation == started else { return }
            // A read cut off leaves what the view said, and its Sign in again offer, as the
            // iPhone does; a first one says it was interrupted (C3b, `MenuBarRoles`).
            roles.failed(error) { readFailed(.roles, error) }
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
        let approved = await ApprovalProbe(graph: graph, source: Self.registrations).approvedScopes(for: [.roleActivation, .actions])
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
                access, justification: justification, duration: duration, through: demoPrivileged,
                signIn: {}, check: { .go })
            return line + " " + DemoPrivilegedAccessProvider.nothingSentLine
        }
        guard mode == .live, let privileged, let session else { return "Sign in to activate." }
        busy = true
        defer { busy = false }
        // Activation goes through an app registration other than the one this app reads
        // with: the organization's choice of the two. Its first use on this Mac is one
        // sign-in; after that this is silent.
        await settleActivationRoute()
        return await MenuBarActivation.activate(
            access, justification: justification, duration: duration, through: privileged,
            signIn: { _ = try await self.auth?.token(scopes: [access.activateScope], allowInteractive: true) },
            check: { await session.beforeWrite() })
    }

    func loadPulse() async {
        guard let pulse else { return }
        let started = generation
        do {
            let report = try await pulse.health()
            guard generation == started else { return }
            degraded = report.degraded.map(\.service)
            pulseError = nil
            readAnswered(.pulse)
        } catch {
            guard generation == started else { return }
            // Microsoft ended the session: said as the device list here says it, not as a
            // permission to grant (M4), and so is a read that finds nobody signed in after
            // another read here heard the end (W1).
            pulseError = readFailed(.pulse, error)
                ?? MenuBarPulseLine.describe(error, endHeard: session.flatMap { $0.record.endHeard(since: $0.ledger) })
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

/// What `MacModel.signIn()` asks of the sign-in manager: the sign-in, and the detail it kept
/// when the sign-in failed. `MSALAuthManager` in the app; a stand-in in TenantKeepMacTests.
/// Not on the main actor, which this target gives everything by default: both are actors.
nonisolated protocol MacSignInSource: Sendable {
    func signIn() async throws -> AdminAccount
    var lastAuthFailure: AuthFailureDetail? { get async }
}

extension MSALAuthManager: MacSignInSource {}
