import SwiftUI
import Combine
import CryptoKit
import AuthKit
import UserNotifications
import RelayKit
import ManagedConfigKit
import NotificationsKit

// Instant alerts, hosted by Kainor (HOSTED-WATCH-PLAN.md, H4). An administrator turns them
// on, reads what they share, and the phone registers itself with Kainor's alert service:
// permission to show notifications, a new Secure Enclave key, a push registration, then one
// request carrying the push address, the public key and the break-glass accounts set in
// Notifications, signed with a Microsoft token for the On-Call app's Alerts.Register scope. The answer is the watcher's
// sender key, pinned for the organization, so the extension can open what it sends. An
// organization that has not approved TenantKeep Watch gets the approval link instead.
// Turning off unregisters and deletes the key, so nothing sent to it can be read.
//
// Replaces relayed alerts from the customer's own Automation account (retired 2026-10-29):
// no codes to copy.

/// What the root gives the coordinator for a signed-in person. Nil in demo and when signed
/// out.
///
/// Always the person's own organization, whichever one the app is working in. Instant alerts
/// are turned on by an organization for itself, so a provider's controls act on the
/// provider's own organization and never on the customer being worked in (V2.1-PLAN.md,
/// item 5, D1, decided by Connor on 2026-11-24). `ownOrganization` builds it that way.
struct InstantAlertsSetup {
    /// A Microsoft token for Alerts.Register, asked for at the person's own organization's
    /// authority. Interactive only when the person asked for it.
    let token: @MainActor (_ interactive: Bool) async throws -> String
    /// The organization this phone registers as, lowercased: the person's own.
    let tenantId: String
    /// The break-glass accounts watched in an organization when the person's own there are
    /// `own`: theirs, and in the organization's own tenant the ones it names through Intune,
    /// as the background check watches them.
    let watching: @MainActor (_ tenantId: String, _ own: [String]) -> [String]
    /// Whether the person is still signed in to TenantKeep Alerts on this phone, read from
    /// the sign-in library's cache: no request and no prompt. False after Microsoft ended a
    /// session, until Update signs in there again (fix 10). Nil when it cannot be read.
    var holdsAlertsSignIn: @MainActor () async -> Bool? = { nil }
    /// Who is signed in, by the sign-in library's account identifier: recorded with the
    /// registration, so another person's session on this phone is not taken for theirs.
    let person: @MainActor () async -> String?
    /// The customer the app is working in, by its tenant ID, lowercased. Nil in the person's
    /// own organization.
    var workingInTenant: String? = nil
    /// The name a customer is saved under on this phone, read each time the screen asks, so
    /// a customer saved, renamed or forgotten after the session began is named as it is now.
    var customerName: @MainActor (_ tenantId: String) -> String? = { _ in nil }
    /// The person's own organization, by their sign-in address's domain, for the screen
    /// until the alert service has named it.
    var ownLabel: String = ""

    /// The setup for `home`, the person signed in, while the session is for
    /// `sessionTenantId`: their own organization, or a customer, named by `customerName`
    /// each time the screen asks. Every token is their own organization's
    /// (`ownOrganizationToken`), and so is the tenant registered, whichever the session is for.
    static func ownOrganization(signIn: some InstantAlertsSignIn, home: AdminAccount, sessionTenantId: String,
                                customerName: @escaping @MainActor (_ tenantId: String) -> String?,
                                watching: @escaping @MainActor (_ tenantId: String, _ own: [String]) -> [String]) -> InstantAlertsSetup {
        let own = home.tenantId.lowercased()
        let session = sessionTenantId.lowercased()
        let scope = AppRootModel.InstantAlertsScope.register
        let domain = home.username.split(separator: "@").last.map(String.init) ?? ""
        return InstantAlertsSetup(
            token: { interactive in try await signIn.ownOrganizationToken(scopes: [scope], allowInteractive: interactive) },
            tenantId: own,
            watching: watching,
            holdsAlertsSignIn: { await signIn.holdsOwnOrganizationSignIn(for: [scope]) },
            person: { await signIn.currentAccount?.id },
            workingInTenant: session == own ? nil : session,
            customerName: customerName,
            ownLabel: domain.isEmpty ? own : domain)
    }
}

/// What Instant alerts ask of the sign-in, always in the person's own organization: the
/// sign-in library's manager in the app, a stand-in in a test.
nonisolated protocol InstantAlertsSignIn: Sendable {
    func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String
    func holdsOwnOrganizationSignIn(for scopes: [String]) async -> Bool?
    var currentAccount: AdminAccount? { get async }
}

/// What the coordinator reaches outside itself. The app's are this phone's own (`live`); a
/// test gives stand-ins, so it never calls Kainor's alert service or touches the phone's
/// alert key, its push registration or its check-in reminder.
struct RelayDependencies {
    var phone: RelayPhone
    var defaults: UserDefaults
    /// The notification preferences: the break-glass accounts set under Notifications, with
    /// any clear of an organization's list that waits to be sent.
    var preferences: any NotificationPreferencesStoring
    var send: @Sendable (URLRequest) async throws -> (Data, URLResponse)
    /// Asks Apple for this phone's push address (true), or gives it up (false).
    var push: @MainActor (_ on: Bool) -> Void
    /// Sets the reminder to open the app before the service forgets the phone (true), or
    /// removes it (false).
    var reminder: @MainActor (_ set: Bool) -> Void
    /// Whether the organization turned Notifications off in TenantKeep (`modules.disabled`),
    /// read each time it is asked. The app's reads its managed configuration.
    var turnedOffByOrganization: @MainActor () -> Bool = { ManagedConfigStore.read().isDisabled("notifications") }
    /// The organization's settings as they stand, read each time they are asked: which
    /// break-glass accounts it names through Intune, and for which tenant. The app's reads
    /// its managed configuration.
    var managedConfiguration: @MainActor () -> ManagedConfiguration = { ManagedConfigStore.read() }
    /// Tells the notification extension whether to withhold what an alert says (true) while
    /// the organization has Notifications off, through the `NotificationDetail` the app
    /// already writes for it, combined with what the Intune policy allows.
    var withholdAlertContent: @MainActor (_ withhold: Bool) -> Void = { withhold in
        let detail = NotificationDetail.forExtension(policy: AppProtection.shared.notificationDetail, organizationOff: withhold)
        if detail != NotificationDetail.current() { detail.store() }
    }
    /// Whether iOS will show this app's notifications, as `refreshPermission` reads it. The
    /// app's asks iOS; a test says.
    var notificationSettings: @MainActor () async -> UNAuthorizationStatus = {
        await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }
    /// Asks iOS whether this app may show notifications, as turning on asks before anything
    /// else, and says whether it may. The app's asks iOS; a test says.
    var askToNotify: @MainActor () async -> Bool = { await AlertsRunner.requestAuthorization() }
    /// Whether the kinds this phone quiets wait to be written until the plan has been
    /// confirmed in this launch (`planChanged(allows:answered:)`). The app's do: what was
    /// written last stays until then, so a phone whose plan has lapsed is not given its
    /// switches' choice for a moment at every launch. A test that does not say so writes at
    /// once, as before the plan was an input.
    var waitsForThePlan = false

    static func live() -> RelayDependencies {
        let prefix = (Bundle.main.object(forInfoDictionaryKey: "TKAppIdentifierPrefix") as? String).flatMap { $0.isEmpty || $0.contains("$(") ? nil : $0 }
        var live = RelayDependencies(
            phone: RelayPhone(store: KeychainRelayStateStore(teamPrefix: prefix)),
            defaults: .standard,
            preferences: AlertsRunner.preferencesStore,
            send: { try await URLSession.shared.data(for: $0) },
            push: { on in
                if on { UIApplication.shared.registerForRemoteNotifications() } else { UIApplication.shared.unregisterForRemoteNotifications() }
            },
            reminder: { set in RelayCoordinator.remindBeforeTheServiceForgets(set) })
        live.waitsForThePlan = true
        return live
    }
}

@MainActor
@Observable
final class RelayCoordinator {
    nonisolated deinit {} // DeinitPathTests
    static let shared = RelayCoordinator(.live())

    enum Status: Equatable {
        case off
        case working(String)
        case on(label: String, accounts: Int, canConfigure: Bool)
        case needsApproval(URL)
        case problem(String)
    }

    private(set) var status: Status = .off
    var problem: String? {
        if case .problem(let text) = status { return text }
        return nil
    }
    /// Whether iOS will show this app's notifications. Read when the section appears and
    /// when the app comes forward, so a phone that is registered but silent says so.
    private(set) var notificationsAllowed = true
    /// The daily check-in could not get its token because Microsoft needs a sign-in to
    /// TenantKeep Alerts again. After Microsoft ends a session the person's sign-in there is
    /// removed with every other, and signing in again signs in to the read registration
    /// only, so the check-in stays silent until Update signs in to it (fix 4's implementer;
    /// fix 5b). Shown under On until a registration goes through.
    ///
    /// Set too when this launch acts on Microsoft's end (`sessionEndedByMicrosoft`), and
    /// when the screen opens and the sign-in library's cache holds no sign-in to TenantKeep
    /// Alerts for the person (`lookForAlertsSignIn`), so after a relaunch too the screen
    /// says it at its next opening rather than after the next check-in, up to a day on
    /// (fix 10). Held in memory only; the cache is what says it again at a launch.
    private(set) var checkInNeedsSignIn = false

    static let checkInNeedsSignInMessage = "This phone can't check in with Kainor's alert service until you sign in to Instant alerts again. Tap Update and sign in. The service removes a phone it has not heard from in 30 days."

    /// What the reminder before the service forgets the phone says: what to do, since
    /// signing in to TenantKeep again does not sign in to Instant alerts.
    /// TenantKeep's own Settings: on a lock screen "Settings" alone reads as the phone's
    /// (fix 10).
    static let reminderBody = "Open TenantKeep so this phone checks in and Instant alerts stay on. If Instant Alerts, in TenantKeep's own Settings under Notifications, asks you to sign in, tap Update there. Kainor's alert service removes a phone it has not heard from in 30 days."
    @ObservationIgnored var setup: InstantAlertsSetup? {
        didSet {
            workingInTenant = setup?.workingInTenant
            // A turn-off the organization asked for before there was a session goes now.
            followOrganization()
            // The launch's write of the kinds this phone quiets, now that the person's own
            // organization is known, and with the managed configuration read as it stands.
            writeQuietKinds()
        }
    }
    /// The customer the app is working in, by tenant ID, while it is in one: the screen says
    /// its settings are for the person's own organization (D1).
    private var workingInTenant: String?
    /// That customer by the name it is saved under now, read when asked as the tenant banner
    /// is, or by its tenant ID when it has none (R1-1).
    var workingIn: String? {
        guard let tenant = workingInTenant else { return nil }
        return setup?.customerName(tenant) ?? tenant
    }

    /// What the screen says while the app is working in a customer, naming the person's own
    /// organization, as the alert service named it when it has. Nil in their own.
    var ownOrganizationNotice: String? {
        guard let setup, let customer = workingIn else { return nil }
        let named = savedAnswer().flatMap { $0.tenantId?.lowercased() == setup.tenantId ? $0.label : nil }
        let own = named ?? setup.ownLabel
        return "You're working in " + customer + ". Instant alerts are for your own organization, " + own
            + ": everything here, the break-glass accounts included, applies to " + own + " and not to " + customer + "."
    }
    @ObservationIgnored private var planAllows = false
    /// Set once the plan has been confirmed in this launch: the App Store has answered and
    /// someone is signed in. Until then the kinds this phone quiets are not written, when the
    /// app's dependencies say so (`RelayDependencies.waitsForThePlan`).
    @ObservationIgnored private var planKnown = false
    /// True while the plan, once confirmed, does not allow notifications: every kind is
    /// quieted for every organization, and the switches are left as the person set them, so
    /// the plan's return gives their choice back (decided by Connor 2026-12-04).
    private(set) var notificationsPaused = false
    @ObservationIgnored private var checkingIn = false
    /// True when Apple gave a new push address while a check-in with the old one was out, so
    /// the new one is registered once that check-in ends, unless that check-in was refused:
    /// the refusal is then shown as Update shows it, there being no check-in date
    /// (`stillHeld`), and Update registers the new address.
    @ObservationIgnored private var addressChangedWhileCheckingIn = false
    /// Why the last quiet check-in was refused while the service still holds the phone, said
    /// under On, which it leaves as it is: no role active, a break-glass account the service
    /// would not take, or an approval it could not confirm (Q11). No other check-in is made
    /// in this launch, as none was when a refusal turned the status from On, unless Apple
    /// gives a new push address. Cleared when a registration is accepted, at a turn-off, and
    /// when Apple gives a new address, which is then registered.
    private(set) var checkInRefusal: String?
    /// True once Apple has given this phone its push address in this launch. The address
    /// kept with the key is there to open what arrives, and it outlives the app: the
    /// Keychain survives a reinstall, and iOS gives the reinstalled app a new address.
    /// Registering the kept one would say On for a phone nothing can reach.
    @ObservationIgnored private var addressConfirmed = false
    /// Why Apple's push service refused this phone, when it said.
    @ObservationIgnored private var pushRefusal: String?
    /// How many turn-offs are under way. Turning off waits on Microsoft and on the service
    /// while the switch still reads On, and in that time nothing clears an organization's
    /// break-glass list: no question, and no registration carries a clear (item 6's fifth
    /// review, R5-1 and R5-4).
    @ObservationIgnored private var turningOff = 0

    static let notificationsOffMessage = "Notifications are turned off for TenantKeep on this phone, so an alert could not be shown. Allow them, then try again."

    let phone: RelayPhone
    @ObservationIgnored private let dependencies: RelayDependencies
    private var defaults: UserDefaults { dependencies.defaults }

    static let endpoint = URL(string: "https://kainor-watch-prod-func.azurewebsites.net/api/v1/devices")!
    static let stateKey = "instantAlerts.state"
    static let checkInKey = "instantAlerts.lastCheckIn"
    /// Who turned Instant alerts on, as a digest of their account identifier.
    static let personKey = "instantAlerts.person"
    /// The reminder to open the app before the alert service forgets the phone.
    static let reminderId = "instantAlerts.checkInReminder"
    /// Kainor's service removes a phone 30 days after its last check-in; the reminder comes five days before.
    static let reminderAfter: TimeInterval = 25 * 86_400
    /// How long after its last check-in a phone is surely gone from Kainor's alert service: 30
    /// days, and a day more for its cleanup, which runs once a day
    /// (watch/function/Housekeeping.cs).
    static let serviceKeepsAPhone: TimeInterval = 31 * 86_400

    nonisolated static func digest(_ person: String) -> String {
        SHA256.hash(data: Data(person.lowercased().utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static var environment: String {
        #if DEBUG
        return "sandbox"
        #else
        return "production"
        #endif
    }

    /// The alert service's answer to the last registration.
    struct Saved: Codable {
        var label: String
        var accounts: Int
        var canConfigure: Bool
        /// The organization it answered for. Nil in an answer kept before 2.1.
        var tenantId: String?
    }

    /// The app's is `shared`; a test makes its own from stand-ins.
    init(_ dependencies: RelayDependencies) {
        self.dependencies = dependencies
        phone = dependencies.phone
        if phone.isOn, !phone.pinnedTenants().isEmpty, let saved = savedAnswer() {
            status = .on(label: saved.label, accounts: saved.accounts, canConfigure: saved.canConfigure)
        }
    }

    var isOn: Bool { status != .off }
    var isRegistered: Bool { if case .on = status { return true }; return false }

    /// The organization Instant alerts act on, by tenant ID, lowercased: the person's own,
    /// whichever one the app is working in (D1). Nil without a session.
    var actingOnTenant: String? { setup?.tenantId }

    /// Whether Instant alerts are on, as their switch shows them, and act on `tenantId`.
    /// Notifications asks before "Notify me" goes off there (2.0 (16), decided by Connor
    /// 2026-12-02). Not while the organization has turned Notifications off: its own
    /// turn-off is under way then (`followOrganization`), and the person's turn-off would
    /// delete the alert key before the service is told.
    func areOn(actingOn tenantId: String) -> Bool {
        isOn && !turnedOffByOrganization && actingOnTenant != nil && actingOnTenant == tenantId.lowercased()
    }

    /// Whether Instant alerts are on, as `areOn(actingOn:)` means it, and alerts arrive on
    /// this phone for `tenantId`: the organization they act on, or a customer pinned by an
    /// earlier build. Turning "Notify me" off for any of them can leave Instant alerts
    /// nothing to show, so Notifications decides its question by this, whichever
    /// organization's switch was tapped (loop review, R1-1).
    func areOn(arrivingFor tenantId: String) -> Bool {
        guard isOn, !turnedOffByOrganization, let actingOnTenant else { return false }
        let tenant = tenantId.lowercased()
        return actingOnTenant == tenant || phone.pinnedTenants().contains { $0.lowercased() == tenant }
    }

    /// At every launch, as Apple asks: a token can change, and a registration that failed
    /// or whose callback was missed otherwise never happens again.
    func registerIfOn() {
        guard phone.isOn else { return }
        // Turned off by the organization since: off here too (see `turnedOffByOrganization`),
        // and no push address is asked for.
        if turnedOffByOrganization {
            followOrganization()
            return
        }
        guard keepsItsAddress else { return }
        dependencies.push(true)
    }

    /// Whether this phone asks Apple for its push address without being asked to turn on:
    /// only while this install holds a registration the service answered, and the
    /// organization has not turned Notifications off. Not on the alert key alone: the key
    /// outlives a reinstall, and a turn-off whose delete failed leaves it, and a push
    /// address asked for then registered the phone with Apple again and, after a reinstall,
    /// could turn a push failure into a switch showing On (Q11).
    private var keepsItsAddress: Bool {
        phone.isOn && savedAnswer() != nil && !turnedOffByOrganization
    }

    /// The organization turned Notifications off in TenantKeep (`modules.disabled`), and
    /// Instant alerts are notifications: before the second review's follow-up (2026-11-24)
    /// they went on arriving, and could still be turned on.
    var turnedOffByOrganization: Bool { dependencies.turnedOffByOrganization() }

    /// The organization turned Instant alerts off and this phone still has its key, because
    /// Kainor's alert service has not yet been told: no session, no token without a prompt,
    /// or no answer from the service. Settings says so.
    private(set) var offWaitsForSignIn = false
    /// A turn-off for the organization is under way, so a second is not started.
    @ObservationIgnored private var followingOrganization = false
    /// The organization's switch as last seen while the app runs, so a change is acted on once.
    @ObservationIgnored private var lastSeenTurnedOff: Bool?
    @ObservationIgnored private var organizationWatch: AnyCancellable?

    /// With the organization's Notifications off, Instant alerts that are on here are turned
    /// off, and the alert key is deleted only once Kainor's alert service has been told
    /// (`turnOffForOrganization`). Deleting it first would leave the service sending to this
    /// phone for up to 30 days, with no way left to tell it. Until then the key is kept,
    /// nothing is registered or checked in and no push address is asked for, and the
    /// turn-off is tried again at the next session (`setup`) or launch (`registerIfOn`).
    /// The wait ends without the service once it has removed the phone by its own rule, 30
    /// days after the last check-in (`serviceHasRemovedThePhone`): nothing is left to tell it,
    /// and the key goes. Off is off from the next time TenantKeep runs all the same: the
    /// notification extension shows nothing of what an alert says while the switch is off
    /// (`withholdAlertContent`). Before Q10 (2026-11-28) a launch, which comes before any
    /// session, deleted the key at once and the service was never told.
    func followOrganization() {
        guard turnedOffByOrganization, phone.isOn else {
            offWaitsForSignIn = false
            return
        }
        // The reminder the last check-in set for 25 days on would still show, and no
        // check-in comes to move it while the switch is off (R2-2).
        dependencies.reminder(false)
        // Until the service is told, which clears it (`finishTurningOff`).
        offWaitsForSignIn = true
        guard !followingOrganization else { return }
        guard setup != nil else {
            // No session to tell the service with (R2-3).
            if serviceHasRemovedThePhone { finishTurningOff() }
            return
        }
        followingOrganization = true
        Task {
            await turnOffForOrganization()
            followingOrganization = false
        }
    }

    /// The organization's turn-off: what `turnOff` does, but the alert key is deleted only
    /// once the service has been told, or has removed the phone by its own rule. Returns
    /// whether the key went.
    @discardableResult
    private func turnOffForOrganization() async -> Bool {
        turningOff += 1
        defer { turningOff -= 1 }
        endWaitingClears()
        guard await tellTheServiceOff() || serviceHasRemovedThePhone else { return false }
        finishTurningOff()
        return true
    }

    /// The organization's settings changed while the app runs, as when Intune sends a new
    /// policy or the app channel's arrives after launch: a switch to off is acted on now,
    /// not at the next launch. A switch back on lets alerts show again, and a phone that
    /// kept its key because the service was not yet told asks for its push address and
    /// checks in as before.
    func organizationSettingsChanged() {
        // Break-glass accounts named through Intune can arrive after launch, through the app
        // channel: the kinds quieted are written again when they or the pinned tenant change.
        let named = Self.namedBreakGlass(dependencies.managedConfiguration())
        if named != lastSeenNamedBreakGlass {
            lastSeenNamedBreakGlass = named
            writeQuietKinds()
        }
        let off = turnedOffByOrganization
        guard off != lastSeenTurnedOff else { return }
        lastSeenTurnedOff = off
        dependencies.withholdAlertContent(off)
        followOrganization()
        if !off { registerIfOn() }
    }

    /// By when Kainor's alert service has removed this phone by its own rule, from the last
    /// check-in this phone recorded. Nil when it recorded none. Settings shows it while the
    /// organization's turn-off waits.
    var serviceRemovesThePhoneBy: Date? {
        (defaults.object(forKey: Self.checkInKey) as? Date).map { $0.addingTimeInterval(Self.serviceKeepsAPhone) }
    }

    /// Whether the service has removed this phone by its own rule, so there is nothing left
    /// to tell it. With no check-in recorded and no answer kept, this install never
    /// registered, as after a reinstall, which leaves the key in the Keychain and gives the
    /// app a new push address: the service holds none for this install. With an answer kept
    /// and no check-in recorded, Apple gave a new push address that has not been registered
    /// since, and when the service last heard from the phone is not known: not yet.
    private var serviceHasRemovedThePhone: Bool {
        if let by = serviceRemovesThePhoneBy { return Date() >= by }
        return savedAnswer() == nil
    }

    /// How long after the last accepted check-in a 409 means the registration is gone. The
    /// service deletes every phone of an organization that has removed TenantKeep Watch once
    /// that has held for a day, and its cleanup runs once a day (watch/function/Housekeeping.cs),
    /// so within two days. Sooner, a 409 can be a passing error reading the organization.
    static let serviceDropsAnUnapprovedOrganization: TimeInterval = 2 * 86_400

    /// Whether the service may still hold this phone's registration, as its push address is
    /// now, after a quiet check-in it refused with `answer`. A refusal writes nothing, but
    /// the service removes a phone by two rules: 30 days and its cleanup after the last
    /// check-in, and, for an organization that removed TenantKeep Watch, within two days,
    /// which a 409 is the phone's only sign of. With no check-in recorded, Apple gave a new
    /// address not registered since, which the service does not hold. Unlike
    /// `serviceHasRemovedThePhone`, an unknown check-in counts as gone here: it decides what
    /// the screen says, not whether a key may be deleted.
    private func stillHeld(refusedWith answer: InstantAlertsAnswer) -> Bool {
        guard let last = defaults.object(forKey: Self.checkInKey) as? Date else { return false }
        if case .needsApproval = answer {
            return Date().timeIntervalSince(last) <= Self.serviceDropsAnUnapprovedOrganization
        }
        return Date() < last.addingTimeInterval(Self.serviceKeepsAPhone)
    }

    /// The line under On for a quiet check-in the service refused, by why. Nil for an answer
    /// that is not kept quiet. A 429 is never sent to a phone the service holds (a phone
    /// already registered can always check in, watch/function/DeviceFunctions.cs), so it
    /// means the service holds none, and it is shown as Update shows it.
    static func checkInRefusalLine(_ answer: InstantAlertsAnswer) -> String? {
        let refused = "Kainor's alert service refused this phone's daily check-in. "
        let removal = " The service removes a phone it has not heard from in 30 days."
        switch answer {
        case .notPermitted:
            return refused + "Your account has no active Global Administrator, Security Administrator, Security Operator, Security Reader or Global Reader role. If yours is eligible in PIM, activate it, then tap Update." + removal
        case .accountNotFound:
            return refused + "A break-glass account set under Notifications isn't in your own organization. Check the addresses, then tap Update." + removal
        case .needsApproval:
            return refused + "It couldn't confirm that your organization still approves TenantKeep Watch. Tap Update to check again. If TenantKeep Watch was removed in Microsoft Entra ID, Update shows the approval page."
        case .registered, .tooManyPhones, .failed:
            return nil
        }
    }

    /// From launch: every change to the app's settings, where iOS and the app channel put the
    /// organization's, is looked at by `organizationSettingsChanged`. The extension is told
    /// the switch as it stands now.
    func watchOrganizationSettings() {
        let off = turnedOffByOrganization
        lastSeenTurnedOff = off
        dependencies.withholdAlertContent(off)
        // The launch's write of the kinds this phone quiets, after the managed configuration
        // is read here and never before it: written without it, a break-glass sign-in the
        // organization names through Intune would be quieted (loop 1 review, R2-2). Writes
        // nothing until there is a session (`setup`), which writes it again.
        lastSeenNamedBreakGlass = Self.namedBreakGlass(dependencies.managedConfiguration())
        writeQuietKinds()
        organizationWatch = NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.organizationSettingsChanged() }
    }

    /// The person turned Instant alerts on, after reading what they share.
    func turnOn() async {
        guard !turnedOffByOrganization else {
            status = .problem("Your organization has turned off notifications in TenantKeep, so Instant alerts stay off.")
            return
        }
        guard let setup else {
            status = .problem("Sign in to your organization to turn on Instant alerts.")
            return
        }
        // Nothing may be shown, so nothing is asked for: the alert service is not given
        // this phone while the organization's Intune policy stops notifications.
        guard NotificationDetail.current() != .none else {
            status = .problem("Your organization's Intune policy stops notifications from TenantKeep, so Instant alerts stay off.")
            return
        }
        status = .working("Registering this phone")
        // Before anything else. iOS gives an app no push address until it may show
        // notifications: it calls neither registration callback, so the wait below would
        // only time out. And an alert that did arrive would not be shown.
        guard await dependencies.askToNotify() else {
            notificationsAllowed = false
            status = .problem(Self.notificationsOffMessage)
            return
        }
        notificationsAllowed = true
        do {
            if !phone.isOn { try phone.turnOn(environment: Self.environment) }
        } catch {
            status = .problem("Couldn't make the alert key on this device.")
            return
        }
        // A new key starts a fresh state with nothing quieted, so the kinds are written again.
        writeQuietKinds()
        pushRefusal = nil
        dependencies.push(true)
        guard let code = await pairingCode() else {
            status = .problem(pushRefusal.map(Self.refused)
                ?? "Apple didn't give this phone a push address. Check your connection, then try again.")
            return
        }
        await register(code, setup: setup, interactive: true)
    }

    /// Reads whether iOS will show this app's notifications. When they have been allowed
    /// since the last look, in Settings say, the push address is asked for again: iOS
    /// would not give one before.
    func refreshPermission() async {
        let answer = await dependencies.notificationSettings()
        notificationsAllowed = answer == .authorized || answer == .provisional || answer == .ephemeral
        guard notificationsAllowed else { return }
        if status == .problem(Self.notificationsOffMessage) {
            // Turning on stopped at this question, and it has now been answered: carry on.
            await turnOn()
        } else if keepsItsAddress, !addressConfirmed {
            // Not while the organization has Notifications off (Q11).
            dependencies.push(true)
        }
    }

    /// The button beside the warning: the system's question when it has never been asked,
    /// and otherwise the app's page in Settings, the only place the answer can be changed.
    func allowNotifications() async {
        if await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .notDetermined {
            _ = await AlertsRunner.requestAuthorization()
        } else if let url = URL(string: UIApplication.openNotificationSettingsURLString) {
            await UIApplication.shared.open(url)
        }
        await refreshPermission()
    }

    private static func refused(_ reason: String) -> String {
        "This phone couldn't register with Apple's push service: " + reason
    }

    /// Update: the break-glass accounts changed, or after the organization approved.
    func update() async {
        // Before "Updating" is shown, so nothing is left saying it (Q10).
        guard !turnedOffByOrganization else { return followOrganization() }
        guard let setup, addressConfirmed, let code = try? phone.pairingCode() else { return await turnOn() }
        status = .working("Updating")
        await register(code, setup: setup, interactive: true)
    }

    /// Sign-out. Instant alerts were registered as this person, for this organization, so
    /// signing out ends them: the phone is unregistered and its key deleted while the
    /// sign-in can still say so to the service. A phone that never turned them on does
    /// nothing here and contacts nothing.
    ///
    /// Decided by the key, not by what the screen says. Before the second review (R2-9,
    /// 2026-11-24) only On and a problem turned them off, so from "needs approval",
    /// "working", or Off with a key left by a reinstall, the key and the organization's pin
    /// stayed, and that organization's alerts kept arriving after the sign-out.
    func turnOffForSignOut() async {
        guard phone.isOn || status != .off else { return }
        await turnOff()
    }

    /// The app acted on Microsoft's end of the session, which removed the person's sign-in
    /// on TenantKeep Alerts with every other: with Instant alerts on, the check-in needs
    /// Update, and the screen says so from now on, until a registration goes through or
    /// Instant alerts are turned off (fix 10).
    func sessionEndedByMicrosoft() {
        guard phone.isOn else { return }
        checkInNeedsSignIn = true
    }

    /// The screen is opening. With Instant alerts on, a person the sign-in library's cache
    /// does not hold on TenantKeep Alerts cannot be checked in silently, so the screen says
    /// Update is needed now, not at the next check-in (fix 10). A cache read: no request and
    /// no prompt. A sign-in that is held clears nothing, since the check-in may still have
    /// found one it could not use.
    func lookForAlertsSignIn() async {
        guard phone.isOn, isRegistered, let setup else { return }
        if await setup.holdsAlertsSignIn() == false { checkInNeedsSignIn = true }
    }

    /// A session has begun for `person`. Instant alerts that someone else turned on, on this
    /// phone, are theirs: they are turned off, so that person's organization's alerts stop
    /// arriving here and this person is not shown "On" for an organization that is not
    /// theirs (R2-9). A key from before the person was recorded with it is taken as this
    /// person's, the one session that could have kept it.
    ///
    /// `earlierToken` is a token of the person who turned them on, asked for by the sign-in before
    /// it removed their sign-in from the phone (`registrant`): the alert service removes a
    /// phone by the caller's organization, so only their token removes it there (third
    /// review, W3; Q12). Without it, as when their sign-in had already gone or gave no token
    /// without a prompt, the service is told with this person's, as before, which removes
    /// nothing for another organization: Apple then refuses the old address, given up here,
    /// and the service drops it once it hears that.
    func sessionStarted(for person: String, earlierToken: String? = nil) async {
        let who = Self.digest(person)
        guard let began = defaults.string(forKey: Self.personKey) else {
            if phone.isOn {
                defaults.set(who, forKey: Self.personKey)
                // The key is taken as this person's, but a clear of an organization's list
                // waiting with it cannot be shown to be theirs to send (V2.1-PLAN.md, item 6).
                endWaitingClears()
            }
            return
        }
        if began != who { await turnOff(with: earlierToken) }
    }

    /// Who turned Instant alerts on, on this phone, for a sign-in to ask one token for before
    /// it removes their sign-in (`sessionStarted`): a test of the sign-in library's account
    /// identifier against the digest recorded with the registration. Nil when none is
    /// recorded, so nothing is asked for.
    var registrant: (@Sendable (String) -> Bool)? {
        guard let began = defaults.string(forKey: Self.personKey) else { return nil }
        return { RelayCoordinator.digest($0) == began }
    }

    /// A phone checks in only when the app is opened with a session, and the service drops
    /// one it has not heard from for 30 days while the switch still says On. So every
    /// check-in moves a reminder to 25 days on (second review, R2-7). Not under an Intune
    /// policy that stops notifications, which keeps Instant alerts off anyway. `set` false
    /// only removes it, when Instant alerts are turned off.
    static func remindBeforeTheServiceForgets(_ set: Bool) {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [Self.reminderId])
        guard set, NotificationDetail.current() != .none else { return }
        let content = UNMutableNotificationContent()
        content.title = "Instant Alerts"
        content.body = Self.reminderBody
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: Self.reminderAfter, repeats: false)
        center.add(UNNotificationRequest(identifier: Self.reminderId, content: content, trigger: trigger))
    }

    /// The value, or nil when it takes longer than `seconds`: sign-out must not wait on the
    /// sign-in library for as long as it likes (second review, R2-18).
    static func within<T: Sendable>(seconds: Double, _ work: @escaping @MainActor @Sendable () async -> T?) async -> T? {
        await withTaskGroup(of: T?.self) { group in
            group.addTask { await work() }
            group.addTask {
                try? await Task.sleep(for: .seconds(seconds))
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first
        }
    }

    /// Every route to Off comes here: the switch, sign-out, another person's session, the
    /// organization's settings and an Intune wipe.
    ///
    /// Returns whether the alert key's Keychain item is gone: true when it was deleted or
    /// was never there, false when the delete failed. An Intune wipe is not complete without
    /// it (third review, S5). Everything else here is done either way.
    ///
    /// `token`, when given, is the Microsoft token the service is told with, in place of one
    /// for the session (`sessionStarted`).
    @discardableResult
    func turnOff(with token: String? = nil) async -> Bool {
        turningOff += 1
        defer { turningOff -= 1 }
        // First, before anything is waited on, so what is stored keeps no clear while the
        // service is told below, even if the app is closed then: a clear of an
        // organization's list goes only with the registration it was confirmed under
        // (V2.1-PLAN.md, item 6).
        endWaitingClears()
        await tellTheServiceOff(with: token)
        return finishTurningOff()
    }

    /// Tells Kainor's alert service to remove this phone, with `given`, or else a token for
    /// the session had without a prompt. Returns whether it was told: the service answered with success,
    /// which it does for a phone it does not know too, or there is no push address, so the
    /// service was never given this phone. False without a session or a token, with no
    /// answer, or with any other answer: a 404 is not the service's, which never gives one,
    /// but the host's while the service is being published (R2-1).
    @discardableResult
    private func tellTheServiceOff(with given: String? = nil) async -> Bool {
        let code: PairingCode
        do {
            code = try phone.pairingCode()
        } catch RelayError.notPaired {
            return true
        } catch {
            return false
        }
        let token: String
        if let given {
            token = given
        } else {
            guard let setup, let had = await Self.within(seconds: 8, { try? await setup.token(false) }) else { return false }
            token = had
        }
        var request = URLRequest(url: Self.endpoint)
        request.httpMethod = "DELETE"
        // Short: this also runs at sign-out, and a phone with no connection must not sit on
        // the sign-out button for the default minute. Except in the organization's turn-off,
        // the key is deleted either way, and the service drops a phone it cannot reach.
        request.timeoutInterval = 8
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try? JSONEncoder().encode(["deviceToken": code.deviceToken])
        guard let (_, response) = try? await dependencies.send(request),
              let status = (response as? HTTPURLResponse)?.statusCode else { return false }
        return (200..<300).contains(status)
    }

    /// The end of every turn-off, once any telling of the service is done. Returns whether
    /// the alert key's Keychain item is gone.
    @discardableResult
    private func finishTurningOff() -> Bool {
        let keyGone = (try? phone.turnOff()) != nil
        addressConfirmed = false
        checkInNeedsSignIn = false
        checkInRefusal = nil
        offWaitsForSignIn = false
        dependencies.push(false)
        defaults.removeObject(forKey: Self.stateKey)
        defaults.removeObject(forKey: Self.checkInKey)
        defaults.removeObject(forKey: Self.personKey)
        // And again, for a clear that reached what is stored after the first end, however it
        // got there: the question is not asked while turning off (`turningOff`), but the end
        // does not rest on that alone (item 6's fourth review, R4-6).
        endWaitingClears()
        dependencies.reminder(false)
        status = .off
        return keyGone
    }

    /// From the app delegate, once APNs gives the phone a token. A new token, or a day since
    /// the last check-in, registers again quietly, so the service keeps a live address and
    /// does not delete the phone after 30 days.
    func registered(token: Data) {
        // While the organization has Notifications off, the address and the check-in date
        // are left as they are: the turn-off that waits reads that date (Q11).
        guard !turnedOffByOrganization else { return }
        // The address goes with the service this build's addresses come from, not the one
        // kept from whichever build first turned Instant alerts on.
        guard phone.isOn, let changed = try? phone.setDeviceToken(token, environment: Self.environment) else { return }
        // A new push address, or one kept under the wrong service, makes a check-in due
        // now, whenever it can next be made. That holds after a check-in refused earlier in
        // this launch too: the service holds only the old address, so the new one is
        // registered now rather than at Update (Q11 review R2-4), and a refusal of it is
        // shown as Update shows it, there being no check-in date (`stillHeld`).
        if changed { defaults.removeObject(forKey: Self.checkInKey) }
        if changed { checkInRefusal = nil }
        if changed, checkingIn { addressChangedWhileCheckingIn = true }
        addressConfirmed = true
        checkInIfDue()
    }

    /// The plan in force, as the root model last worked it out. Instant alerts are part of
    /// Pro, and since 2026-11-23 the relay no longer checks that for Kainor's alert service
    /// (RELAY-API.md section 15), so the phone does: without the plan it stops checking in,
    /// and the service removes a phone 30 days after its last check-in. Nothing is turned
    /// off or deleted here, because a plan can read as lapsed for a moment at launch, before
    /// the App Store has answered. When the plan is confirmed, a check-in that was due is made.
    ///
    /// `answered` is whether the plan is confirmed: the App Store has answered in this launch
    /// and someone is signed in. Only then does it pause or resume what Instant alerts show:
    /// without the plan every kind is quieted for every organization, and with it each is
    /// written again from the switches, which a lapse never changes (decided by Connor
    /// 2026-12-04). An answer that is not confirmed changes neither, so a window still
    /// signed out cannot undo another window's.
    func planChanged(allows: Bool, answered: Bool = true) {
        planAllows = allows
        if answered, !planKnown || notificationsPaused == allows {
            planKnown = true
            notificationsPaused = !allows
            writeQuietKinds()
        }
        checkInIfDue()
    }

    private func checkInIfDue() {
        let last = defaults.object(forKey: Self.checkInKey) as? Date ?? .distantPast
        guard planAllows, !turnedOffByOrganization, !checkingIn, checkInRefusal == nil, isRegistered, addressConfirmed, Date().timeIntervalSince(last) > 86_400,
              let setup, let code = try? phone.pairingCode() else { return }
        checkingIn = true
        Task {
            await register(code, setup: setup, interactive: false, quiet: true)
            checkingIn = false
            // That check-in carried the old address. An accepted one wrote today's date, so
            // without this the new address would wait a day (Q23d review R1-3). Only then:
            // a check-in that got no answer writes nothing, and checking again at once
            // after every one would not stop.
            // While the organization has Notifications off, the date that check-in wrote is
            // left alone: the waiting turn-off reads it, as in `registered(token:)` (Q23d
            // review R2-2).
            if addressChangedWhileCheckingIn {
                addressChangedWhileCheckingIn = false
                guard !turnedOffByOrganization else { return }
                defaults.removeObject(forKey: Self.checkInKey)
                checkInRefusal = nil
                checkInIfDue()
            }
        }
    }

    /// From the app delegate: Apple's push service refused this phone, and said why.
    func registrationFailed(_ reason: String) {
        pushRefusal = reason
        // While turning on, the wait for the address ends on this and reports it.
        if case .working = status { return }
        // Not from Off: a key left by a reinstall showed the switch On, with a push error,
        // for something not turned on in this install (second review, 6d).
        if phone.isOn, status != .off, !isRegistered { status = .problem(Self.refused(reason)) }
    }

    /// The push address, once Apple has given one in this launch: up to twenty seconds
    /// after registering, less when Apple refuses outright.
    private func pairingCode() async -> PairingCode? {
        for _ in 0..<40 {
            if addressConfirmed, let code = try? phone.pairingCode() { return code }
            if pushRefusal != nil { return nil }
            try? await Task.sleep(for: .milliseconds(500))
        }
        return nil
    }

    /// Why Microsoft gave no token to register this phone. Sign in again only where Microsoft
    /// said a sign-in is needed: it was offered for every failure, a lost connection included
    /// (fix 3, CAE-PLAN.md, section 6).
    static func tokenProblem(_ error: Error) -> String {
        switch error as? AuthError {
        case .sessionEnded(let heard)?:
            return SessionStanding.endedSentence(heard: heard)
        case .interactionRequired?:
            return "Microsoft needs you to sign in again before it gives permission to register this phone."
        case .userCancelled?:
            return "The Microsoft sign-in was closed, so this phone wasn't registered."
        default:
            return "Couldn't get permission from Microsoft to register this phone. Try again."
        }
    }

    /// Whether a token the check-in could not get needs a sign-in to TenantKeep Alerts, which
    /// only Update can make: Microsoft asks for one, ended the session, or wants a consent.
    static func needsSignIn(_ error: Error) -> Bool {
        switch error as? AuthError {
        case .interactionRequired?, .consentRequired?, .sessionEnded?: return true
        default: return false
        }
    }

    /// One registration with Kainor's alert service: turning on, Update, and the daily
    /// check-in. Not private, so a test can run it with stand-ins.
    func register(_ code: PairingCode, setup: InstantAlertsSetup, interactive: Bool, quiet: Bool = false) async {
        // Nothing is registered while the organization has Notifications off: Update on a
        // phone still On when the policy arrived registered it again before Q10.
        guard !turnedOffByOrganization else {
            followOrganization()
            return
        }
        let token: String
        do {
            token = try await setup.token(interactive)
        } catch {
            if !quiet {
                status = .problem(Self.tokenProblem(error))
            } else if Self.needsSignIn(error) {
                // The check-in is quiet about a lost connection, which the next one gets
                // past. Not about a sign-in only Update can give.
                checkInNeedsSignIn = true
            }
            return
        }
        var request = URLRequest(url: Self.endpoint)
        request.httpMethod = "POST"
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let breakGlass = await breakGlassToSend(setup, tokenIssuedIn: Self.organization(ofToken: token))
        request.httpBody = try? JSONEncoder().encode(InstantAlertsRegistration(code: code, breakGlass: breakGlass.accounts))
        let answer: InstantAlertsAnswer
        do {
            let (data, response) = try await dependencies.send(request)
            answer = InstantAlertsAnswer.parse(status: (response as? HTTPURLResponse)?.statusCode ?? 0, body: data)
        } catch {
            if !quiet { status = .problem("Couldn't reach Kainor's alert service. Check your connection and try again.") }
            return
        }
        // A quiet check-in the service refused with 403, 400 or 409 leaves an On phone On,
        // with a line under it that says why and what to do, while the service may still
        // hold the phone (`stillHeld`). The next launch checks in again, and the reminder set
        // by the last accepted check-in still comes. Once the registration counts as gone,
        // the refusal is shown as Update shows it (Q11, second review 6a).
        if quiet, isRegistered, let line = Self.checkInRefusalLine(answer), stillHeld(refusedWith: answer) {
            checkInRefusal = line
            return
        }
        switch answer {
        case .registered(let tenantId, let label, let senderKey, let count, let canConfigure):
            checkInRefusal = nil
            // The service has the waiting clear, if this carried it: it is not sent again.
            registrationTaken(carriedClear: breakGlass.carriesClear, answeredFor: tenantId, setup: setup)
            do {
                try phone.pin(SenderPin(tenant: tenantId, senderKey: senderKey))
            } catch {
                status = .problem("Couldn't save the alert service's key on this device.")
                return
            }
            // The organization just pinned may be one the last write did not cover.
            writeQuietKinds()
            let saved = Saved(label: label, accounts: count, canConfigure: canConfigure, tenantId: tenantId)
            defaults.set(try? JSONEncoder().encode(saved), forKey: Self.stateKey)
            defaults.set(Date(), forKey: Self.checkInKey)
            checkInNeedsSignIn = false
            if let who = await setup.person() { defaults.set(Self.digest(who), forKey: Self.personKey) }
            dependencies.reminder(true)
            status = .on(label: label, accounts: count, canConfigure: canConfigure)
        case .needsApproval(let url):
            status = .needsApproval(url)
        case .notPermitted:
            status = .problem("Your account needs an active Global Administrator, Security Administrator, Security Operator, Security Reader or Global Reader role. If yours is eligible in PIM, activate it first.")
        case .accountNotFound:
            status = .problem("A break-glass account set under Notifications isn't in your own organization. Check the addresses and try again.")
        case .tooManyPhones(let limit):
            status = .problem("Your organization already has \(limit) phones with Instant alerts on. Turn them off on a phone that is no longer used, then try again.")
        case .failed(let code):
            if !quiet { status = .problem("Kainor's alert service answered \(code). Try again shortly.") }
        }
    }

    // MARK: - clearing the organization's break-glass list (V2.1-PLAN.md, item 6)
    //
    // Decided by Connor on 2026-11-24. The service takes no list as "keep the one you have",
    // so a phone whose list is empty sent none and the organization's list could not be
    // cleared from the app. Now removing the last account, on a phone whose administrator
    // may change the list, asks first and then sends an empty list once.
    //
    // A confirmed clear belongs to the registration it was confirmed under, and goes only
    // while the person who confirmed it is still the one registered (the safe rule, taken
    // on Connor's behalf on 2026-11-24 after the change's first review). It ends unsent
    // whenever Instant alerts are turned off, by any route (`turnOff`), and a registration
    // made with none in force, as when they are turned on from off or after a reinstall,
    // never sends one. While they are turning off, nothing is asked and nothing is carried
    // (`turningOff`). A registration that sends the organization's Intune accounts in its
    // place, once taken, ends it too.
    //
    // And a clear goes only with a token Microsoft issued in the organization it was
    // confirmed in, because the service clears the list of the organization the token
    // names. While the app switches organization, the session's setup and the token can
    // be for different ones, and a tapped alert about another organization switches by
    // itself at launch (item 6's fourth review, R4-1). A registration with any other
    // token carries no clear, and the clear keeps waiting.

    /// Whether leaving `own` as the person's break-glass accounts in `tenantId` would clear
    /// that organization's list on the alert service, and so must be confirmed first: nothing
    /// would be left to watch there, the organization's own accounts from Intune included,
    /// and this phone's Instant alerts can change that organization's list. False without a
    /// session, so in demo too, while Instant alerts are turning off, and for any organization
    /// but the person's own, the only one this phone registers as (D1).
    func clearsBreakGlassList(of tenantId: String, leaving own: [String]) -> Bool {
        guard turningOff == 0, let setup, tenantId.lowercased() == setup.tenantId,
              setup.watching(tenantId.lowercased(), own).isEmpty else { return false }
        return Self.changesBreakGlassList(of: tenantId, saved: savedAnswer(), pinned: phone.pinnedTenants(), isOn: phone.isOn)
    }

    /// Whether this phone's Instant alerts can change `tenantId`'s break-glass list. What the
    /// app knows is the alert service's answer to its last registration: for which
    /// organization, and whether this administrator may change the list (`canConfigure`,
    /// from an active Global Administrator or Security Administrator role). The service
    /// checks again at every registration and ignores a list from anyone else.
    static func changesBreakGlassList(of tenantId: String, saved: Saved?, pinned: [String], isOn: Bool) -> Bool {
        let tenant = tenantId.lowercased()
        guard isOn, let saved, saved.canConfigure, pinned.contains(tenant) else { return false }
        // An answer kept before the organization was recorded with it: the one organization
        // pinned, when there is only one.
        let answeredFor = saved.tenantId?.lowercased() ?? (pinned.count == 1 ? pinned.first : nil)
        return answeredFor == tenant
    }

    /// The alert service's answer to the last registration since Instant alerts were last
    /// turned on. None after they are turned off, and none after a reinstall.
    func savedAnswer() -> Saved? {
        defaults.data(forKey: Self.stateKey).flatMap { try? JSONDecoder().decode(Saved.self, from: $0) }
    }

    /// The break-glass accounts a registration for the session's organization sends (see
    /// `TenantAlertPreferences.breakGlassToSend`), and whether it carries that organization's
    /// waiting clear: the empty list, or the accounts the organization names through Intune,
    /// which replace the list in its place.
    ///
    /// A clear is carried only by a registration made while one is in force, by the person
    /// recorded with it, and not while Instant alerts are turning off. Any other, as when
    /// Instant alerts are turned on from off, after a reinstall, under someone else's
    /// session, or while they are turning off, ends every organization's waiting clear
    /// first and sends what is watched, or no list.
    ///
    /// And only when the registration's token was issued in the session's organization
    /// (`tokenIssuedIn`). With a token for another organization, or one whose organization
    /// cannot be read, the clear is not carried and keeps waiting.
    private func breakGlassToSend(_ setup: InstantAlertsSetup, tokenIssuedIn: String?) async -> (accounts: [String]?, carriesClear: Bool) {
        let who = await setup.person().map(Self.digest)
        let inForce = turningOff == 0 && savedAnswer() != nil && who != nil && defaults.string(forKey: Self.personKey) == who
        if !inForce { endWaitingClears() }
        let kept = (try? dependencies.preferences.load())?.tenant(setup.tenantId)
        let carries = inForce && kept?.breakGlassClearPending == true && tokenIssuedIn == setup.tenantId.lowercased()
        let accounts = TenantAlertPreferences.breakGlassToSend(
            watched: setup.watching(setup.tenantId, kept?.breakGlassUPNs ?? []), clearPending: carries)
        return (accounts, carries)
    }

    /// The service took a registration for `tenantId`. One that carried the session's
    /// organization's waiting clear ends it, so later check-ins go back to sending no list
    /// while the list is empty. An answer for another organization ends nothing.
    private func registrationTaken(carriedClear: Bool, answeredFor tenantId: String, setup: InstantAlertsSetup) {
        guard carriedClear, tenantId.lowercased() == setup.tenantId.lowercased(),
              var all = try? dependencies.preferences.load(),
              all.tenant(setup.tenantId)?.breakGlassClearPending == true else { return }
        all.breakGlassClearSent(tenantId: setup.tenantId)
        try? dependencies.preferences.save(all)
    }

    /// The organization a Microsoft token for the alert service was issued in: its `tid`
    /// claim, lowercased, the claim the service takes the organization from
    /// (`watch/function/PhoneToken.cs`). Nil when it cannot be read. Read only to decide
    /// whether a registration may carry a waiting clear; it is not checked here, kept,
    /// logged or shown, and the service checks the token itself.
    static func organization(ofToken token: String) -> String? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        var payload = parts[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while payload.count % 4 != 0 { payload.append("=") }
        guard let data = Data(base64Encoded: payload),
              let claims = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let tid = claims["tid"] as? String, !tid.isEmpty else { return nil }
        return tid.lowercased()
    }

    /// Ends every organization's waiting clear, unsent.
    private func endWaitingClears() {
        guard var all = try? dependencies.preferences.load(), all.tenants.contains(where: \.breakGlassClearPending) else { return }
        for tenant in all.tenants { all.breakGlassClearSent(tenantId: tenant.tenantId) }
        try? dependencies.preferences.save(all)
    }

    // MARK: - the kinds this phone quiets (V2.1-ITEM11-PLAN.md, design step 2)
    //
    // Each organization's kinds turned off, as `QuietKinds.toQuiet` gives them, are recorded
    // in the relay's Keychain item for the notification extension. Every write goes through
    // here, on the main actor, as `setDeviceToken` (`registered(token:)`) and `pin`
    // (`register`) do, and none of the three suspends between its load and its save, so
    // their load, change and save cannot interleave (loop 1 review, R1-2). The extension
    // only reads the item.

    /// The break-glass accounts the organization names through Intune and the tenant it pins,
    /// as last seen, so a change that arrives later is written once.
    @ObservationIgnored private var lastSeenNamedBreakGlass: NamedBreakGlass?

    struct NamedBreakGlass: Equatable {
        let accounts: [String]
        let tenantPin: String?
    }

    static func namedBreakGlass(_ managed: ManagedConfiguration) -> NamedBreakGlass {
        NamedBreakGlass(accounts: managed.breakGlassUPNs, tenantPin: managed.tenantPin)
    }

    /// Whether the organization names break-glass accounts through Intune for `tenantId`, as
    /// `TenantAlertPreferences.watchedUPNs` decides it: the managed list is not empty and the
    /// managed tenant, the pinned one or else the person's own, is `tenantId`. A break-glass
    /// sign-in there is never quieted. With a list and no way to tell the tenant (no pin and
    /// no session), true: the safe side.
    func breakGlassNamedThroughIntune(_ tenantId: String) -> Bool {
        let managed = dependencies.managedConfiguration()
        guard !managed.breakGlassUPNs.isEmpty else { return false }
        guard let managedTenant = managed.tenantPin ?? setup?.tenantId else { return true }
        return managedTenant.lowercased() == tenantId.lowercased()
    }

    /// The kinds to quiet for `tenantId` with these preferences. Without preferences for it,
    /// which is Notify me off as Notifications shows it, every kind (decided by Connor
    /// 2026-12-04), apart from the break-glass exception `QuietKinds.toQuiet` keeps. While
    /// the plan does not allow notifications (`notificationsPaused`), every kind, with no
    /// exception.
    func kindsToQuiet(for tenantId: String, in preferences: NotificationPreferences) -> [String] {
        let prefs = preferences.tenant(tenantId)
        return QuietKinds.toQuiet(notifyMe: prefs?.enabled ?? false, kindsOn: Set((prefs?.kinds ?? []).map(\.rawValue)),
                                  breakGlassNamedThroughIntune: breakGlassNamedThroughIntune(tenantId),
                                  planAllows: !notificationsPaused)
    }

    /// Whether Instant alerts could still show anything on this phone if `tenantId` had Notify
    /// me off: some organization alerts arrive for (the one they act on and every pinned one)
    /// other than `tenantId` has Notify me on, or a break-glass sign-in there is never quieted
    /// because the organization names its accounts through Intune. When nothing could show,
    /// Notifications asks before Notify me goes off (decided by Connor 2026-12-04), for any
    /// organization alerts arrive for (`areOn(arrivingFor:)`). A customer pinned by an earlier
    /// build counts while its Notify me is on, though the service may have ended that
    /// registration after 30 days without a check-in: pins are never removed, so this errs
    /// toward not asking, and Settings then says Notify me is off and alerts arrive silently.
    /// An organization removed from this phone (`isRemovedFromPhone`) never counts, whatever
    /// preferences remain stored for it: every alert from it is quieted.
    func showsAnythingWithNotifyMeOff(for tenantId: String, in preferences: NotificationPreferences) -> Bool {
        let off = tenantId.lowercased()
        var arriving = Set(phone.pinnedTenants().map { $0.lowercased() })
        if let actingOnTenant { arriving.insert(actingOnTenant) }
        arriving = arriving.filter { !isRemovedFromPhone($0) }
        return arriving.contains { tenant in
            if tenant != off, preferences.tenant(tenant)?.enabled == true { return true }
            return breakGlassNamedThroughIntune(tenant)
        }
    }

    /// The lowest severity of security incident shown for `tenantId` with these preferences
    /// (V2.1-PLAN.md, item 16): high for an organization that chose high only with Notify me
    /// on, otherwise none. None without preferences for it, which is Notify me off.
    func incidentFloor(for tenantId: String, in preferences: NotificationPreferences) -> RelayIncidentSeverity? {
        guard let prefs = preferences.tenant(tenantId) else { return nil }
        return QuietKinds.incidentFloor(notifyMe: prefs.enabled, highOnly: prefs.incidentSeverity == .highOnly)
    }

    /// The customers saved on this phone, by tenant ID, lowercased, as a root last read them
    /// from their Keychain item or changed them: nil until then, when a customer not named is
    /// not the same as one removed (loop 3 review, R1-1). Held here rather than read back
    /// through one window's root, so a root that has gone, or another window still holding
    /// the list from before a change, never decides which organizations are removed. A read
    /// that fails never reaches here (`AppRootModel.refreshTenants`; loop 25 review, R1-1).
    @ObservationIgnored private(set) var savedCustomers: Set<String>?

    /// Whether the customers saved on this phone have been read since launch.
    var customersKnown: Bool { savedCustomers != nil }

    /// A root read or changed the customers saved on this phone, and they are `tenantIds`:
    /// from now on one not on the list is one removed, and each is written as it is now.
    func customersLoaded(_ tenantIds: [String]) {
        savedCustomers = Set(tenantIds.map { $0.lowercased() })
        writeQuietKinds()
    }

    /// Whether `tenant`, lowercased, is a customer saved on this phone: by the list once one
    /// has been read, and before that by the name the session's setup gives it.
    private func isSavedCustomer(_ tenant: String, setup: InstantAlertsSetup) -> Bool {
        if let savedCustomers { return savedCustomers.contains(tenant) }
        return setup.customerName(tenant) != nil
    }

    /// Whether `tenantId` is an organization removed from this phone: neither the person's
    /// own organization nor a saved customer, once the saved customers are known. False
    /// without a session or before the saved customers are read, when that cannot be told.
    func isRemovedFromPhone(_ tenantId: String) -> Bool {
        guard customersKnown, let setup else { return false }
        let tenant = tenantId.lowercased()
        return tenant != setup.tenantId.lowercased() && !isSavedCustomer(tenant, setup: setup)
    }

    /// What is written for an organization removed from this phone: while it is pinned, its
    /// alerts still arrive and open, so every kind is quieted, with no incident floor needed
    /// (`QuietKinds.forRemovedOrganization`); otherwise nothing from it can open, and its
    /// entry is cleared.
    private func writeRemoved(_ tenant: String, pinned: Set<String>) {
        try? phone.setQuietKinds(pinned.contains(tenant) ? QuietKinds.forRemovedOrganization : [], for: tenant)
    }

    /// Writes the kinds quieted, and the incident severity floor, for every organization
    /// alerts can arrive for or that has an entry: the person's own, every pinned one and
    /// every one already listed. One no longer on this phone, neither the person's own nor a
    /// saved customer, is written once the saved customers are known: every kind quieted
    /// while it is pinned, since its alerts still arrive and nothing on the phone is left to
    /// stop them, and its entry cleared otherwise; before that, its entry stays as stored.
    /// `preferences`, when given, are the ones just saved; otherwise they are read. Nothing
    /// is written while Instant alerts are off (there is no item), without a session (the
    /// person's own organization is not known), or when the preferences cannot be read
    /// (what is stored stays). Nor, in the app, before the plan is confirmed in this launch
    /// (`RelayDependencies.waitsForThePlan`): what was written last stays until then.
    func writeQuietKinds(_ preferences: NotificationPreferences? = nil) {
        guard phone.isOn, let setup else { return }
        guard planKnown || !dependencies.waitsForThePlan else { return }
        guard let preferences = preferences ?? (try? dependencies.preferences.load()) else { return }
        let own = setup.tenantId.lowercased()
        let pinned = Set(phone.pinnedTenants().map { $0.lowercased() })
        let tenants = pinned.union(phone.quietKinds().keys.map { $0.lowercased() })
            .union(phone.incidentFloors().keys.map { $0.lowercased() }).union([own])
        for tenant in tenants.sorted() {
            if tenant == own || isSavedCustomer(tenant, setup: setup) {
                try? phone.setQuietKinds(kindsToQuiet(for: tenant, in: preferences),
                                         incidentFloor: incidentFloor(for: tenant, in: preferences), for: tenant)
            } else if customersKnown {
                writeRemoved(tenant, pinned: pinned)
            }
        }
    }

    /// A customer removed from this phone, written at once as `writeQuietKinds` writes an
    /// organization no longer on it, whether or not the preferences can be read: every kind
    /// quieted while it is pinned, and its entry cleared otherwise. The root's `forgetTenant`
    /// calls it after the saved customers have changed, so it never undoes the write their
    /// change made. Nothing without a session, or for the person's own organization or a
    /// customer still saved; the next write covers them.
    func forgetQuietKinds(for tenantId: String) {
        guard phone.isOn, isRemovedFromPhone(tenantId) else { return }
        writeRemoved(tenantId.lowercased(), pinned: Set(phone.pinnedTenants().map { $0.lowercased() }))
    }

    /// What this phone shows as Instant alerts for `tenantId`, said under their switch: the
    /// kinds not quieted, security incidents named by the severities shown, or a warning
    /// when every kind is quieted, said by why: the plan, Notify me off, or every kind turned off.
    func shownHere(for tenantId: String, in preferences: NotificationPreferences) -> (text: String, warning: Bool) {
        if notificationsPaused { return (RelaySettingsSection.pausedWithThePlan, true) }
        let quiet = Set(kindsToQuiet(for: tenantId, in: preferences))
        return RelaySettingsSection.shownHere(
            shown: AlertKind.allCases.filter { QuietKinds.relayed.contains($0.rawValue) && !quiet.contains($0.rawValue) },
            incidents: incidentFloor(for: tenantId, in: preferences) == .high ? .highOnly : .highAndMedium,
            notifyMe: preferences.tenant(tenantId)?.enabled ?? false)
    }

    /// A relayed alert that arrived before the phone was unlocked after a restart, opened on
    /// its tap. Shown again as a local notification with its real content, so it reads like
    /// any other alert, and returned so the tap can be routed. Same key, same pinned senders
    /// and the same one-day repeat check as the extension.
    func openDeferred(enc: String, ct: String) async -> RelayAlert? {
        let seenURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.kainor.tenantkeep.oncall")?
            .appendingPathComponent("relay-seen.json")
        guard let alert = try? phone.open(enc: enc, ct: ct, seen: RelaySeenStore(url: seenURL)) else { return nil }
        // Shown in full whatever its kind, quieted or not: the person tapped to read it (Connor, 2026-12-03).
        // Opened in the app, so the alert is returned for the tap either way. What is shown
        // again as a notification follows the organization's Intune policy.
        let detail = NotificationDetail.current()
        guard let shown = detail.shown(title: alert.title, body: alert.body) else { return alert }
        let content = UNMutableNotificationContent()
        content.title = shown.title
        content.body = shown.body
        if detail == .full, let late = alert.lateness() { content.subtitle = late }
        content.threadIdentifier = "relay-" + alert.tenant
        var info: [String: Any] = ["tenantId": alert.tenant, "relayKind": alert.kind]
        if let link = alert.link { info["link"] = link }
        content.userInfo = info
        try? await UNUserNotificationCenter.current().add(
            UNNotificationRequest(identifier: "relay-" + alert.id, content: content, trigger: nil))
        return alert
    }

    #if DEBUG
    /// The self test pins a throwaway sender; reloads what the section shows.
    func reload() {}
    #endif
}

#if DEBUG
import CryptoKit
import AuthKit
import UserNotifications

extension RelayCoordinator {
    /// Debug builds only: `-TenantKeepRelaySelfTest` turns the relay on with a fixed token, pins
    /// a throwaway sender, and writes three pushes to the app group for `simctl push`: one
    /// sealed by that sender, one by an impostor, and one the sender raised fifteen minutes
    /// ago, which the phone shows with its age.
    func runSelfTestIfAsked() {
        guard CommandLine.arguments.contains("-TenantKeepRelaySelfTest"),
              let folder = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.kainor.tenantkeep.oncall") else { return }
        do {
            try phone.turnOn(environment: "sandbox")
            try phone.setDeviceToken(Data((0..<32).map { UInt8($0) }), environment: "sandbox")
            let sender = P256.KeyAgreement.PrivateKey()
            let tenant = "c0ffee00-1111-2222-3333-444455556666"
            try phone.pin(SenderPin(tenant: tenant, senderKey: sender.publicKey.x963Representation))
            let code = try phone.pairingCode()
            let key = Data(base64URL: code.publicKey) ?? Data()
            let alert = RelayAlert(v: 1, id: UUID().uuidString, at: Int(Date().timeIntervalSince1970), tenant: tenant, kind: "breakGlassSignIn",
                                   title: "Contoso: break-glass sign-in", body: "bg-admin signed in from 203.0.113.7", link: "tenantkeep://people")
            var late = alert
            late.id = UUID().uuidString
            late.at -= 15 * 60
            var results: [String] = []
            let seen = RelaySeenStore(url: nil)
            for (name, signer, sent) in [("relay-test-good.json", sender, alert),
                                         ("relay-test-impostor.json", P256.KeyAgreement.PrivateKey(), alert),
                                         ("relay-test-late.json", sender, late)] {
                let env = try RelayTestSender.seal(sent, to: key, deviceToken: code.deviceToken, sender: signer)
                let payload: [String: Any] = ["aps": ["alert": ["title": "TenantKeep alert", "body": "Open TenantKeep"], "mutable-content": 1],
                                              "e": ["enc": env.enc, "ct": env.ct]]
                try JSONSerialization.data(withJSONObject: payload).write(to: folder.appendingPathComponent(name))
                // The same open the extension does, here in the app, through the Keychain item.
                for attempt in 1...2 {
                    do {
                        let opened = try phone.open(enc: env.enc, ct: env.ct, seen: seen)
                        results.append(name + " try " + String(attempt) + ": opened \"" + opened.title + "\"")
                    } catch {
                        results.append(name + " try " + String(attempt) + ": refused " + String(describing: error))
                    }
                }
            }
            try results.joined(separator: "\n").write(to: folder.appendingPathComponent("relay-test-results.txt"), atomically: true, encoding: .utf8)
        } catch {
            status = .problem("Self-test failed: " + String(describing: error))
        }
        reload()
        Task { _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) }
    }
}

private extension Data {
    init?(base64URL: String) {
        var s = base64URL.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s.append("=") }
        self.init(base64Encoded: s)
    }
}
#endif

struct RelaySettingsSection: View {
    let relay: RelayCoordinator

    /// What Settings says while the organization's turn-off waits for the service to be told.
    static func removalWaits(by date: Date?) -> String {
        let by = date.map { ", by " + $0.formatted(date: .long, time: .omitted) + " at the latest" } ?? ""
        return "Kainor's alert service still has this phone. It is removed when TenantKeep can tell the service while you are signed in, or by the service itself 30 days after this phone last checked in" + by + ", whichever comes first."
    }
    /// What the Turn Off question says. A registration an earlier build made while working
    /// in a customer is not removed by turning off, since no customer token is used (D1):
    /// the service ends it by its own rule, 30 days after the phone last checked in there.
    static let turnOffQuestion = "This phone is removed from Kainor's alert service and its alert key is deleted. If an earlier version of TenantKeep turned Instant alerts on while you were working in a customer's organization, that registration is not removed now. The service ends it within 30 days, since this phone no longer checks in for a customer."
    /// What the section says in place of the switch while "Notify me" is off for the
    /// organization Instant alerts act on, and beside it when they are already on.
    static func notificationsFirst(_ organization: String?) -> String {
        "Turn on notifications for " + (organization ?? "your organization") + " above first. Instant alerts then deliver some of them within a minute."
    }
    /// Said in place of the switch while Instant alerts are on and the plan does not allow
    /// notifications: they are paused, not off, and nothing has to be turned back on.
    static let pausedWithThePlan = "Instant alerts are part of Pro, so they are paused. Alerts that arrive show only as a silent notification, with none of their words, and this phone does not check in with Kainor's alert service, which removes a phone 30 days after its last check-in. When Pro is active again, they show as you set them, with nothing to turn back on."
    /// Said when Notify me is on and every kind Instant alerts carry is turned off.
    static let everyKindOff = "Every kind is turned off, so Instant alerts arrive silently."
    /// Said when Notify me is off for the organization, which quiets every kind (decided by
    /// Connor 2026-12-04).
    static let notifyMeOff = "Notify me is off for this organization, so Instant alerts arrive silently."
    /// What the line under the switch says, given the kinds shown on this phone. With Notify
    /// me off, the only kind that can show is a break-glass sign-in the organization names
    /// through Intune; otherwise none shows, and the warning says it is Notify me.
    static func shownHere(shown: [AlertKind], incidents: IncidentSeverityChoice, notifyMe: Bool = true) -> (text: String, warning: Bool) {
        if shown.isEmpty { return (notifyMe ? everyKindOff : notifyMeOff, true) }
        return ("Shown here: " + shown.map { $0.title(incidents: incidents) }.joined(separator: ", "), false)
    }
    /// What this phone shows as Instant alerts for the organization they act on. Nil hides it.
    let shownHere: (text: String, warning: Bool)?
    let isPro: Bool
    let isDemo: Bool
    /// Whether "Notify me" is on for the organization Instant alerts act on. Turning them on
    /// is offered only then: they take its break-glass accounts, which Notifications shows
    /// only with "Notify me" on (2.0 (16), decided by Connor 2026-12-02).
    let notificationsOn: Bool
    /// That organization's name as Notifications shows it, for the line in the switch's place.
    let organizationLabel: String?
    @State private var confirmingOn = false
    @State private var confirmingOff = false
    @Environment(\.scenePhase) private var scenePhase

    /// The app's is `RelayCoordinator.shared`; a test gives its own.
    init(isPro: Bool, isDemo: Bool, notificationsOn: Bool, organizationLabel: String?,
         shownHere: (text: String, warning: Bool)? = nil, relay: RelayCoordinator? = nil) {
        self.relay = relay ?? .shared
        self.isPro = isPro
        self.isDemo = isDemo
        self.notificationsOn = notificationsOn
        self.organizationLabel = organizationLabel
        self.shownHere = shownHere
    }

    var body: some View {
        Section {
            if isDemo {
                Text("Instant alerts come from Kainor's alert service to a signed-in organization's phones. Sign in to turn them on.")
                    .font(.footnote).foregroundStyle(.secondary)
            } else if ManagedConfigStore.shared.config.isDisabled("notifications") {
                // The organization's switch, in place of the app's: nothing here can turn
                // Instant alerts on (Q10).
                Label("Your organization has turned off notifications in TenantKeep, so Instant alerts are off.",
                      systemImage: "lock.shield")
                    .font(.footnote)
                if relay.offWaitsForSignIn {
                    Text(Self.removalWaits(by: relay.serviceRemovesThePhoneBy))
                        .font(.footnote).foregroundStyle(.secondary)
                        // A wait that ended while the app stayed open ends when this is seen.
                        .task { relay.followOrganization() }
                }
            } else if !isPro {
                if relay.isOn && relay.notificationsPaused {
                    Label(Self.pausedWithThePlan, systemImage: "pause.circle")
                        .font(.footnote).foregroundStyle(.orange)
                } else {
                    Text("Instant alerts are part of Pro.").font(.footnote).foregroundStyle(.secondary)
                }
            } else {
                if let notice = relay.ownOrganizationNotice {
                    Label(notice, systemImage: "building.2")
                        .font(.footnote)
                }
                // Turning on is offered once "Notify me" is on for the organization they act
                // on. Instant alerts already on stay shown, with their Turn Off, so nothing
                // here turns them off without the person choosing (an earlier build allowed
                // them on alone).
                if notificationsOn || relay.isOn {
                    instantAlertsSwitch
                }
                // Only while registered: not while it waits for approval or has a problem,
                // when nothing arrives yet (loop 3 review, R1-4).
                if relay.isRegistered, let shownHere {
                    if shownHere.warning {
                        Label(shownHere.text, systemImage: "bell.slash")
                            .font(.footnote).foregroundStyle(.orange)
                    } else {
                        Text(shownHere.text)
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                if !notificationsOn {
                    Label(Self.notificationsFirst(organizationLabel), systemImage: "bell.badge")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                statusRows
            }
        } header: {
            Text("Instant Alerts")
        } footer: {
            Text("Off by default. Part of Pro. The break-glass accounts are the ones set for your organization under Notifications above. Your organization can remove TenantKeep Watch in Microsoft Entra ID at any time, which stops all reading.")
        }
    }

    private var instantAlertsSwitch: some View {
        Toggle(isOn: Binding(
            get: { relay.isOn },
            set: { on in if on { confirmingOn = true } else { confirmingOff = true } })) {
            Text("Instant alerts")
            Text("Break-glass sign-ins, Conditional Access changes and security incidents, within minutes")
        }
        .disabled(isWorking)
        .task { await relay.refreshPermission() }
        // The screen's opening: a sign-in to TenantKeep Alerts lost to Microsoft's
        // end is said now, not at the next check-in (fix 10).
        .task { await relay.lookForAlertsSignIn() }
        // Back from Settings, where the answer may have changed.
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { Task { await relay.refreshPermission() } }
        }
        // On the row that asks, not the Section: a Section's modifiers are copied
        // onto each of its rows, and the copies race to present.
        .alert("Turn On Instant Alerts?", isPresented: $confirmingOn) {
            Button("Turn on") { Task { await relay.turnOn() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Kainor's alert service will read your organization's sign-in log for the break-glass accounts you name, its Conditional Access audit log and its security incidents, with read-only access your organization approves once, and alert this phone within minutes. It keeps identifiers only, never names, addresses or log content, and encrypts every alert for this phone. The privacy policy has the details.")
        }
        .alert("Turn Off Instant Alerts?", isPresented: $confirmingOff) {
            Button("Turn off", role: .destructive) { Task { await relay.turnOff() } }
            Button("Keep on", role: .cancel) {}
        } message: {
            Text(Self.turnOffQuestion)
        }
    }

    private var isWorking: Bool {
        if case .working = relay.status { return true }
        return false
    }

    @ViewBuilder
    private var statusRows: some View {
        switch relay.status {
        case .off:
            EmptyView()
        case .working(let text):
            HStack(spacing: 8) {
                ProgressView()
                Text(text).font(.footnote).foregroundStyle(.secondary)
            }
        case .on(let label, let accounts, let canConfigure):
            Label("On for " + label, systemImage: "checkmark.circle")
                .font(.footnote)
            if !relay.notificationsAllowed {
                // Registered, and silent: iOS shows nothing from an app it has not been
                // told may notify.
                Label("Notifications are turned off for TenantKeep on this phone, so alerts are not shown.", systemImage: "bell.slash")
                    .font(.footnote).foregroundStyle(.red)
                Button("Allow notifications") { Task { await relay.allowNotifications() } }
            }
            Text(accounts == 0
                 ? "No break-glass accounts are watched yet. Add them under Notifications for your organization, then tap Update."
                 : accounts == 1 ? "Watching 1 break-glass account." : "Watching \(accounts) break-glass accounts.")
                .font(.footnote).foregroundStyle(.secondary)
            if !canConfigure {
                Text("Only a Global Administrator or Security Administrator can change which accounts are watched.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if relay.checkInNeedsSignIn {
                // After Microsoft ended a session: signing in to TenantKeep again does not
                // sign in to Instant alerts, so the daily check-in cannot (fix 5b).
                Label(RelayCoordinator.checkInNeedsSignInMessage, systemImage: "exclamationmark.triangle")
                    .font(.footnote).foregroundStyle(.red)
            }
            if let refusal = relay.checkInRefusal {
                // A quiet check-in the service refused while it may still hold the phone: the
                // switch stays On, and this says why (Q11).
                Label(refusal, systemImage: "exclamationmark.triangle")
                    .font(.footnote).foregroundStyle(.red)
            }
            Button("Update") { Task { await relay.update() } }
        case .needsApproval(let url):
            Text("Your organization needs to approve TenantKeep Watch once. Only a Global Administrator or Privileged Role Administrator can.")
                .font(.footnote)
            Link(destination: url) {
                Label("Open the approval page", systemImage: "arrow.up.right.square")
            }
            ShareLink(item: url) {
                Label("Send the link to an administrator", systemImage: "square.and.arrow.up")
            }
            Button("Check again") { Task { await relay.update() } }
        case .problem(let text):
            Text(text).font(.footnote).foregroundStyle(.red)
            if !relay.notificationsAllowed {
                Button("Allow notifications") { Task { await relay.allowNotifications() } }
            }
            Button("Try again") { Task { await relay.update() } }
        }
    }
}
